"""Recursive PE dynamic library (DLL) dependency tree walker.

Recursively maps DLL imports from PE binaries, resolves system versus local
module paths, and identifies missing or broken dependency links.
"""

from __future__ import annotations

import argparse
import os
import stat
import struct
import sys
from pathlib import Path
from typing import Dict, Any, Optional, List, Set

_src_dir = str(Path(__file__).resolve().parents[2])
if _src_dir not in sys.path:
    sys.path.insert(0, _src_dir)

from reverse_engineering_triage.tools._privacy import (
    has_symlink_or_reparse_ancestor,
    is_symlink_or_reparse,
    read_safe_binary_bytes,
    sanitize_binary_text,
    validate_safe_binary_path,
)

KNOWN_WINDOWS_SYSTEM_DLLS = {
    "kernel32.dll", "kernelbase.dll", "ntdll.dll", "user32.dll",
    "gdi32.dll", "advapi32.dll", "shell32.dll", "ole32.dll",
    "oleaut32.dll", "shlwapi.dll", "ws2_32.dll", "msvcrt.dll",
    "ucrtbase.dll", "comctl32.dll", "rpcrt4.dll", "version.dll",
}


def is_api_set_dll(dll_name: str) -> bool:
    """Return True if *dll_name* is a Windows virtual API-Set contract DLL."""
    low = (dll_name or "").strip().lower()
    return low.startswith(("api-ms-win-", "ext-ms-"))


def _is_pe32_file(pe_path: Path) -> bool:
    """Return True if *pe_path* has a 32-bit x86 (0x014C) COFF Machine header."""
    try:
        _, raw_pe = read_safe_binary_bytes(pe_path, label="PE module", max_bytes=4096)
        if len(raw_pe) < 64 or raw_pe[:2] != b"MZ":
            return False
        e_lfanew = struct.unpack_from("<I", raw_pe, 0x3C)[0]
        if e_lfanew + 6 > len(raw_pe) or raw_pe[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
            return False
        machine = struct.unpack_from("<H", raw_pe, e_lfanew + 4)[0]
        return machine == 0x014C
    except Exception:
        return False


def get_pe_direct_imports(pe_path: Path, strict: bool = False) -> List[str]:
    """Extract sanitized imported DLL names from a verified regular PE binary within size bounds."""
    try:
        import pefile
    except ImportError as exc:
        if strict:
            raise RuntimeError("pefile library is required for DLL dependency walking (pip install pefile).") from exc
        return []

    pe = None
    try:
        _, raw_pe = read_safe_binary_bytes(pe_path, label="PE module")
        pe = pefile.PE(data=raw_pe, fast_load=True)
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
        imports: List[str] = []
        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                raw_dll = entry.dll.decode("utf-8", errors="replace").strip().lower()
                safe_dll = sanitize_binary_text(raw_dll)
                if safe_dll:
                    imports.append(safe_dll)
        return imports
    except Exception as exc:
        if strict:
            if type(exc).__name__ == "PEFormatError":
                raise ValueError(f"Target is not a valid PE binary: {exc}") from exc
            raise
        return []
    finally:
        if pe is not None:
            try:
                pe.close()
            except Exception:
                pass


_DEFAULT_GET_PE_DIRECT_IMPORTS = get_pe_direct_imports


def _is_safe_regular_dll(candidate: Path) -> bool:
    if has_symlink_or_reparse_ancestor(candidate):
        return False
    try:
        st = os.lstat(candidate)
    except OSError:
        return False
    st_mode = getattr(st, "st_mode", 0)
    return not st_mode or stat.S_ISREG(st_mode)


def resolve_dll_path(dll_name: str, app_dir: Path, prefer_wow64: bool = False) -> Optional[Path]:
    """Locate regular DLL path in local app dir or Windows system directories (refusing path traversal)."""
    if (
        not isinstance(dll_name, str)
        or not dll_name.strip()
        or dll_name.strip() != dll_name
        or dll_name.endswith(".")
        or "/" in dll_name
        or "\\" in dll_name
        or ":" in dll_name
        or ".." in dll_name
        or "\x00" in dll_name
    ):
        return None
    # 1. Local directory
    local_candidate = app_dir / dll_name
    if _is_safe_regular_dll(local_candidate):
        return local_candidate

    # 2. System32 / SysWOW64 (search SysWOW64 first for 32-bit x86 binaries)
    win_dir = os.environ.get("SystemRoot", "C:\\Windows")
    sys_dirs = (
        (Path(win_dir) / "SysWOW64", Path(win_dir) / "System32")
        if prefer_wow64
        else (Path(win_dir) / "System32", Path(win_dir) / "SysWOW64")
    )
    for sys_dir in sys_dirs:
        candidate = sys_dir / dll_name
        if _is_safe_regular_dll(candidate):
            return candidate

    return None


def walk_dependency_tree(
    root_path: Path,
    max_depth: int = 2,
    visited: Optional[Set[str]] = None,
    current_depth: int = 0,
    prefer_wow64: Optional[bool] = None,
    active_stack: Optional[Set[str]] = None,
) -> Dict[str, Any]:
    """Recursively traverse imported DLLs, separating active cycles from shared diamond nodes."""
    if visited is None:
        visited = set()
    if active_stack is None:
        active_stack = set()
    if prefer_wow64 is None:
        prefer_wow64 = _is_pe32_file(root_path)

    dll_name = sanitize_binary_text(root_path.name.lower())
    visited.add(dll_name)
    active_stack.add(dll_name)

    try:
        is_api = is_api_set_dll(dll_name)
        is_system = is_api or (dll_name in KNOWN_WINDOWS_SYSTEM_DLLS)
        node: Dict[str, Any] = {
            "name": dll_name,
            "path": sanitize_binary_text(str(root_path)),
            "is_system_dll": is_system,
            "is_api_set": is_api,
            "exists": root_path.is_file(),
            "depth": current_depth,
            "children": [],
        }

        if current_depth >= max_depth or is_system:
            return node

        try:
            if current_depth == 0 and get_pe_direct_imports is _DEFAULT_GET_PE_DIRECT_IMPORTS:
                direct_deps = get_pe_direct_imports(root_path, strict=True)
            else:
                direct_deps = get_pe_direct_imports(root_path)
        except Exception as exc:
            if current_depth == 0:
                raise
            node["error"] = sanitize_binary_text(str(exc))
            return node

        app_dir = root_path.parent
        for raw_dep in direct_deps:
            dep_name = sanitize_binary_text(str(raw_dep or "").strip().lower())
            if not dep_name:
                continue
            if is_api_set_dll(dep_name):
                node["children"].append({
                    "name": dep_name,
                    "path": "virtual-api-set",
                    "is_system_dll": True,
                    "is_api_set": True,
                    "virtual": True,
                    "exists": True,
                    "depth": current_depth + 1,
                })
                continue

            dep_path = resolve_dll_path(dep_name, app_dir, prefer_wow64=prefer_wow64)
            if dep_path is not None:
                if dep_name in active_stack:
                    node["children"].append({
                        "name": dep_name,
                        "path": sanitize_binary_text(str(dep_path)),
                        "is_system_dll": dep_name in KNOWN_WINDOWS_SYSTEM_DLLS,
                        "exists": True,
                        "depth": current_depth + 1,
                        "circular": True,
                    })
                elif dep_name in visited:
                    node["children"].append({
                        "name": dep_name,
                        "path": sanitize_binary_text(str(dep_path)),
                        "is_system_dll": dep_name in KNOWN_WINDOWS_SYSTEM_DLLS,
                        "exists": True,
                        "depth": current_depth + 1,
                        "shared_dependency": True,
                    })
                else:
                    child_node = walk_dependency_tree(
                        dep_path,
                        max_depth=max_depth,
                        visited=visited,
                        current_depth=current_depth + 1,
                        prefer_wow64=prefer_wow64,
                        active_stack=active_stack,
                    )
                    node["children"].append(child_node)
            else:
                node["children"].append({
                    "name": dep_name,
                    "path": None,
                    "is_system_dll": dep_name in KNOWN_WINDOWS_SYSTEM_DLLS,
                    "exists": False,
                    "depth": current_depth + 1,
                    "missing": True,
                })

        return node
    finally:
        active_stack.discard(dll_name)


def execute_dll_dependency_walker(
    file_path: Optional[str] = None,
    max_depth: int = 2
) -> Dict[str, Any]:
    """Walk and report PE binary dynamic link dependencies."""
    if isinstance(max_depth, bool) or not isinstance(max_depth, int) or max_depth < 0 or max_depth > 32:
        raise ValueError("max_depth must be an integer between 0 and 32.")
    if not file_path:
        return {
            "root_file": None,
            "total_dependencies": 0,
            "missing_dependencies": [],
            "system_dlls": [],
            "custom_dlls": [],
            "dependency_tree": {},
            "note": "No executable or DLL supplied. Pass --file to inspect.",
        }

    p = validate_safe_binary_path(file_path, label="binary file").resolve()
    tree = walk_dependency_tree(p, max_depth=max_depth)

    # Collect flat summaries
    missing: List[str] = []
    system_dlls: List[str] = []
    custom_dlls: List[str] = []

    def collect(n):
        for child in n.get("children", []):
            c_name = child["name"]
            if not child.get("exists", True):
                if c_name not in missing:
                    missing.append(c_name)
            elif child.get("is_system_dll", False):
                if c_name not in system_dlls:
                    system_dlls.append(c_name)
            else:
                if c_name not in custom_dlls:
                    custom_dlls.append(c_name)
            collect(child)

    collect(tree)

    return {
        "root_file": sanitize_binary_text(str(p)),
        "total_dependencies": len(system_dlls) + len(custom_dlls) + len(missing),
        "missing_dependencies": missing,
        "system_dlls": sorted(system_dlls),
        "custom_dlls": sorted(custom_dlls),
        "dependency_tree": tree,
    }


def build_parser() -> argparse.ArgumentParser:
    """Build CLI argument parser."""
    parser = argparse.ArgumentParser(
        description="Recursively resolve and audit PE binary dynamic library (DLL) dependencies."
    )
    parser.add_argument("--file", "-f", default=None, help="Path to executable or DLL binary.")
    parser.add_argument("--max-depth", "-d", type=int, default=2, help="Maximum recursion traversal depth.")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    """Main CLI entrypoint."""
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.file:
        print("Error: --file is required for DLL dependency analysis.", file=sys.stderr)
        return 2
    try:
        res = execute_dll_dependency_walker(file_path=args.file, max_depth=args.max_depth)
    except (FileNotFoundError, ValueError, RuntimeError, OSError) as exc:
        print(f"Error: {sanitize_binary_text(str(exc))}", file=sys.stderr)
        return 2

    print(f"Root: {res['root_file']}")
    print(f"Total Unique Dependencies: {res['total_dependencies']}")
    print(f"System DLLs: {len(res['system_dlls'])}")
    print(f"Custom/Local DLLs: {len(res['custom_dlls'])}")
    if res["missing_dependencies"]:
        print(f"[!] Missing Dependencies: {', '.join(res['missing_dependencies'])}")
    else:
        print("Status: All direct dependencies resolved cleanly.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
