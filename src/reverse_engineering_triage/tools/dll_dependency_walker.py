"""Recursive PE dynamic library (DLL) dependency tree walker.

Recursively maps DLL imports from PE binaries, resolves system versus local
module paths, and identifies missing or broken dependency links.
"""

import os
import sys
import argparse
from pathlib import Path
from typing import Dict, Any, Optional, List, Set

KNOWN_WINDOWS_SYSTEM_DLLS = {
    "kernel32.dll", "kernelbase.dll", "ntdll.dll", "user32.dll",
    "gdi32.dll", "advapi32.dll", "shell32.dll", "ole32.dll",
    "oleaut32.dll", "shlwapi.dll", "ws2_32.dll", "msvcrt.dll",
    "ucrtbase.dll", "comctl32.dll", "rpcrt4.dll", "version.dll",
}


def get_pe_direct_imports(pe_path: Path) -> List[str]:
    """Extract list of imported DLL names from a PE binary."""
    pe = None
    try:
        import pefile
        pe = pefile.PE(str(pe_path), fast_load=True)
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
        imports = []
        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                dll_name = entry.dll.decode("utf-8", errors="replace").lower()
                imports.append(dll_name)
        return imports
    except Exception:
        return []
    finally:
        if pe is not None:
            try:
                pe.close()
            except Exception:
                pass


def resolve_dll_path(dll_name: str, app_dir: Path) -> Optional[Path]:
    """Locate DLL path on Windows or local directory."""
    # 1. Local directory
    local_candidate = app_dir / dll_name
    if local_candidate.is_file():
        return local_candidate

    # 2. System32 / SysWOW64
    win_dir = os.environ.get("SystemRoot", "C:\\Windows")
    system32 = Path(win_dir) / "System32" / dll_name
    if system32.is_file():
        return system32

    syswow64 = Path(win_dir) / "SysWOW64" / dll_name
    if syswow64.is_file():
        return syswow64

    return None


def walk_dependency_tree(
    root_path: Path,
    max_depth: int = 2,
    visited: Optional[Set[str]] = None,
    current_depth: int = 0
) -> Dict[str, Any]:
    """Recursively traverse imported DLLs."""
    if visited is None:
        visited = set()

    dll_name = root_path.name.lower()
    visited.add(dll_name)

    is_system = dll_name in KNOWN_WINDOWS_SYSTEM_DLLS
    node: Dict[str, Any] = {
        "name": dll_name,
        "path": str(root_path),
        "is_system_dll": is_system,
        "exists": root_path.is_file(),
        "depth": current_depth,
        "children": [],
    }

    if current_depth >= max_depth or is_system:
        return node

    direct_deps = get_pe_direct_imports(root_path)
    app_dir = root_path.parent

    for dep_name in direct_deps:
        dep_path = resolve_dll_path(dep_name, app_dir)
        if dep_path is not None:
            if dep_name not in visited:
                child_node = walk_dependency_tree(
                    dep_path,
                    max_depth=max_depth,
                    visited=visited,
                    current_depth=current_depth + 1
                )
                node["children"].append(child_node)
            else:
                node["children"].append({
                    "name": dep_name,
                    "path": str(dep_path),
                    "is_system_dll": dep_name in KNOWN_WINDOWS_SYSTEM_DLLS,
                    "exists": True,
                    "depth": current_depth + 1,
                    "circular": True,
                })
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


def execute_dll_dependency_walker(
    file_path: Optional[str] = None,
    max_depth: int = 2
) -> Dict[str, Any]:
    """Walk and report PE binary dynamic link dependencies."""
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

    p = Path(file_path).resolve()
    if not p.is_file():
        raise FileNotFoundError(f"Target binary file not found: {file_path}")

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
        "root_file": str(p),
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
    res = execute_dll_dependency_walker(file_path=args.file, max_depth=args.max_depth)
    if not args.file and "note" in res:
        print(res["note"])
        return 0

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
