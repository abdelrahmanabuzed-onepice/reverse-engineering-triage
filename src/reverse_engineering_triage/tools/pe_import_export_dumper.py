"""PE Import and Export table dumper with suspicious API detection.

Parses Import Address Tables (IAT) and Export tables from PE binaries,
categorizing function imports and highlighting security-sensitive APIs.
"""

from __future__ import annotations

import hashlib
import sys
import argparse
from pathlib import Path
from typing import Dict, Any, Optional, List, Set

_src_dir = str(Path(__file__).resolve().parents[2])
if _src_dir not in sys.path:
    sys.path.insert(0, _src_dir)

from reverse_engineering_triage.tools._privacy import (
    read_safe_binary_bytes,
    sanitize_binary_text,
)

SUSPICIOUS_API_TAXONOMY = {
    "Process Injection": {
        "VirtualAlloc", "VirtualAllocEx", "VirtualAlloc2", "VirtualProtect", "VirtualProtectEx",
        "WriteProcessMemory", "CreateRemoteThread", "QueueUserAPC", "SetThreadContext",
        "SuspendThread", "ResumeThread", "NtWriteVirtualMemory",
        "NtAllocateVirtualMemory", "NtProtectVirtualMemory", "NtMapViewOfSection",
        "NtCreateThreadEx", "NtQueueApcThread", "CreateThreadpoolWait",
        "RtlCreateUserThread", "OpenProcess",
    },
    "Dynamic Resolution": {
        "GetProcAddress", "LoadLibraryA", "LoadLibraryW", "LoadLibraryExA",
        "LoadLibraryExW", "LdrLoadDll", "LdrGetProcedureAddress",
    },
    "Persistence & Service": {
        "RegSetValueExA", "RegSetValueExW", "RegCreateKeyA", "RegCreateKeyW",
        "CreateServiceA", "CreateServiceW", "OpenSCManagerA",
    },
    "Anti-Analysis & Debugging": {
        "IsDebuggerPresent", "CheckRemoteDebuggerPresent", "OutputDebugStringA",
        "NtQueryInformationProcess", "CreateToolhelp32Snapshot", "FindWindowA", "FindWindowW",
        "IsProcessorFeaturePresent", "SetUnhandledExceptionFilter", "NtSetInformationThread",
    },
    "Egress & Networking": {
        "InternetOpenA", "InternetOpenW", "InternetConnectA", "WinHttpOpen",
        "WinHttpConnect", "WinHttpSendRequest", "HttpOpenRequestA", "HttpOpenRequestW",
        "URLDownloadToFileA", "URLDownloadToFileW", "URLDownloadToCacheFileA", "URLDownloadToCacheFileW",
        "WSAStartup", "WSASocketA", "WSASocketW", "connect", "send", "recv",
    },
    "System Hooking": {
        "SetWindowsHookExA", "SetWindowsHookExW", "GetAsyncKeyState",
        "GetKeyState", "RegisterHotKey",
    },
    "Credential Access": {
        "MiniDumpWriteDump", "LsaEnumerateLogonSessions", "LsaRetrievePrivateData", "SamIConnect",
        "SamQueryInformationUser", "CredEnumerateA", "CredEnumerateW", "CredReadA", "CredReadW",
        "VaultEnumerateItems", "CryptUnprotectData",
    },
    "Defense & Telemetry Tampering": {
        "AmsiScanBuffer", "AmsiInitialize", "AmsiOpenSession", "EtwEventWrite", "EtwEventWriteFull", "NtTraceEvent",
    },
}


def dump_pe_tables(data_bytes: bytes) -> Dict[str, Any]:
    """Parse PE imports and exports using pefile."""
    if not isinstance(data_bytes, (bytes, bytearray)):
        raise ValueError("data_bytes must be raw bytes.")
    try:
        import pefile
    except ImportError:
        return {
            "error": "pefile library required for full IAT parsing.",
            "imports": {},
            "exports": [],
            "suspicious_apis": {},
        }

    pe = None
    try:
        pe = pefile.PE(data=data_bytes, fast_load=False)
        imports_dict: Dict[str, List[str]] = {}
        flagged_apis: Dict[str, List[str]] = {cat: [] for cat in SUSPICIOUS_API_TAXONOMY}
        total_imports = 0

        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                dll_name = sanitize_binary_text(entry.dll.decode("utf-8", errors="replace").lower())
                funcs = []
                for imp in entry.imports:
                    raw_fn = imp.name.decode("utf-8", errors="replace") if imp.name else f"Ordinal({imp.ordinal})"
                    fn_name = sanitize_binary_text(raw_fn)
                    funcs.append(fn_name)
                    total_imports += 1

                    for cat, api_set in SUSPICIOUS_API_TAXONOMY.items():
                        if fn_name in api_set:
                            flagged_apis[cat].append(f"{dll_name}!{fn_name}")
                imports_dict.setdefault(dll_name, []).extend(funcs)

        exports_list: List[Dict[str, Any]] = []
        if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
            for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
                raw_exp = exp.name.decode("utf-8", errors="replace") if exp.name else None
                fn_name = sanitize_binary_text(raw_exp) if raw_exp is not None else None
                exports_list.append({
                    "name": fn_name,
                    "ordinal": exp.ordinal,
                    "address": hex(exp.address),
                })

        flagged_apis = {k: v for k, v in flagged_apis.items() if v}
        imphash = ""
        if imports_dict and callable(getattr(pe, "get_imphash", None)):
            try:
                imphash = pe.get_imphash() or ""
            except Exception:
                imphash = ""

        return {
            "is_pe": True,
            "sha256": hashlib.sha256(data_bytes).hexdigest(),
            "imphash": imphash,
            "dll_count": len(imports_dict),
            "total_imports": total_imports,
            "imports": imports_dict,
            "export_count": len(exports_list),
            "exports": exports_list,
            "suspicious_apis": flagged_apis,
            "has_suspicious_apis": len(flagged_apis) > 0,
        }
    except Exception as exc:
        return {
            "is_pe": False,
            "error": sanitize_binary_text(f"PE parsing failed: {exc}"),
            "dll_count": 0,
            "total_imports": 0,
            "imports": {},
            "export_count": 0,
            "exports": [],
            "suspicious_apis": {},
            "has_suspicious_apis": False,
        }
    finally:
        if pe is not None:
            pe.close()


def execute_pe_import_export_dumper(
    file_path: Optional[str] = None,
    data_bytes: Optional[bytes] = None,
    filter_suspicious: bool = False
) -> Dict[str, Any]:
    """Execute import/export table extraction and suspicious API triage."""
    if data_bytes is not None:
        if not isinstance(data_bytes, (bytes, bytearray)):
            raise ValueError("data_bytes must be raw bytes.")
        res = dump_pe_tables(bytes(data_bytes))
    elif not file_path:
        return {
            "dll_count": 0,
            "total_imports": 0,
            "imports": {},
            "export_count": 0,
            "exports": [],
            "suspicious_apis": {},
            "has_suspicious_apis": False,
            "note": "No PE file supplied. Pass --file to inspect imports and exports.",
        }
    else:
        p, raw = read_safe_binary_bytes(file_path, label="file")
        res = dump_pe_tables(raw)
        res["file_name"] = sanitize_binary_text(p.name)

    if filter_suspicious:
        # Return only suspicious APIs and corresponding DLLs
        filtered_imports = {}
        for dll, funcs in res["imports"].items():
            sus = [f for f in funcs if any(f in api_set for api_set in SUSPICIOUS_API_TAXONOMY.values())]
            if sus:
                filtered_imports[dll] = sus
        res["imports"] = filtered_imports

    return res


def build_parser() -> argparse.ArgumentParser:
    """Build CLI argument parser."""
    parser = argparse.ArgumentParser(
        description="Dump PE Import Address Table (IAT) and Exports with suspicious API detection."
    )
    parser.add_argument("--file", "-f", default=None, help="Path to target PE binary.")
    parser.add_argument("--filter-suspicious", "-s", action="store_true", help="Display only flagged suspicious APIs.")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    """Main CLI entrypoint."""
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        res = execute_pe_import_export_dumper(
            file_path=args.file,
            filter_suspicious=args.filter_suspicious
        )
    except (FileNotFoundError, ValueError, OSError) as exc:
        print(f"Error: {sanitize_binary_text(str(exc))}", file=sys.stderr)
        return 2
    if not args.file and "note" in res:
        print(res["note"])
        return 0
    if res.get("error"):
        print(f"Error: {sanitize_binary_text(str(res['error']))}", file=sys.stderr)
        return 2

    print(f"File: {res.get('file_name', 'buffer')}")
    print(f"Imported DLLs: {res['dll_count']} ({res['total_imports']} total imports)")
    print(f"Exported Symbols: {res['export_count']}")
    if res["suspicious_apis"]:
        print("\n[!] Flagged Suspicious APIs Detected:")
        for category, apis in res["suspicious_apis"].items():
            print(f"  [{category}]: {', '.join(apis)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
