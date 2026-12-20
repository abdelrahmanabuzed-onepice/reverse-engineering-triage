"""Portable Executable (PE) header parser and security mitigation inspector."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import re
import sys
import time
import struct
import argparse
from pathlib import Path
from typing import Dict, Any, Optional, List

_src_dir = str(Path(__file__).resolve().parents[2])
if _src_dir not in sys.path:
    sys.path.insert(0, _src_dir)

from reverse_engineering_triage.tools._privacy import (
    read_safe_binary_bytes,
    sanitize_binary_text,
)

MACHINE_TYPES = {
    0x014C: "Intel 386 (x86)",
    0x8664: "AMD64 (x86-64)",
    0x0200: "Intel Itanium",
    0xAA64: "ARM64 Little-Endian",
    0x01C0: "ARM Little-Endian",
}

SUBSYSTEM_TYPES = {
    1: "Native / Driver",
    2: "Windows GUI",
    3: "Windows CUI (Console)",
    7: "POSIX CUI",
    9: "Windows CE GUI",
    10: "EFI Application",
}


_PDB_PATH_RE = re.compile(rb"[A-Za-z]:[\\/][^\x00\r\n]{3,200}\.pdb\b", re.IGNORECASE)


def extract_pdb_debug_paths(raw_bytes: bytes) -> List[str]:
    """Extract and sanitize embedded Windows .pdb symbol paths from PE payloads."""
    seen: List[str] = []
    for match in _PDB_PATH_RE.findall(raw_bytes):
        safe = sanitize_binary_text(match.decode("utf-8", errors="replace"))
        if safe not in seen:
            seen.append(safe)
    return seen


def parse_pe_bytes(raw_bytes: bytes) -> Dict[str, Any]:
    """Parse PE structures, ASLR/DEP/CFG mitigations, and sanitized PDB debug artifacts."""
    if len(raw_bytes) < 64:
        raise ValueError("Buffer too small for DOS header (<64 bytes).")

    # Check DOS header magic (MZ)
    dos_magic = raw_bytes[:2]
    if dos_magic != b"MZ":
        raise ValueError(f"Invalid DOS signature: expected MZ, found {dos_magic!r}")

    # Read e_lfanew at offset 0x3C
    e_lfanew = struct.unpack_from("<I", raw_bytes, 0x3C)[0]
    if e_lfanew + 24 > len(raw_bytes):
        raise ValueError(f"Invalid e_lfanew offset {e_lfanew}: exceeds buffer size.")

    # Check PE signature
    pe_sig = raw_bytes[e_lfanew:e_lfanew + 4]
    if pe_sig != b"PE\x00\x00":
        raise ValueError(f"Invalid PE signature: expected PE\\0\\0, found {pe_sig!r}")

    # Parse COFF File Header (20 bytes at e_lfanew + 4)
    coff_offset = e_lfanew + 4
    machine, num_sections, timedatestamp, _, _, size_opt_hdr, characteristics = struct.unpack_from(
        "<HHIIIHH", raw_bytes, coff_offset
    )

    machine_desc = MACHINE_TYPES.get(machine, f"Unknown (0x{machine:04X})")
    is_dll = bool(characteristics & 0x2000)
    is_exe = bool(characteristics & 0x0002)

    try:
        timestamp_str = datetime.fromtimestamp(timedatestamp, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    except (OverflowError, OSError, ValueError):
        timestamp_str = "Invalid / Out-of-Range"

    now_ts = int(time.time())
    if timedatestamp == 0:
        timestamp_anomaly = "zero_epoch_wiped"
    elif timedatestamp > now_ts + 86400:
        timestamp_anomaly = "implausible_future"
    else:
        timestamp_anomaly = None

    # Parse Optional Header if present
    opt_offset = coff_offset + 20
    opt_magic = None
    opt_magic_desc = "None"
    entry_point = None
    image_base = None
    subsystem_desc = "Unknown"
    aslr_enabled = False
    high_entropy_va = False
    force_integrity = False
    dep_enabled = False
    cfg_enabled = False
    no_seh = False
    has_authenticode_dir = False
    has_tls_directory = False
    has_clr_header = False

    if size_opt_hdr >= 32 and opt_offset + size_opt_hdr <= len(raw_bytes):
        opt_magic = struct.unpack_from("<H", raw_bytes, opt_offset)[0]
        if opt_magic in (0x010B, 0x020B):
            is_pe32_plus = opt_magic == 0x020B
            opt_magic_desc = "PE32+ (64-bit)" if is_pe32_plus else "PE32 (32-bit)"
            entry_point = struct.unpack_from("<I", raw_bytes, opt_offset + 16)[0]
            image_base = struct.unpack_from("<Q" if is_pe32_plus else "<I", raw_bytes, opt_offset + (24 if is_pe32_plus else 28))[0]
            if size_opt_hdr >= 72:
                subsystem = struct.unpack_from("<H", raw_bytes, opt_offset + 68)[0]
                subsystem_desc = SUBSYSTEM_TYPES.get(subsystem, f"Other ({subsystem})")
                dll_chars = struct.unpack_from("<H", raw_bytes, opt_offset + 70)[0]
                high_entropy_va = bool(dll_chars & 0x0020)
                aslr_enabled = bool(dll_chars & 0x0040)
                force_integrity = bool(dll_chars & 0x0080)
                dep_enabled = bool(dll_chars & 0x0100)
                no_seh = bool(dll_chars & 0x0400)
                cfg_enabled = bool(dll_chars & 0x4000)

            rva_count_rel = 108 if is_pe32_plus else 92
            dd_rel = rva_count_rel + 4
            sec_entry_end_rel = dd_rel + (4 * 8) + 8
            if size_opt_hdr >= sec_entry_end_rel:
                num_rvas = struct.unpack_from("<I", raw_bytes, opt_offset + rva_count_rel)[0]
                if num_rvas > 4:
                    sec_va, sec_sz = struct.unpack_from("<II", raw_bytes, opt_offset + dd_rel + 32)
                    has_authenticode_dir = sec_va > 0 and sec_sz > 0
                tls_entry_end_rel = dd_rel + (9 * 8) + 8
                if num_rvas > 9 and size_opt_hdr >= tls_entry_end_rel:
                    tls_va, tls_sz = struct.unpack_from("<II", raw_bytes, opt_offset + dd_rel + 72)
                    has_tls_directory = tls_va > 0 and tls_sz > 0
                clr_entry_end_rel = dd_rel + (14 * 8) + 8
                if num_rvas > 14 and size_opt_hdr >= clr_entry_end_rel:
                    clr_va, clr_sz = struct.unpack_from("<II", raw_bytes, opt_offset + dd_rel + 112)
                    has_clr_header = clr_va > 0 and clr_sz > 0

    section_headers_start = opt_offset + size_opt_hdr
    max_possible = min(num_sections, 96, max(0, (len(raw_bytes) - section_headers_start) // 40))
    mapped_end = section_headers_start + (max_possible * 40)
    rwx_sections: List[str] = []
    entrypoint_in_rwx_section = False
    for idx in range(max_possible):
        sec_off = section_headers_start + (idx * 40)
        if sec_off + 40 > len(raw_bytes):
            break
        raw_name = raw_bytes[sec_off:sec_off + 8].split(b"\x00", 1)[0]
        sec_name = raw_name.decode("ascii", errors="replace") or f"section_{idx}"
        vsize, vaddr, raw_size, raw_ptr = struct.unpack_from("<IIII", raw_bytes, sec_off + 8)
        sec_chars = struct.unpack_from("<I", raw_bytes, sec_off + 36)[0]
        if (sec_chars & 0x20000000) and (sec_chars & 0x80000000):
            rwx_sections.append(sanitize_binary_text(sec_name))
            sec_span = max(vsize, raw_size)
            if entry_point is not None and sec_span > 0 and vaddr <= entry_point < (vaddr + sec_span):
                entrypoint_in_rwx_section = True
        if raw_size > 0 and raw_ptr + raw_size <= len(raw_bytes):
            mapped_end = max(mapped_end, raw_ptr + raw_size)
    auth_cert_span: Optional[tuple] = None
    if size_opt_hdr >= 32 and opt_offset + size_opt_hdr <= len(raw_bytes) and opt_magic in (0x010B, 0x020B):
        rva_count_rel = 108 if opt_magic == 0x020B else 92
        dd_rel = rva_count_rel + 4
        sec_entry_end_rel = dd_rel + (4 * 8) + 8
        if size_opt_hdr >= sec_entry_end_rel:
            num_rvas = struct.unpack_from("<I", raw_bytes, opt_offset + rva_count_rel)[0]
            if num_rvas > 4:
                c_off, c_sz = struct.unpack_from("<II", raw_bytes, opt_offset + dd_rel + 32)
                if c_off > 0 and c_sz > 0 and c_off + c_sz <= len(raw_bytes):
                    auth_cert_span = (c_off, c_sz)

    overlay_bytes = max(0, len(raw_bytes) - mapped_end) if mapped_end <= len(raw_bytes) else 0
    if auth_cert_span is not None and auth_cert_span[0] >= mapped_end and overlay_bytes >= auth_cert_span[1]:
        overlay_bytes -= auth_cert_span[1]

    pdb_paths = extract_pdb_debug_paths(raw_bytes)
    missing_mitigations: List[str] = []
    if opt_magic in (0x010B, 0x020B):
        if not aslr_enabled:
            missing_mitigations.append("ASLR (DYNAMIC_BASE)")
        if opt_magic == 0x020B and not high_entropy_va:
            missing_mitigations.append("HIGH_ENTROPY_VA")
        if not dep_enabled:
            missing_mitigations.append("DEP (NX_COMPAT)")
        if not cfg_enabled:
            missing_mitigations.append("CFG (GUARD_CF)")
        if not has_authenticode_dir:
            missing_mitigations.append("Authenticode Signature")

    return {
        "is_pe": True,
        "sha256": hashlib.sha256(raw_bytes).hexdigest(),
        "machine": machine,
        "architecture": machine_desc,
        "sections_count": num_sections,
        "compile_timestamp": timedatestamp,
        "compile_time_utc": timestamp_str,
        "timestamp_anomaly": timestamp_anomaly,
        "is_dll": is_dll,
        "is_executable": is_exe,
        "optional_header_magic": opt_magic_desc,
        "entry_point_rva": hex(entry_point) if entry_point is not None else None,
        "image_base": hex(image_base) if image_base is not None else None,
        "subsystem": subsystem_desc,
        "aslr_support": aslr_enabled,
        "high_entropy_va": high_entropy_va,
        "force_integrity": force_integrity,
        "dep_support": dep_enabled,
        "cfg_support": cfg_enabled,
        "no_seh": no_seh,
        "has_authenticode_dir": has_authenticode_dir,
        "has_tls_directory": has_tls_directory,
        "has_clr_header": has_clr_header,
        "has_rwx_section": bool(rwx_sections),
        "rwx_sections": rwx_sections,
        "entrypoint_in_rwx_section": entrypoint_in_rwx_section,
        "missing_mitigations": missing_mitigations,
        "overlay_bytes": overlay_bytes,
        "pdb_debug_paths": pdb_paths,
    }


def execute_pe_header_inspector(
    file_path: Optional[str] = None,
    data_bytes: Optional[bytes] = None
) -> Dict[str, Any]:
    """Execute PE header inspection on file path or raw bytes."""
    if data_bytes is not None:
        if not isinstance(data_bytes, (bytes, bytearray)):
            raise ValueError("data_bytes must be raw bytes.")
        return parse_pe_bytes(bytes(data_bytes))

    if not file_path:
        return {
            "is_pe": False,
            "architecture": "None",
            "sections_count": 0,
            "compile_timestamp": 0,
            "note": "No PE binary file specified. Provide --file path to inspect.",
        }

    p, raw = read_safe_binary_bytes(file_path, label="binary file")
    res = parse_pe_bytes(raw)
    res["file_name"] = sanitize_binary_text(p.name)
    res["file_size_bytes"] = len(raw)
    return res


def build_parser() -> argparse.ArgumentParser:
    """Build CLI argument parser."""
    parser = argparse.ArgumentParser(
        description="Parse PE headers, compile timestamps, architectures, and subsystem security flags."
    )
    parser.add_argument("--file", "-f", default=None, help="Path to executable or DLL binary.")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    """Main CLI entrypoint."""
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        res = execute_pe_header_inspector(file_path=args.file)
        if not res.get("is_pe"):
            print(res.get("note", "No PE file supplied."))
            return 0
        print(f"File: {res.get('file_name', 'buffer')}")
        print(f"Architecture: {res['architecture']}")
        print(f"Format: {res['optional_header_magic']}")
        print(f"Sections: {res['sections_count']}")
        print(f"Compile Time: {res['compile_time_utc']}")
        print(f"Subsystem: {res['subsystem']}")
        print(f"Entry Point: {res['entry_point_rva']}")
        print(f"ASLR: {res['aslr_support']} | DEP: {res['dep_support']}")
    except Exception as exc:
        print(f"Inspection error: {sanitize_binary_text(str(exc))}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
