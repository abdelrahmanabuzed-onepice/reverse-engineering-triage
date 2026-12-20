"""Binary Shannon entropy calculator and executable packer detector.

Computes Shannon entropy across file data and PE sections, identifying
compressed, encrypted, or packed binaries (e.g. UPX, Themida, VMProtect).
"""

from __future__ import annotations

import sys
import math
import struct
import logging
import argparse
from pathlib import Path
from collections import Counter
from typing import Dict, Any, Optional, List, Tuple

_src_dir = str(Path(__file__).resolve().parents[2])
if _src_dir not in sys.path:
    sys.path.insert(0, _src_dir)

from reverse_engineering_triage.tools._privacy import (
    read_safe_binary_bytes,
    sanitize_binary_text,
)

logger = logging.getLogger("re_triage.entropy_packer")
_MAX_PE_SECTIONS = 96

_SECTION_PACKER_MARKERS = {
    "UPX": (b"UPX0", b"UPX1", b"UPX2"),
    "Themida": (b".themida",),
    "VMProtect": (b".vmp0", b".vmp1", b".vmp2"),
    "ASPack": (b".aspack",),
    "PECompact": (b"PEC2", b"PECompact2"),
    "NsPack": (b".nsp0", b".nsp1", b".nsp2"),
    "MPRESS": (b".MPRESS1", b".MPRESS2"),
    "Enigma": (b".enigma1", b".enigma2"),
    "ASProtect": (b".adata",),
    "Obsidium": (b".obsidiu",),
    "MEW": (b"MEW\x00", b".MEW"),
}

_PAYLOAD_PACKER_MARKERS = {
    "UPX": (b"UPX!",),
    "PyInstaller": (b"MEI\x0c\x0b\x0a\x0b\x0e",),
    "PyArmor": (b"__pyarmor__", b"pyarmor"),
    "ConfuserEx": (b"ConfuserEx",),
    "NSIS": (b"NullsoftInst",),
    "InnoSetup": (b"Inno Setup Setup Data",),
    "Py2Exe": (b"PY2EXE_VERBOSE",),
}
PACKER_SIGNATURES = {**_SECTION_PACKER_MARKERS, **_PAYLOAD_PACKER_MARKERS}


def calculate_shannon_entropy(data: bytes) -> float:
    """Calculate the Shannon entropy of a byte sequence (0.0 to 8.0)."""
    if not data:
        return 0.0

    counts = Counter(data)
    total_bytes = len(data)
    entropy = 0.0

    for count in counts.values():
        p_i = count / total_bytes
        entropy -= p_i * math.log2(p_i)

    return round(entropy, 4)


def extract_pe_sections(raw_bytes: bytes) -> List[Dict[str, Any]]:
    """Parse PE section headers and calculate section-level entropy."""
    if len(raw_bytes) < 64 or raw_bytes[:2] != b"MZ":
        return []

    try:
        e_lfanew = struct.unpack_from("<I", raw_bytes, 0x3C)[0]
        if e_lfanew + 24 > len(raw_bytes):
            return []
        if raw_bytes[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
            return []

        coff_offset = e_lfanew + 4
        _, num_sections, _, _, _, size_opt_hdr, _ = struct.unpack_from(
            "<HHIIIHH", raw_bytes, coff_offset
        )

        section_headers_start = coff_offset + 20 + size_opt_hdr
        sections = []
        max_possible = min(num_sections, _MAX_PE_SECTIONS, max(0, (len(raw_bytes) - section_headers_start) // 40))

        for i in range(max_possible):
            sec_offset = section_headers_start + (i * 40)
            if sec_offset + 40 > len(raw_bytes):
                break

            name_raw = raw_bytes[sec_offset:sec_offset + 8]
            name = name_raw.split(b"\x00")[0].decode("latin-1", errors="replace")
            vsize, vaddr, raw_size, raw_ptr = struct.unpack_from("<IIII", raw_bytes, sec_offset + 8)

            sec_data = raw_bytes[raw_ptr:raw_ptr + raw_size] if raw_size > 0 and raw_ptr < len(raw_bytes) else b""
            sec_entropy = calculate_shannon_entropy(sec_data)

            sections.append({
                "name": name,
                "virtual_size": vsize,
                "raw_size": raw_size,
                "entropy": sec_entropy,
                "is_packed_candidate": sec_entropy >= 7.2,
            })

        return sections
    except Exception as exc:
        logger.debug("PE section extraction skipped: %s", exc)
        return []


def _authenticode_cert_span(raw_bytes: bytes, coff_offset: int, size_opt_hdr: int) -> Optional[Tuple[int, int]]:
    """Return in-file (offset, size) of DataDirectory[4] Authenticode table if valid within raw_bytes."""
    opt_offset = coff_offset + 20
    if size_opt_hdr < 32 or opt_offset + size_opt_hdr > len(raw_bytes):
        return None
    opt_magic = struct.unpack_from("<H", raw_bytes, opt_offset)[0]
    if opt_magic not in (0x010B, 0x020B):
        return None
    rva_count_rel = 108 if opt_magic == 0x020B else 92
    dd_rel = rva_count_rel + 4
    sec_entry_end_rel = dd_rel + (4 * 8) + 8
    if size_opt_hdr < sec_entry_end_rel:
        return None
    num_rvas = struct.unpack_from("<I", raw_bytes, opt_offset + rva_count_rel)[0]
    if num_rvas <= 4:
        return None
    cert_off, cert_sz = struct.unpack_from("<II", raw_bytes, opt_offset + dd_rel + 32)
    if cert_off > 0 and cert_sz > 0 and cert_off + cert_sz <= len(raw_bytes):
        return cert_off, cert_sz
    return None


def inspect_pe_overlay(raw_bytes: bytes, threshold: float = 7.0) -> Dict[str, Any]:
    """Detect appended PE overlay data beyond sections (excluding in-file Authenticode signature)."""
    empty = {
        "has_overlay": False,
        "overlay_bytes": 0,
        "overlay_entropy": 0.0,
        "overlay_high_entropy": False,
        "authenticode_bytes_excluded": 0,
    }
    if len(raw_bytes) < 64 or raw_bytes[:2] != b"MZ":
        return empty
    try:
        e_lfanew = struct.unpack_from("<I", raw_bytes, 0x3C)[0]
        if e_lfanew + 24 > len(raw_bytes) or raw_bytes[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
            return empty
        coff_offset = e_lfanew + 4
        _, num_sections, _, _, _, size_opt_hdr, _ = struct.unpack_from("<HHIIIHH", raw_bytes, coff_offset)
        section_headers_start = coff_offset + 20 + size_opt_hdr
        max_possible = min(num_sections, _MAX_PE_SECTIONS, max(0, (len(raw_bytes) - section_headers_start) // 40))
        mapped_end = section_headers_start + (max_possible * 40)
        for i in range(max_possible):
            sec_offset = section_headers_start + (i * 40)
            if sec_offset + 40 > len(raw_bytes):
                break
            _, _, raw_size, raw_ptr = struct.unpack_from("<IIII", raw_bytes, sec_offset + 8)
            if raw_size > 0 and raw_ptr + raw_size <= len(raw_bytes):
                mapped_end = max(mapped_end, raw_ptr + raw_size)
        if mapped_end >= len(raw_bytes):
            return empty

        cert_span = _authenticode_cert_span(raw_bytes, coff_offset, size_opt_hdr)
        cert_excluded = 0
        if cert_span is not None and cert_span[0] >= mapped_end:
            c_off, c_sz = cert_span
            overlay = raw_bytes[mapped_end:c_off] + raw_bytes[c_off + c_sz:]
            cert_excluded = c_sz
        else:
            overlay = raw_bytes[mapped_end:]

        if not overlay:
            return {**empty, "authenticode_bytes_excluded": cert_excluded}
        overlay_entropy = calculate_shannon_entropy(overlay)
        return {
            "has_overlay": True,
            "overlay_bytes": len(overlay),
            "overlay_entropy": overlay_entropy,
            "overlay_high_entropy": len(overlay) >= 256 and overlay_entropy >= threshold,
            "authenticode_bytes_excluded": cert_excluded,
        }
    except Exception as exc:
        logger.debug("PE overlay inspection skipped: %s", exc)
        return empty


def execute_binary_entropy_packer_detector(
    file_path: Optional[str] = None,
    data_bytes: Optional[bytes] = None,
    threshold: float = 7.0
) -> Dict[str, Any]:
    """Analyze binary entropy and identify known packer footprints."""
    if isinstance(threshold, bool) or not isinstance(threshold, (int, float)) or not math.isfinite(threshold) or threshold < 0.0 or threshold > 8.0:
        raise ValueError("threshold must be a finite number between 0.0 and 8.0.")
    if data_bytes is None:
        if not file_path:
            return {
                "total_bytes": 0,
                "overall_entropy": 0.0,
                "is_likely_packed": False,
                "packer_signatures_detected": [],
                "sections": [],
                "note": "No file supplied. Pass --file to inspect binary.",
            }
        _, data_bytes = read_safe_binary_bytes(file_path, label="file")
    elif not isinstance(data_bytes, (bytes, bytearray)):
        raise ValueError("data_bytes must be raw bytes.")

    overall_entropy = calculate_shannon_entropy(data_bytes)
    sections = extract_pe_sections(data_bytes)
    overlay_info = inspect_pe_overlay(data_bytes, threshold=threshold)

    detected_packers = []
    data_lower = data_bytes.lower()

    # Check payload-specific packer signatures (safe across whole buffer)
    for packer_name, sig_list in _PAYLOAD_PACKER_MARKERS.items():
        if any(sig.lower() in data_lower for sig in sig_list):
            if packer_name not in detected_packers:
                detected_packers.append(packer_name)

    # Check section-marker signatures: strictly against parsed PE section names when sections exist,
    # or header/raw buffer only when no PE section headers are parsed (e.g. stripped stub fragments).
    if sections:
        sec_names_lower = [sec["name"].lower() for sec in sections]
        for packer_name, markers in _SECTION_PACKER_MARKERS.items():
            if any(m.lower().decode("latin-1") in sn for sn in sec_names_lower for m in markers):
                if packer_name not in detected_packers:
                    detected_packers.append(packer_name)
    else:
        raw_section_sigs = {
            **_SECTION_PACKER_MARKERS,
            "Themida": (b".themida", b"Themida"),
            "ASPack": (b".aspack", b"ASPack"),
            "ASProtect": (b".adata", b"ASProtect"),
        }
        for packer_name, markers in raw_section_sigs.items():
            if any(m.lower() in data_lower for m in markers):
                if packer_name not in detected_packers:
                    detected_packers.append(packer_name)

    # Check section names for short prefixes
    for sec in sections:
        sec_name = sec["name"].upper()
        if "UPX" in sec_name and "UPX" not in detected_packers:
            detected_packers.append("UPX")
        elif "VMP" in sec_name and "VMProtect" not in detected_packers:
            detected_packers.append("VMProtect")
        elif "THEMIDA" in sec_name and "Themida" not in detected_packers:
            detected_packers.append("Themida")

    is_packed = (
        overall_entropy >= threshold
        or len(detected_packers) > 0
        or any(sec["is_packed_candidate"] for sec in sections)
        or overlay_info["overlay_high_entropy"]
    )

    return {
        "total_bytes": len(data_bytes),
        "overall_entropy": overall_entropy,
        "entropy_threshold": threshold,
        "is_likely_packed": is_packed,
        "packer_signatures_detected": detected_packers,
        "sections": sections,
        **overlay_info,
    }


def build_parser() -> argparse.ArgumentParser:
    """Build CLI argument parser."""
    parser = argparse.ArgumentParser(
        description="Compute Shannon entropy and detect binary packer signatures."
    )
    parser.add_argument("--file", "-f", default=None, help="Path to binary file to inspect.")
    parser.add_argument("--threshold", "-t", type=float, default=7.0, help="Entropy threshold for packer flag.")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    """Main CLI entrypoint."""
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        res = execute_binary_entropy_packer_detector(file_path=args.file, threshold=args.threshold)
    except (FileNotFoundError, ValueError, OSError) as exc:
        print(f"Error: {sanitize_binary_text(str(exc))}", file=sys.stderr)
        return 2
    if not args.file and "note" in res:
        print(res["note"])
        return 0

    print(f"Overall Entropy: {res['overall_entropy']:.4f} / 8.0000")
    print(f"Packer Detected: {'YES' if res['is_likely_packed'] else 'NO'}")
    if res["packer_signatures_detected"]:
        print(f"Known Packers: {', '.join(res['packer_signatures_detected'])}")
    if res["sections"]:
        print("PE Sections Entropy Breakdown:")
        for sec in res["sections"]:
            flag = "[PACKED]" if sec["is_packed_candidate"] else "[OK]"
            print(f"  {sec['name']:<10} Entropy: {sec['entropy']:.4f} {flag} (Size: {sec['raw_size']} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
