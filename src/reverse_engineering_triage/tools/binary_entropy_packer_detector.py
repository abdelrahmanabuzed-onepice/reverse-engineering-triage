"""Binary Shannon entropy calculator and executable packer detector.

Computes Shannon entropy across file data and PE sections, identifying
compressed, encrypted, or packed binaries (e.g. UPX, Themida, VMProtect).
"""

import sys
import math
import struct
import argparse
from pathlib import Path
from collections import Counter
from typing import Dict, Any, Optional, List, Tuple

PACKER_SIGNATURES = {
    "UPX": [b"UPX0", b"UPX1", b"UPX2", b"UPX!"],
    "Themida": [b".themida", b"Themida"],
    "VMProtect": [b".vmp0", b".vmp1", b".vmp2"],
    "ASPack": [b".aspack", b"ASPack"],
    "PECompact": [b"PEC2", b"PECompact2"],
    "NsPack": [b".nsp0", b".nsp1", b".nsp2"],
}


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
        if raw_bytes[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
            return []

        coff_offset = e_lfanew + 4
        _, num_sections, _, _, _, size_opt_hdr, _ = struct.unpack_from(
            "<HHIIIHH", raw_bytes, coff_offset
        )

        section_headers_start = coff_offset + 20 + size_opt_hdr
        sections = []

        for i in range(num_sections):
            sec_offset = section_headers_start + (i * 40)
            if sec_offset + 40 > len(raw_bytes):
                break

            name_raw = raw_bytes[sec_offset:sec_offset + 8]
            name = name_raw.split(b"\x00")[0].decode("latin-1", errors="replace")
            vsize, vaddr, raw_size, raw_ptr = struct.unpack_from("<IIII", raw_bytes, sec_offset + 8)

            sec_data = raw_bytes[raw_ptr:raw_ptr + raw_size]
            sec_entropy = calculate_shannon_entropy(sec_data)

            sections.append({
                "name": name,
                "virtual_size": vsize,
                "raw_size": raw_size,
                "entropy": sec_entropy,
                "is_packed_candidate": sec_entropy >= 7.2,
            })

        return sections
    except Exception:
        return []


def execute_binary_entropy_packer_detector(
    file_path: Optional[str] = None,
    data_bytes: Optional[bytes] = None,
    threshold: float = 7.0
) -> Dict[str, Any]:
    """Analyze binary entropy and identify known packer footprints."""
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
        p = Path(file_path)
        if not p.is_file():
            raise FileNotFoundError(f"File not found: {file_path}")
        data_bytes = p.read_bytes()

    overall_entropy = calculate_shannon_entropy(data_bytes)
    sections = extract_pe_sections(data_bytes)

    detected_packers = []
    data_lower = data_bytes.lower()

    for packer_name, sig_list in PACKER_SIGNATURES.items():
        for sig in sig_list:
            if sig.lower() in data_lower:
                if packer_name not in detected_packers:
                    detected_packers.append(packer_name)
                break

    # Check section names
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
    )

    return {
        "total_bytes": len(data_bytes),
        "overall_entropy": overall_entropy,
        "entropy_threshold": threshold,
        "is_likely_packed": is_packed,
        "packer_signatures_detected": detected_packers,
        "sections": sections,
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
    res = execute_binary_entropy_packer_detector(file_path=args.file, threshold=args.threshold)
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
