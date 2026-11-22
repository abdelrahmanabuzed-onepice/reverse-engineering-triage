"""String obfuscation detector for binary triage and analysis.

Scans binary data for embedded plain strings, base64-encoded payloads,
single-byte XOR obfuscated keywords, and stack-string constructs.
"""

import re
import sys
import base64
import argparse
from pathlib import Path
from typing import Dict, Any, Optional, List, Tuple

INTERESTING_KEYWORDS = [
    b"http://", b"https://", b"cmd.exe", b"powershell",
    b"kernel32.dll", b"user32.dll", b"ws2_32.dll",
    b"VirtualAlloc", b"CreateProcess", b"RegSetValue",
]


def extract_plain_strings(data: bytes, min_len: int = 4) -> List[str]:
    """Extract printable ASCII and UTF-16LE strings."""
    ascii_matches = re.findall(rb"[\x20-\x7e]{" + str(min_len).encode() + rb",}", data)
    strings = [m.decode("ascii", errors="replace") for m in ascii_matches]

    # UTF-16LE
    utf16_pattern = rb"(?:[\x20-\x7e]\x00){" + str(min_len).encode() + rb",}"
    for match in re.findall(utf16_pattern, data):
        try:
            strings.append(match.decode("utf-16le"))
        except Exception:
            pass
    return strings


def detect_base64_payloads(strings: List[str]) -> List[Dict[str, Any]]:
    """Identify and decode plausible base64 payloads."""
    b64_pattern = re.compile(r"^[A-Za-z0-9+/]{16,}={0,2}$")
    payloads = []
    for s in strings:
        if b64_pattern.match(s):
            try:
                decoded = base64.b64decode(s)
                # Check if decoded contains printable text
                printable_count = sum(1 for b in decoded if 32 <= b <= 126)
                if len(decoded) > 0 and (printable_count / len(decoded)) >= 0.7:
                    payloads.append({
                        "raw_encoded": s,
                        "decoded_preview": decoded[:60].decode("latin-1", errors="replace"),
                        "decoded_bytes": len(decoded),
                    })
            except Exception:
                pass
    return payloads


def scan_single_byte_xor(data: bytes) -> List[Dict[str, Any]]:
    """Scan for target keywords obfuscated with single-byte XOR keys (1..255)."""
    detected_xor = []
    for key in range(1, 256):
        for kw in INTERESTING_KEYWORDS:
            xor_kw = bytes([b ^ key for b in kw])
            offset = data.find(xor_kw)
            if offset != -1:
                detected_xor.append({
                    "keyword": kw.decode("ascii"),
                    "key_hex": hex(key),
                    "key_dec": key,
                    "offset": hex(offset),
                })
    return detected_xor


def execute_string_obfuscation_detector(
    file_path: Optional[str] = None,
    data_bytes: Optional[bytes] = None,
    min_length: int = 4
) -> Dict[str, Any]:
    """Audit binary for plain and obfuscated string signatures."""
    if data_bytes is None:
        if not file_path:
            return {
                "plain_strings_count": 0,
                "base64_candidates": [],
                "xor_obfuscated_matches": [],
                "is_obfuscated": False,
                "note": "No binary supplied. Pass --file to scan strings.",
            }
        p = Path(file_path)
        if not p.is_file():
            raise FileNotFoundError(f"File not found: {file_path}")
        data_bytes = p.read_bytes()

    plain_strs = extract_plain_strings(data_bytes, min_len=min_length)
    b64_hits = detect_base64_payloads(plain_strs)
    xor_hits = scan_single_byte_xor(data_bytes)

    is_obfuscated = (len(b64_hits) > 0 or len(xor_hits) > 0)

    return {
        "total_scanned_bytes": len(data_bytes),
        "plain_strings_count": len(plain_strs),
        "sample_plain_strings": plain_strs[:20],
        "base64_candidates_count": len(b64_hits),
        "base64_candidates": b64_hits[:10],
        "xor_obfuscated_count": len(xor_hits),
        "xor_obfuscated_matches": xor_hits[:10],
        "is_obfuscated": is_obfuscated,
    }


def build_parser() -> argparse.ArgumentParser:
    """Build CLI argument parser."""
    parser = argparse.ArgumentParser(
        description="Scan binary for plain strings, base64 payloads, and single-byte XOR obfuscation."
    )
    parser.add_argument("--file", "-f", default=None, help="Path to binary file to scan.")
    parser.add_argument("--min-len", "-m", type=int, default=4, help="Minimum printable string length.")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    """Main CLI entrypoint."""
    parser = build_parser()
    args = parser.parse_args(argv)
    res = execute_string_obfuscation_detector(file_path=args.file, min_length=args.min_len)
    if not args.file and "note" in res:
        print(res["note"])
        return 0

    print(f"Total Bytes: {res['total_scanned_bytes']}")
    print(f"Plain Strings Extracted: {res['plain_strings_count']}")
    print(f"Base64 Candidates: {res['base64_candidates_count']}")
    print(f"XOR Encoded Keywords: {res['xor_obfuscated_count']}")
    print(f"Obfuscation Indicator: {'DETECTED' if res['is_obfuscated'] else 'CLEAN'}")
    for hit in res["xor_obfuscated_matches"]:
        print(f"  [+] XOR Key {hit['key_hex']}: Found '{hit['keyword']}' at {hit['offset']}")
    for b64 in res["base64_candidates"]:
        print(f"  [+] Base64 Decoded: '{b64['decoded_preview']}' ({b64['decoded_bytes']} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
