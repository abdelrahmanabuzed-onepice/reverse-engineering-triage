"""Cryptographic constant hunter and algorithm identification scanner.

Scans binary files for embedded cryptographic algorithm artifacts, including
AES S-Boxes, MD5/SHA state vectors, ChaCha20 constants, and CRC polynomials.
"""

import sys
import struct
import argparse
from pathlib import Path
from typing import Dict, Any, Optional, List, Tuple

CRYPTO_SIGNATURES = [
    {
        "name": "AES Forward S-Box",
        "algorithm": "AES / Rijndael",
        "pattern": bytes([
            0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5,
            0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
        ]),
        "description": "Standard 16-byte initial sequence of AES Forward Substitution Box.",
    },
    {
        "name": "AES Inverse S-Box",
        "algorithm": "AES / Rijndael",
        "pattern": bytes([
            0x52, 0x09, 0x6A, 0xD5, 0x30, 0x36, 0xA5, 0x38,
            0xBF, 0x40, 0xA3, 0x9E, 0x81, 0xF3, 0xD7, 0xFB,
        ]),
        "description": "Standard 16-byte initial sequence of AES Inverse Substitution Box.",
    },
    {
        "name": "ChaCha20 Sigma Constant",
        "algorithm": "ChaCha20 / Salsa20",
        "pattern": b"expand 32-byte k",
        "description": "RFC 7539 ChaCha20 16-byte initial matrix constant string.",
    },
    {
        "name": "MD5 Initial State Constants (LE)",
        "algorithm": "MD5",
        "pattern": struct.pack("<IIII", 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476),
        "description": "Little-endian 16-byte initial state vector for RFC 1321 MD5 hash.",
    },
    {
        "name": "SHA-256 Initial Hash State (BE)",
        "algorithm": "SHA-256",
        "pattern": struct.pack(">II", 0x6A09E667, 0xBB67AE85),
        "description": "Big-endian representation of first two SHA-256 initial H constants.",
    },
    {
        "name": "SHA-256 Initial Hash State (LE)",
        "algorithm": "SHA-256",
        "pattern": struct.pack("<II", 0x6A09E667, 0xBB67AE85),
        "description": "Little-endian representation of first two SHA-256 initial H constants.",
    },
    {
        "name": "CRC32 Standard Polynomial (Reversed)",
        "algorithm": "CRC32",
        "pattern": struct.pack("<I", 0xEDB88320),
        "description": "Standard Ethernet / ZIP reversed CRC-32 polynomial constant.",
    },
]


def scan_bytes_for_crypto(data: bytes) -> List[Dict[str, Any]]:
    """Scan byte sequence for registered cryptographic constants."""
    matches = []
    for sig in CRYPTO_SIGNATURES:
        pattern = sig["pattern"]
        start = 0
        while True:
            offset = data.find(pattern, start)
            if offset == -1:
                break
            matches.append({
                "algorithm": sig["algorithm"],
                "constant_name": sig["name"],
                "offset_dec": offset,
                "offset_hex": hex(offset),
                "pattern_length": len(pattern),
                "description": sig["description"],
            })
            start = offset + 1
    return matches


def execute_crypto_constant_hunter(
    file_path: Optional[str] = None,
    data_bytes: Optional[bytes] = None
) -> Dict[str, Any]:
    """Execute cryptographic constant scan across target file or bytes."""
    if data_bytes is None:
        if not file_path:
            return {
                "total_scanned_bytes": 0,
                "crypto_constants_found": 0,
                "algorithms_detected": [],
                "matches": [],
                "note": "No file supplied. Pass --file to scan for crypto artifacts.",
            }
        p = Path(file_path)
        if not p.is_file():
            raise FileNotFoundError(f"File not found: {file_path}")
        data_bytes = p.read_bytes()

    matches = scan_bytes_for_crypto(data_bytes)
    algorithms = sorted(list({m["algorithm"] for m in matches}))

    return {
        "total_scanned_bytes": len(data_bytes),
        "crypto_constants_found": len(matches),
        "algorithms_detected": algorithms,
        "matches": matches,
    }


def build_parser() -> argparse.ArgumentParser:
    """Build CLI argument parser."""
    parser = argparse.ArgumentParser(
        description="Scan binary files for embedded cryptographic algorithm constants and signatures."
    )
    parser.add_argument("--file", "-f", default=None, help="Path to binary file to scan.")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    """Main CLI entrypoint."""
    parser = build_parser()
    args = parser.parse_args(argv)
    res = execute_crypto_constant_hunter(file_path=args.file)
    if not args.file and "note" in res:
        print(res["note"])
        return 0

    print(f"Scanned {res['total_scanned_bytes']} bytes:")
    print(f"Cryptographic Constants Found: {res['crypto_constants_found']}")
    if res["algorithms_detected"]:
        print(f"Detected Algorithms: {', '.join(res['algorithms_detected'])}")
        print("\nMatches:")
        for m in res["matches"]:
            print(f"  [{m['offset_hex']}] {m['algorithm']}: {m['constant_name']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
