"""Cryptographic constant hunter and algorithm identification scanner.

Scans binary files for embedded cryptographic algorithm artifacts, including
AES S-Boxes, MD5/SHA state vectors, ChaCha20 constants, and CRC polynomials.
"""

from __future__ import annotations

import sys
import struct
import argparse
from pathlib import Path
from typing import Dict, Any, Optional, List, Tuple

_src_dir = str(Path(__file__).resolve().parents[2])
if _src_dir not in sys.path:
    sys.path.insert(0, _src_dir)

from reverse_engineering_triage.tools._privacy import (
    read_safe_binary_bytes,
    sanitize_binary_text,
)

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
        "category": "Checksum",
        "pattern": struct.pack("<I", 0xEDB88320),
        "description": "Non-cryptographic standard Ethernet / ZIP reversed CRC-32 polynomial constant.",
    },
    {
        "name": "ChaCha20 / Salsa20 128-bit Constant",
        "algorithm": "ChaCha20 / Salsa20",
        "pattern": b"expand 16-byte k",
        "description": "128-bit key expansion sigma/tau constant for ChaCha20/Salsa20.",
    },
    {
        "name": "TEA / XTEA Golden Ratio Delta (LE)",
        "algorithm": "TEA / XTEA",
        "pattern": struct.pack("<I", 0x9E3779B9),
        "description": "Little-endian 32-bit key schedule delta 0x9E3779B9 for TEA/XTEA.",
    },
    {
        "name": "TEA / XTEA Golden Ratio Delta (BE)",
        "algorithm": "TEA / XTEA",
        "pattern": struct.pack(">I", 0x9E3779B9),
        "description": "Big-endian 32-bit key schedule delta 0x9E3779B9 for TEA/XTEA.",
    },
    {
        "name": "SHA-1 Initial State Vector (LE)",
        "algorithm": "SHA-1",
        "pattern": struct.pack("<IIIII", 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0),
        "description": "Little-endian 20-byte initial state vector H0..H4 for SHA-1.",
    },
    {
        "name": "SHA-512 Initial H0 Constant (LE)",
        "algorithm": "SHA-512",
        "pattern": struct.pack("<Q", 0x6A09E667F3BCC908),
        "description": "Little-endian 64-bit initial H0 vector for SHA-512.",
    },
    {
        "name": "SHA-512 Initial H0 Constant (BE)",
        "algorithm": "SHA-512",
        "pattern": struct.pack(">Q", 0x6A09E667F3BCC908),
        "description": "Big-endian 64-bit initial H0 vector for SHA-512.",
    },
]


def scan_bytes_for_crypto(data: bytes) -> List[Dict[str, Any]]:
    """Scan byte sequence for registered cryptographic and checksum constants."""
    matches = []
    # Scan longer signatures (e.g. 20-byte SHA-1) before strict prefixes (16-byte MD5 sharing H0..H3)
    ordered_sigs = sorted(CRYPTO_SIGNATURES, key=lambda s: len(s["pattern"]), reverse=True)
    sha1_offsets: set = set()
    for sig in ordered_sigs:
        pattern = sig["pattern"]
        start = 0
        while True:
            offset = data.find(pattern, start)
            if offset == -1:
                break
            if sig["algorithm"] == "SHA-1":
                sha1_offsets.add(offset)
            elif sig["algorithm"] == "MD5" and offset in sha1_offsets:
                start = offset + 1
                continue
            matches.append({
                "algorithm": sig["algorithm"],
                "category": sig.get("category", "Cryptography"),
                "constant_name": sig["name"],
                "offset_dec": offset,
                "offset_hex": hex(offset),
                "pattern_length": len(pattern),
                "description": sig["description"],
            })
            start = offset + 1
    matches.sort(key=lambda m: (m["offset_dec"], m["algorithm"]))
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
        _, data_bytes = read_safe_binary_bytes(file_path, label="file")
    elif not isinstance(data_bytes, (bytes, bytearray)):
        raise ValueError("data_bytes must be raw bytes.")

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
    try:
        res = execute_crypto_constant_hunter(file_path=args.file)
    except (FileNotFoundError, ValueError, OSError) as exc:
        print(f"Error: {sanitize_binary_text(str(exc))}", file=sys.stderr)
        return 2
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
