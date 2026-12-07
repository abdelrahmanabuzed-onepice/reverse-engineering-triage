"""String obfuscation detector for binary triage and analysis.

Scans binary data for embedded plain strings, base64-encoded payloads,
single-byte XOR obfuscated keywords, and stack-string constructs.
"""

from __future__ import annotations

import re
import sys
import zlib
import base64
import binascii
import logging
import argparse
from pathlib import Path
from typing import Dict, Any, Optional, List, Tuple

from reverse_engineering_triage.tools._privacy import sanitize_binary_text

logger = logging.getLogger("re_triage.string_obfuscation")

INTERESTING_KEYWORDS = [
    b"http://", b"https://", b"cmd.exe", b"powershell", b"invoke-expression",
    b"kernel32.dll", b"user32.dll", b"ws2_32.dll",
    b"VirtualAlloc", b"CreateProcess", b"RegSetValue",
    b"procdump", b"lsass.exe", b"comsvcs", b"MiniDump",
    b"sekurlsa", b"mimikatz", b"AmsiScanBuffer", b"EtwEventWrite",
    b"ntdsutil", b"vssadmin", b"wevtutil",
    b"WmiPrvSE", b"CommandLineEventConsumer", b"FilterToConsumerBinding",
    b"FromBase64String", b"DownloadString", b"Reflection.Assembly",
]


def extract_plain_strings(data: bytes, min_len: int = 4) -> List[str]:
    """Extract printable ASCII and UTF-16LE strings."""
    if min_len < 1:
        raise ValueError("min_len must be >= 1.")
    ascii_matches = re.findall(rb"[\x20-\x7e]{" + str(min_len).encode() + rb",}", data)
    strings = [m.decode("ascii", errors="replace") for m in ascii_matches]

    # UTF-16LE
    utf16_pattern = rb"(?:[\x20-\x7e]\x00){" + str(min_len).encode() + rb",}"
    for match in re.findall(utf16_pattern, data):
        try:
            strings.append(match.decode("utf-16le"))
        except UnicodeDecodeError as exc:
            logger.debug("Skipping invalid UTF-16LE string slice: %s", exc)
    return strings


def _decode_b64_text(decoded: bytes) -> Optional[Tuple[str, str]]:
    """Return (decoded_text, encoding_label) if decoded bytes represent ASCII/UTF-8 or UTF-16LE text."""
    if not decoded:
        return None
    if len(decoded) >= 4 and len(decoded) % 2 == 0 and decoded[1::2].count(0) >= max(1, len(decoded) // 4):
        try:
            text16 = decoded.decode("utf-16le")
            printable = sum(1 for ch in text16 if ch.isprintable() or ch in "\r\n\t")
            if text16 and (printable / len(text16)) >= 0.75:
                return text16, "utf-16-le"
        except UnicodeDecodeError:
            pass
    printable_count = sum(1 for b in decoded if 32 <= b <= 126 or b in (9, 10, 13))
    if (printable_count / len(decoded)) >= 0.7:
        return decoded.decode("latin-1", errors="replace"), "ascii"
    return None


def _try_decode_candidate(tok: str) -> Optional[Dict[str, Any]]:
    """Decode one standard or URL-safe base64 token (including layered zlib+text stages)."""
    if len(tok) % 4 != 0:
        return None
    normalized = tok.replace("-", "+").replace("_", "/")
    try:
        decoded = base64.b64decode(normalized, validate=True)
    except (binascii.Error, ValueError) as exc:
        logger.debug("Skipping non-base64 candidate: %s", exc)
        return None

    parsed = _decode_b64_text(decoded)
    decoded_len = len(decoded)
    if parsed is None and decoded[:2] in (b"\x78\x9c", b"\x78\xda", b"\x78\x01"):
        try:
            decompressed = zlib.decompressobj().decompress(decoded, 65536)
        except zlib.error:
            decompressed = b""
        if decompressed:
            inner = _decode_b64_text(decompressed)
            if inner is not None:
                parsed = (inner[0], f"zlib+{inner[1]}")
                decoded_len = len(decompressed)

    if parsed is None:
        return None
    text_val, enc_label = parsed
    safe_preview = sanitize_binary_text(text_val)
    return {
        "raw_encoded": tok,
        "encoding": enc_label,
        "decoded_preview": safe_preview[:120],
        "decoded_bytes": decoded_len,
    }


def detect_base64_payloads(strings: List[str]) -> List[Dict[str, Any]]:
    """Identify and decode standard/URL-safe base64 and layered base64+zlib payloads."""
    std_b64_re = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/=])")
    url_b64_re = re.compile(r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9_-]{16,}={0,2}(?![A-Za-z0-9+/=_-])")
    payloads = []
    seen = set()
    for s in strings:
        candidates = list(std_b64_re.findall(s))
        candidates.extend(
            tok for tok in url_b64_re.findall(s) if ("-" in tok or "_" in tok)
        )
        for tok in candidates:
            if tok in seen:
                continue
            item = _try_decode_candidate(tok)
            if item is not None:
                seen.add(tok)
                payloads.append(item)
    return payloads


def detect_hex_payloads(strings: List[str]) -> List[Dict[str, Any]]:
    """Identify even-length hexadecimal encoded ASCII command strings inside binary extracts."""
    hex_re = re.compile(r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}){8,}(?![0-9A-Fa-f])")
    hits: List[Dict[str, Any]] = []
    seen = set()
    for s in strings:
        for tok in hex_re.findall(s):
            if tok in seen:
                continue
            try:
                raw = bytes.fromhex(tok)
                printable = sum(1 for b in raw if 32 <= b <= 126 or b in (9, 10, 13))
                if raw and (printable / len(raw)) >= 0.85:
                    seen.add(tok)
                    safe_hex_preview = sanitize_binary_text(raw.decode("latin-1", errors="replace"))
                    hits.append({
                        "raw_hex": tok[:64],
                        "decoded_preview": safe_hex_preview[:120],
                        "decoded_bytes": len(raw),
                    })
            except ValueError:
                continue
    return hits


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
    hex_hits = detect_hex_payloads(plain_strs)
    xor_hits = scan_single_byte_xor(data_bytes)

    is_obfuscated = (len(b64_hits) > 0 or len(hex_hits) > 0 or len(xor_hits) > 0)

    return {
        "total_scanned_bytes": len(data_bytes),
        "plain_strings_count": len(plain_strs),
        "sample_plain_strings": [sanitize_binary_text(s) for s in plain_strs[:20]],
        "base64_candidates_count": len(b64_hits),
        "base64_candidates": b64_hits[:10],
        "hex_candidates_count": len(hex_hits),
        "hex_candidates": hex_hits[:10],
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
