"""Hex dump inspection viewer and binary diff comparison engine.

Generates structured canonical hex views with ASCII sidebars and performs
byte-by-byte side-by-side binary diff analysis.
"""

from __future__ import annotations

import sys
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


def format_hex_line(offset: int, chunk: bytes, width: int = 16) -> str:
    """Format single line of hex dump with offset and ASCII sidebar."""
    hex_parts = [f"{b:02x}" for b in chunk]
    hex_str = " ".join(hex_parts).ljust(width * 3 - 1)
    ascii_chars = "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)
    return f"{offset:08x}  {hex_str}  |{ascii_chars}|"


def dump_hex_view(data: bytes, base_offset: int = 0, length: int = 256) -> List[str]:
    """Generate list of formatted hex dump rows."""
    sub = data[base_offset:base_offset + length]
    lines = []
    for i in range(0, len(sub), 16):
        chunk = sub[i:i + 16]
        lines.append(format_hex_line(base_offset + i, chunk, 16))
    return lines


def diff_binary_streams(data_a: bytes, data_b: bytes, max_diffs: int = 100) -> Dict[str, Any]:
    """Perform byte-level comparison between two binary streams."""
    if isinstance(max_diffs, bool) or not isinstance(max_diffs, int) or max_diffs < 0:
        raise ValueError("max_diffs must be a non-negative integer.")
    len_a = len(data_a)
    len_b = len(data_b)
    common_len = min(len_a, len_b)
    diffs = []

    for i in range(common_len):
        if data_a[i] != data_b[i]:
            diffs.append({
                "offset": hex(i),
                "offset_dec": i,
                "byte_a": f"{data_a[i]:02x}",
                "byte_b": f"{data_b[i]:02x}",
            })
            if len(diffs) >= max_diffs:
                break

    total_diff_count = sum(1 for i in range(common_len) if data_a[i] != data_b[i])
    total_diff_count += abs(len_a - len_b)

    max_len = max(len_a, len_b)
    similarity = round((1.0 - (total_diff_count / max_len)) * 100.0, 2) if max_len > 0 else 100.0

    return {
        "size_a": len_a,
        "size_b": len_b,
        "size_delta": len_b - len_a,
        "identical": (data_a == data_b),
        "total_differences": total_diff_count,
        "similarity_percentage": similarity,
        "sample_differences": diffs[:max_diffs],
    }


def execute_hex_viewer_differ(
    file_a: Optional[str] = None,
    file_b: Optional[str] = None,
    data_a: Optional[bytes] = None,
    data_b: Optional[bytes] = None,
    offset: int = 0,
    length: int = 256
) -> Dict[str, Any]:
    """Execute hex view generation or side-by-side binary diff."""
    if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
        raise ValueError("offset must be a non-negative integer.")
    if isinstance(length, bool) or not isinstance(length, int) or length < 0:
        raise ValueError("length must be a non-negative integer.")

    bytes_a = data_a
    if bytes_a is not None and not isinstance(bytes_a, (bytes, bytearray)):
        raise ValueError("data_a must be raw bytes.")
    if bytes_a is None and file_a:
        _, bytes_a = read_safe_binary_bytes(file_a, label="File A")

    if bytes_a is None:
        raise ValueError("No binary input supplied. Pass --file (or data_a).")

    hex_rows = dump_hex_view(bytes_a, base_offset=offset, length=length)

    diff_report = None
    bytes_b = data_b
    if bytes_b is not None and not isinstance(bytes_b, (bytes, bytearray)):
        raise ValueError("data_b must be raw bytes.")
    if bytes_b is None and file_b:
        _, bytes_b = read_safe_binary_bytes(file_b, label="File B")

    if bytes_b is not None:
        diff_report = diff_binary_streams(bytes_a, bytes_b)

    return {
        "mode": "diff" if bytes_b is not None else "view",
        "file_a_size": len(bytes_a),
        "offset": offset,
        "length_viewed": min(length, max(0, len(bytes_a) - offset)),
        "hex_view": hex_rows,
        "diff": diff_report,
    }


def build_parser() -> argparse.ArgumentParser:
    """Build CLI argument parser."""
    parser = argparse.ArgumentParser(
        description="Structured hex dump viewer and binary diff comparison engine."
    )
    parser.add_argument("--file", "-f", default=None, help="Primary binary file to view or compare.")
    parser.add_argument("--diff-with", "-d", default=None, help="Second binary file to compare against.")
    parser.add_argument("--offset", "-o", type=int, default=0, help="Starting byte offset.")
    parser.add_argument("--length", "-l", type=int, default=256, help="Total number of bytes to view.")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    """Main CLI entrypoint."""
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        res = execute_hex_viewer_differ(
            file_a=args.file,
            file_b=args.diff_with,
            offset=args.offset,
            length=args.length
        )
    except (FileNotFoundError, ValueError, OSError) as exc:
        print(f"Error: {sanitize_binary_text(str(exc))}", file=sys.stderr)
        return 2
    if res["mode"] == "diff" and res["diff"]:
        d = res["diff"]
        print(f"Diff Summary: Identical={d['identical']} | Similarity={d['similarity_percentage']}%")
        print(f"Size A: {d['size_a']} bytes | Size B: {d['size_b']} bytes (Delta: {d['size_delta']})")
        print(f"Total Byte Differences: {d['total_differences']}")
        for diff_item in d["sample_differences"][:20]:
            print(f"  {diff_item['offset']}: A={diff_item['byte_a']} != B={diff_item['byte_b']}")
    else:
        print(f"Hex Dump (Offset {hex(res['offset'])}, {res['length_viewed']} bytes):")
        for line in res["hex_view"]:
            print(f"  {line}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
