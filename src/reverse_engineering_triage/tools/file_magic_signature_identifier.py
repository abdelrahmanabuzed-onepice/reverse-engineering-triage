"""File signature identifier and binary header classification tool.

Analyzes file prefix signatures and structural headers to identify binary
file formats, container packaging, and document architectures.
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

SIGNATURE_DATABASE = [
    # Executables & Binaries
    {
        "name": "Windows PE Executable / DLL",
        "mime": "application/vnd.microsoft.portable-executable",
        "category": "Executable",
        "offset": 0,
        "signature": b"MZ",
        "description": "DOS MZ executable header preceding PE header.",
    },
    {
        "name": "ELF Linux Executable / Shared Object",
        "mime": "application/x-executable",
        "category": "Executable",
        "offset": 0,
        "signature": b"\x7fELF",
        "description": "Executable and Linkable Format binary header.",
    },
    {
        "name": "Mach-O 64-bit Binary",
        "mime": "application/x-mach-binary",
        "category": "Executable",
        "offset": 0,
        "signature": b"\xcf\xfa\xed\xfe",
        "description": "Apple macOS / iOS 64-bit Mach-O binary.",
    },
    {
        "name": "Java Bytecode / Mach-O Universal",
        "mime": "application/java-vm",
        "category": "Bytecode",
        "offset": 0,
        "signature": b"\xca\xfe\xba\xbe",
        "description": "Compiled Java class file or Mach-O fat binary.",
    },
    {
        "name": "WebAssembly Binary (WASM)",
        "mime": "application/wasm",
        "category": "Bytecode",
        "offset": 0,
        "signature": b"\x00asm",
        "description": "WebAssembly binary module format.",
    },
    {
        "name": "Android Dalvik Executable (DEX)",
        "mime": "application/vnd.android.dex",
        "category": "Bytecode",
        "offset": 0,
        "signature": b"dex\n",
        "description": "Android runtime Dalvik bytecode format.",
    },
    # Archives & Compressed Containers
    {
        "name": "ZIP Archive / OpenDocument / Office OpenXML",
        "mime": "application/zip",
        "category": "Archive",
        "offset": 0,
        "signature": b"PK\x03\x04",
        "description": "Standard ZIP container format.",
    },
    {
        "name": "7-Zip Compressed Archive",
        "mime": "application/x-7z-compressed",
        "category": "Archive",
        "offset": 0,
        "signature": b"7z\xbc\xaf\x27\x1c",
        "description": "7-Zip compressed data stream.",
    },
    {
        "name": "GZIP Compressed File",
        "mime": "application/gzip",
        "category": "Archive",
        "offset": 0,
        "signature": b"\x1f\x8b",
        "description": "GNU Gzip compression format.",
    },
    {
        "name": "BZIP2 Compressed File",
        "mime": "application/x-bzip2",
        "category": "Archive",
        "offset": 0,
        "signature": b"BZh",
        "description": "Burrows-Wheeler block sorting compression stream.",
    },
    {
        "name": "RAR Archive",
        "mime": "application/x-rar-compressed",
        "category": "Archive",
        "offset": 0,
        "signature": b"Rar!\x1a\x07",
        "description": "Roshal Archive compressed container.",
    },
    # Documents & Data Stores
    {
        "name": "Adobe Portable Document Format (PDF)",
        "mime": "application/pdf",
        "category": "Document",
        "offset": 0,
        "signature": b"%PDF-",
        "description": "Adobe PDF document header.",
    },
    {
        "name": "SQLite 3 Database",
        "mime": "application/x-sqlite3",
        "category": "Database",
        "offset": 0,
        "signature": b"SQLite format 3\x00",
        "description": "SQLite relational database file.",
    },
    {
        "name": "PCAP Network Capture (Little-Endian)",
        "mime": "application/vnd.tcpdump.pcap",
        "category": "Network",
        "offset": 0,
        "signature": b"\xd4\xc3\xb2\xa1",
        "description": "Libpcap microsecond packet capture format.",
    },
    {
        "name": "PCAP Network Capture (Big-Endian)",
        "mime": "application/vnd.tcpdump.pcap",
        "category": "Network",
        "offset": 0,
        "signature": b"\xa1\xb2\xc3\xd4",
        "description": "Libpcap microsecond packet capture format.",
    },
    {
        "name": "Portable Network Graphics (PNG)",
        "mime": "image/png",
        "category": "Image",
        "offset": 0,
        "signature": b"\x89PNG\r\n\x1a\n",
        "description": "W3C PNG bitmap image format.",
    },
    {
        "name": "JPEG Image",
        "mime": "image/jpeg",
        "category": "Image",
        "offset": 0,
        "signature": b"\xff\xd8\xff",
        "description": "JPEG raster image file.",
    },
]


def identify_buffer_signature(buffer: bytes) -> Optional[Dict[str, Any]]:
    """Match buffer prefix against signature database."""
    for sig in SIGNATURE_DATABASE:
        start = sig["offset"]
        end = start + len(sig["signature"])
        if len(buffer) >= end and buffer[start:end] == sig["signature"]:
            return {
                "format_name": sig["name"],
                "mime_type": sig["mime"],
                "category": sig["category"],
                "description": sig["description"],
                "matched_signature_hex": sig["signature"].hex(),
                "offset": start,
            }
    return None


def execute_file_magic_signature_identifier(
    file_path: Optional[str] = None,
    data_bytes: Optional[bytes] = None
) -> Dict[str, Any]:
    """Identify binary file format through header signature inspection."""
    if data_bytes is None:
        if not file_path:
            return {
                "identified": False,
                "format_name": "Unknown",
                "mime_type": "application/octet-stream",
                "category": "Unknown",
                "note": "No file supplied. Pass --file to inspect header.",
            }
        _, data_bytes = read_safe_binary_bytes(file_path, label="file")
    elif not isinstance(data_bytes, (bytes, bytearray)):
        raise ValueError("data_bytes must be raw bytes.")

    header_bytes = data_bytes[:64]
    match = identify_buffer_signature(header_bytes)

    if match:
        return {
            "identified": True,
            "format_name": match["format_name"],
            "mime_type": match["mime_type"],
            "category": match["category"],
            "description": match["description"],
            "signature_hex": match["matched_signature_hex"],
            "header_hex": header_bytes[:16].hex(),
            "total_bytes": len(data_bytes),
        }

    return {
        "identified": False,
        "format_name": "Raw Binary / Unknown",
        "mime_type": "application/octet-stream",
        "category": "Binary Data",
        "description": "No recognized header signature matched.",
        "signature_hex": None,
        "header_hex": header_bytes[:16].hex() if header_bytes else "",
        "total_bytes": len(data_bytes),
    }


def build_parser() -> argparse.ArgumentParser:
    """Build CLI argument parser."""
    parser = argparse.ArgumentParser(
        description="Identify binary file types and container formats via signature header inspection."
    )
    parser.add_argument("--file", "-f", default=None, help="Path to file to inspect.")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    """Main CLI entrypoint."""
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        res = execute_file_magic_signature_identifier(file_path=args.file)
    except (FileNotFoundError, ValueError, OSError) as exc:
        print(f"Error: {sanitize_binary_text(str(exc))}", file=sys.stderr)
        return 2
    if not args.file and "note" in res:
        print(res["note"])
        return 0

    print(f"Format: {res['format_name']} ({res['category']})")
    print(f"MIME Type: {res['mime_type']}")
    print(f"Header: {res['header_hex']}")
    if res['identified']:
        print(f"Description: {res['description']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
