"""Unified CLI dispatcher for the Reverse Engineering Triage suite.

Exposes subcommands for all 10 binary analysis and triage tools.
"""

from __future__ import annotations

import sys
import argparse
from pathlib import Path
from typing import Optional, List

__version__ = "1.1.0"

_src_dir = str(Path(__file__).resolve().parent.parent)
if _src_dir not in sys.path:
    sys.path.insert(0, _src_dir)

from reverse_engineering_triage.tools.pe_header_inspector import (
    build_parser as build_pe_header_parser,
    main as main_pe_header,
)
from reverse_engineering_triage.tools.pe_import_export_dumper import (
    build_parser as build_pe_dumper_parser,
    main as main_pe_dumper,
)
from reverse_engineering_triage.tools.binary_entropy_packer_detector import (
    build_parser as build_entropy_parser,
    main as main_entropy,
)
from reverse_engineering_triage.tools.capstone_opcode_disassembler import (
    build_parser as build_disasm_parser,
    main as main_disasm,
)
from reverse_engineering_triage.tools.crypto_constant_hunter import (
    build_parser as build_crypto_hunter_parser,
    main as main_crypto_hunter,
)
from reverse_engineering_triage.tools.hex_viewer_differ import (
    build_parser as build_hex_differ_parser,
    main as main_hex_differ,
)
from reverse_engineering_triage.tools.file_magic_signature_identifier import (
    build_parser as build_file_magic_parser,
    main as main_file_magic,
)
from reverse_engineering_triage.tools.string_obfuscation_detector import (
    build_parser as build_string_obf_parser,
    main as main_string_obf,
)
from reverse_engineering_triage.tools.dll_dependency_walker import (
    build_parser as build_dll_walker_parser,
    main as main_dll_walker,
)
from reverse_engineering_triage.tools.shellcode_emulator_runner import (
    build_parser as build_shellcode_parser,
    main as main_shellcode,
)


def build_parser() -> argparse.ArgumentParser:
    """Build the root argument parser with subcommands."""
    parser = argparse.ArgumentParser(
        prog="re-triage-cli",
        description="Reverse Engineering Triage: Binary inspection, PE forensics, entropy, and opcode triage suite."
    )
    parser.add_argument("--version", action="version", version=f"Reverse Engineering Triage v{__version__}")
    subparsers = parser.add_subparsers(dest="subcommand", help="Available triage subcommands")

    subparsers.add_parser(
        "pe-header",
        parents=[build_pe_header_parser()],
        add_help=False,
        help="Parse DOS, PE, and Optional headers, timestamps, and architectures.",
    )
    subparsers.add_parser(
        "pe-imports-exports",
        parents=[build_pe_dumper_parser()],
        add_help=False,
        help="Dump PE Import Address Table (IAT) and Exports with suspicious API detection.",
    )
    subparsers.add_parser(
        "entropy-packer",
        parents=[build_entropy_parser()],
        add_help=False,
        help="Compute Shannon entropy and detect binary packer signatures.",
    )
    subparsers.add_parser(
        "disassemble",
        parents=[build_disasm_parser()],
        add_help=False,
        help="Disassemble raw x86/x64 opcodes into assembly instructions.",
    )
    subparsers.add_parser(
        "crypto-hunter",
        parents=[build_crypto_hunter_parser()],
        add_help=False,
        help="Scan binary for embedded cryptographic algorithm constants.",
    )
    subparsers.add_parser(
        "hex-differ",
        parents=[build_hex_differ_parser()],
        add_help=False,
        help="Inspect hex dumps and perform side-by-side binary diffs.",
    )
    subparsers.add_parser(
        "file-magic",
        parents=[build_file_magic_parser()],
        add_help=False,
        help="Identify file formats via header signatures and structural inspection.",
    )
    subparsers.add_parser(
        "string-obfuscation",
        parents=[build_string_obf_parser()],
        add_help=False,
        help="Scan for plain strings, base64 payloads, and XOR obfuscation.",
    )
    subparsers.add_parser(
        "dll-walker",
        parents=[build_dll_walker_parser()],
        add_help=False,
        help="Recursively resolve and audit PE DLL dependencies.",
    )
    subparsers.add_parser(
        "shellcode-analyzer",
        parents=[build_shellcode_parser()],
        add_help=False,
        help="Safely analyze shellcode byte sequences for null bytes and Get-PC patterns.",
    )

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    """CLI dispatcher execution."""
    parser = build_parser()
    if argv is None:
        argv = sys.argv[1:]

    if not argv:
        parser.print_help()
        return 0

    handlers = {
        "pe-header": main_pe_header,
        "pe-imports-exports": main_pe_dumper,
        "entropy-packer": main_entropy,
        "disassemble": main_disasm,
        "crypto-hunter": main_crypto_hunter,
        "hex-differ": main_hex_differ,
        "file-magic": main_file_magic,
        "string-obfuscation": main_string_obf,
        "dll-walker": main_dll_walker,
        "shellcode-analyzer": main_shellcode,
    }

    handler = handlers.get(argv[0])
    if handler:
        return handler(argv[1:])

    parser.parse_args(argv)
    return 0


if __name__ == "__main__":
    sys.exit(main())
