"""Unit tests for reverse_engineering_triage individual tools."""

import sys
import struct
import pytest
from pathlib import Path
from reverse_engineering_triage.tools.pe_header_inspector import (
    execute_pe_header_inspector,
    parse_pe_bytes,
)
from reverse_engineering_triage.tools.pe_import_export_dumper import (
    execute_pe_import_export_dumper,
)
from reverse_engineering_triage.tools.binary_entropy_packer_detector import (
    execute_binary_entropy_packer_detector,
    calculate_shannon_entropy,
)
from reverse_engineering_triage.tools.capstone_opcode_disassembler import (
    execute_capstone_opcode_disassembler,
    pure_python_disasm,
)
from reverse_engineering_triage.tools.crypto_constant_hunter import (
    execute_crypto_constant_hunter,
    scan_bytes_for_crypto,
)
from reverse_engineering_triage.tools.hex_viewer_differ import (
    execute_hex_viewer_differ,
    diff_binary_streams,
    dump_hex_view,
)
from reverse_engineering_triage.tools.file_magic_signature_identifier import (
    execute_file_magic_signature_identifier,
    identify_buffer_signature,
)
from reverse_engineering_triage.tools.string_obfuscation_detector import (
    execute_string_obfuscation_detector,
    extract_plain_strings,
    detect_base64_payloads,
    scan_single_byte_xor,
)
from reverse_engineering_triage.tools.dll_dependency_walker import (
    execute_dll_dependency_walker,
)
from reverse_engineering_triage.tools.shellcode_emulator_runner import (
    execute_shellcode_emulator_runner,
    analyze_shellcode_bytes,
)


def create_synthetic_pe_bytes() -> bytes:
    """Construct a minimal valid PE32+ header structure for testing."""
    # DOS Header: MZ, 0x3C points to offset 64 (0x40)
    dos_hdr = bytearray(64)
    dos_hdr[0:2] = b"MZ"
    struct.pack_into("<I", dos_hdr, 0x3C, 64)

    # PE Signature: PE\0\0
    pe_sig = b"PE\x00\x00"

    # COFF File Header: 20 bytes
    # Machine=0x8664 (AMD64), num_sections=1, time=1700000000, sym_ptr=0, sym_num=0, opt_size=112, chars=0x0022
    coff_hdr = struct.pack("<HHIIIHH", 0x8664, 1, 1700000000, 0, 0, 112, 0x0022)

    # Optional Header: PE32+ (magic=0x20B)
    opt_hdr = bytearray(112)
    struct.pack_into("<H", opt_hdr, 0, 0x020B)
    struct.pack_into("<I", opt_hdr, 16, 0x1000)  # EntryPoint
    struct.pack_into("<Q", opt_hdr, 24, 0x140000000)  # ImageBase
    struct.pack_into("<H", opt_hdr, 68, 3)  # Subsystem = CUI
    struct.pack_into("<H", opt_hdr, 70, 0x0140)  # ASLR | DEP

    # Section Header: 40 bytes
    sec_hdr = bytearray(40)
    sec_hdr[0:5] = b".text"
    struct.pack_into("<IIII", sec_hdr, 8, 0x1000, 0x1000, 0x200, 0x200)

    # Padding and Section Data
    body = bytearray(0x200 + 0x200)
    prefix = bytes(dos_hdr) + pe_sig + coff_hdr + bytes(opt_hdr) + bytes(sec_hdr)
    body[0:len(prefix)] = prefix
    # Add some sample text code
    body[0x200:0x204] = b"\x90\x90\x90\xc3"
    return bytes(body)


def test_pe_header_inspector_synthetic():
    """Verify parsing of synthetic PE header."""
    pe_data = create_synthetic_pe_bytes()
    res = execute_pe_header_inspector(data_bytes=pe_data)
    assert res["is_pe"] is True
    assert "AMD64" in res["architecture"]
    assert res["optional_header_magic"] == "PE32+ (64-bit)"
    assert res["subsystem"] == "Windows CUI (Console)"
    assert res["aslr_support"] is True
    assert res["dep_support"] is True


def test_pe_import_export_dumper_system():
    """Verify import dumper runs on python.exe or returns clean empty record."""
    res = execute_pe_import_export_dumper(file_path=sys.executable)
    assert "dll_count" in res
    assert "total_imports" in res
    assert "has_suspicious_apis" in res


def test_shannon_entropy_calculation():
    """Verify mathematical entropy calculation."""
    # Uniform single byte: entropy = 0.0
    zero_entropy = calculate_shannon_entropy(b"\x00" * 100)
    assert zero_entropy == 0.0

    # Max entropy (all 256 byte values equally distributed)
    all_bytes = bytes(range(256))
    max_entropy = calculate_shannon_entropy(all_bytes)
    assert round(max_entropy, 2) == 8.00


def test_entropy_packer_detector():
    """Verify packer detection on buffer with UPX marker."""
    sample = b"MZ" + b"\x00" * 100 + b"UPX0" + b"\x00" * 50
    res = execute_binary_entropy_packer_detector(data_bytes=sample)
    assert "UPX" in res["packer_signatures_detected"]
    assert res["is_likely_packed"] is True


def test_capstone_disassembler():
    """Verify disassembly of x86/x64 instructions."""
    # 55 48 89 e5 31 c0 5d c3 -> push rbp; mov rbp, rsp; xor eax, eax; pop rbp; ret
    raw = bytes.fromhex("554889e531c05dc3")
    res = execute_capstone_opcode_disassembler(code_bytes=raw, arch="x64")
    assert res["total_bytes"] == 8
    assert res["instruction_count"] > 0
    mnemonics = [ins["mnemonic"] for ins in res["instructions"]]
    assert "ret" in mnemonics or "push" in mnemonics


def test_crypto_constant_hunter():
    """Verify detection of embedded AES S-Box and ChaCha20 constant."""
    sample = (
        b"\x00" * 16
        + bytes([0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5,
                 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76])
        + b"\x00" * 8
        + b"expand 32-byte k"
    )
    res = execute_crypto_constant_hunter(data_bytes=sample)
    assert res["crypto_constants_found"] >= 2
    assert "AES / Rijndael" in res["algorithms_detected"]
    assert "ChaCha20 / Salsa20" in res["algorithms_detected"]


def test_hex_viewer_and_diff():
    """Verify hex dump formatting and binary diff comparison."""
    data_a = b"AAAA1234BBBB"
    data_b = b"AAAA9999BBBB"
    res = execute_hex_viewer_differ(data_a=data_a, data_b=data_b)
    assert res["mode"] == "diff"
    assert res["diff"]["identical"] is False
    assert res["diff"]["total_differences"] == 4
    assert res["diff"]["similarity_percentage"] < 100.0


def test_file_magic_signature():
    """Verify file format identification from signatures."""
    pdf_bytes = b"%PDF-1.7\n%some content"
    res_pdf = execute_file_magic_signature_identifier(data_bytes=pdf_bytes)
    assert res_pdf["identified"] is True
    assert "PDF" in res_pdf["format_name"]

    elf_bytes = b"\x7fELF\x02\x01\x01\x00"
    res_elf = execute_file_magic_signature_identifier(data_bytes=elf_bytes)
    assert res_elf["identified"] is True
    assert "ELF" in res_elf["format_name"]


def test_string_obfuscation_detector():
    """Verify extraction of plain strings and detection of XOR-obfuscated keywords."""
    plain = b"This is a sample plain text string inside a binary."
    # XOR obfuscate "cmd.exe" with key 0x55
    xor_kw = bytes([b ^ 0x55 for b in b"cmd.exe"])
    data = plain + b"\x00\x00" + xor_kw + b"\x00\x00"

    res = execute_string_obfuscation_detector(data_bytes=data)
    assert res["plain_strings_count"] > 0
    assert res["xor_obfuscated_count"] >= 1
    found_keywords = [m["keyword"] for m in res["xor_obfuscated_matches"]]
    assert "cmd.exe" in found_keywords


def test_dll_dependency_walker_empty():
    """Verify dependency walker handles empty args cleanly."""
    res = execute_dll_dependency_walker(file_path=None)
    assert res["total_dependencies"] == 0
    assert "note" in res


def test_shellcode_analyzer():
    """Verify static shellcode analysis detects Call-Pop Get-PC and null bytes."""
    # e8 00 00 00 00 58 -> call $+5; pop eax
    # followed by NOPs and ret
    sc_data = b"\xe8\x00\x00\x00\x00\x58\x90\x90\x90\x90\xc3"
    res = execute_shellcode_emulator_runner(data_bytes=sc_data)
    assert res["total_bytes"] == len(sc_data)
    assert res["has_null_bytes"] is True
    assert res["get_pc_detected"] is True
    assert res["nop_sled_detected"] is True
