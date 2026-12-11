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


def test_pe_import_export_dumper_system(tmp_path):
    """Verify import dumper runs on a real PE file (the interpreter on Windows, a synthetic PE elsewhere)."""
    if sys.platform.startswith("win"):
        target = sys.executable
    else:
        # sys.executable is an ELF binary (and usually a symlink) off Windows, and the
        # tool refuses symlinked paths on purpose, so feed it a real PE file instead.
        target = str(tmp_path / "sample.exe")
        Path(target).write_bytes(create_synthetic_pe_bytes())
    res = execute_pe_import_export_dumper(file_path=target)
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


def test_pe_header_optional_size_boundary():
    """Verify PE optional header bounds check prevents out-of-range dll_chars reads."""
    raw = bytearray(create_synthetic_pe_bytes())
    # Set size_opt_hdr = 70 in COFF header (at e_lfanew + 4 + 16 = 84) -> must skip dll_chars at offset 70..71 safely
    struct.pack_into("<H", raw, 84, 70)
    res = execute_pe_header_inspector(data_bytes=bytes(raw))
    assert res["is_pe"] is True
    assert res["aslr_support"] is False
    assert res["dep_support"] is False

    # Set size_opt_hdr = 72 -> must safely parse subsystem & ASLR/DEP even below 86
    struct.pack_into("<H", raw, 84, 72)
    res_72 = execute_pe_header_inspector(data_bytes=bytes(raw))
    assert res_72["aslr_support"] is True
    assert res_72["dep_support"] is True


def test_string_obfuscation_embedded_base64_and_min_len():
    """Verify embedded Base64 token extraction and min_len >= 1 guard."""
    import base64
    encoded = base64.b64encode(b"powershell -enc hidden_payload").decode("ascii")
    blob = f"cmd={encoded}".encode("ascii")
    res = execute_string_obfuscation_detector(data_bytes=blob)
    assert res["base64_candidates_count"] == 1
    assert "powershell" in res["base64_candidates"][0]["decoded_preview"]

    with pytest.raises(ValueError):
        extract_plain_strings(b"hello", min_len=0)


def test_shellcode_nop_threshold_consistency():
    """Verify 3 NOP bytes do not misreport longest_nop_sled when nop_sled_detected is False."""
    res = analyze_shellcode_bytes(b"\x90\x90\x90\xc3")
    assert res["nop_sled_detected"] is False
    assert res["longest_nop_sled"] == 0


def test_utf16le_base64_hex_ip_redaction_and_modern_packers():
    """Verify UTF-16LE Base64, hex payloads, public IP redaction, and modern packer signatures."""
    import base64
    ps_cmd = "IEX http://198.51.100.77/payload.ps1 local 192.168.1.5"
    b64_utf16 = base64.b64encode(ps_cmd.encode("utf-16-le")).decode("ascii")
    hex_cmd = b"powershell -w hidden".hex()
    blob = (
        f"enc={b64_utf16} hex={hex_cmd} "
        f"cred=https://admin:SecretPass!@203.0.113.55/drop"
    ).encode("ascii")

    obf = execute_string_obfuscation_detector(data_bytes=blob)
    assert obf["is_obfuscated"] is True
    assert obf["base64_candidates_count"] == 1
    b64_entry = obf["base64_candidates"][0]
    assert b64_entry["encoding"] == "utf-16-le"
    assert "[REDACTED-IP]" in b64_entry["decoded_preview"]
    assert "198.51.100.77" not in b64_entry["decoded_preview"]
    assert "192.168.1.5" in b64_entry["decoded_preview"]

    assert obf["hex_candidates_count"] == 1
    assert "powershell" in obf["hex_candidates"][0]["decoded_preview"]

    joined_plain = "\n".join(obf["sample_plain_strings"])
    assert "SecretPass!" not in joined_plain
    assert "203.0.113.55" not in joined_plain
    assert "[REDACTED-IP]" in joined_plain

    pe_pyi = create_synthetic_pe_bytes() + b"\x00MEI\x0c\x0b\x0a\x0b\x0e__pyarmor__"
    pk = execute_binary_entropy_packer_detector(data_bytes=pe_pyi)
    assert pk["is_likely_packed"] is True
    assert "PyInstaller" in pk["packer_signatures_detected"]
    assert "PyArmor" in pk["packer_signatures_detected"]


def test_privacy_ipv6_tokens_pdb_user_paths_and_idempotency():
    from reverse_engineering_triage.tools._privacy import (
        is_local_ip,
        is_public_ip,
        sanitize_binary_text,
    )

    assert is_local_ip("::1") is True
    assert is_local_ip("::ffff:127.0.0.1") is True
    assert is_public_ip("2001:db8::9") is True
    assert is_public_ip("::ffff:203.0.113.5") is True
    assert is_public_ip("10:12:45") is False

    raw = (
        "10:12:45 c2=https://u:pw@203.0.113.9/stager "
        "v6=2001:4860:4860::8888 mapped=::ffff:198.51.100.3 local=127.0.0.1/::1 "
        r"tok=github_pat_1234567890abcdef pdb=C:\Users\sampleuser\src\agent.pdb C:\Users\Public\ok"
    )
    once = sanitize_binary_text(raw)
    assert once == sanitize_binary_text(once)
    assert "10:12:45" in once
    assert "203.0.113.9" not in once
    assert "pw" not in once
    assert "2001:4860:4860::8888" not in once
    assert "198.51.100.3" not in once
    assert "github_pat_1234567890abcdef" not in once
    assert "C:\\Users\\[REDACTED-USER]" in once
    assert "C:\\Users\\Public\\ok" in once
    assert "127.0.0.1" in once


def test_pe_header_cfg_high_entropy_aslr_and_sanitized_pdb_paths():
    raw = bytearray(create_synthetic_pe_bytes())
    # opt_offset is at e_lfanew(64) + 24 = 88; dll_chars at opt_offset + 70 = 158
    # Enable HIGH_ENTROPY_VA (0x0020) | DYNAMIC_BASE (0x0040) | NX_COMPAT (0x0100) | GUARD_CF (0x4000)
    struct.pack_into("<H", raw, 158, 0x4160)
    blob = bytes(raw) + rb"\x00RSDS\x00C:\Users\abdelrahman\build\tool.pdb\x00"
    res = execute_pe_header_inspector(data_bytes=blob)
    assert res["aslr_support"] is True
    assert res["high_entropy_va"] is True
    assert res["dep_support"] is True
    assert res["cfg_support"] is True
    assert len(res["sha256"]) == 64
    assert any("[REDACTED-USER]" in p and "abdelrahman" not in p for p in res["pdb_debug_paths"])


def test_pefile_close_resource_safety_and_nsis_packer_detection():
    nsis_pe = create_synthetic_pe_bytes() + b"\x00NullsoftInst"
    pk = execute_binary_entropy_packer_detector(data_bytes=nsis_pe)
    assert pk["is_likely_packed"] is True
    assert "NSIS" in pk["packer_signatures_detected"]

    dumped = execute_pe_import_export_dumper(data_bytes=b"MZ" + b"\x00" * 100)
    assert "imports" in dumped


def test_pe_overlay_authenticode_and_forward_slash_pdb():
    """Verify PE overlay entropy detection, Authenticode directory check, and forward-slash PDB redaction."""
    import hashlib

    raw = bytearray(create_synthetic_pe_bytes())
    # Set PE32+ NumberOfRvaAndSizes (opt_offset=88 + 108 = 196) = 16, Security Directory (#4) at 88 + 112 + 32 = 232
    # Grow size_opt_hdr from 112 to 240 inside COFF header (at offset 84) and place section header right after
    dos_and_coff = bytearray(raw[:88])
    struct.pack_into("<H", dos_and_coff, 84, 240)
    opt_hdr = bytearray(240)
    struct.pack_into("<H", opt_hdr, 0, 0x020B)
    struct.pack_into("<I", opt_hdr, 16, 0x1000)
    struct.pack_into("<Q", opt_hdr, 24, 0x140000000)
    struct.pack_into("<H", opt_hdr, 68, 3)
    struct.pack_into("<H", opt_hdr, 70, 0x0140)
    struct.pack_into("<I", opt_hdr, 108, 16)
    struct.pack_into("<II", opt_hdr, 112 + 32, 0x2000, 0x120)
    sec_hdr = bytearray(40)
    sec_hdr[0:5] = b".text"
    struct.pack_into("<IIII", sec_hdr, 8, 0x1000, 0x1000, 0x200, 0x400)

    pe_body = bytearray(0x600)
    header = bytes(dos_and_coff) + bytes(opt_hdr) + bytes(sec_hdr)
    pe_body[:len(header)] = header

    high_entropy_overlay = b"".join(hashlib.sha256(f"blk-{i}".encode()).digest() for i in range(20))
    pdb_trailer = b"\x00C:/Users/abdelrahman/src/mingw_agent.pdb\x00"
    payload = bytes(pe_body) + high_entropy_overlay + pdb_trailer

    pe_info = execute_pe_header_inspector(data_bytes=payload)
    assert pe_info["has_authenticode_dir"] is True
    assert pe_info["overlay_bytes"] == len(high_entropy_overlay) + len(pdb_trailer)
    assert any("[REDACTED-USER]" in p and "abdelrahman" not in p for p in pe_info["pdb_debug_paths"])

    pk_info = execute_binary_entropy_packer_detector(data_bytes=payload)
    assert pk_info["has_overlay"] is True
    assert pk_info["overlay_high_entropy"] is True
    assert pk_info["overlay_entropy"] >= 7.0
    assert pk_info["is_likely_packed"] is True


def test_crypto_hunter_tea_sha1_sha512_and_salsa128():
    """Verify detection of TEA/XTEA delta, Salsa20 128-bit sigma, SHA-1, and SHA-512 constants."""
    sample = (
        struct.pack("<I", 0x9E3779B9)
        + b"\x00\x00expand 16-byte k\x00\x00"
        + struct.pack("<IIIII", 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0)
        + struct.pack(">Q", 0x6A09E667F3BCC908)
    )
    res = execute_crypto_constant_hunter(data_bytes=sample)
    algos = set(res["algorithms_detected"])
    assert {"TEA / XTEA", "ChaCha20 / Salsa20", "SHA-1", "SHA-512"}.issubset(algos)


def test_base64_zlib_urlsafe_and_proxy_auth_privacy():
    """Verify decoding of layered zlib+base64 and URL-safe base64 payloads with full redaction."""
    import base64
    import zlib
    from reverse_engineering_triage.tools._privacy import sanitize_binary_text

    stage_txt = (
        r"powershell -nop http://203.0.113.42/stager "
        "Proxy-Authorization: Basic secret998877 C:/Users/abdelrahman/run.ps1"
    )
    compressed = zlib.compress(stage_txt.encode("utf-8"))
    url_safe_b64 = base64.urlsafe_b64encode(compressed).decode("ascii")
    std_b64 = base64.b64encode(compressed).decode("ascii")

    res_url = execute_string_obfuscation_detector(
        data_bytes=f"blob={url_safe_b64}".encode("ascii")
    )
    assert res_url["is_obfuscated"] is True
    assert res_url["base64_candidates_count"] >= 1
    entry = res_url["base64_candidates"][0]
    assert entry["encoding"] == "zlib+ascii"
    assert "203.0.113.42" not in entry["decoded_preview"]
    assert "[REDACTED-IP]" in entry["decoded_preview"]
    assert "secret998877" not in entry["decoded_preview"]

    res_std = execute_string_obfuscation_detector(
        data_bytes=f"stager_{std_b64}".encode("ascii")
    )
    assert res_std["base64_candidates_count"] >= 1
    assert res_std["base64_candidates"][0]["encoding"] == "zlib+ascii"

    redacted = sanitize_binary_text(stage_txt + " C:/Users/Public/keep.txt")
    assert redacted == sanitize_binary_text(redacted)
    assert "abdelrahman" not in redacted
    assert "C:/Users/[REDACTED-USER]" in redacted
    assert "C:/Users/Public/keep.txt" in redacted


def test_privacy_prose_guard_xor_lsass_amsi_and_pe_mitigation_advisories():
    from reverse_engineering_triage.tools._privacy import sanitize_binary_text

    sample = (
        'Authorization: rawtok444 X-Goog-Api-Key: goog_9988 '
        'password="qSec!" "client_secret": "sec_12345" '
        'ghs_serviceToken1234 '
        'Basic docs explain Token bucket and Password failed prose'
    )
    once = sanitize_binary_text(sample)
    assert once == sanitize_binary_text(once)
    assert "Authorization: [REDACTED-SECRET]" in once
    assert "rawtok444" not in once
    assert "goog_9988" not in once
    assert 'password="[REDACTED-SECRET]"' in once
    assert "qSec!" not in once
    assert '"client_secret": "[REDACTED-SECRET]"' in once
    assert "sec_12345" not in once
    assert "ghs_serviceToken1234" not in once
    assert "Basic docs explain Token bucket and Password failed prose" in once

    xor_key = 0x5A
    xored = bytes(b ^ xor_key for b in b"AmsiScanBuffer procdump lsass.exe")
    obf = execute_string_obfuscation_detector(data_bytes=xored)
    found_keywords = {h["keyword"] for h in obf["xor_obfuscated_matches"]}
    assert {"AmsiScanBuffer", "procdump", "lsass.exe"}.issubset(found_keywords)

    pe_res = execute_pe_header_inspector(data_bytes=create_synthetic_pe_bytes())
    assert "force_integrity" in pe_res
    assert "CFG (GUARD_CF)" in pe_res["missing_mitigations"]
    assert "Authenticode Signature" in pe_res["missing_mitigations"]


def test_privacy_linux_home_unspecified_ip_short_keys_credential_taxonomy_and_lolbas_keywords(monkeypatch):
    import sys
    import types
    from reverse_engineering_triage.tools._privacy import is_local_ip, is_public_ip, sanitize_binary_text
    from reverse_engineering_triage.tools.pe_import_export_dumper import (
        SUSPICIOUS_API_TAXONOMY,
        execute_pe_import_export_dumper,
    )

    assert is_local_ip("0.0.0.0") is True
    assert is_local_ip("::") is True
    assert is_public_ip("0.0.0.0") is False
    assert is_public_ip("::") is False

    raw_text = (
        "bind=http://0.0.0.0:8080/health egress=http://198.51.100.42:9000/c2 "
        "path=/home/abdelrahman/.ssh/id_rsa refresh_token=rt_secret999 "
        'secret_key="skey_12345" key1=sk-proj-abc123456789 key2=AIza1234567890abcdef'
    )
    cleaned = sanitize_binary_text(raw_text)
    assert cleaned == sanitize_binary_text(cleaned)
    assert "http://0.0.0.0:8080/health" in cleaned
    assert "198.51.100.42" not in cleaned
    assert "[REDACTED-IP]:9000/c2" in cleaned
    assert "abdelrahman" not in cleaned
    assert "/home/[REDACTED-USER]/.ssh/id_rsa" in cleaned
    assert "rt_secret999" not in cleaned
    assert "skey_12345" not in cleaned
    assert "sk-proj-abc123456789" not in cleaned
    assert "AIza1234567890abcdef" not in cleaned

    assert {"MiniDumpWriteDump", "CredEnumerateW"}.issubset(SUSPICIOUS_API_TAXONOMY["Credential Access"])
    assert {"AmsiScanBuffer", "EtwEventWrite"}.issubset(SUSPICIOUS_API_TAXONOMY["Defense & Telemetry Tampering"])
    assert {"VirtualAlloc", "NtProtectVirtualMemory"}.issubset(SUSPICIOUS_API_TAXONOMY["Process Injection"])

    class FakeImport:
        def __init__(self, name: bytes):
            self.name = name
            self.ordinal = 1

    class FakeEntry:
        def __init__(self, dll: bytes, funcs: list[bytes]):
            self.dll = dll
            self.imports = [FakeImport(fn) for fn in funcs]

    class FakePE:
        def __init__(self, data=None, fast_load=False):
            self.DIRECTORY_ENTRY_IMPORT = [
                FakeEntry(b"dbghelp.dll", [b"MiniDumpWriteDump", b"SymInitialize"]),
                FakeEntry(b"ntdll.dll", [b"NtProtectVirtualMemory", b"EtwEventWrite"]),
                FakeEntry(b"kernel32.dll", [b"GetSystemInfo"]),
            ]

        def close(self):
            return None

    fake_mod = types.SimpleNamespace(PE=FakePE)
    monkeypatch.setitem(sys.modules, "pefile", fake_mod)
    filtered = execute_pe_import_export_dumper(data_bytes=b"MZ", filter_suspicious=True)
    assert filtered["has_suspicious_apis"] is True
    assert "dbghelp.dll!MiniDumpWriteDump" in filtered["suspicious_apis"]["Credential Access"]
    assert "ntdll.dll!NtProtectVirtualMemory" in filtered["suspicious_apis"]["Process Injection"]
    assert "ntdll.dll!EtwEventWrite" in filtered["suspicious_apis"]["Defense & Telemetry Tampering"]
    assert "kernel32.dll" not in filtered["imports"]
    assert filtered["imports"]["dbghelp.dll"] == ["MiniDumpWriteDump"]

    xor_payload = bytes(b ^ 0x33 for b in b"wevtutil cl Security ntdsutil vssadmin CommandLineEventConsumer")
    obf = execute_string_obfuscation_detector(data_bytes=xor_payload)
    hits = {h["keyword"] for h in obf["xor_obfuscated_matches"]}
    assert {"wevtutil", "ntdsutil", "vssadmin", "CommandLineEventConsumer"}.issubset(hits)


def test_pe_timestamp_anomalies_b64_boundary_secret_scrub_and_taxonomy_updates():
    import base64
    from reverse_engineering_triage.tools._privacy import sanitize_binary_text
    from reverse_engineering_triage.tools.pe_import_export_dumper import SUSPICIOUS_API_TAXONOMY

    # 1. Privacy regex parity: 12-char AQ./SG./hf_, ';' delimiters, and idempotent CLI flags
    sample = (
        "--api-key cliSecret99 AQ.Abcdef123456 SG.Abcdef123456 hf_ab-cd_123456 "
        r"win=C:\Users\Abdelrahman;ok nix=/home/abdelrahman;ok Token bucket ok"
    )
    once = sanitize_binary_text(raw := sample)
    assert once == sanitize_binary_text(once)
    for leaked in ("cliSecret99", "AQ.Abcdef123456", "SG.Abcdef123456", "hf_ab-cd_123456", "Abdelrahman", "abdelrahman"):
        assert leaked not in once
    assert "--api-key [REDACTED-SECRET]" in once
    assert r"C:\Users\[REDACTED-USER];ok" in once
    assert "/home/[REDACTED-USER];ok" in once
    assert "Token bucket ok" in once

    # 2. PE compile timestamp anomaly detection (zero wiped + 0xFFFFFFFF implausible future)
    zero_pe = bytearray(create_synthetic_pe_bytes())
    struct.pack_into("<I", zero_pe, 64 + 8, 0)
    assert execute_pe_header_inspector(data_bytes=bytes(zero_pe))["timestamp_anomaly"] == "zero_epoch_wiped"

    future_pe = bytearray(create_synthetic_pe_bytes())
    struct.pack_into("<I", future_pe, 64 + 8, 0xFFFFFFFF)
    future_res = execute_pe_header_inspector(data_bytes=bytes(future_pe))
    assert future_res["timestamp_anomaly"] == "implausible_future"
    assert "2106" in future_res["compile_time_utc"]

    # 3. Base64 decoded_preview must scrub tokens that straddle char 100 BEFORE slicing
    long_secret_cmd = ("A" * 93) + " AQ.Abcdef1234567890"
    b64_blob = base64.b64encode(long_secret_cmd.encode("ascii"))
    res_b64 = execute_string_obfuscation_detector(data_bytes=b64_blob)
    assert res_b64["base64_candidates_count"] == 1
    assert "AQ.Abcdef1234567890" not in res_b64["base64_candidates"][0]["decoded_preview"]
    assert "[REDACTED-SECRET]" in res_b64["base64_candidates"][0]["decoded_preview"]

    # 4. New XOR loader keywords & expanded PE API taxonomy & scrubbed missing file path
    xor_loader = bytes(b ^ 0x22 for b in b"FromBase64String DownloadString")
    loader_res = execute_string_obfuscation_detector(data_bytes=xor_loader)
    assert {"FromBase64String", "DownloadString"}.issubset(
        {h["keyword"] for h in loader_res["xor_obfuscated_matches"]}
    )
    assert "SetUnhandledExceptionFilter" in SUSPICIOUS_API_TAXONOMY["Anti-Analysis & Debugging"]
    assert "WinHttpConnect" in SUSPICIOUS_API_TAXONOMY["Egress & Networking"]

    with pytest.raises(FileNotFoundError) as exc_info:
        execute_pe_import_export_dumper(file_path=r"C:\Users\Abdelrahman\nonexistent.exe")
    assert "Abdelrahman" not in str(exc_info.value)
    assert "[REDACTED-USER]" in str(exc_info.value)


def test_cycle256_dotted_ipv4_oid_private_key_xor_utf16le_corrupt_pe_sections_and_entropy_bounds(capsys):
    from reverse_engineering_triage.tools._privacy import sanitize_binary_text
    from reverse_engineering_triage.tools import (
        binary_entropy_packer_detector as ep_mod,
        pe_header_inspector as pe_mod,
        string_obfuscation_detector as so_mod,
    )

    sample = (
        "Beacon 203.0.113.5. File drop_198.51.100.7.exe oid=1.2.3.4.5 snmp=1.3.6.1.4.1 "
        "--private-key privSec88 {token=brSec} "
        r"[C:\Users\abdelrahman] [/home/abdelrahman] "
        "badport=https://u:pw@203.0.113.44:99999/c2"
    )
    once = sanitize_binary_text(sample)
    assert sanitize_binary_text(once) == once
    assert "Beacon [REDACTED-IP]." in once
    assert "drop_[REDACTED-IP].exe" in once
    assert "oid=1.2.3.4.5" in once
    assert "snmp=1.3.6.1.4.1" in once
    for leaked in ("203.0.113.5", "198.51.100.7", "203.0.113.44", "pw", "privSec88", "brSec", "abdelrahman"):
        assert leaked not in once
    assert r"[C:\Users\[REDACTED-USER]]" in once
    assert "[/home/[REDACTED-USER]]" in once

    # Single-byte XOR detection must catch Windows UTF-16LE wide-character malware strings
    xor_utf16 = bytes(b ^ 0x42 for b in "VirtualAlloc".encode("utf-16-le"))
    so_res = so_mod.execute_string_obfuscation_detector(data_bytes=xor_utf16)
    assert any(
        m["keyword"] == "VirtualAlloc" and m.get("encoding") == "utf-16-le" and m["key_hex"] == "0x42"
        for m in so_res["xor_obfuscated_matches"]
    )

    # Corrupted PE with num_sections=0xFFFF must not break overlay detection or miscompute mapped_end
    corrupt_pe = bytearray(create_synthetic_pe_bytes()) + (b"\xAB" * 5000)
    struct.pack_into("<H", corrupt_pe, 64 + 6, 0xFFFF)
    pe_info = pe_mod.execute_pe_header_inspector(data_bytes=bytes(corrupt_pe))
    assert pe_info["overlay_bytes"] >= 512
    ent_info = ep_mod.execute_binary_entropy_packer_detector(data_bytes=bytes(corrupt_pe))
    assert ent_info["has_overlay"] is True
    assert ent_info["overlay_bytes"] >= 512

    # Threshold NaN rejected; CLI missing file errors scrub paths and exit 2
    with pytest.raises(ValueError, match="threshold"):
        ep_mod.execute_binary_entropy_packer_detector(data_bytes=b"abc", threshold=float("nan"))

    assert ep_mod.main(["--file", r"C:\Users\Abdelrahman\no_such_sample.bin"]) == 2
    err = capsys.readouterr().err
    assert "Abdelrahman" not in err
    assert "[REDACTED-USER]" in err

    assert so_mod.main(["--file", r"C:\Users\Abdelrahman\no_such_sample.bin"]) == 2
    assert "Abdelrahman" not in capsys.readouterr().err

    assert pe_mod.main(["--file", r"C:\Users\Abdelrahman\no_such_sample.bin"]) == 2
    assert "Abdelrahman" not in capsys.readouterr().err


def test_cycle283_cli_error_scrubbing_json_url_privacy_and_entropy_bool_guard(capsys):
    import json
    from reverse_engineering_triage.tools._privacy import sanitize_binary_text
    from reverse_engineering_triage.tools import (
        binary_entropy_packer_detector as ep_mod,
        pe_import_export_dumper as pe_imp,
        shellcode_emulator_runner as sc_mod,
    )

    # 1. URL comma/paren delimiter preservation, JSON path boundaries, parens KV, and 10-char/short SG. precision
    raw_json = (
        r'{"win":"C:\\Users\\abdelrahman","nix":"/home/abdelrahman",'
        r'"pub":"C:/Users/Public","brew":"/home/linuxbrew","url":"https://bob:pw@203.0.113.9/c2","note":"SG.Abcdef123456."}'
    )
    scrubbed_json = sanitize_binary_text(raw_json)
    parsed = json.loads(scrubbed_json)
    assert parsed["win"] == r"C:\Users\[REDACTED-USER]"
    assert parsed["nix"] == "/home/[REDACTED-USER]"
    assert parsed["pub"] == "C:/Users/Public"
    assert parsed["brew"] == "/home/linuxbrew"
    assert parsed["url"] == "https://[REDACTED-SECRET]@[REDACTED-IP]/c2"
    assert parsed["note"] == "[REDACTED-SECRET]."

    delimited = (
        r"(token=parenSec) (C:\Users\abdelrahman) (/home/abdelrahman) "
        "sg=SG.abc1234567.xyz1234567890 sg2=SG.PrefixToken123456.s4"
    )
    once = sanitize_binary_text(delimited)
    assert "(token=[REDACTED-SECRET])" in once
    assert r"(C:\Users\[REDACTED-USER])" in once
    assert "(/home/[REDACTED-USER])" in once
    assert sanitize_binary_text(once) == once

    # 2. Bool threshold rejected in entropy detector
    with pytest.raises(ValueError, match="threshold"):
        ep_mod.execute_binary_entropy_packer_detector(data_bytes=b"hello world", threshold=True)  # type: ignore[arg-type]

    # 3. Shellcode runner & PE import dumper scrub user paths and exit 2 cleanly instead of traceback
    assert sc_mod.main(["--file", r"C:\Users\Abdelrahman\missing_shellcode.bin"]) == 2
    err_sc = capsys.readouterr().err
    assert "Abdelrahman" not in err_sc
    assert "[REDACTED-USER]" in err_sc
    assert sc_mod.main(["--hex", "not-valid-hex"]) == 2
    assert "Error:" in capsys.readouterr().err

    assert pe_imp.main(["--file", r"C:\Users\Abdelrahman\missing_pe.exe"]) == 2
    err_pe = capsys.readouterr().err
    assert "Abdelrahman" not in err_pe
    assert "[REDACTED-USER]" in err_pe


def test_cycle314_privacy_0_8_url_idempotency_symlink_path_scrub_and_re_guards(tmp_path, monkeypatch, capsys):
    """Verify Cycle #314 0.0.0.0/8, URL [REDACTED-IP] idempotency, symlink/ctl path guards, DLL path redaction, and bounds."""
    from reverse_engineering_triage.tools import _privacy as priv_mod
    from reverse_engineering_triage.tools import (
        binary_entropy_packer_detector as ep_mod,
        capstone_opcode_disassembler as cap_mod,
        crypto_constant_hunter as cr_mod,
        dll_dependency_walker as dll_mod,
        file_magic_signature_identifier as fm_mod,
        hex_viewer_differ as hx_mod,
        pe_header_inspector as pe_mod,
        pe_import_export_dumper as imp_mod,
        shellcode_emulator_runner as sc_mod,
        string_obfuscation_detector as so_mod,
    )

    # 1. 0.0.0.0/8 local IP + bracketed [REDACTED-IP] URL idempotency
    assert priv_mod.is_local_ip("0.1.2.3") is True
    assert priv_mod.is_public_ip("0.1.2.3") is False
    url_masked = priv_mod.sanitize_binary_text("https://203.0.113.5/c2 http://0.1.2.3:8080/live")
    assert url_masked == "https://[REDACTED-IP]/c2 http://0.1.2.3:8080/live"
    assert priv_mod.sanitize_binary_text(url_masked) == url_masked

    # 2. Bounds checks on min_length (bool), hex offset/length/max_diffs, capstone base_addr, and dll max_depth
    with pytest.raises(ValueError, match="min_len"):
        so_mod.execute_string_obfuscation_detector(data_bytes=b"hello", min_length=True)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="offset"):
        hx_mod.execute_hex_viewer_differ(data_a=b"abcd", offset=-1)
    with pytest.raises(ValueError, match="length"):
        hx_mod.execute_hex_viewer_differ(data_a=b"abcd", length=True)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="max_diffs"):
        hx_mod.diff_binary_streams(b"aa", b"bb", max_diffs=True)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="base_addr"):
        cap_mod.execute_capstone_opcode_disassembler(code_bytes=b"\x90", base_addr=True)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="max_depth"):
        dll_mod.execute_dll_dependency_walker(max_depth=True)  # type: ignore[arg-type]

    # 3. DLL dependency walker redacts user paths & filters symlink/reparse DLL candidates
    app_bin = tmp_path / "sample.exe"
    helper_dll = tmp_path / "helper.dll"
    evil_link_dll = tmp_path / "evil.dll"
    app_bin.write_bytes(create_synthetic_pe_bytes())
    helper_dll.write_bytes(create_synthetic_pe_bytes())
    evil_link_dll.write_bytes(create_synthetic_pe_bytes())

    node_scrub = dll_mod.walk_dependency_tree(dll_mod.Path(r"C:\Users\abdelrahman\app\sample.exe"), max_depth=0)
    assert "abdelrahman" not in node_scrub["path"]
    assert r"C:\Users\[REDACTED-USER]\app\sample.exe" == node_scrub["path"]

    monkeypatch.setattr(priv_mod.os.path, "islink", lambda p: str(p).endswith("evil.dll"))
    monkeypatch.setattr(
        dll_mod,
        "get_pe_direct_imports",
        lambda p: ["helper.dll", "evil.dll"] if str(p).endswith("sample.exe") else [],
    )
    dll_res = dll_mod.execute_dll_dependency_walker(file_path=str(app_bin), max_depth=1)
    # os.getlogin() raises OSError when there is no controlling terminal (CI runners,
    # containers, systemd services), so fall back to an empty login rather than failing.
    try:
        _login = priv_mod.os.getlogin()
    except OSError:
        _login = ""
    assert not _login or f"Users\\{_login}" not in dll_res["root_file"]
    assert "helper.dll" in dll_res["custom_dlls"]
    assert "evil.dll" in dll_res["missing_dependencies"]
    monkeypatch.undo()

    # 4. Symlink/reparse & control-char rejection + sanitized CLI error handling across remaining tools
    missing_path = r"C:\Users\Abdelrahman\missing_artifact.bin"
    for mod in (cap_mod, cr_mod, dll_mod, fm_mod, hx_mod, pe_mod, imp_mod, ep_mod, so_mod, sc_mod):
        assert mod.main(["--file", missing_path]) == 2
        err_text = capsys.readouterr().err
        assert "Abdelrahman" not in err_text
        assert "[REDACTED-USER]" in err_text

    assert cap_mod.main(["--hex", "zzzz"]) == 2
    assert "Error:" in capsys.readouterr().err

    monkeypatch.setattr(priv_mod.os.path, "islink", lambda p: str(p).endswith("sample.exe"))
    for fn in (
        ep_mod.execute_binary_entropy_packer_detector,
        cap_mod.execute_capstone_opcode_disassembler,
        cr_mod.execute_crypto_constant_hunter,
        dll_mod.execute_dll_dependency_walker,
        fm_mod.execute_file_magic_signature_identifier,
        pe_mod.execute_pe_header_inspector,
        imp_mod.execute_pe_import_export_dumper,
        sc_mod.execute_shellcode_emulator_runner,
        so_mod.execute_string_obfuscation_detector,
    ):
        with pytest.raises(ValueError, match="symlink/reparse"):
            fn(file_path=str(app_bin))  # type: ignore[call-arg]
    with pytest.raises(ValueError, match="symlink/reparse"):
        hx_mod.execute_hex_viewer_differ(file_a=str(app_bin))
    with pytest.raises(ValueError, match="control character"):
        hx_mod.execute_hex_viewer_differ(file_a="bad\x00.bin")


def test_cycle334_reparse_tag_precision_size_cap_dll_traversal_arch_validation_and_secret_scrub(monkeypatch, tmp_path):
    """Verify Cycle #334 broken-symlink & OneDrive tag checks, file size cap, DLL traversal guard, disasm arch validation, and extended secrets."""
    import os
    from types import SimpleNamespace
    from reverse_engineering_triage.tools import (
        binary_entropy_packer_detector as ep_mod,
        capstone_opcode_disassembler as cap_mod,
        crypto_constant_hunter as cr_mod,
        dll_dependency_walker as dll_mod,
        hex_viewer_differ as hx_mod,
        pe_import_export_dumper as imp_mod,
        shellcode_emulator_runner as sc_mod,
        string_obfuscation_detector as so_mod,
    )
    from reverse_engineering_triage.tools import _privacy as priv_mod

    # 1. Extended KV privacy scrubbing + islink-first broken symlink + NTFS junction vs OneDrive tag precision
    raw_kv = "x_auth_token=tok_re99 db_password=db_re88 proxy_pass=px_re77 smtp_password=sm_re66"
    scrubbed = priv_mod.sanitize_binary_text(raw_kv)
    assert priv_mod.sanitize_binary_text(scrubbed) == scrubbed
    for secret in ("tok_re99", "db_re88", "px_re77", "sm_re66"):
        assert secret not in scrubbed

    monkeypatch.setattr(os.path, "islink", lambda _p: True)
    monkeypatch.setattr(os, "lstat", lambda _p: (_ for _ in ()).throw(FileNotFoundError("dangling")))
    assert priv_mod.is_symlink_or_reparse(tmp_path / "broken_symlink.exe") is True

    monkeypatch.setattr(os.path, "islink", lambda _p: False)
    monkeypatch.setattr(os, "lstat", lambda _p: SimpleNamespace(st_mode=0, st_file_attributes=0x400, st_reparse_tag=0xA0000003))
    assert priv_mod.is_symlink_or_reparse(tmp_path / "junction.exe") is True
    monkeypatch.setattr(os, "lstat", lambda _p: SimpleNamespace(st_mode=0, st_file_attributes=0x400, st_reparse_tag=0x9000101A))
    assert priv_mod.is_symlink_or_reparse(tmp_path / "onedrive_cloud.exe") is False
    monkeypatch.undo()

    # 2. Maximum triage file size cap enforced cleanly via validate_safe_binary_path
    sample_bin = tmp_path / "triage.bin"
    sample_bin.write_bytes(b"MZ" + b"\x90" * 64)
    monkeypatch.setattr(priv_mod, "_MAX_TRIAGE_FILE_BYTES", 32)
    with pytest.raises(ValueError, match="maximum triage size"):
        priv_mod.validate_safe_binary_path(str(sample_bin))
    monkeypatch.undo()

    # 3. DLL dependency walker refuses path-traversal / NUL DLL import names & caps max_depth > 32
    outside_dll = tmp_path / "outside.dll"
    outside_dll.write_bytes(b"MZ")
    sub_dir = tmp_path / "app"
    sub_dir.mkdir()
    assert dll_mod.resolve_dll_path("../outside.dll", sub_dir) is None
    assert dll_mod.resolve_dll_path("..\\outside.dll", sub_dir) is None
    assert dll_mod.resolve_dll_path("C:\\outside.dll", sub_dir) is None
    assert dll_mod.resolve_dll_path("bad\x00.dll", sub_dir) is None
    with pytest.raises(ValueError, match="between 0 and 32"):
        dll_mod.execute_dll_dependency_walker(max_depth=64)

    # 4. Disassembler rejects unknown/non-str arch & non-bytes payload; string/crypto/entropy/shellcode/hex/IAT guard non-bytes & min_len > 1024
    with pytest.raises(ValueError, match="Unsupported architecture"):
        cap_mod.execute_capstone_opcode_disassembler(arch="mips64")
    with pytest.raises(ValueError, match="Unsupported architecture"):
        cap_mod.execute_capstone_opcode_disassembler(arch=123)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="code_bytes"):
        cap_mod.execute_capstone_opcode_disassembler(code_bytes="not-bytes")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="between 1 and 1024"):
        so_mod.execute_string_obfuscation_detector(data_bytes=b"hello", min_length=4096)
    with pytest.raises(ValueError, match="raw bytes"):
        ep_mod.execute_binary_entropy_packer_detector(data_bytes="bad")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="raw bytes"):
        cr_mod.execute_crypto_constant_hunter(data_bytes="bad")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="raw bytes"):
        sc_mod.execute_shellcode_emulator_runner(data_bytes="bad")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="raw bytes"):
        hx_mod.execute_hex_viewer_differ(data_a="bad")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="raw bytes"):
        imp_mod.execute_pe_import_export_dumper(data_bytes="bad")  # type: ignore[arg-type]


def test_cycle_361_nonnumeric_port_ancestor_junctions_and_pe_header_guards(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify nonnumeric-port credential scrubbing, ancestor junction blocking, and PE header type guards."""
    import os
    from types import SimpleNamespace
    from reverse_engineering_triage.tools import (
        _privacy as priv_mod,
        dll_dependency_walker as dll_mod,
        pe_header_inspector as pe_mod,
    )

    # 1. Privacy helper scrubs http.client nonnumeric-port credential leaks, X-Auth/CSRF tokens, and non-str inputs
    leaked = (
        "InvalidURL: nonnumeric port: 'analyst:s3cr3t@198.51.100.42' | "
        "X-Auth-Token: hdr_auth123 | X-CSRF-Token: hdr_csrf456 | session_token=sess_val789"
    )
    scrubbed = priv_mod.sanitize_binary_text(leaked)
    assert priv_mod.sanitize_binary_text(scrubbed) == scrubbed
    for secret in ("analyst:s3cr3t", "hdr_auth123", "hdr_csrf456", "sess_val789", "198.51.100.42"):
        assert secret not in scrubbed
    assert "[REDACTED-SECRET]@" in scrubbed
    assert priv_mod.sanitize_binary_text(None) == ""  # type: ignore[arg-type]
    assert priv_mod.is_local_ip(None) is False  # type: ignore[arg-type]
    assert priv_mod.is_public_ip(None) is False  # type: ignore[arg-type]

    # 2. Ancestor NTFS junction detection blocks traverse through symlink/reparse parent dirs
    parent_junc = tmp_path / "junc_dir"
    parent_junc.mkdir()
    nested_bin = parent_junc / "payload.dll"
    nested_bin.write_bytes(b"MZ" + b"\x00" * 62)

    orig_lstat = os.lstat

    def _fake_lstat(p: object):
        if Path(p) == parent_junc:
            return SimpleNamespace(st_mode=0, st_file_attributes=0x400, st_reparse_tag=0xA0000003)
        return orig_lstat(p)

    monkeypatch.setattr(os.path, "islink", lambda _p: False)
    monkeypatch.setattr(os, "lstat", _fake_lstat)
    assert priv_mod.has_symlink_or_reparse_ancestor(nested_bin) is True
    with pytest.raises(ValueError, match="symlink/reparse"):
        priv_mod.validate_safe_binary_path(str(nested_bin))
    assert dll_mod.resolve_dll_path("payload.dll", parent_junc) is None
    monkeypatch.undo()

    # 3. DLL name whitespace/trailing-dot normalization tricks blocked & PE header inspector rejects non-bytes
    assert dll_mod.resolve_dll_path("payload.dll ", parent_junc) is None
    assert dll_mod.resolve_dll_path("payload.dll.", parent_junc) is None
    with pytest.raises(ValueError, match="raw bytes"):
        pe_mod.execute_pe_header_inspector(data_bytes="not-bytes")  # type: ignore[arg-type]


def test_cycle_389_zone_ipv6_xsrf_stat_symlink_xor_imds_and_bytes_guards(tmp_path, monkeypatch) -> None:
    """Verify %zone IPv6 + XSRF scrubbing, stat.S_ISLNK defense, XOR IMDS keywords, and raw-bytes guards."""
    import os
    import stat
    from types import SimpleNamespace
    import pytest
    from reverse_engineering_triage.tools import (
        _privacy as priv_mod,
        pe_import_export_dumper as pimp,
        string_obfuscation_detector as sod,
    )

    assert priv_mod.is_public_ip("[2001:db8::1%eth0]") is True
    assert priv_mod.is_local_ip("[fe80::1%eth0]") is True

    sample = "v6=[2001:db8::1%eth0] bare=2001:db8::2%wlan0 lan=[fe80::1%eth0] X-XSRF-Token: xsrfVal1 csrftoken=csrfTok2 x_xsrf_token=xTok3"
    once = priv_mod.sanitize_binary_text(sample)
    assert once == priv_mod.sanitize_binary_text(once)
    assert "[[REDACTED-IP]" not in once
    assert "v6=[REDACTED-IP]" in once
    assert "bare=[REDACTED-IP]" in once
    assert "lan=[fe80::1%eth0]" in once
    for leak in ("2001:db8::1", "2001:db8::2", "xsrfVal1", "csrfTok2", "xTok3"):
        assert leak not in once

    cand = tmp_path / "sym.bin"
    cand.write_bytes(b"test")
    with monkeypatch.context() as mp:
        mp.setattr(os.path, "islink", lambda _p: False)
        mp.setattr(os, "lstat", lambda _p: SimpleNamespace(st_mode=stat.S_IFLNK | 0o777, st_file_attributes=0, st_reparse_tag=0))
        assert priv_mod.is_symlink_or_reparse(cand) is True

    xor_key = 0x5A
    xored = bytes(b ^ xor_key for b in b"http://168.63.129.16/machine")
    xor_hits = sod.scan_single_byte_xor(xored)
    assert any(h["keyword"] == "168.63.129.16" and h["key_dec"] == xor_key for h in xor_hits)

    with pytest.raises(ValueError, match="raw bytes"):
        sod.extract_plain_strings("not-bytes")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="raw bytes"):
        pimp.dump_pe_tables("not-bytes")  # type: ignore[arg-type]


def test_cycle_413_apikey_stat_ancestor_toctou_bounded_read_and_magic_bytes_guard(tmp_path, monkeypatch) -> None:
    """Verify ApiKey/Api-Key redaction, stat/fail-closed ancestor guards, bounded TOCTOU read_safe_binary_bytes, and magic non-bytes guard."""
    import os
    from types import SimpleNamespace
    import pytest
    from reverse_engineering_triage.tools import (
        _privacy as priv_mod,
        file_magic_signature_identifier as fms,
        pe_header_inspector as phi,
    )

    # 1. ApiKey / Api-Key scrubbing + idempotence + --api-key separation
    sample = (
        "Authorization: ApiKey Secret~Key_987654 "
        "Proxy-Authorization: Api-Key Proxy~Secret_1234 "
        "standalone ApiKey standAlone~Key12345 "
        "--api-key cliSecret99 "
        "token=ApiKey [REDACTED-SECRET]"
    )
    once = priv_mod.sanitize_binary_text(sample)
    assert once == priv_mod.sanitize_binary_text(once)
    for leak in ("Secret~Key_987654", "Proxy~Secret_1234", "standAlone~Key12345", "cliSecret99"):
        assert leak not in once

    # 2. stat.S_ISLNK getattr guard + fail-closed ancestor guard on non-path/control inputs
    probe = tmp_path / "probe.bin"
    probe.write_bytes(b"MZ" + b"\x00" * 62)
    with monkeypatch.context() as mp:
        mp.setattr(os.path, "islink", lambda _p: False)
        mp.setattr(os, "lstat", lambda _p: SimpleNamespace(st_file_attributes=0))
        assert priv_mod.is_symlink_or_reparse(probe) is False
    assert priv_mod.has_symlink_or_reparse_ancestor(None) is True
    assert priv_mod.has_symlink_or_reparse_ancestor("bad\x00path") is True

    # 3. read_safe_binary_bytes catches TOCTOU growth past cap + execute_pe_header_inspector enforces it
    real_open = open

    class _OversizedReader:
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def read(self, n=-1): return b"A" * 65

    with monkeypatch.context() as mp:
        mp.setattr(priv_mod, "_MAX_TRIAGE_FILE_BYTES", 64)
        mp.setattr("builtins.open", lambda *a, **k: _OversizedReader() if str(a[0]) == str(probe) else real_open(*a, **k))
        with pytest.raises(ValueError, match="maximum triage size"):
            phi.execute_pe_header_inspector(file_path=str(probe))

    # 4. File magic signature identifier rejects non-bytes data_bytes
    with pytest.raises(ValueError, match="raw bytes"):
        fms.execute_file_magic_signature_identifier(data_bytes="not-bytes")  # type: ignore[arg-type]


def test_cycle_437_hyphen_prose_cli_flags_fail_closed_toctou_and_pe_walk_guards(tmp_path, monkeypatch) -> None:
    """Verify hyphenated prose preservation, single/double CLI flag scrubbing, fail-closed lstat, dual lstat/fstat S_ISREG, and safe PE/DLL walker reads."""
    import os
    import stat
    from types import SimpleNamespace
    import pytest
    from reverse_engineering_triage.tools import (
        _privacy as priv_mod,
        dll_dependency_walker as dll_mod,
    )

    sample = (
        "prose: non-bearer header, non-basic item, non-token value, non-api-key header, non-secret value | "
        "-api-key cliTok1 -token=cliTok2 --secret cliTok3 token=ApiKey Secret~Auth99"
    )
    once = priv_mod.sanitize_binary_text(sample)
    assert once == priv_mod.sanitize_binary_text(once)
    for kept in ("non-bearer header", "non-basic item", "non-token value", "non-api-key header", "non-secret value", "token=ApiKey [REDACTED-SECRET]"):
        assert kept in once
    for leak in ("cliTok1", "cliTok2", "cliTok3", "Secret~Auth99"):
        assert leak not in once

    assert priv_mod.is_symlink_or_reparse(None) is True
    assert priv_mod.is_symlink_or_reparse("   ") is True
    assert priv_mod.is_symlink_or_reparse("bad\x00path") is True
    assert priv_mod.is_symlink_or_reparse(tmp_path / "missing_artifact.bin") is False

    target = tmp_path / "sample.bin"
    target.write_bytes(b"MZ" + b"\x00" * 62)

    with monkeypatch.context() as mp:
        mp.setattr(os, "lstat", lambda _p: (_ for _ in ()).throw(PermissionError("denied")))
        assert priv_mod.is_symlink_or_reparse(target) is True

    fifo_stub = SimpleNamespace(st_mode=stat.S_IFIFO | 0o600, st_file_attributes=0, st_ino=10, st_dev=1, st_size=64)
    reg_stub = SimpleNamespace(st_mode=stat.S_IFREG | 0o644, st_file_attributes=0, st_ino=20, st_dev=1, st_size=64)

    with monkeypatch.context() as mp:
        mp.setattr(os.path, "islink", lambda _p: False)
        mp.setattr(priv_mod, "is_symlink_or_reparse", lambda _p: False)
        mp.setattr(priv_mod, "has_symlink_or_reparse_ancestor", lambda _p: False)
        mp.setattr(os, "lstat", lambda _p: fifo_stub)
        with pytest.raises(ValueError, match="non-regular"):
            priv_mod.read_safe_binary_bytes(str(target))
        assert dll_mod.resolve_dll_path("helper.dll", tmp_path) is None

    with monkeypatch.context() as mp:
        mp.setattr(os.path, "islink", lambda _p: False)
        mp.setattr(priv_mod, "is_symlink_or_reparse", lambda _p: False)
        mp.setattr(priv_mod, "has_symlink_or_reparse_ancestor", lambda _p: False)
        mp.setattr(os, "lstat", lambda _p: reg_stub)
        mp.setattr(os, "fstat", lambda _fd: SimpleNamespace(st_mode=stat.S_IFREG | 0o644, st_ino=999, st_dev=1, st_size=64))
        with pytest.raises(ValueError, match="concurrently"):
            priv_mod.read_safe_binary_bytes(str(target))

    with monkeypatch.context() as mp:
        mp.setattr(dll_mod, "read_safe_binary_bytes", lambda _p, **_k: (_ for _ in ()).throw(ValueError("blocked")))
        assert dll_mod.get_pe_direct_imports(target) == []


def test_cycle_462_hyphen_bearer_kv_pe_rwx_sections_and_defender_xor_keywords() -> None:
    """Verify hyphenated prose & non-secret KV guards, PE RWX section detection, XOR Defender tamper recovery, and NtSetInformationThread taxonomy."""
    import struct
    from reverse_engineering_triage.tools import (
        _privacy as priv_mod,
        pe_header_inspector as pe_mod,
        pe_import_export_dumper as iat_mod,
        string_obfuscation_detector as str_mod,
    )

    sample = (
        "notes: non-bearer check-up, basic check-up complete, token pre-flight passed, "
        "apikey rotation schedule, api-key read-only mode, non-secret=keepme, non-token=safe | "
        "real node[foo-Bearer tokNode88] Basic Secret-Auth99 Api-Key ab_cd12 secret=topSecret12"
    )
    once = priv_mod.sanitize_binary_text(sample)
    assert once == priv_mod.sanitize_binary_text(once)
    for kept in (
        "non-bearer check-up",
        "basic check-up complete",
        "token pre-flight passed",
        "apikey rotation schedule",
        "api-key read-only mode",
        "non-secret=keepme",
        "non-token=safe",
    ):
        assert kept in once
    for secret in ("tokNode88", "Secret-Auth99", "ab_cd12", "topSecret12"):
        assert secret not in once

    def _build_synthetic_pe(sec_name: bytes, sec_chars: int) -> bytes:
        buf = bytearray(0x200)
        buf[0:2] = b"MZ"
        struct.pack_into("<I", buf, 0x3C, 0x80)
        buf[0x80:0x84] = b"PE\x00\x00"
        struct.pack_into("<HHIIIHH", buf, 0x84, 0x014C, 1, 0x65000000, 0, 0, 96, 0x0102)
        opt_off = 0x84 + 20
        struct.pack_into("<H", buf, opt_off, 0x010B)
        struct.pack_into("<HH", buf, opt_off + 68, 3, 0x0140)
        sec_off = opt_off + 96
        buf[sec_off:sec_off + 8] = sec_name.ljust(8, b"\x00")[:8]
        struct.pack_into("<IIII", buf, sec_off + 8, 0x100, 0x1000, 0x40, 0x180)
        struct.pack_into("<I", buf, sec_off + 36, sec_chars)
        return bytes(buf)

    rwx_pe = pe_mod.parse_pe_bytes(_build_synthetic_pe(b".packwx", 0xE0000020))
    assert rwx_pe["is_pe"] is True
    assert rwx_pe["has_rwx_section"] is True
    assert rwx_pe["rwx_sections"] == [".packwx"]

    ro_pe = pe_mod.parse_pe_bytes(_build_synthetic_pe(b".text", 0x60000020))
    assert ro_pe["has_rwx_section"] is False
    assert ro_pe["rwx_sections"] == []

    xor_payload = bytes(b ^ 0x37 for b in b"Set-MpPreference -DisableIOAVProtection $true bcdedit.exe")
    xor_hits = str_mod.scan_single_byte_xor(xor_payload)
    found_kws = {item.get("keyword", "") for item in xor_hits}
    assert {"Set-MpPreference", "DisableIOAVProtection", "bcdedit"}.issubset(found_kws)

    assert "NtSetInformationThread" in iat_mod.SUSPICIOUS_API_TAXONOMY["Anti-Analysis & Debugging"]


def test_cycle_482_hyphen_kv_compound_pe_tls_dir_and_safe_b64_preview() -> None:
    """Verify non-secret=keepme preservation, hyphen-compound secret redaction, PE TLS directory detection, and redacted-safe base64 preview truncation."""
    import base64
    import struct
    from reverse_engineering_triage.tools._privacy import sanitize_binary_text
    from reverse_engineering_triage.tools import pe_header_inspector as pe_mod
    from reverse_engineering_triage.tools import string_obfuscation_detector as str_mod

    sample = (
        "non-secret=keepme non-token=safe non-password=keep non-auth=keep "
        "basic check-up complete token pre-flight passed api-key read-only mode "
        "node[foo-Bearer tokNode88] Basic Secret-Auth99 Api-Key ab_cd12 "
        "app-token=\"HyphenTok88\" helper-203.0.113.77-token=secretVal99.cmd secret=RealPass12"
    )
    cleaned = sanitize_binary_text(sample)
    assert sanitize_binary_text(cleaned) == cleaned
    for kept in (
        "non-secret=keepme",
        "non-token=safe",
        "non-password=keep",
        "non-auth=keep",
        "basic check-up complete",
        "token pre-flight passed",
        "api-key read-only mode",
    ):
        assert kept in cleaned
    for leak in ("tokNode88", "Secret-Auth99", "ab_cd12", "HyphenTok88", "secretVal99", "RealPass12", "203.0.113.77"):
        assert leak not in cleaned
    assert "node[foo-Bearer [REDACTED-SECRET]]" in cleaned
    assert 'app-token="[REDACTED-SECRET]"' in cleaned
    assert "helper-[REDACTED-IP]-token=[REDACTED-SECRET]" in cleaned
    assert "secret=[REDACTED-SECRET]" in cleaned

    # Synthetic PE with 16 Data Directories and non-zero TLS Table (index 9)
    pe = bytearray(0x280)
    pe[0:2] = b"MZ"
    struct.pack_into("<I", pe, 0x3C, 0x80)
    pe[0x80:0x84] = b"PE\x00\x00"
    # Optional header size = 224 (standard PE32 with 16 data directories)
    struct.pack_into("<HHIIIHH", pe, 0x84, 0x014C, 1, 0x65000000, 0, 0, 224, 0x0102)
    opt_off = 0x84 + 20
    struct.pack_into("<H", pe, opt_off, 0x010B)
    struct.pack_into("<HH", pe, opt_off + 68, 3, 0x8140)
    struct.pack_into("<I", pe, opt_off + 92, 16)  # NumberOfRvaAndSizes = 16
    dd_off = opt_off + 96
    struct.pack_into("<II", pe, dd_off + (9 * 8), 0x3000, 24)  # Data Directory[9] = TLS Table
    parsed = pe_mod.parse_pe_bytes(bytes(pe))
    assert parsed["has_tls_directory"] is True

    # Base64 preview truncation must not split [REDACTED-SECRET] around index 120
    raw_cmd = ("A" * 112) + " secret=SuperSecret99"
    b64_tok = base64.b64encode(raw_cmd.encode("ascii")).decode("ascii")
    hits = str_mod.detect_base64_payloads([b64_tok])
    assert hits and len(hits[0]["decoded_preview"]) <= 120
    assert "[REDACTED" not in hits[0]["decoded_preview"] or "[REDACTED-SECRET]" in hits[0]["decoded_preview"]
    assert "SuperSecret99" not in hits[0]["decoded_preview"]

    xor_inj = bytes(b ^ 0x2A for b in b"VirtualAllocEx CreateRemoteThread UseLogonCredential")
    xor_hits = str_mod.scan_single_byte_xor(xor_inj)
    kws = {h.get("keyword", "") for h in xor_hits}
    assert {"VirtualAllocEx", "CreateRemoteThread", "UseLogonCredential"}.issubset(kws)


def test_cycle_505_query_amp_hex_truncation_xor_pe_clr_rwx_ep_imphash_and_packers() -> None:
    """Verify & privacy delimiter, hex safe truncation, CLR/RWX entrypoint flags, imphash taxonomy, and new packer/XOR hits."""
    import struct
    from reverse_engineering_triage.tools import (
        binary_entropy_packer_detector as pack_mod,
        pe_header_inspector as pe_mod,
        pe_import_export_dumper as imp_mod,
        string_obfuscation_detector as str_mod,
    )
    from reverse_engineering_triage.tools._privacy import sanitize_binary_text

    # 1. URL query parameter delimiter preservation
    raw = "https://c2.example.org/drop?auth=ReSec99&keep=1"
    cleaned = sanitize_binary_text(raw)
    assert sanitize_binary_text(cleaned) == cleaned
    assert "ReSec99" not in cleaned
    assert "auth=[REDACTED-SECRET]&keep=1" in cleaned

    # 2. Hex payload safe truncation prevents slicing [REDACTED-SECRET]
    raw_hex_cmd = (("A" * 112) + " secret=HexSecret99").encode("ascii").hex()
    hex_hits = str_mod.detect_hex_payloads([raw_hex_cmd])
    assert hex_hits and len(hex_hits[0]["decoded_preview"]) <= 120
    assert "[REDACTED" not in hex_hits[0]["decoded_preview"] or "[REDACTED-SECRET]" in hex_hits[0]["decoded_preview"]
    assert "HexSecret99" not in hex_hits[0]["decoded_preview"]

    # 3. New XOR LOLBin/AMSI/Defender keywords
    xor_buf = bytes(b ^ 0x17 for b in b"amsiInitFailed msbuild Stop-Service WinDefend")
    xor_kws = {h["keyword"] for h in str_mod.scan_single_byte_xor(xor_buf)}
    assert {"amsiInitFailed", "msbuild", "Stop-Service", "WinDefend"}.issubset(xor_kws)

    # 4. PE with CLR/.NET directory[14] and entrypoint inside an RWX section
    pe = bytearray(0x300)
    pe[0:2] = b"MZ"
    struct.pack_into("<I", pe, 0x3C, 0x80)
    pe[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", pe, 0x84, 0x014C, 1, 0x65000000, 0, 0, 224, 0x0102)
    opt_off = 0x84 + 20
    struct.pack_into("<H", pe, opt_off, 0x010B)
    struct.pack_into("<I", pe, opt_off + 16, 0x1020)  # AddressOfEntryPoint inside .rwx
    struct.pack_into("<I", pe, opt_off + 92, 16)
    dd_off = opt_off + 96
    struct.pack_into("<II", pe, dd_off + (14 * 8), 0x2000, 0x48)  # Data Directory[14] = CLR
    sec_off = opt_off + 224
    pe[sec_off:sec_off + 4] = b".rwx"
    struct.pack_into("<IIII", pe, sec_off + 8, 0x200, 0x1000, 0x40, 0x240)
    struct.pack_into("<I", pe, sec_off + 36, 0xE0000020)  # CODE|EXEC|READ|WRITE
    parsed = pe_mod.parse_pe_bytes(bytes(pe))
    assert parsed["has_clr_header"] is True
    assert parsed["entrypoint_in_rwx_section"] is True
    assert parsed["rwx_sections"] == [".rwx"]

    # 5. Expanded API taxonomy + ASProtect signature
    assert "NtCreateThreadEx" in imp_mod.SUSPICIOUS_API_TAXONOMY["Process Injection"]
    assert "CredReadW" in imp_mod.SUSPICIOUS_API_TAXONOMY["Credential Access"]
    assert "AmsiOpenSession" in imp_mod.SUSPICIOUS_API_TAXONOMY["Defense & Telemetry Tampering"]
    pack_res = pack_mod.execute_binary_entropy_packer_detector(data_bytes=b"MZ" + (b"\x00" * 64) + b"ASProtect")
    assert "ASProtect" in pack_res["packer_signatures_detected"]







