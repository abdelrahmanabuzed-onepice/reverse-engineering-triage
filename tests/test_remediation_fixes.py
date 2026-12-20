from __future__ import annotations

import builtins
import struct
import subprocess
import sys
from pathlib import Path

import pytest

from reverse_engineering_triage.cli import __version__, main as cli_main
from reverse_engineering_triage.tools import (
    binary_entropy_packer_detector as ep_mod,
    capstone_opcode_disassembler as cap_mod,
    crypto_constant_hunter as cr_mod,
    dll_dependency_walker as dll_mod,
    hex_viewer_differ as hx_mod,
    pe_header_inspector as pe_mod,
    pe_import_export_dumper as imp_mod,
    shellcode_emulator_runner as sc_mod,
    string_obfuscation_detector as so_mod,
)
from tests.test_tools import create_synthetic_pe_bytes


def test_missing_args_fail_explicitly_without_demo_buffers():
    with pytest.raises(ValueError, match="No binary input supplied"):
        hx_mod.execute_hex_viewer_differ()
    with pytest.raises(ValueError, match="No input supplied"):
        cap_mod.execute_capstone_opcode_disassembler()
    with pytest.raises(ValueError, match="No input supplied"):
        sc_mod.execute_shellcode_emulator_runner()

    assert cli_main(["hex-differ"]) == 2
    assert cli_main(["disassemble"]) == 2
    assert cli_main(["shellcode-analyzer"]) == 2
    assert cli_main(["dll-walker"]) == 2


def test_dll_walker_fails_loudly_on_non_pe_and_handles_api_sets_and_diamond(tmp_path: Path, monkeypatch):
    bad_file = tmp_path / "not_a_pe.txt"
    bad_file.write_text("plain text data", encoding="utf-8")
    with pytest.raises(ValueError, match="not a valid PE binary"):
        dll_mod.execute_dll_dependency_walker(file_path=str(bad_file))
    assert dll_mod.main(["--file", str(bad_file)]) == 2

    real_import = builtins.__import__

    def no_pefile(name, globals=None, locals=None, fromlist=(), level=0):
        if name == "pefile":
            raise ImportError("No module named 'pefile'")
        return real_import(name, globals, locals, fromlist, level)

    with monkeypatch.context() as mp:
        mp.setattr(builtins, "__import__", no_pefile)
        with pytest.raises(RuntimeError, match="pefile library is required"):
            dll_mod.get_pe_direct_imports(bad_file, strict=True)

    # Virtual API-sets must NOT be reported missing; diamond DAG A->B->D and A->C->D must NOT mark D circular
    app_dir = tmp_path / "bin"
    app_dir.mkdir()
    app = app_dir / "app.exe"
    b_dll = app_dir / "b.dll"
    c_dll = app_dir / "c.dll"
    d_dll = app_dir / "d.dll"
    for p in (app, b_dll, c_dll, d_dll):
        p.write_bytes(b"MZ" + b"\x00" * 64)

    graph = {
        "app.exe": ["b.dll", "c.dll", "api-ms-win-crt-runtime-l1-1-0.dll"],
        "b.dll": ["d.dll"],
        "c.dll": ["d.dll"],
        "d.dll": [],
    }
    monkeypatch.setattr(dll_mod, "_is_pe32_file", lambda _p: False)
    monkeypatch.setattr(dll_mod, "get_pe_direct_imports", lambda p: graph.get(p.name.lower(), []))
    res = dll_mod.execute_dll_dependency_walker(file_path=str(app), max_depth=3)
    assert res["missing_dependencies"] == []
    assert "api-ms-win-crt-runtime-l1-1-0.dll" in res["system_dlls"]
    c_node = next(ch for ch in res["dependency_tree"]["children"] if ch["name"] == "c.dll")
    d_from_c = c_node["children"][0]
    assert d_from_c.get("shared_dependency") is True
    assert d_from_c.get("circular") is not True


def test_disassembler_extracts_pe_entrypoint_and_rex_pure_python_fallback():
    pe_data = create_synthetic_pe_bytes()
    res = cap_mod.execute_capstone_opcode_disassembler(code_bytes=pe_data, arch="x64")
    assert res.get("pe_entrypoint_disassembled") is True
    assert res.get("pe_section") == ".text"
    mnems = [ins["mnemonic"] for ins in res["instructions"]]
    assert "nop" in mnems and "ret" in mnems

    # Pure-Python REX decoding: 55 48 89 e5 31 c0 5d c3
    fallback_ins = cap_mod.pure_python_disasm(bytes.fromhex("554889e531c05dc3"), base_addr=0x1000, is_64=True)
    assert fallback_ins[1]["mnemonic"] == "mov"
    assert fallback_ins[1]["op_str"] == "rbp, rsp"


def test_authenticode_excluded_from_overlay_and_section_scoped_packers():
    import hashlib

    raw = bytearray(create_synthetic_pe_bytes())
    # Grow opt_hdr to 240 with DataDirectory[4] pointing to an in-file trailing Authenticode blob
    dos_coff = bytearray(raw[:88])
    struct.pack_into("<H", dos_coff, 84, 240)
    opt_hdr = bytearray(240)
    struct.pack_into("<H", opt_hdr, 0, 0x020B)
    struct.pack_into("<I", opt_hdr, 16, 0x1000)
    struct.pack_into("<Q", opt_hdr, 24, 0x140000000)
    struct.pack_into("<H", opt_hdr, 68, 3)
    struct.pack_into("<I", opt_hdr, 108, 16)
    sec_hdr = bytearray(40)
    sec_hdr[0:5] = b".text"
    struct.pack_into("<IIII", sec_hdr, 8, 0x1000, 0x1000, 0x200, 0x400)
    body = bytearray(0x600)
    cert_blob = b"".join(hashlib.sha256(f"cert-{i}".encode()).digest() for i in range(16))
    cert_offset = len(body)
    struct.pack_into("<II", opt_hdr, 112 + 32, cert_offset, len(cert_blob))
    hdr_block = bytes(dos_coff) + bytes(opt_hdr) + bytes(sec_hdr)
    body[:len(hdr_block)] = hdr_block
    # Put benign string mentioning "Themida" inside .text (must NOT flag as Themida when sections exist!)
    body[0x400:0x420] = b"Check docs for Themida here\x00\x00\x00\x00\x00"
    signed_pe = bytes(body) + cert_blob

    pk = ep_mod.execute_binary_entropy_packer_detector(data_bytes=signed_pe)
    assert pk["authenticode_bytes_excluded"] == len(cert_blob)
    assert pk["overlay_bytes"] == 0
    assert "Themida" not in pk["packer_signatures_detected"]
    assert pk["is_likely_packed"] is False

    pe_parsed = pe_mod.execute_pe_header_inspector(data_bytes=signed_pe)
    assert pe_parsed["has_authenticode_dir"] is True
    assert pe_parsed["overlay_bytes"] == 0


def test_sha1_md5_no_duplicate_xor_speed_ascii_shellcode_and_runpy_clean(tmp_path: Path):
    # SHA-1 IV must not also emit duplicate MD5 at the same offset
    sha1_iv = struct.pack("<IIIII", 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0)
    crypto_res = cr_mod.execute_crypto_constant_hunter(data_bytes=b"\x00" * 16 + sha1_iv)
    algos = [m["algorithm"] for m in crypto_res["matches"]]
    assert "SHA-1" in algos
    assert "MD5" not in algos

    # Plain printable ASCII text is BENIGN_OR_UNSTRUCTURED_DATA, not ANOMALOUS_BYTE_SEQUENCE
    sc_res = sc_mod.execute_shellcode_emulator_runner(data_bytes=b"Hello world plain configuration text\n")
    assert sc_res["triage_verdict"] == "BENIGN_OR_UNSTRUCTURED_DATA"

    # CLI --version works cleanly and python -m tool executes without runpy RuntimeWarning
    repo_root = Path(__file__).resolve().parents[1]
    ver_proc = subprocess.run(
        [sys.executable, "-m", "reverse_engineering_triage.cli", "--version"],
        cwd=str(repo_root),
        env={**__import__("os").environ, "PYTHONPATH": str(repo_root / "src")},
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=10,
    )
    assert ver_proc.returncode == 0
    assert __version__ in ver_proc.stdout

    sample_elf = tmp_path / "t.bin"
    sample_elf.write_bytes(b"\x7fELF\x02\x01\x01\x00")
    mod_proc = subprocess.run(
        [sys.executable, "-W", "error", "-m", "reverse_engineering_triage.tools.file_magic_signature_identifier", "--file", str(sample_elf)],
        cwd=str(repo_root),
        env={**__import__("os").environ, "PYTHONPATH": str(repo_root / "src")},
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=10,
    )
    assert mod_proc.returncode == 0
    assert "RuntimeWarning" not in mod_proc.stderr
