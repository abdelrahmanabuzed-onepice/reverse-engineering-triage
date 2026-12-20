"""Opcode disassembler and instruction decoder for x86 and x64 architectures.

Disassembles raw binary machine code into formatted assembly instructions
using Capstone with a standalone pure-Python fallback decoder.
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

try:
    import capstone
    CAPSTONE_AVAILABLE = True
except ImportError:
    CAPSTONE_AVAILABLE = False

REG_32 = ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"]
REG_64 = ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi"]
REG_64_EXT = ["r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"]


def _extract_pe_code_section(
    raw: bytes,
    max_bytes: int = 4096,
) -> Optional[Tuple[bytes, int, bool, str]]:
    """If *raw* is a PE binary, return (code_bytes, virtual_start_addr, is_64, section_name)."""
    if len(raw) < 64 or raw[:2] != b"MZ":
        return None
    try:
        e_lfanew = struct.unpack_from("<I", raw, 0x3C)[0]
        if e_lfanew + 24 > len(raw) or raw[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
            return None
        coff_off = e_lfanew + 4
        machine, num_sections, _, _, _, size_opt_hdr, _ = struct.unpack_from("<HHIIIHH", raw, coff_off)
        opt_off = coff_off + 20
        if size_opt_hdr < 32 or opt_off + size_opt_hdr > len(raw):
            return None
        opt_magic = struct.unpack_from("<H", raw, opt_off)[0]
        if opt_magic not in (0x010B, 0x020B):
            return None
        is_64 = opt_magic == 0x020B or machine in (0x8664, 0xAA64)
        ep_rva = struct.unpack_from("<I", raw, opt_off + 16)[0]
        image_base = struct.unpack_from("<Q" if is_64 else "<I", raw, opt_off + (24 if is_64 else 28))[0]

        sec_start = opt_off + size_opt_hdr
        max_secs = min(num_sections, 96, max(0, (len(raw) - sec_start) // 40))
        ep_sec = None
        text_sec = None
        for idx in range(max_secs):
            off = sec_start + (idx * 40)
            if off + 40 > len(raw):
                break
            name = raw[off:off + 8].split(b"\x00", 1)[0].decode("latin-1", errors="replace") or f"sec_{idx}"
            vsize, vaddr, raw_size, raw_ptr = struct.unpack_from("<IIII", raw, off + 8)
            span = max(vsize, raw_size)
            if raw_size > 0 and raw_ptr < len(raw):
                if ep_rva and vaddr <= ep_rva < vaddr + span and ep_sec is None:
                    ep_sec = (name, vaddr, raw_size, raw_ptr)
                if name.lower() == ".text" and text_sec is None:
                    text_sec = (name, vaddr, raw_size, raw_ptr)
        chosen = ep_sec or text_sec
        if chosen is None:
            return None
        sec_name, sec_vaddr, sec_raw_size, sec_raw_ptr = chosen
        sec_end = min(len(raw), sec_raw_ptr + sec_raw_size)
        if ep_sec is not None and ep_rva >= sec_vaddr:
            file_off = sec_raw_ptr + (ep_rva - sec_vaddr)
            vstart = image_base + ep_rva
        else:
            file_off = sec_raw_ptr
            vstart = image_base + sec_vaddr
        if file_off >= sec_end:
            file_off = sec_raw_ptr
            vstart = image_base + sec_vaddr
        sliced = raw[file_off:min(sec_end, file_off + max_bytes)]
        if not sliced:
            return None
        return sliced, vstart, is_64, sec_name
    except Exception:
        return None


def pure_python_disasm(code: bytes, base_addr: int = 0x1000, is_64: bool = True) -> List[Dict[str, Any]]:
    """Standalone fallback disassembler for core x86/x64 instructions (including common REX prefixes)."""
    instructions = []
    idx = 0
    regs = REG_64 if is_64 else REG_32

    while idx < len(code):
        addr = base_addr + idx
        rex = 0
        rex_len = 0
        if is_64 and 0x40 <= code[idx] <= 0x4F and idx + 1 < len(code):
            rex = code[idx]
            rex_len = 1
            b = code[idx + 1]
        else:
            b = code[idx]

        rex_w = bool(rex & 0x08)
        rex_r = bool(rex & 0x04)
        rex_b = bool(rex & 0x01)

        def _reg(slot: int, ext: bool, force_64: bool = False) -> str:
            if is_64:
                if ext:
                    return REG_64_EXT[slot] if (rex_w or force_64) else f"{REG_64_EXT[slot]}d"
                return REG_64[slot] if (rex_w or force_64) else REG_32[slot]
            return REG_32[slot]

        pos = idx + rex_len

        # NOP
        if b == 0x90 and rex == 0:
            instructions.append({"address": hex(addr), "mnemonic": "nop", "op_str": "", "size": 1})
            idx += 1
        # RET
        elif b == 0xC3 and rex == 0:
            instructions.append({"address": hex(addr), "mnemonic": "ret", "op_str": "", "size": 1})
            idx += 1
        # INT3
        elif b == 0xCC and rex == 0:
            instructions.append({"address": hex(addr), "mnemonic": "int3", "op_str": "", "size": 1})
            idx += 1
        # PUSH reg
        elif 0x50 <= b <= 0x57:
            r = _reg(b - 0x50, rex_b, force_64=True)
            instructions.append({"address": hex(addr), "mnemonic": "push", "op_str": r, "size": 1 + rex_len})
            idx += 1 + rex_len
        # POP reg
        elif 0x58 <= b <= 0x5F:
            r = _reg(b - 0x58, rex_b, force_64=True)
            instructions.append({"address": hex(addr), "mnemonic": "pop", "op_str": r, "size": 1 + rex_len})
            idx += 1 + rex_len
        # MOV reg, imm64 (REX.W + B8..BF) or MOV reg, imm32
        elif 0xB8 <= b <= 0xBF and rex_w and pos + 9 <= len(code):
            r = _reg(b - 0xB8, rex_b, force_64=True)
            imm = struct.unpack_from("<Q", code, pos + 1)[0]
            instructions.append({"address": hex(addr), "mnemonic": "movabs", "op_str": f"{r}, {hex(imm)}", "size": 9 + rex_len})
            idx += 9 + rex_len
        elif 0xB8 <= b <= 0xBF and pos + 5 <= len(code):
            r = _reg(b - 0xB8, rex_b, force_64=False)
            imm = struct.unpack_from("<I", code, pos + 1)[0]
            instructions.append({"address": hex(addr), "mnemonic": "mov", "op_str": f"{r}, {hex(imm)}", "size": 5 + rex_len})
            idx += 5 + rex_len
        # CALL rel32
        elif b == 0xE8 and rex == 0 and idx + 5 <= len(code):
            rel = struct.unpack_from("<i", code, idx + 1)[0]
            target = addr + 5 + rel
            instructions.append({"address": hex(addr), "mnemonic": "call", "op_str": hex(target), "size": 5})
            idx += 5
        # JMP rel32
        elif b == 0xE9 and rex == 0 and idx + 5 <= len(code):
            rel = struct.unpack_from("<i", code, idx + 1)[0]
            target = addr + 5 + rel
            instructions.append({"address": hex(addr), "mnemonic": "jmp", "op_str": hex(target), "size": 5})
            idx += 5
        # JMP rel8
        elif b == 0xEB and rex == 0 and idx + 2 <= len(code):
            rel = struct.unpack_from("<b", code, idx + 1)[0]
            target = addr + 2 + rel
            instructions.append({"address": hex(addr), "mnemonic": "jmp", "op_str": hex(target), "size": 2})
            idx += 2
        # SYSCALL (0x0F 0x05)
        elif b == 0x0F and rex == 0 and idx + 2 <= len(code) and code[idx + 1] == 0x05:
            instructions.append({"address": hex(addr), "mnemonic": "syscall", "op_str": "", "size": 2})
            idx += 2
        # MOV reg, reg (0x89 / 0x8B ModR/M mod=3)
        elif b in (0x89, 0x8B) and pos + 2 <= len(code):
            modrm = code[pos + 1]
            mod = (modrm >> 6) & 0x03
            reg = (modrm >> 3) & 0x07
            rm = modrm & 0x07
            if mod == 3:
                dst, src = (_reg(rm, rex_b), _reg(reg, rex_r)) if b == 0x89 else (_reg(reg, rex_r), _reg(rm, rex_b))
                instructions.append({"address": hex(addr), "mnemonic": "mov", "op_str": f"{dst}, {src}", "size": 2 + rex_len})
                idx += 2 + rex_len
            else:
                instructions.append({"address": hex(addr), "mnemonic": "db", "op_str": hex(code[idx]), "size": 1})
                idx += 1
        # ADD/SUB reg, imm8 (0x83 ModR/M mod=3)
        elif b == 0x83 and pos + 3 <= len(code):
            modrm = code[pos + 1]
            mod = (modrm >> 6) & 0x03
            subop = (modrm >> 3) & 0x07
            rm = modrm & 0x07
            if mod == 3 and subop in (0, 5):
                mnem = "add" if subop == 0 else "sub"
                imm = struct.unpack_from("<b", code, pos + 2)[0]
                instructions.append({"address": hex(addr), "mnemonic": mnem, "op_str": f"{_reg(rm, rex_b)}, {hex(imm & 0xFF)}", "size": 3 + rex_len})
                idx += 3 + rex_len
            else:
                instructions.append({"address": hex(addr), "mnemonic": "db", "op_str": hex(code[idx]), "size": 1})
                idx += 1
        # XOR reg, reg (0x31 / 0x33 ModR/M)
        elif b in (0x31, 0x33) and pos + 2 <= len(code):
            modrm = code[pos + 1]
            mod = (modrm >> 6) & 0x03
            reg = (modrm >> 3) & 0x07
            rm = modrm & 0x07
            if mod == 3:
                r1, r2 = (_reg(rm, rex_b), _reg(reg, rex_r)) if b == 0x31 else (_reg(reg, rex_r), _reg(rm, rex_b))
                instructions.append({"address": hex(addr), "mnemonic": "xor", "op_str": f"{r1}, {r2}", "size": 2 + rex_len})
                idx += 2 + rex_len
            else:
                instructions.append({"address": hex(addr), "mnemonic": "db", "op_str": hex(code[idx]), "size": 1})
                idx += 1
        else:
            instructions.append({"address": hex(addr), "mnemonic": "db", "op_str": hex(code[idx]), "size": 1})
            idx += 1

    return instructions


def execute_capstone_opcode_disassembler(
    code_bytes: Optional[bytes] = None,
    hex_string: Optional[str] = None,
    file_path: Optional[str] = None,
    arch: str = "x64",
    base_addr: int = 0x1000,
    max_bytes: int = 4096,
) -> Dict[str, Any]:
    """Disassemble raw bytes or PE entrypoint/.text code into formatted instruction listings."""
    if isinstance(base_addr, bool) or not isinstance(base_addr, int) or base_addr < 0:
        raise ValueError("base_addr must be a non-negative integer.")
    if not isinstance(arch, str) or arch.lower() not in ("x64", "x86_64", "amd64", "x86", "i386", "x86_32"):
        raise ValueError(f"Unsupported architecture {arch!r}; choose 'x64' or 'x86'.")
    raw: bytes = b""

    if hex_string is not None and hex_string != "":
        if not isinstance(hex_string, str):
            raise ValueError("hex_string must be a hex-encoded string.")
        clean_hex = hex_string.replace(" ", "").replace("\n", "").replace("\\x", "")
        raw = bytes.fromhex(clean_hex)
    elif code_bytes is not None:
        if not isinstance(code_bytes, (bytes, bytearray)):
            raise ValueError("code_bytes must be bytes.")
        raw = bytes(code_bytes)
    elif file_path:
        _, raw = read_safe_binary_bytes(file_path, label="binary file")
    else:
        raise ValueError("No input supplied. Pass --file or --hex (or code_bytes).")

    is_64 = arch.lower() in ("x64", "x86_64", "amd64")
    pe_section: Optional[str] = None
    pe_info = _extract_pe_code_section(raw, max_bytes=max_bytes) if (file_path or raw[:2] == b"MZ") else None
    if pe_info is not None:
        raw, base_addr, is_64, pe_section = pe_info

    instructions = []
    engine = "Pure-Python Fallback"

    if CAPSTONE_AVAILABLE:
        try:
            mode = capstone.CS_MODE_64 if is_64 else capstone.CS_MODE_32
            cs = capstone.Cs(capstone.CS_ARCH_X86, mode)
            cs.skipdata = True
            for insn in cs.disasm(raw, base_addr):
                instructions.append({
                    "address": hex(insn.address),
                    "mnemonic": insn.mnemonic,
                    "op_str": insn.op_str,
                    "size": insn.size,
                })
            engine = "Capstone Engine"
        except Exception:
            engine = "Pure-Python Fallback"
            instructions = pure_python_disasm(raw, base_addr=base_addr, is_64=is_64)
    else:
        instructions = pure_python_disasm(raw, base_addr=base_addr, is_64=is_64)

    out: Dict[str, Any] = {
        "engine": engine,
        "arch": "x64" if is_64 else "x86",
        "base_address": hex(base_addr),
        "total_bytes": len(raw),
        "instruction_count": len(instructions),
        "instructions": instructions,
    }
    if pe_section is not None:
        out["pe_section"] = pe_section
        out["pe_entrypoint_disassembled"] = True
    return out


def build_parser() -> argparse.ArgumentParser:
    """Build CLI argument parser."""
    parser = argparse.ArgumentParser(
        description="Disassemble raw x86/x64 machine code into formatted assembly instructions."
    )
    parser.add_argument("--hex", default=None, help="Hex-encoded opcode string (e.g. '905589e531c05dc3').")
    parser.add_argument("--file", "-f", default=None, help="Path to raw binary file to disassemble.")
    parser.add_argument("--arch", "-a", default="x64", choices=["x86", "x64"], help="Target architecture.")
    parser.add_argument("--base-addr", type=lambda x: int(x, 0), default=0x1000, help="Base memory address offset.")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    """Main CLI entrypoint."""
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        res = execute_capstone_opcode_disassembler(
            hex_string=args.hex,
            file_path=args.file,
            arch=args.arch,
            base_addr=args.base_addr
        )
    except (FileNotFoundError, ValueError, OSError) as exc:
        print(f"Error: {sanitize_binary_text(str(exc))}", file=sys.stderr)
        return 2
    print(f"Disassembly Engine: {res['engine']} ({res['arch']})")
    print(f"Total Bytes: {res['total_bytes']} | Instructions: {res['instruction_count']}")
    for ins in res["instructions"][:30]:
        op_part = f" {ins['op_str']}" if ins['op_str'] else ""
        print(f"  {ins['address']}: {ins['mnemonic']:<8}{op_part}")
    if len(res["instructions"]) > 30:
        print(f"  ... ({len(res['instructions']) - 30} more instructions)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
