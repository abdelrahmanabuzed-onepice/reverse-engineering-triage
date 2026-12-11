"""Opcode disassembler and instruction decoder for x86 and x64 architectures.

Disassembles raw binary machine code into formatted assembly instructions
using Capstone with a standalone pure-Python fallback decoder.
"""

import sys
import struct
import argparse
from pathlib import Path
from typing import Dict, Any, Optional, List, Tuple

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


def pure_python_disasm(code: bytes, base_addr: int = 0x1000, is_64: bool = True) -> List[Dict[str, Any]]:
    """Standalone fallback disassembler for core x86/x64 instruction sequences."""
    instructions = []
    idx = 0
    regs = REG_64 if is_64 else REG_32

    while idx < len(code):
        addr = base_addr + idx
        b = code[idx]

        # NOP
        if b == 0x90:
            instructions.append({"address": hex(addr), "mnemonic": "nop", "op_str": "", "size": 1})
            idx += 1
        # RET
        elif b == 0xC3:
            instructions.append({"address": hex(addr), "mnemonic": "ret", "op_str": "", "size": 1})
            idx += 1
        # INT3
        elif b == 0xCC:
            instructions.append({"address": hex(addr), "mnemonic": "int3", "op_str": "", "size": 1})
            idx += 1
        # PUSH reg
        elif 0x50 <= b <= 0x57:
            r = regs[b - 0x50]
            instructions.append({"address": hex(addr), "mnemonic": "push", "op_str": r, "size": 1})
            idx += 1
        # POP reg
        elif 0x58 <= b <= 0x5F:
            r = regs[b - 0x58]
            instructions.append({"address": hex(addr), "mnemonic": "pop", "op_str": r, "size": 1})
            idx += 1
        # MOV reg, imm32 (0xB8 + reg)
        elif 0xB8 <= b <= 0xBF and idx + 5 <= len(code):
            r = regs[b - 0xB8]
            imm = struct.unpack_from("<I", code, idx + 1)[0]
            instructions.append({"address": hex(addr), "mnemonic": "mov", "op_str": f"{r}, {hex(imm)}", "size": 5})
            idx += 5
        # CALL rel32
        elif b == 0xE8 and idx + 5 <= len(code):
            rel = struct.unpack_from("<i", code, idx + 1)[0]
            target = addr + 5 + rel
            instructions.append({"address": hex(addr), "mnemonic": "call", "op_str": hex(target), "size": 5})
            idx += 5
        # JMP rel32
        elif b == 0xE9 and idx + 5 <= len(code):
            rel = struct.unpack_from("<i", code, idx + 1)[0]
            target = addr + 5 + rel
            instructions.append({"address": hex(addr), "mnemonic": "jmp", "op_str": hex(target), "size": 5})
            idx += 5
        # JMP rel8
        elif b == 0xEB and idx + 2 <= len(code):
            rel = struct.unpack_from("<b", code, idx + 1)[0]
            target = addr + 2 + rel
            instructions.append({"address": hex(addr), "mnemonic": "jmp", "op_str": hex(target), "size": 2})
            idx += 2
        # SYSCALL (0x0F 0x05)
        elif b == 0x0F and idx + 2 <= len(code) and code[idx + 1] == 0x05:
            instructions.append({"address": hex(addr), "mnemonic": "syscall", "op_str": "", "size": 2})
            idx += 2
        # XOR reg, reg (0x31 / 0x33 ModR/M)
        elif b in (0x31, 0x33) and idx + 2 <= len(code):
            modrm = code[idx + 1]
            mod = (modrm >> 6) & 0x03
            reg = (modrm >> 3) & 0x07
            rm = modrm & 0x07
            if mod == 3:
                r1, r2 = (regs[rm], regs[reg]) if b == 0x31 else (regs[reg], regs[rm])
                instructions.append({"address": hex(addr), "mnemonic": "xor", "op_str": f"{r1}, {r2}", "size": 2})
                idx += 2
            else:
                instructions.append({"address": hex(addr), "mnemonic": "db", "op_str": hex(b), "size": 1})
                idx += 1
        else:
            instructions.append({"address": hex(addr), "mnemonic": "db", "op_str": hex(b), "size": 1})
            idx += 1

    return instructions


def execute_capstone_opcode_disassembler(
    code_bytes: Optional[bytes] = None,
    hex_string: Optional[str] = None,
    file_path: Optional[str] = None,
    arch: str = "x64",
    base_addr: int = 0x1000
) -> Dict[str, Any]:
    """Disassemble opcode stream into formatted instruction listings."""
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
        # Default sample opcodes (push rbp; mov rbp, rsp; xor eax, eax; pop rbp; ret)
        raw = bytes.fromhex("554889e531c05dc3")

    is_64 = arch.lower() in ("x64", "x86_64", "amd64")
    instructions = []
    engine = "Pure-Python Fallback"

    if CAPSTONE_AVAILABLE:
        try:
            mode = capstone.CS_MODE_64 if is_64 else capstone.CS_MODE_32
            cs = capstone.Cs(capstone.CS_ARCH_X86, mode)
            engine = "Capstone Engine"
            for insn in cs.disasm(raw, base_addr):
                instructions.append({
                    "address": hex(insn.address),
                    "mnemonic": insn.mnemonic,
                    "op_str": insn.op_str,
                    "size": insn.size,
                })
        except Exception:
            instructions = pure_python_disasm(raw, base_addr=base_addr, is_64=is_64)
    else:
        instructions = pure_python_disasm(raw, base_addr=base_addr, is_64=is_64)

    return {
        "engine": engine,
        "arch": "x64" if is_64 else "x86",
        "base_address": hex(base_addr),
        "total_bytes": len(raw),
        "instruction_count": len(instructions),
        "instructions": instructions,
    }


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
