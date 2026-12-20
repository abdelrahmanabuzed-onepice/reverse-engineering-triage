"""Static shellcode triage and byte sequence behavioral analysis tool.

Safely evaluates machine code byte buffers for null bytes, NOP sleds,
Get-PC call-pop patterns, floating-point environment tricks, and syscalls.
"""

from __future__ import annotations

import re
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


def analyze_shellcode_bytes(data: bytes) -> Dict[str, Any]:
    """Execute static structural inspection of shellcode byte sequence."""
    total_len = len(data)
    if total_len == 0:
        return {
            "total_bytes": 0,
            "has_null_bytes": False,
            "null_byte_count": 0,
            "null_byte_offsets": [],
            "nop_sled_detected": False,
            "longest_nop_sled": 0,
            "get_pc_detected": False,
            "get_pc_patterns": [],
            "syscalls_detected": [],
            "is_alphanumeric": False,
            "triage_verdict": "EMPTY",
        }

    # 1. Null byte audit
    null_offsets = [i for i, b in enumerate(data) if b == 0x00]
    has_nulls = len(null_offsets) > 0

    # 2. NOP sled detection (0x90, 4+ contiguous bytes)
    nop_matches = re.finditer(rb"\x90{4,}", data)
    nop_sleds = [(m.start(), m.end() - m.start()) for m in nop_matches]
    longest_nop = max((length for _, length in nop_sleds), default=0)

    # 3. Get-PC heuristic detection
    # Call $+5 / Pop reg: \xe8\x00\x00\x00\x00[\x58-\x5f]
    get_pc_findings = []
    call_pop_matches = re.finditer(rb"\xe8\x00\x00\x00\x00([\x58-\x5f])", data)
    for m in call_pop_matches:
        reg_byte = m.group(1)[0]
        reg_names = ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"]
        reg_name = reg_names[reg_byte - 0x58]
        get_pc_findings.append(f"Call-Pop (call $+5; pop {reg_name}) at offset {hex(m.start())}")

    # FNSTENV Get-PC heuristic: \xd9[\xee-\xf8] ... \xd9\x74\x24
    if b"\xd9\x74\x24" in data or b"\xd9\x34\x24" in data:
        get_pc_findings.append("Floating-Point FNSTENV Get-PC pattern detected")

    # 4. Syscall / Interruption audit
    syscall_findings = []
    # x86-64 syscall (0x0F 0x05)
    for m in re.finditer(rb"\x0f\x05", data):
        syscall_findings.append(f"x64 SYSCALL at offset {hex(m.start())}")
    # Linux x86 int 0x80 (0xCD 0x80)
    for m in re.finditer(rb"\xcd\x80", data):
        syscall_findings.append(f"x86 INT 0x80 at offset {hex(m.start())}")
    # Windows int 0x2e (0xCD 0x2E)
    for m in re.finditer(rb"\xcd\x2e", data):
        syscall_findings.append(f"Windows INT 0x2E at offset {hex(m.start())}")
    # INT3 breakpoints (0xCC)
    int3_count = data.count(b"\xcc")

    # 5. Alphanumeric / printable ASCII text check
    alphanumeric_count = sum(
        1 for b in data if (0x30 <= b <= 0x39) or (0x41 <= b <= 0x5A) or (0x61 <= b <= 0x7A)
    )
    is_pure_alphanumeric = (alphanumeric_count == total_len)
    is_printable_text = all((32 <= b <= 126) or b in (9, 10, 13) for b in data)

    # Triage classification (plain ASCII text without PIC/syscall/NOP/INT3 patterns is not anomalous shellcode)
    has_exec_patterns = bool(get_pc_findings or syscall_findings or longest_nop >= 4 or int3_count >= 2)
    indicators = 0
    if not has_nulls and (has_exec_patterns or not is_printable_text):
        indicators += 1
    if get_pc_findings:
        indicators += 2
    if syscall_findings:
        indicators += 2
    if longest_nop >= 8:
        indicators += 1

    if indicators >= 3:
        verdict = "SUSPICIOUS_POSITION_INDEPENDENT_CODE"
    elif indicators >= 1:
        verdict = "ANOMALOUS_BYTE_SEQUENCE"
    else:
        verdict = "BENIGN_OR_UNSTRUCTURED_DATA"

    return {
        "total_bytes": total_len,
        "has_null_bytes": has_nulls,
        "null_byte_count": len(null_offsets),
        "null_byte_offsets": null_offsets[:20],
        "nop_sled_detected": longest_nop >= 4,
        "longest_nop_sled": longest_nop,
        "get_pc_detected": len(get_pc_findings) > 0,
        "get_pc_patterns": get_pc_findings,
        "syscalls_detected": syscall_findings,
        "int3_breakpoints": int3_count,
        "is_alphanumeric": is_pure_alphanumeric,
        "triage_verdict": verdict,
    }


def execute_shellcode_emulator_runner(
    hex_string: Optional[str] = None,
    file_path: Optional[str] = None,
    data_bytes: Optional[bytes] = None
) -> Dict[str, Any]:
    """Execute safe static byte pattern triage on candidate shellcode."""
    if hex_string is not None and hex_string != "":
        if not isinstance(hex_string, str):
            raise ValueError("hex_string must be a hex-encoded string.")
        clean_hex = hex_string.replace(" ", "").replace("\n", "").replace("\\x", "")
        data_bytes = bytes.fromhex(clean_hex)
    elif file_path is not None and file_path != "":
        _, data_bytes = read_safe_binary_bytes(file_path, label="file")
    elif data_bytes is not None:
        if not isinstance(data_bytes, (bytes, bytearray)):
            raise ValueError("data_bytes must be raw bytes.")
        data_bytes = bytes(data_bytes)
    else:
        raise ValueError("No input supplied. Pass --file or --hex (or data_bytes).")

    return analyze_shellcode_bytes(data_bytes)


def build_parser() -> argparse.ArgumentParser:
    """Build CLI argument parser."""
    parser = argparse.ArgumentParser(
        description="Safely inspect shellcode byte sequences for null bytes, NOP sleds, and Get-PC patterns."
    )
    parser.add_argument("--hex", default=None, help="Hex-encoded byte string to analyze.")
    parser.add_argument("--file", "-f", default=None, help="Binary file path containing byte payload.")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    """Main CLI entrypoint."""
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        res = execute_shellcode_emulator_runner(hex_string=args.hex, file_path=args.file)
    except (FileNotFoundError, ValueError, OSError) as exc:
        print(f"Error: {sanitize_binary_text(str(exc))}", file=sys.stderr)
        return 2
    print(f"Total Bytes: {res['total_bytes']}")
    print(f"Verdict: {res['triage_verdict']}")
    print(f"Null Bytes: {res['null_byte_count']} (Null-Free: {not res['has_null_bytes']})")
    print(f"NOP Sled: {'YES' if res['nop_sled_detected'] else 'NO'} (Max: {res['longest_nop_sled']} bytes)")
    print(f"Get-PC Detected: {'YES' if res['get_pc_detected'] else 'NO'}")
    for pat in res["get_pc_patterns"]:
        print(f"  [!] {pat}")
    for sc in res["syscalls_detected"]:
        print(f"  [*] {sc}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
