"""Reverse Engineering Triage tools export package (lazy PEP 562 loader)."""

from __future__ import annotations

import importlib
from typing import Any

_EXPORTS = {
    "execute_pe_header_inspector": ("reverse_engineering_triage.tools.pe_header_inspector", "execute_pe_header_inspector"),
    "execute_pe_import_export_dumper": ("reverse_engineering_triage.tools.pe_import_export_dumper", "execute_pe_import_export_dumper"),
    "execute_binary_entropy_packer_detector": ("reverse_engineering_triage.tools.binary_entropy_packer_detector", "execute_binary_entropy_packer_detector"),
    "execute_capstone_opcode_disassembler": ("reverse_engineering_triage.tools.capstone_opcode_disassembler", "execute_capstone_opcode_disassembler"),
    "execute_crypto_constant_hunter": ("reverse_engineering_triage.tools.crypto_constant_hunter", "execute_crypto_constant_hunter"),
    "execute_hex_viewer_differ": ("reverse_engineering_triage.tools.hex_viewer_differ", "execute_hex_viewer_differ"),
    "execute_file_magic_signature_identifier": ("reverse_engineering_triage.tools.file_magic_signature_identifier", "execute_file_magic_signature_identifier"),
    "execute_string_obfuscation_detector": ("reverse_engineering_triage.tools.string_obfuscation_detector", "execute_string_obfuscation_detector"),
    "execute_dll_dependency_walker": ("reverse_engineering_triage.tools.dll_dependency_walker", "execute_dll_dependency_walker"),
    "execute_shellcode_emulator_runner": ("reverse_engineering_triage.tools.shellcode_emulator_runner", "execute_shellcode_emulator_runner"),
}

__all__ = list(_EXPORTS)


def __getattr__(name: str) -> Any:
    if name in _EXPORTS:
        mod_name, attr_name = _EXPORTS[name]
        mod = importlib.import_module(mod_name)
        return getattr(mod, attr_name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    return sorted(list(globals()) + __all__)
