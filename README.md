# Reverse Engineering Triage

[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776ab)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Portfolio Hub](https://img.shields.io/badge/Portfolio-reverse--engineering--triage-0ea5e9)](https://abdelrahmanabuzed-onepice.github.io/#reverse-engineering-triage)

A modular binary triage and static reverse engineering toolkit engineered in Python. It provides automated tools for Portable Executable (PE) header inspection, Import/Export Address Table auditing, Shannon entropy calculation, opcode disassembly, cryptographic constant hunting, hex dump viewing and binary diffing, file signature identification, string obfuscation analysis, DLL dependency tree walking, and safe shellcode pattern triage.

## Architecture

```
reverse-engineering-triage/
├── pyproject.toml
├── requirements.txt
├── LICENSE
├── README.md
├── src/
│   └── reverse_engineering_triage/
│       ├── __init__.py
│       ├── cli.py
│       └── tools/
│           ├── __init__.py
│           ├── pe_header_inspector.py
│           ├── pe_import_export_dumper.py
│           ├── binary_entropy_packer_detector.py
│           ├── capstone_opcode_disassembler.py
│           ├── crypto_constant_hunter.py
│           ├── hex_viewer_differ.py
│           ├── file_magic_signature_identifier.py
│           ├── string_obfuscation_detector.py
│           ├── dll_dependency_walker.py
│           └── shellcode_emulator_runner.py
└── tests/
    ├── __init__.py
    ├── test_cli.py
    └── test_tools.py
```

## Tool Inventory

| # | Tool Module | Subcommand | Description |
|---|---|---|---|
| 01 | `pe_header_inspector.py` | `pe-header` | Parses DOS, PE, and Optional headers, compile timestamps, architectures, and ASLR/DEP flags. |
| 02 | `pe_import_export_dumper.py` | `pe-imports-exports` | Dumps PE Import Address Tables (IAT) and Exports, flagging suspicious APIs by category. |
| 03 | `binary_entropy_packer_detector.py` | `entropy-packer` | Computes Shannon entropy across files and sections to detect packers (UPX, Themida, VMProtect). |
| 04 | `capstone_opcode_disassembler.py` | `disassemble` | Disassembles raw x86 and x64 machine code into formatted assembly instructions. |
| 05 | `crypto_constant_hunter.py` | `crypto-hunter` | Scans binaries for cryptographic algorithm constants (AES S-Boxes, MD5/SHA states, ChaCha20). |
| 06 | `hex_viewer_differ.py` | `hex-differ` | Provides structured terminal hex dumps and performs byte-by-byte binary diff comparison. |
| 07 | `file_magic_signature_identifier.py` | `file-magic` | Identifies binary formats and containers via header signatures and structural inspection. |
| 08 | `string_obfuscation_detector.py` | `string-obfuscation` | Extracts plain strings and detects base64 payloads and single-byte XOR obfuscation. |
| 09 | `dll_dependency_walker.py` | `dll-walker` | Recursively resolves and audits PE dynamic link library (DLL) dependencies. |
| 10 | `shellcode_emulator_runner.py` | `shellcode-analyzer` | Safely evaluates byte buffers for null bytes, NOP sleds, syscalls, and Get-PC patterns. |

## Quickstart

### Installation

```bash
git clone https://github.com/abdelrahmanabuzed-onepice/reverse-engineering-triage.git
cd reverse-engineering-triage
pip install -e .
```

### Usage Examples

#### Run via Unified CLI Dispatcher

```bash
# Display global help
re-triage-cli --help

# Inspect PE headers and architecture of a binary
re-triage-cli pe-header --file sample.exe

# Dump imported APIs and flag suspicious calls
re-triage-cli pe-imports-exports --file sample.exe --filter-suspicious

# Calculate Shannon entropy and detect packers
re-triage-cli entropy-packer --file sample.exe

# Disassemble raw machine code bytes
re-triage-cli disassemble --hex "554889e531c05dc3" --arch x64

# Scan for cryptographic constants
re-triage-cli crypto-hunter --file sample.exe

# Identify file format from header signature
re-triage-cli file-magic --file unknown_payload.bin

# Inspect hex dump of a file
re-triage-cli hex-differ --file sample.exe --length 128

# Scan for obfuscated strings
re-triage-cli string-obfuscation --file sample.exe
```

#### Run Standalone Tool Modules

```bash
python -m reverse_engineering_triage.tools.file_magic_signature_identifier --help
python -m reverse_engineering_triage.tools.capstone_opcode_disassembler --hex 9090c3
```

#### Programmatic Python API

```python
from reverse_engineering_triage.tools import (
    execute_file_magic_signature_identifier,
    execute_binary_entropy_packer_detector,
)

# Identify file type
file_info = execute_file_magic_signature_identifier(data_bytes=b"%PDF-1.7")
print("Format:", file_info["format_name"])

# Calculate entropy
entropy_report = execute_binary_entropy_packer_detector(data_bytes=b"Hello World" * 50)
print("Shannon Entropy:", entropy_report["overall_entropy"])
```

## Running Tests

Execute the automated test suite via pytest:

```bash
pytest tests/ -v
```

## Author & Bilingual Summary (نبذة عربية)

Abdelrahman Abouzed — [GitHub `@abdelrahmanabuzed-onepice`](https://github.com/abdelrahmanabuzed-onepice) • [Portfolio Hub (`#reverse-engineering-triage`)](https://abdelrahmanabuzed-onepice.github.io/#reverse-engineering-triage) • [Windows Forensics Toolkit](https://github.com/abdelrahmanabuzed-onepice/windows-forensics-toolkit) • [Blue Team Defense Toolkit](https://github.com/abdelrahmanabuzed-onepice/blue-team-defense-toolkit).

**بالعربية:** أدوات الفحص الساكن والهندسة العكسية للملفات التنفيذية (تحليل رؤوس PE وIAT وحساب الإنتروبيا وكشف التعبئة والتشفير وتفكيك الأوامر) مع تعقيم النصوص والروابط.
