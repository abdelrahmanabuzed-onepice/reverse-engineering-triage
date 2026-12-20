# Reverse Engineering Triage

[![Python 3.9+](https://img.shields.io/badge/Python-3.9%2B-3776ab)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Portfolio Hub](https://img.shields.io/badge/Portfolio-reverse--engineering--triage-0ea5e9)](https://abdelrahmanabuzed-onepice.github.io/#reverse-engineering-triage)

A modular static triage toolkit engineered in Python for **Windows Portable Executable (PE)** forensic inspection, raw **x86/x64** machine-code disassembly, Shannon entropy & packer analysis, cryptographic/checksum constant scanning, hex diffing, magic-byte file identification, string deobfuscation, DLL dependency resolution, and static shellcode byte heuristics.

> [!NOTE]
> Structural header, IAT/EAT, overlay, and dependency parsing target **Windows PE (PE32 / PE32+)** binaries (`MZ` / `PE\0\0`). `file-magic` identifies common non-PE formats (ELF, Mach-O, WASM, DEX, ZIP, PDF, etc.) purely via prefix magic bytes and does **not** perform ELF/Mach-O/APK structural parsing or live CPU execution.

## Architecture

```
reverse-engineering-triage/
├── pyproject.toml
├── setup.py
├── requirements.txt             # pefile>=2023.2.7, capstone>=5.0.0
├── LICENSE
├── README.md
├── CHANGELOG.md
├── src/
│   └── reverse_engineering_triage/
│       ├── __init__.py
│       ├── cli.py
│       └── tools/
│           ├── __init__.py      # PEP 562 lazy exports (runpy-safe)
│           ├── _privacy.py      # [REDACTED-IP], secret, & PDB/user-path scrubber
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
    ├── test_tools.py
    └── test_remediation_fixes.py
```

## Tool Inventory

| # | Tool Module | Subcommand | Scope & Capabilities |
|---|---|---|---|
| 01 | `pe_header_inspector.py` | `pe-header` | Parses DOS, COFF, PE32/PE32+ Optional headers, ASLR/DEP/CFG/Authenticode/TLS/CLR flags, RWX sections, and sanitized PDB paths. |
| 02 | `pe_import_export_dumper.py` | `pe-imports-exports` | Dumps PE Import/Export tables (preserving repeated DLL descriptors) with categorized suspicious API triage. |
| 03 | `binary_entropy_packer_detector.py` | `entropy-packer` | Computes Shannon entropy per file/PE section/overlay (excluding signed Authenticode `DataDirectory[4]` certificates) and detects section/payload packer footprints. |
| 04 | `capstone_opcode_disassembler.py` | `disassemble` | Disassembles raw x86/x64 hex/bytes—or extracts and disassembles PE `.text`/entrypoint bytes automatically—via Capstone (`skipdata=True`) or pure-Python REX fallback. |
| 05 | `crypto_constant_hunter.py` | `crypto-hunter` | Scans for embedded crypto constants (AES S-Boxes, MD5, SHA-1 without duplicate MD5 prefix overlap, SHA-256/512, ChaCha20, TEA/XTEA) and CRC32 checksum polynomials. |
| 06 | `hex_viewer_differ.py` | `hex-differ` | Generates canonical hex + ASCII dumps and byte-by-byte binary diff summaries (requires `--file`). |
| 07 | `file_magic_signature_identifier.py` | `file-magic` | Identifies common binary, bytecode, archive, image, and document containers via header magic signatures. |
| 08 | `string_obfuscation_detector.py` | `string-obfuscation` | Extracts ASCII/UTF-16LE strings, Base64 (+zlib) and hex-encoded command payloads, and single-byte XOR keywords (`bytes.translate`-vectorized across keys 1..255). |
| 09 | `dll_dependency_walker.py` | `dll-walker` | Recursively walks PE DLL imports with virtual Windows API-Set recognition (`api-ms-win-*`/`ext-ms-*`), 32-bit `SysWOW64` precedence, cycle-vs-diamond detection, and loud failure on non-PE inputs. |
| 10 | `shellcode_emulator_runner.py` | `shellcode-analyzer` | Static byte heuristics for null bytes, NOP sleds, x86/x64 syscalls, and Get-PC call-pop/FNSTENV patterns (no live execution; requires `--file` or `--hex`). |

## Quickstart

### Installation

```bash
git clone https://github.com/abdelrahmanabuzed-onepice/reverse-engineering-triage.git
cd reverse-engineering-triage
pip install -r requirements.txt
pip install -e .
```

### Usage Examples

```bash
# Check CLI version and global help
re-triage-cli --version
re-triage-cli --help

# Inspect PE headers and architecture of a binary
re-triage-cli pe-header --file sample.exe

# Dump imported APIs and flag suspicious calls
re-triage-cli pe-imports-exports --file sample.exe --filter-suspicious

# Calculate Shannon entropy and detect packers (Authenticode certs excluded from overlay)
re-triage-cli entropy-packer --file sample.exe

# Disassemble PE entrypoint/.text or raw machine code bytes
re-triage-cli disassemble --file sample.exe
re-triage-cli disassemble --hex "554889e531c05dc3" --arch x64

# Scan for cryptographic/checksum constants
re-triage-cli crypto-hunter --file sample.exe

# Identify file format from magic bytes
re-triage-cli file-magic --file unknown_payload.bin

# Inspect hex dump or binary diff (explicit --file required)
re-triage-cli hex-differ --file sample.exe --length 128

# Scan for Base64, hex, and XOR-obfuscated strings
re-triage-cli string-obfuscation --file sample.exe

# Walk PE DLL dependency tree
re-triage-cli dll-walker --file sample.exe --max-depth 2
```

#### Run Standalone Tool Modules (without installing)

```bash
python src/reverse_engineering_triage/tools/file_magic_signature_identifier.py --file sample.bin
python -m reverse_engineering_triage.tools.capstone_opcode_disassembler --hex 9090c3
```

## Running Tests

```bash
python -m pytest -W error -q
```

## What Was Fixed (v1.1.0)

- **Loud Dependency & Non-PE Failures (`dll_dependency_walker.py`)**: Stopped swallowing `pefile` import errors and `PEFormatError`; added virtual Windows API-Set recognition (`api-ms-win-*`/`ext-ms-*`), 32-bit `SysWOW64` precedence, cycle-vs-diamond DAG tracking, and DLL name sanitization.
- **No Silent Demo Fallback Buffers**: `hex-differ`, `disassemble`, `shellcode-analyzer`, and `dll-walker` CLIs now require explicit input (`--file` / `--hex`) and exit non-zero (`2`) instead of scanning synthetic demo bytes with exit `0`.
- **PE Disassembly & Pure-Python Fallback (`capstone_opcode_disassembler.py`)**: Added automatic PE entrypoint/`.text` section extraction instead of disassembling `MZ` headers, enabled `cs.skipdata = True`, fixed fallback engine labeling, and added x64 `REX` decoding (`48 89 e5`, `movabs`, `add/sub`, `push/pop`).
- **Authenticode & False-Positive Fixes**: Excluded signed `DataDirectory[4]` Authenticode tables from overlay entropy/byte counts, scoped section-marker packer names to PE sections, enforced `size_opt_hdr >= 32`, merged repeated IAT descriptors in `pe_import_export_dumper.py`, prevented MD5 overlap with SHA-1 IVs, fixed plain ASCII false positives in `shellcode-analyzer`, and vectorized single-byte XOR scanning via `bytes.translate`.
- **Packaging & Docs**: Restored full 21-line MIT `LICENSE`, bumped `setuptools>=64.0` with `setup.py` fallback, aligned `requirements.txt`, eliminated `runpy` import warnings via PEP 562 lazy `tools/__init__.py`, and scoped `README.md` strictly to PE + magic-byte triage.

## Author & Bilingual Summary (نبذة عربية)

Abdelrahman Abouzed — [GitHub `@abdelrahmanabuzed-onepice`](https://github.com/abdelrahmanabuzed-onepice) • [Portfolio Hub (`#reverse-engineering-triage`)](https://abdelrahmanabuzed-onepice.github.io/#reverse-engineering-triage) • [Windows Forensics Toolkit](https://github.com/abdelrahmanabuzed-onepice/windows-forensics-toolkit) • [Blue Team Defense Toolkit](https://github.com/abdelrahmanabuzed-onepice/blue-team-defense-toolkit).

**بالعربية:** أدوات الفحص الساكن والهندسة العكسية لملفات ويندوز التنفيذية PE (تحليل الرؤوس وIAT والتبعيات DLL وحساب الإنتروبيا مع استبعاد التوقيعات الرقمية وتفكيك شيفرة x86/x64) مع تعقيم المسارات والعناوين العامة (`[REDACTED-IP]`).
