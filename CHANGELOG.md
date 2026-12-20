# Changelog

All notable changes to `reverse-engineering-triage` are documented in this file.

## [1.1.0] - 2026-12-20

### Fixed
- **DLL Walker (`dll_dependency_walker.py`)**: Raised explicit errors on non-PE binaries and missing `pefile`; recognized virtual `api-ms-win-*`/`ext-ms-*` API sets; added 32-bit `SysWOW64` search precedence; separated active cycles (`circular`) from shared diamond dependencies (`shared_dependency`); sanitized imported DLL strings.
- **Explicit Input Enforcement**: Removed silent fallback demo buffers from `hex_viewer_differ.py`, `capstone_opcode_disassembler.py`, and `shellcode_emulator_runner.py` (CLI exits `2` on missing `--file`/`--hex`).
- **PE Disassembly (`capstone_opcode_disassembler.py`)**: Extracted PE entrypoint / `.text` section bytes cleanly for PE files, enabled `cs.skipdata = True`, fixed fallback engine labels, and added 64-bit `REX` decoding to `pure_python_disasm()`.
- **Overlay Authenticode Exclusion & Packer Scoping (`binary_entropy_packer_detector.py`, `pe_header_inspector.py`)**: Excluded valid in-file Authenticode `DataDirectory[4]` certificates from overlay entropy/counts, scoped section-marker packer names to PE section headers when sections are present, and tightened Optional Header size checks to `>= 32`.
- **IAT & Crypto & XOR & Shellcode Accuracy**: Merged duplicate DLL import descriptors cleanly (`pe_import_export_dumper.py`); suppressed false MD5 hits overlapping SHA-1 IVs and labeled CRC32 as a non-cryptographic checksum (`crypto_constant_hunter.py`); vectorized single-byte XOR scanning via `bytes.translate` and surfaced hex candidates in CLI (`string_obfuscation_detector.py`); prevented printable ASCII text from scoring as anomalous shellcode (`shellcode_emulator_runner.py`).
- **Packaging, Imports & Licensing**: Implemented PEP 562 lazy exports in `tools/__init__.py` (eliminating `runpy` warnings), added standalone `sys.path` bootstrap, added `--version` (`1.1.0`), restored full 21-line MIT `LICENSE`, bumped `setuptools>=64.0` + `setup.py`, and updated `README.md` with honest scope.
