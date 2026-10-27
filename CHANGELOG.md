# Changelog

All notable changes to **PackerScope** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.4.0] - 2026-10-27

### Security
- **H1 — Safe UPX Subprocess Resolution:** `UPXUnpacker` now resolves the `upx` binary to a verified absolute path (`resolve_executable()`), honours an explicit `config.upx_path` override, and refuses to execute bare binary names or binaries located in the current working directory (preventing CWD binary hijacking on Windows and untrusted sample directories).
- **H2 / M5 — Report & Terminal Output Sanitization:** HTML, Markdown, CSV, and Rich CLI/TUI outputs now escape all sample-derived strings (filenames, section names, imported DLL/API names, signature strings, reasons, and error messages) and neutralize spreadsheet formula injection prefixes (`=`, `+`, `-`, `@`, `\t`, `\r`) in CSV exports.

### Changed & Fixed (Accuracy & Verdict Pipeline)
- **H3 — Explicit `PackerType.INVALID` Verdict & Report Emission:** Unparseable, truncated, or non-PE files now receive a distinct `PackerType.INVALID` verdict (`is_packed=False`) instead of silently masquerading as clean `PackerType.NONE` binaries, and the `Orchestrator` now emits requested report files even when PE initialization fails.
- **H4 — Curated PEiD Signatures & YARA Section-Name Gating:** Removed noisy, short compiler/linker prologue signatures from `peid_db.txt` and gated generic section-name YARA strings behind `pe` module section iteration with heuristic fallback so string literals inside `.rdata` of clean binaries do not trigger false positives.
- **H5 — Unified `HeuristicWeights` Single Source of Truth:** Removed duplicate `HeuristicWeights` definitions between `config.py` and `constants.py` and wired configured weights directly into `HeuristicDetector`.
- **M1 — Unified Config-Driven `EntropyThresholds`:** Consolidated entropy thresholds onto `config.entropy` across `EntropyDetector`, `SectionDetector`, and `HeuristicDetector`.
- **M2 — PEiD Signature Deduplication:** `SignatureDatabase` now deduplicates identical `(name, pattern_hex, ep_only)` entries during loading.
- **M3 — Upfront `ctx.sections` Population:** `PEContext.initialize()` now populates `ctx.sections` immediately at context load time so `EntryPointDetector` and `HeuristicDetector` do not depend on `SectionDetector` having run first.
- **L1 — Longest-Pattern Entry-Point Priority:** `EntryPointDetector` now sorts known entry-point stub patterns by byte length descending so longer, more specific patterns match before shorter prefixes.
- **L2 — Entry-Point File Offset `0` Support:** Fixed truthiness check (`ep_offset is not None`) so unusual headerless/tiny PEs with an entry point at offset `0` are still analyzed.
- **L6 — Clean Verdict Label Hygiene:** When `HeuristicDetector` concludes a binary is not packed (`score < 0.40`), `packer_name` is now explicitly reset to `PackerType.NONE` instead of leaking a weak sub-threshold candidate name.

### Changed & Fixed (Robustness, CLI & Packaging)
- **M4 — Unique Unpacked Filenames & Thread-Safe CSV Reporting:** Unpacked output files now include a `<sha256[:12]>_<stem>_unpacked<suffix>` prefix to prevent batch filename collisions, and `CSVReporter` serializes concurrent writes with an internal lock.
- **M6 — Generic Unpacker PE Validation Gate:** `GenericStaticUnpacker` now validates that candidate decompressed streams form a valid PE image before writing output or reporting `success=True`.
- **M7 — `packerscope info` Size Limit Guard & Cached Section Reads:** Enforced `max_file_size_mb` in `packerscope info` before reading file bytes, and cached section raw data reads via `PEParser.get_section_data()`.
- **M8 — `--unpack` / `--no-unpack` & `--config` CLI Flags:** Added `--unpack/--no-unpack` and `--config PATH` flags to `packerscope scan` and `packerscope batch`.
- **M9 — Wired Configuration Fields:** Connected previously inert configuration fields (`entropy_block_size`, `sliding_window_size`, `sliding_window_step`, `yara_rules_dir`, `peid_db_path`, `unpack_output_dir`, `upx_path`, `plugins_dir`, `plugins_enabled`) into the runtime pipeline.
- **L3 — Explicit `importlib.util` Import:** Added explicit `import importlib.util` in `PluginManager`.
- **L4 — Safe Default Plugin Directory:** Changed default external plugin directory from relative `Path("plugins")` to `~/.packerscope/plugins` (configurable via `PACKERSCOPE_PLUGINS_DIR`).
- **T1–T8 & R1–R6 — Synthetic PE Corpus, False-Positive Suite & Dependency Hygiene:** Added deterministic synthetic PE builder (`tests/helpers/pe_builder.py`), clean compiler false-positive regression tests, end-to-end corpus accuracy tests, moved `prompt.txt` to `docs/history/prompt.txt`, and cleaned `pyproject.toml` and `requirements.txt` to remove unused dependencies (`lief`, `frida`, `qiling`).

## [0.3.0] - 2026-08-15

### Added
- Interactive Rich-based Terminal UI (`packerscope` shell mode) with guided scan wizards, settings management, and session history.
- High-level Python API (`packerscope.scan`, `packerscope.detect`, `packerscope.batch_scan`) and `ScanResult` wrapper.
- Memory-bounded streaming static decompression (`GenericStaticUnpacker`) and worker thread clamping for batch scans.

## [0.2.0] - 2026-07-28

### Added
- Multi-detector heuristic aggregation (`HeuristicDetector`), YARA rule scanning (`YARADetector`), PEiD signature matching (`SignatureDetector`), and Capstone entry-point analysis (`EntryPointDetector`).
- Automated UPX unpacking (`UPXUnpacker`) and post-unpack verification (`UnpackVerifier`).
- Multi-format reporting in JSON, CSV, Markdown, and HTML.

## [0.1.0] - 2026-07-16

### Added
- Initial architecture, `PEContext` blackboard state, `PEParser` wrapper, `EntropyDetector`, `SectionDetector`, `IATDetector`, `PEStructureDetector`, and Click CLI skeleton.
