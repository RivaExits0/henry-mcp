# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed
- MCP error and compatibility contracts.
- Parse binary APK SDK versions and activities.
- Report APK `activity-alias` correctly as an entry point.
- Analyzer report and ABI packaging checks.

### Changed
- MCP smoke test runner uses the active Python environment; documentation
  and AI skill guide updates.

## [0.1.1] - 2026-11-30

### Added
- ELF `.so` inspection via `pyelftools`: architecture, ELF type, class,
  endianness, SONAME, `DT_NEEDED` dependencies, dynamic imports/exports, and
  JNI entry points (`Java_*`, `JNI_OnLoad`).
- APK + ELF pair analysis: compares the module architecture with the APK's
  packaged ABIs, reports JNI symbol coverage, and flags missing non-system
  native dependencies.
- APK inspection now reports `native_abis` (`arm64-v8a`, `armeabi-v7a`,
  `x86`, `x86_64`).
- APK + ELF failure scenarios: ABI mismatch, missing native libraries,
  non-loadable ELF executables, missing JNI exports, and unpackaged deps.
- Compiled binary AndroidManifest.xml (AXML) decoding through optional
  `androguard`, with an explicit partial-parse warning when unavailable.
- Native integration guidance for APK + ELF (packaging path and
  `System.loadLibrary` / `System.load`).
- Ruff and mypy configuration plus a CI lint job.

### Changed
- APK manifest fallback now scans both UTF-8 and UTF-16LE string pools and
  records `manifest_source`, `manifest_parsed`, and `manifest_warnings`.
- Binaries are validated with normalized paths; NUL bytes are rejected.
- Test suite expanded from 25 to 34 tests, including real ELF fixtures built
  with the system C compiler.

### Fixed
- Invalid ELF files now raise a clear `FormatError` instead of leaking parser
  exceptions.
- Removed the unpublished PyPI install instructions and pinned GitHub installs
  to the released tag.

## [0.1.0] - 2026-11-14

### Added
- Initial release of henry-mcp MCP server for static compatibility analysis
- 5 MCP tools: `henry_inspect_file`, `henry_analyze_pair`, `henry_predict_failure_scenarios`, `henry_explain_finding`, `henry_reset`
- Support for Windows PE (EXE/DLL), Android APK, and Kotlin source files
- Compatibility analysis for EXE+DLL, APK+Kotlin, and APK+PE pairs
- Architecture matching, dependency detection, export validation
- Evidence-backed failure scenario prediction with severity/confidence
- Finding explanation with observed vs inferred values
- Pagination support for all analysis tools
- Cross-platform support (Windows/Linux) via `platform_utils.py`
- Comprehensive test suite (25 tests passing)
- CI pipeline (GitHub Actions: ubuntu-latest + windows-latest, Python 3.10/3.11/3.12)

### Security
- Read-only analysis (no execution, injection, or modification)
- Path traversal protection
- Size limits and parse timeouts
- No network access or filesystem scanning beyond user-provided paths

[Unreleased]: https://github.com/RivaExits0/henry-mcp/compare/v0.1.1...HEAD
[0.1.1]: https://github.com/RivaExits0/henry-mcp/releases/tag/v0.1.1
[0.1.0]: https://github.com/RivaExits0/henry-mcp/releases/tag/v0.1.0