# AI Usage Guide for henry-mcp

This file explains how an AI agent should plan static compatibility analysis with `henry-mcp`, select file pairs, support every finding with evidence, and state limitations correctly.

## 1. Mission

`henry-mcp` is a read-only, evidence-backed static compatibility analyzer. It analyzes PE, APK, ELF, and Kotlin inputs and reports format, architecture/ABI, dependencies, imports/exports, APK manifest metadata, components, and integration conditions.

Henry never executes, injects, or modifies a file. Findings are static observations or explicitly labeled inferences, not runtime guarantees.

## 2. Format selection

Start with `henry_inspect_file` for every individual file.

- APK: package, version, min/target/max SDK, permissions, DEX, native libraries/ABIs, activities, services, receivers, providers, and entry points.
- ELF: architecture, shared-object type, DT_NEEDED, exports, and JNI symbols.
- PE: EXE/DLL type, architecture, imports, exports, and dependencies.
- Kotlin: package, classes, and functions.

Main supported pairings include:

- PE + PE: architecture, imports, exports, and dependency comparison.
- APK + Kotlin: package observations and Kotlin package comparison.
- APK + ELF: ABI compatibility, JNI entry points, SONAME, and packaging conditions.
- APK + PE: Android/Windows format incompatibility.
- APK + APK: use only scenarios actually supported by the implementation; never invent unsupported comparisons.

## 3. Standard APK workflow

1. Confirm that the APK is authorized and will be analyzed statically only.
2. Record SHA-256, source URL, version, and size.
3. Call `henry_inspect_file(path, limit, offset)`.
4. Check `format=apk` and `manifest_source`.
5. If `manifest_parsed` is false, treat package/SDK/component values as low-confidence.
6. Extract `native_abis`, `native_libraries`, `dex_count`, permission count, and entry points.
7. If APK + real ELF `.so` analysis is needed, extract the library to a temporary file without executing it and call `henry_analyze_pair(apk, so)`.
8. Use `henry_predict_failure_scenarios` for ABI mismatch, missing JNI, or missing dependency hypotheses.
9. Use `henry_explain_finding(finding_id)` for important findings.
10. Use `henry_reset` before a new analysis series so old session findings do not contaminate the result.

Do not install, run, sign, or network-connect the APK. Preserve Henry’s “runtime testing required” limitation in the report.

## 4. Binary manifest rules

Use androguard first for binary AXML, then a clearly labeled fallback. `manifest_source=binary-android` and `manifest_parsed=true` provide stronger evidence for package, SDK, and components. `binary-regex` or similar fallback may omit package/SDK values; always report warnings.

Check `minSdkVersion` and `targetSdkVersion` under the `uses-sdk` child element. Verify that real `<activity>` and `<activity-alias>` entries are both retained. If `parentActivity`, `foregroundService`, or another attribute is incorrectly reported as a component, treat it as a parser bug and add a regression test.

## 5. `henry_inspect_file`

This is the first tool for one file. Paginate findings with `limit` and `offset`. Evaluate the `info` object together with findings; do not infer package or ABI from findings alone.

Important fields include:

- `package_name`, `version_name`, `version_code`
- `min_sdk`, `target_sdk`, `max_sdk`
- `permissions`, `permission_count`
- `activities`, `services`, `receivers`, `providers`, `entry_points`
- `native_libraries`, `native_abis`, `dex_count`
- `manifest_parsed`, `manifest_source`, `manifest_warnings`

## 6. `henry_analyze_pair`

For APK + ELF, inspect `native_abi_match` and `integration_condition`. “ABI present” proves packaging compatibility only; JNI binding, Java declarations, load order, and device API compatibility still require separate validation.

For PE + PE, inspect architecture match, module dependencies, and exports. For APK + PE, report direct incompatibility; do not present a Windows DLL as loadable by Android.

## 7. `henry_predict_failure_scenarios`

This tool does not prove a crash. Report title, condition, symptom, cause, evidence, severity, confidence, and validation_needed together. High confidence may describe a static format or ABI fact; it still does not replace runtime testing.

## 8. `henry_explain_finding` and pagination

The finding id must come from an earlier call in the same Analyzer session. If it is missing, rerun the relevant inspect/pair call; never invent an id. For large reports, use `limit`, `offset`, `total`, and `has_more`.

## 9. Security and ethics

- Keep Henry read-only.
- Never execute an APK or binary.
- Do not plan unauthorized game, DRM, or anti-cheat bypass.
- Route file mutations to Forge and follow Forge dry-run/snapshot rules.
- Separate observed values from inferences before labeling permissions or components as security issues.

## 10. Tests and quality checks

After Python changes, run:

```bash
pytest -q
ruff check src tests
mypy src
```

For APK parser changes, run both a synthetic binary-manifest regression test and a read-only smoke test with a real official/authorized APK. Do not hide parser warnings. Real-APK reports must contain a source URL and SHA-256.

## 11. Output standard

Use this order: input/hash, detected format, manifest source, parsed status, metadata, permissions/components, native ABIs, findings, evidence, confidence, limitations, and recommended next tool. Never confuse “analyzed” with “executed and verified.”
