"""Tests for henry-mcp.

Fixtures are generated in-memory or via the system compiler; no user-owned
EXE/APK files are required.
"""

import os
import platform
import shutil
import struct
import subprocess
import sys
import types
import zipfile

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))

from henry_mcp.analyzer import Analyzer
from henry_mcp.formats import FormatError, detect_format, inspect_file

GCC = shutil.which("gcc") or shutil.which("cc")
HOST_ABI = {
    "x86_64": "x86_64",
    "amd64": "x86_64",
    "aarch64": "arm64-v8a",
    "arm64": "arm64-v8a",
    "armv7l": "armeabi-v7a",
    "armv8l": "armeabi-v7a",
    "i686": "x86",
    "i386": "x86",
}.get(platform.machine().lower())
OTHER_ABI = "x86_64" if HOST_ABI != "x86_64" else "arm64-v8a"
requires_cc = pytest.mark.skipif(
    GCC is None or sys.platform != "linux",
    reason="a Linux C compiler is required for ELF fixtures",
)
requires_abi = pytest.mark.skipif(HOST_ABI is None, reason="unknown host ABI")


# --------------------------------------------------------------------------- #
# Fixtures
# --------------------------------------------------------------------------- #

FIXTURE_DIR = os.path.join(ROOT, "tests", "fixtures")


def _ensure_fixtures():
    os.makedirs(FIXTURE_DIR, exist_ok=True)


def make_pe_exe(path: str) -> str:
    """Write a minimal PE EXE stub (parseable by pefile)."""
    _write_minimal_pe(path, is_dll=False)
    return path


def make_pe_dll(path: str) -> str:
    """Write a minimal PE DLL stub (parseable by pefile)."""
    _write_minimal_pe(path, is_dll=True)
    return path


def _write_minimal_pe(path: str, is_dll: bool) -> None:
    """Write a minimal, parseable PE file (MZ + PE header)."""
    # DOS header + PE signature + COFF + Optional header (392 bytes total)
    pe = bytearray(0x188)
    pe[0:2] = b"MZ"
    struct.pack_into("<H", pe, 0x3C, 0x80)  # e_lfanew -> PE signature at 0x80

    # PE signature at 0x80
    pe[0x80:0x84] = b"PE\x00\x00"

    # COFF header starts at 0x84
    coff_start = 0x84
    machine = 0x8664  # x64
    num_sections = 0
    timestamp = 0
    ptr_symtab = 0
    num_symtab = 0
    sizeof_opt = 0xF0  # PE32+
    characteristics = 0x2000 if is_dll else 0x0002
    struct.pack_into("<HHIIIHH", pe, coff_start,
                     machine, num_sections, timestamp, ptr_symtab,
                     num_symtab, sizeof_opt, characteristics)

    # Optional header starts at 0x84 + 20 = 0x98
    opt_start = coff_start + 20

    struct.pack_into("<H", pe, opt_start, 0x20B)  # magic PE32+
    struct.pack_into("<BB", pe, opt_start + 2, 0, 0)  # linker version
    struct.pack_into("<II", pe, opt_start + 4, 0, 0)  # code/data size
    struct.pack_into("<H", pe, opt_start + 16, 0)  # subsystem
    struct.pack_into("<Q", pe, opt_start + 24, 0x140001000)  # image base
    struct.pack_into("<I", pe, opt_start + 32, 0x1000)  # section alignment
    struct.pack_into("<I", pe, opt_start + 36, 0x200)  # file alignment
    struct.pack_into("<H", pe, opt_start + 40, 6)  # OS version
    struct.pack_into("<H", pe, opt_start + 42, 0)  # image version
    struct.pack_into("<H", pe, opt_start + 44, 0)  # subsystem version
    struct.pack_into("<I", pe, opt_start + 60, 0x1000)  # size of image
    struct.pack_into("<I", pe, opt_start + 64, 0x200)  # size of headers
    struct.pack_into("<I", pe, opt_start + 68, 0)  # checksum
    struct.pack_into("<H", pe, opt_start + 72, 3)  # subsystem = console
    struct.pack_into("<H", pe, opt_start + 74, 0)  # DLL characteristics
    struct.pack_into("<Q", pe, opt_start + 76, 0x1000)  # stack reserve
    struct.pack_into("<Q", pe, opt_start + 84, 0x1000)  # stack commit
    struct.pack_into("<Q", pe, opt_start + 92, 0x1000)  # heap reserve
    struct.pack_into("<Q", pe, opt_start + 100, 0x1000)  # heap commit
    struct.pack_into("<I", pe, opt_start + 108, 0)  # loader flags
    struct.pack_into("<I", pe, opt_start + 112, 16)  # num rva sizes
    # data directories (16 x 8 bytes) - all zero, already padded

    with open(path, "wb") as f:
        f.write(pe)


def make_apk(path: str, abi: str = "arm64-v8a",
             manifest=None, native_entries=None) -> str:
    """Create a minimal APK fixture (ZIP + AndroidManifest.xml)."""
    if manifest is None:
        manifest = (
            '<?xml version="1.0" encoding="utf-8"?>\n'
            '<manifest package="com.example.testapp"\n'
            '  xmlns:android="http://schemas.android.com/apk/res/android"\n'
            '  android:versionCode="1"\n'
            '  android:versionName="1.0"\n'
            '  android:minSdkVersion="21"\n'
            '  android:targetSdkVersion="34">\n'
            '  <uses-permission android:name="android.permission.INTERNET"/>\n'
            '  <uses-permission android:name="android.permission.CAMERA"/>\n'
            '  <application>\n'
            '    <activity android:name=".MainActivity">\n'
            '      <intent-filter>\n'
            '        <action android:name="android.intent.action.MAIN"/>\n'
            '      </intent-filter>\n'
            '    </activity>\n'
            '  </application>\n'
            '</manifest>\n'
        )
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("AndroidManifest.xml", manifest)
        zf.writestr("classes.dex", b"dex\x0a\x00\x00\x00")
        if abi:
            zf.writestr(f"lib/{abi}/libnative.so", b"\x7fELF fake")
        for name, data in (native_entries or {}).items():
            zf.writestr(name, data)
    return path


def make_elf_so(path: str, jni: bool = True, dep_dir: str = None) -> str:
    """Compile a real ELF shared object with the host compiler."""
    if GCC is None:
        raise RuntimeError("no C compiler available")
    source = path + ".c"
    if jni:
        code = (
            "#include <stdint.h>\n"
            "int JNI_OnLoad(void *vm, void *reserved) { (void)vm; (void)reserved; return 0x10006; }\n"
            "int Java_com_example_Native_add(void *env, void *obj, int a, int b) {\n"
            "    (void)env; (void)obj; return a + b;\n"
            "}\n"
        )
    else:
        code = "int plain_add(int a, int b) { return a + b; }\n"
    with open(source, "w") as f:
        f.write(code)
    cmd = [GCC, "-shared", "-fPIC", "-o", path, source]
    if dep_dir:
        cmd += ["-L" + dep_dir, "-Wl,--no-as-needed", "-ldep", "-Wl,-rpath,$ORIGIN"]
    subprocess.run(cmd, check=True, capture_output=True)
    return path


def make_kt(path: str) -> str:
    """Create a Kotlin source fixture."""
    content = (
        'package com.example.testapp\n'
        '\n'
        'import androidx.appcompat.app.AppCompatActivity\n'
        'import android.os.Bundle\n'
        '\n'
        '@JvmStatic\n'
        'fun main(args: Array<String>) {\n'
        '    println("hello")\n'
        '}\n'
        '\n'
        'class Calculator {\n'
        '    fun add(a: Int, b: Int): Int = a + b\n'
        '}\n'
    )
    with open(path, "w") as f:
        f.write(content)
    return path


def make_unsupported(path: str) -> str:
    with open(path, "wb") as f:
        f.write(b"\x7fELF not-a-real-pe-or-apk" * 10)
    return path


# --------------------------------------------------------------------------- #
# Tests
# --------------------------------------------------------------------------- #

def test_detect_pe_exe():
    _ensure_fixtures()
    p = os.path.join(FIXTURE_DIR, "test_exe.exe")
    make_pe_exe(p)
    fmt = detect_format(p)
    assert fmt == "pe", fmt


def test_detect_pe_dll():
    _ensure_fixtures()
    p = os.path.join(FIXTURE_DIR, "test_dll.dll")
    make_pe_dll(p)
    fmt = detect_format(p)
    assert fmt == "pe", fmt


def test_detect_apk():
    _ensure_fixtures()
    p = os.path.join(FIXTURE_DIR, "test.apk")
    make_apk(p)
    fmt = detect_format(p)
    assert fmt == "apk", fmt


def test_detect_kt():
    _ensure_fixtures()
    p = os.path.join(FIXTURE_DIR, "test.kt")
    make_kt(p)
    fmt = detect_format(p)
    assert fmt == "kotlin", fmt


def test_inspect_pe_exe():
    _ensure_fixtures()
    p = os.path.join(FIXTURE_DIR, "inspect_exe.exe")
    make_pe_exe(p)
    info = inspect_file(p)
    assert info["format"] == "pe"
    assert info["file_type"] in ("EXE", "DLL")
    assert info["architecture"] is not None
    assert "dependencies" in info
    assert "exports" in info


def test_inspect_apk():
    _ensure_fixtures()
    p = os.path.join(FIXTURE_DIR, "inspect.apk")
    make_apk(p)
    info = inspect_file(p)
    assert info["format"] == "apk"
    assert info["package_name"] == "com.example.testapp"
    assert info["min_sdk"] == "21"
    assert info["target_sdk"] == "34"
    assert "android.permission.INTERNET" in info["permissions"]
    assert info["dex_count"] == 1
    assert info["native_library_count"] == 1


def test_apk_activity_alias_is_reported_as_entry_point(tmp_path):
    manifest = (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<manifest package="com.example.alias" '
        'xmlns:android="http://schemas.android.com/apk/res/android">'
        '<application>'
        '<activity android:name=".MainActivity"/>'
        '<activity-alias android:name=".Launcher" android:targetActivity=".MainActivity">'
        '<intent-filter>'
        '<action android:name="android.intent.action.MAIN"/>'
        '</intent-filter>'
        '</activity-alias>'
        '</application>'
        '</manifest>'
    )
    apk = make_apk(str(tmp_path / "alias.apk"), abi="", manifest=manifest)

    info = inspect_file(apk)

    assert ".Launcher" in info["activities"]
    assert ".Launcher" in info["entry_points"]


def test_inspect_kt():
    _ensure_fixtures()
    p = os.path.join(FIXTURE_DIR, "inspect.kt")
    make_kt(p)
    info = inspect_file(p)
    assert info["format"] == "kotlin"
    assert info["package"] == "com.example.testapp"
    assert info["class_count"] >= 1
    assert info["function_count"] >= 1


def test_unsupported_format():
    _ensure_fixtures()
    p = os.path.join(FIXTURE_DIR, "unsupported.bin")
    make_unsupported(p)
    try:
        inspect_file(p)
        assert False, "expected FormatError"
    except FormatError:
        pass


def test_pair_pe_same_arch():
    _ensure_fixtures()
    exe = os.path.join(FIXTURE_DIR, "pair_exe.exe")
    dll = os.path.join(FIXTURE_DIR, "pair_dll.dll")
    make_pe_exe(exe)
    make_pe_dll(dll)
    a = Analyzer()
    result = a.analyze_pair(exe, dll)
    assert result["format"] == "pair"
    fields = {f["field"] for f in result["findings"]}
    assert "architecture_match" in fields
    arch_f = [f for f in result["findings"] if f["field"] == "architecture_match"][0]
    assert arch_f["inferred_value"] == "architectures match"


def test_pair_apk_pe():
    """APK + PE pair should be flagged as incompatible."""
    _ensure_fixtures()
    apk = os.path.join(FIXTURE_DIR, "pair_apk.apk")
    pe = os.path.join(FIXTURE_DIR, "pair_pe.dll")
    make_apk(apk)
    make_pe_dll(pe)
    a = Analyzer()
    result = a.analyze_pair(apk, pe)
    assert result["format"] == "pair"
    fields = {f["field"] for f in result["findings"]}
    assert "format_pair" in fields
    assert "native_abi_match" in fields


def test_predict_failure_scenarios_pe():
    _ensure_fixtures()
    exe = os.path.join(FIXTURE_DIR, "pred_exe.exe")
    dll = os.path.join(FIXTURE_DIR, "pred_dll.dll")
    make_pe_exe(exe)
    make_pe_dll(dll)
    a = Analyzer()
    result = a.predict_failure_scenarios(exe, dll)
    assert "scenarios" in result
    assert isinstance(result["scenarios"], list)
    assert len(result["scenarios"]) >= 1


def test_pe_loader_warning_only_without_loader_imports():
    analyzer = Analyzer()
    app = {"imports": [{"dll": "kernel32.dll", "functions": ["LoadLibraryW"]}]}
    module = {"architecture": "x64 (amd64)", "dependencies": [], "export_count": 1}
    scenarios = analyzer._pe_failure_scenarios(app, module)
    assert not any("loading mechanism" in scenario["title"] for scenario in scenarios)

    app["imports"] = [{"dll": "user32.dll", "functions": ["MessageBoxW"]}]
    scenarios = analyzer._pe_failure_scenarios(app, module)
    assert any("loading mechanism" in scenario["title"] for scenario in scenarios)


def test_predict_failure_scenarios_apk_pe():
    """APK + PE should produce a cross-platform failure scenario."""
    _ensure_fixtures()
    apk = os.path.join(FIXTURE_DIR, "pred_apk.apk")
    pe = os.path.join(FIXTURE_DIR, "pred_pe.dll")
    make_apk(apk)
    make_pe_dll(pe)
    a = Analyzer()
    result = a.predict_failure_scenarios(apk, pe)
    assert "scenarios" in result
    assert len(result["scenarios"]) >= 1
    titles = [s["title"] for s in result["scenarios"]]
    assert any("PE" in t or "pe" in t.lower() for t in titles)


def test_explain_finding_roundtrip():
    """A finding produced by inspect_file should be explainable by ID."""
    _ensure_fixtures()
    p = os.path.join(FIXTURE_DIR, "explain.exe")
    make_pe_exe(p)
    a = Analyzer()
    result = a.inspect_file(p)
    # Find a finding ID from the report
    finding_id = None
    for f in result.get("findings", []):
        if f.get("field") == "architecture":
            finding_id = f["id"]
            break
    assert finding_id is not None, "no architecture finding produced"
    explained = a.explain_finding(finding_id)
    assert explained["finding_id"] == finding_id
    assert explained["field"] == "architecture"


def test_explain_failure_scenario_roundtrip():
    """Scenario findings are persisted so their IDs can be explained too."""
    _ensure_fixtures()
    exe = os.path.join(FIXTURE_DIR, "explain_scenario.exe")
    dll = os.path.join(FIXTURE_DIR, "explain_scenario.dll")
    make_pe_exe(exe)
    make_pe_dll(dll)
    analyzer = Analyzer()
    result = analyzer.predict_failure_scenarios(exe, dll)
    finding_id = result["findings"][0]["id"]
    explained = analyzer.explain_finding(finding_id)
    assert explained["finding_id"] == finding_id
    assert explained["field"] == "failure_scenarios"


def test_explain_finding_nonexistent():
    a = Analyzer()
    result = a.explain_finding("nonexistent")
    assert "error" in result


def test_reset_clears_findings():
    _ensure_fixtures()
    p = os.path.join(FIXTURE_DIR, "reset.exe")
    make_pe_exe(p)
    a = Analyzer()
    a.inspect_file(p)
    assert len(a.store._findings) > 0
    cleared = a.reset()
    assert cleared["cleared_findings"] > 0
    assert len(a.store._findings) == 0


def test_low_confidence_no_evidence():
    _ensure_fixtures()
    p = os.path.join(FIXTURE_DIR, "lowconf.kt")
    make_kt(p)
    with open(p, "w") as f:
        f.write("fun foo() {}\n")
    info = inspect_file(p)
    assert info["package"] is None


def test_pagination():
    from henry_mcp.reports import paginate
    items = list(range(25))
    page = paginate(items, limit=10, offset=0)
    assert page["total"] == 25
    assert page["returned"] == 10
    assert page["offset"] == 0
    assert page["has_more"] is True
    page2 = paginate(items, limit=10, offset=20)
    assert page2["returned"] == 5
    assert page2["has_more"] is False


def test_file_not_modified():
    """Verify the analyzer does not modify input files."""
    _ensure_fixtures()
    p = os.path.join(FIXTURE_DIR, "readonly.exe")
    make_pe_exe(p)
    with open(p, "rb") as f:
        before = f.read()
    size_before = os.path.getsize(p)
    mtime_before = os.path.getmtime(p)

    a = Analyzer()
    a.inspect_file(p)
    a.analyze_pair(p, p)

    with open(p, "rb") as f:
        after = f.read()
    assert before == after, "file content was modified"
    assert os.path.getsize(p) == size_before
    assert os.path.getmtime(p) == mtime_before


def test_oversized_file_rejected():
    _ensure_fixtures()
    p = os.path.join(FIXTURE_DIR, "oversized.bin")
    with open(p, "wb") as f:
        f.write(b"\x00" * (250 * 1024 * 1024))  # 250 MB > 200 MB limit
    try:
        detect_format(p)
        assert False, "expected FormatError for oversized file"
    except FormatError:
        pass
    finally:
        os.remove(p)


def test_empty_file_rejected():
    _ensure_fixtures()
    p = os.path.join(FIXTURE_DIR, "empty.bin")
    with open(p, "wb") as f:
        f.write(b"")
    try:
        detect_format(p)
        assert False, "expected FormatError for empty file"
    except FormatError:
        pass
    finally:
        os.remove(p)


def test_nonexistent_file_rejected():
    try:
        detect_format("/no/such/file.exe")
        assert False, "expected FormatError for nonexistent file"
    except FormatError:
        pass


def test_inspect_file_pagination():
    """Test that inspect_file paginates findings."""
    _ensure_fixtures()
    p = os.path.join(FIXTURE_DIR, "pag_exe.exe")
    make_pe_exe(p)
    a = Analyzer()

    # First page
    result = a.inspect_file(p, limit=2, offset=0)
    assert "pagination" in result
    assert result["pagination"]["limit"] == 2
    assert result["pagination"]["offset"] == 0
    assert result["pagination"]["returned"] <= 2
    assert result["pagination"]["total"] > 0
    assert len(result["findings"]) <= 2

    # Second page (if there are more findings)
    if result["pagination"]["has_more"]:
        result2 = a.inspect_file(p, limit=2, offset=2)
        assert result2["pagination"]["offset"] == 2
        assert len(result2["findings"]) <= 2


def test_analyze_pair_pagination():
    """Test that analyze_pair paginates findings."""
    _ensure_fixtures()
    exe = os.path.join(FIXTURE_DIR, "pag_exe.exe")
    dll = os.path.join(FIXTURE_DIR, "pag_dll.dll")
    make_pe_exe(exe)
    make_pe_dll(dll)
    a = Analyzer()

    result = a.analyze_pair(exe, dll, limit=1, offset=0)
    assert "pagination" in result
    assert result["pagination"]["limit"] == 1
    assert result["pagination"]["returned"] <= 1
    assert len(result["findings"]) <= 1


def test_predict_failure_scenarios_pagination():
    """Test that predict_failure_scenarios paginates scenarios."""
    _ensure_fixtures()
    exe = os.path.join(FIXTURE_DIR, "pag_exe2.exe")
    dll = os.path.join(FIXTURE_DIR, "pag_dll2.dll")
    make_pe_exe(exe)
    make_pe_dll(dll)
    a = Analyzer()

    result = a.predict_failure_scenarios(exe, dll, limit=1, offset=0)
    assert "pagination" in result
    assert result["pagination"]["limit"] == 1
    assert result["pagination"]["returned"] <= 1
    assert len(result["scenarios"]) <= 1


# --------------------------------------------------------------------------- #
# ELF (.so) support
# --------------------------------------------------------------------------- #

@requires_cc
def test_detect_and_inspect_elf_so(tmp_path):
    so = make_elf_so(str(tmp_path / "libnative.so"))
    assert detect_format(so) == "elf"

    info = inspect_file(so)
    assert info["format"] == "elf"
    assert info["is_shared_object"] is True
    assert info["architecture"]
    assert info["machine_hex"]
    assert info["endianness"] in ("little", "big")
    assert info["export_count"] >= 2
    assert "JNI_OnLoad" in info["jni_symbols"]
    assert any(s.startswith("Java_") for s in info["jni_symbols"])
    assert info["has_jni_onload"] is True


@requires_cc
def test_inspect_invalid_elf_rejected(tmp_path):
    p = tmp_path / "broken.so"
    p.write_bytes(b"\x7fELF" + b"\x00" * 32)
    with pytest.raises(FormatError):
        inspect_file(str(p))


@requires_cc
@requires_abi
def test_apk_reports_native_abis(tmp_path):
    apk = make_apk(str(tmp_path / "abis.apk"), abi=HOST_ABI)
    info = inspect_file(apk)
    assert info["native_abis"] == [HOST_ABI]
    assert info["native_library_count"] == 1


@requires_cc
@requires_abi
def test_pair_apk_elf_abi_match(tmp_path):
    so = make_elf_so(str(tmp_path / "libnative.so"))
    apk = make_apk(str(tmp_path / "match.apk"), abi=HOST_ABI)
    result = Analyzer().analyze_pair(apk, so)
    fields = {f["field"]: f for f in result["findings"]}
    assert "native_abi_match" in fields
    assert "present in the APK" in fields["native_abi_match"]["inferred_value"]
    assert fields["integration_condition"]["observed_value"]["already_packaged"] is True
    assert "jni_entry_points" in fields
    assert "JNI entry points detected" in fields["jni_entry_points"]["inferred_value"]


@requires_cc
@requires_abi
def test_pair_apk_elf_abi_mismatch(tmp_path):
    so = make_elf_so(str(tmp_path / "libnative.so"))
    apk = make_apk(str(tmp_path / "mismatch.apk"), abi=OTHER_ABI)
    result = Analyzer().analyze_pair(apk, so)
    fields = {f["field"]: f for f in result["findings"]}
    assert "missing from the APK" in fields["native_abi_match"]["inferred_value"]

    scenarios = Analyzer().predict_failure_scenarios(apk, so)["scenarios"]
    titles = {s["title"] for s in scenarios}
    assert "Native ABI mismatch between APK and ELF module" in titles


@requires_cc
@requires_abi
def test_apk_elf_packaging_is_abi_specific(tmp_path):
    so = make_elf_so(str(tmp_path / "libnative.so"))
    other = OTHER_ABI
    apk = make_apk(
        str(tmp_path / "wrong_abi.apk"),
        abi=other,
        native_entries={"nested/libnative.so": b"not an APK native path"},
    )
    result = Analyzer().analyze_pair(apk, so)
    integration = next(f for f in result["findings"] if f["field"] == "integration_condition")
    assert integration["observed_value"]["already_packaged"] is False
    info = inspect_file(apk)
    assert info["native_library_count"] == 1
    assert info["native_libraries"] == [f"lib/{other}/libnative.so"]


@requires_cc
@requires_abi
def test_apk_membership_checks_use_native_libraries_beyond_display_limit(tmp_path):
    so = make_elf_so(str(tmp_path / "libtarget.so"))
    entries = {f"lib/{HOST_ABI}/lib{index:03d}.so": b"fake" for index in range(100)}
    entries[f"lib/{HOST_ABI}/libtarget.so"] = b"fake"
    apk = make_apk(str(tmp_path / "many-libs.apk"), abi="", native_entries=entries)

    info = inspect_file(apk)
    assert info["native_library_count"] == 101
    assert f"lib/{HOST_ABI}/libtarget.so" in info["native_libraries"]

    result = Analyzer().analyze_pair(apk, so)
    integration = next(f for f in result["findings"] if f["field"] == "integration_condition")
    assert integration["observed_value"]["already_packaged"] is True


@requires_cc
@requires_abi
def test_predict_apk_elf_missing_jni(tmp_path):
    so = make_elf_so(str(tmp_path / "libnative.so"), jni=False)
    apk = make_apk(str(tmp_path / "nojni.apk"), abi=HOST_ABI)
    result = Analyzer().predict_failure_scenarios(apk, so)
    titles = {s["title"] for s in result["scenarios"]}
    assert "No JNI entry points exported" in titles


@requires_cc
@requires_abi
def test_predict_apk_elf_missing_dependency(tmp_path):
    dep_src = tmp_path / "dep.c"
    dep_src.write_text("int dep_value(void) { return 42; }\n")
    subprocess.run([GCC, "-shared", "-fPIC", "-o", str(tmp_path / "libdep.so"),
                    str(dep_src)], check=True, capture_output=True)
    so = make_elf_so(str(tmp_path / "libnative.so"), dep_dir=str(tmp_path))
    info = inspect_file(so)
    assert "libdep.so" in info["needed"]

    apk = make_apk(str(tmp_path / "nodep.apk"), abi=HOST_ABI)
    result = Analyzer().predict_failure_scenarios(apk, so)
    titles = {s["title"] for s in result["scenarios"]}
    assert "Native dependency not packaged in the APK" in titles


def test_apk_binary_manifest_fallback(tmp_path):
    binary_manifest = b"\x03\x00\x08\x00" + b"not-xml\x00\x01\x02" * 4
    apk = make_apk(str(tmp_path / "binary.apk"), abi="",
                   manifest=binary_manifest)
    info = inspect_file(apk)
    assert info["format"] == "apk"
    assert info["manifest_parsed"] is False
    assert info["manifest_source"] == "binary-regex"
    assert info["manifest_warnings"]


def test_apk_binary_manifest_androguard(tmp_path, monkeypatch):
    xml = (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android" '
        'package="com.example.binary" android:minSdkVersion="23"/>'
    )

    class AXMLPrinter:
        def __init__(self, data):
            self.data = data

        def get_xml(self):
            return xml

    androguard = types.ModuleType("androguard")
    core = types.ModuleType("androguard.core")
    axml = types.ModuleType("androguard.core.axml")
    axml.AXMLPrinter = AXMLPrinter
    core.axml = axml
    androguard.core = core
    monkeypatch.setitem(sys.modules, "androguard", androguard)
    monkeypatch.setitem(sys.modules, "androguard.core", core)
    monkeypatch.setitem(sys.modules, "androguard.core.axml", axml)

    binary_manifest = b"\x03\x00\x08\x00" + b"not-xml\x00\x01\x02" * 4
    apk = make_apk(str(tmp_path / "andro.apk"), abi="",
                   manifest=binary_manifest)
    info = inspect_file(apk)
    assert info["manifest_parsed"] is True
    assert info["manifest_source"] == "binary-android"
    assert info["package_name"] == "com.example.binary"
    assert info["min_sdk"] == "23"


def test_apk_binary_manifest_reads_uses_sdk_and_keeps_activities(tmp_path, monkeypatch):
    xml = (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android" '
        'package="com.example.realistic">'
        '<uses-sdk android:minSdkVersion="24" android:targetSdkVersion="36"/>'
        '<application>'
        '<activity android:name="com.example.MainActivity"/>'
        '<service android:name="com.example.SyncService"/>'
        '</application>'
        '</manifest>'
    )

    class AXMLPrinter:
        def __init__(self, data):
            self.data = data

        def get_xml(self):
            return xml

    androguard = types.ModuleType("androguard")
    core = types.ModuleType("androguard.core")
    axml = types.ModuleType("androguard.core.axml")
    axml.AXMLPrinter = AXMLPrinter
    core.axml = axml
    androguard.core = core
    monkeypatch.setitem(sys.modules, "androguard", androguard)
    monkeypatch.setitem(sys.modules, "androguard.core", core)
    monkeypatch.setitem(sys.modules, "androguard.core.axml", axml)

    apk = make_apk(str(tmp_path / "realistic-binary.apk"), abi="", manifest=b"binary")
    info = inspect_file(apk)

    assert info["min_sdk"] == "24"
    assert info["target_sdk"] == "36"
    assert info["activities"] == ["com.example.MainActivity"]
    assert info["services"] == ["com.example.SyncService"]
