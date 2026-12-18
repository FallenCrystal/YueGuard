"""Native Android build, unit test, APK ZIP, JUnit XML, and aapt2 inspection helpers."""

from __future__ import annotations

import os
import shutil
import subprocess
import time
import xml.etree.ElementTree as ET
import zipfile
from dataclasses import dataclass
from pathlib import Path

from harness.config import discover_aapt2 as _discover_aapt2


def discover_aapt2(android_home: Path | str | None = None) -> Path | None:
    """Discover the highest versioned aapt2 binary under ANDROID_HOME/build-tools."""
    return _discover_aapt2(android_home)


def resolve_gradle_cmd(android_dir: Path | str) -> list[str]:
    """Prefer executable ./gradlew inside android_dir, else fall back to `gradle` on PATH."""
    root = Path(android_dir)
    gradlew = root / "gradlew"
    if gradlew.is_file() and os.access(gradlew, os.X_OK):
        return [str(gradlew)]
    gradle_bin = shutil.which("gradle")
    if gradle_bin:
        return [gradle_bin]
    raise FileNotFoundError(
        f"Neither executable '{gradlew}' nor 'gradle' on PATH was found."
    )


@dataclass(frozen=True)
class ApkZipReport:
    """Structural ZIP inspection of an Android APK archive."""

    apk_path: Path
    size_bytes: int
    entry_count: int
    has_android_manifest: bool
    has_classes_dex: bool
    dex_files: tuple[str, ...]
    native_so_files: tuple[str, ...]
    has_native_so: bool
    entries: tuple[str, ...]

    @property
    def has_ndk_libs(self) -> bool:
        """Alias for `has_native_so`."""
        return self.has_native_so


@dataclass(frozen=True)
class JUnitTestCase:
    """Single parsed JUnit XML `<testcase>` record."""

    suite_name: str
    classname: str
    name: str
    time_sec: float
    status: str  # "passed" | "failed" | "error" | "skipped"
    message: str = ""


@dataclass(frozen=True)
class JUnitReport:
    """Aggregated JUnit XML results across all TEST-*.xml files in a directory."""

    xml_dir: Path
    xml_files: tuple[Path, ...]
    total_tests: int
    failures: int
    errors: int
    skipped: int
    passed: int
    total_time_sec: float
    testcases: tuple[JUnitTestCase, ...]


@dataclass(frozen=True)
class AndroidBuildResult:
    """Result of executing `gradle assembleDebug` plus APK ZIP & aapt2 metadata."""

    android_dir: Path
    command: tuple[str, ...]
    returncode: int
    duration_sec: float
    stdout: str
    stderr: str
    apk_path: Path | None
    zip_report: ApkZipReport | None
    aapt2_path: Path | None
    badging: str | None = None
    permissions: str | None = None


@dataclass(frozen=True)
class AndroidTestResult:
    """Result of executing `gradle testDebugUnitTest` plus parsed JUnit XML report."""

    android_dir: Path
    command: tuple[str, ...]
    returncode: int
    duration_sec: float
    stdout: str
    stderr: str
    junit_dir: Path
    junit_report: JUnitReport | None


def inspect_apk_zip(apk_path: Path | str) -> ApkZipReport:
    """Inspect APK ZIP contents for AndroidManifest.xml, classes.dex, and NDK .so binaries."""
    path = Path(apk_path)
    if not path.is_file():
        raise FileNotFoundError(f"APK file does not exist: {path}")

    with zipfile.ZipFile(path, "r") as zf:
        names = tuple(zf.namelist())

    dex_files = tuple(
        n for n in names if "/" not in n and n.startswith("classes") and n.endswith(".dex")
    )
    native_so_files = tuple(
        n for n in names if n.startswith("lib/") and n.endswith(".so")
    )
    return ApkZipReport(
        apk_path=path,
        size_bytes=path.stat().st_size,
        entry_count=len(names),
        has_android_manifest="AndroidManifest.xml" in names,
        has_classes_dex="classes.dex" in names,
        dex_files=dex_files,
        native_so_files=native_so_files,
        has_native_so=len(native_so_files) > 0,
        entries=names,
    )


def _top_level_suites(elem: ET.Element) -> list[ET.Element]:
    if elem.tag == "testsuite":
        return [elem]
    suites: list[ET.Element] = []
    for child in elem:
        if child.tag == "testsuite":
            suites.append(child)
        elif child.tag == "testsuites":
            suites.extend(_top_level_suites(child))
    return suites


def _opt_int_attr(elem: ET.Element, key: str) -> int:
    raw = elem.attrib.get(key)
    if raw is None or not raw.strip():
        return 0
    try:
        return int(raw)
    except ValueError:
        return 0


def _parse_suite_recursive(
    suite: ET.Element,
    default_name: str,
    out_testcases: list[JUnitTestCase],
) -> tuple[int, int, int, int, float]:
    """Recursively parse `<testsuite>` and nested `<testsuite>` elements without double-counting."""
    suite_name = suite.attrib.get("name", default_name)

    direct_total = 0
    direct_failures = 0
    direct_errors = 0
    direct_skipped = 0
    direct_tc_time = 0.0

    for tc in suite.findall("testcase"):
        direct_total += 1
        classname = tc.attrib.get("classname", suite_name)
        name = tc.attrib.get("name", "")
        try:
            tc_time = float(tc.attrib.get("time", "0") or 0.0)
        except ValueError:
            tc_time = 0.0
        direct_tc_time += tc_time

        fail_el = tc.find("failure")
        err_el = tc.find("error")
        skip_el = tc.find("skipped")
        if fail_el is not None:
            status = "failed"
            direct_failures += 1
            msg = (fail_el.attrib.get("message") or (fail_el.text or "")).strip()
        elif err_el is not None:
            status = "error"
            direct_errors += 1
            msg = (err_el.attrib.get("message") or (err_el.text or "")).strip()
        elif skip_el is not None:
            status = "skipped"
            direct_skipped += 1
            msg = (skip_el.attrib.get("message") or (skip_el.text or "")).strip()
        else:
            status = "passed"
            msg = ""

        out_testcases.append(
            JUnitTestCase(
                suite_name=suite_name,
                classname=classname,
                name=name,
                time_sec=tc_time,
                status=status,
                message=msg,
            )
        )

    nested_total = 0
    nested_failures = 0
    nested_errors = 0
    nested_skipped = 0
    nested_time = 0.0
    for child_suite in suite.findall("testsuite"):
        ct, cf, ce, cs, ctime = _parse_suite_recursive(
            child_suite, suite_name, out_testcases
        )
        nested_total += ct
        nested_failures += cf
        nested_errors += ce
        nested_skipped += cs
        nested_time += ctime

    attr_tests = _opt_int_attr(suite, "tests")
    attr_failures = _opt_int_attr(suite, "failures")
    attr_errors = _opt_int_attr(suite, "errors")
    attr_skipped = _opt_int_attr(suite, "skipped")

    subtree_total = max(attr_tests, direct_total + nested_total)
    subtree_failures = max(attr_failures, direct_failures + nested_failures)
    subtree_errors = max(attr_errors, direct_errors + nested_errors)
    subtree_skipped = max(attr_skipped, direct_skipped + nested_skipped)

    raw_time = suite.attrib.get("time", "")
    if raw_time.strip():
        try:
            subtree_time = float(raw_time)
        except ValueError:
            subtree_time = direct_tc_time + nested_time
    else:
        subtree_time = direct_tc_time + nested_time

    return (
        subtree_total,
        subtree_failures,
        subtree_errors,
        subtree_skipped,
        subtree_time,
    )


def parse_junit_xml_dir(xml_dir: Path | str) -> JUnitReport:
    """Parse all JUnit XML reports (`TEST-*.xml`, fallback `*.xml`) in `xml_dir`."""
    directory = Path(xml_dir)
    if not directory.is_dir():
        raise FileNotFoundError(f"JUnit XML directory does not exist: {directory}")

    xml_files = sorted(directory.glob("TEST-*.xml"))
    if not xml_files:
        xml_files = sorted(directory.glob("*.xml"))

    total_tests = 0
    failures = 0
    errors = 0
    skipped = 0
    total_time = 0.0
    testcases: list[JUnitTestCase] = []

    for xml_file in xml_files:
        tree = ET.parse(xml_file)
        for suite in _top_level_suites(tree.getroot()):
            st, sf, se, ss, stime = _parse_suite_recursive(
                suite, xml_file.stem, testcases
            )
            total_tests += st
            failures += sf
            errors += se
            skipped += ss
            total_time += stime

    passed = max(0, total_tests - failures - errors - skipped)
    return JUnitReport(
        xml_dir=directory,
        xml_files=tuple(xml_files),
        total_tests=total_tests,
        failures=failures,
        errors=errors,
        skipped=skipped,
        passed=passed,
        total_time_sec=total_time,
        testcases=tuple(testcases),
    )


def _run_aapt2(
    args: list[str],
    *,
    aapt2_path: Path | str | None = None,
    timeout_sec: float = 30.0,
) -> str:
    binary = Path(aapt2_path) if aapt2_path is not None else discover_aapt2()
    if binary is None or not binary.is_file():
        raise FileNotFoundError(
            "aapt2 binary not found. Set ANDROID_HOME or YUEGUARD_AAPT2_PATH."
        )
    proc = subprocess.run(
        [str(binary), *args],
        capture_output=True,
        text=True,
        timeout=timeout_sec,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"aapt2 failed (rc={proc.returncode}): {' '.join([str(binary), *args])}\n"
            f"stderr: {proc.stderr.strip()}"
        )
    return proc.stdout


def aapt2_dump_badging(
    apk_path: Path | str,
    *,
    include_meta_data: bool = True,
    aapt2_path: Path | str | None = None,
) -> str:
    args = ["dump", "badging"]
    if include_meta_data:
        args.append("--include-meta-data")
    args.append(str(apk_path))
    return _run_aapt2(args, aapt2_path=aapt2_path)


def aapt2_dump_permissions(
    apk_path: Path | str,
    *,
    aapt2_path: Path | str | None = None,
) -> str:
    return _run_aapt2(["dump", "permissions", str(apk_path)], aapt2_path=aapt2_path)


def aapt2_dump_xmltree(
    apk_path: Path | str,
    xml_file: str = "AndroidManifest.xml",
    *,
    aapt2_path: Path | str | None = None,
) -> str:
    return _run_aapt2(
        ["dump", "xmltree", "--file", xml_file, str(apk_path)],
        aapt2_path=aapt2_path,
    )


def aapt2_dump_resources(
    apk_path: Path | str,
    *,
    no_values: bool = False,
    aapt2_path: Path | str | None = None,
) -> str:
    args = ["dump", "resources"]
    if no_values:
        args.append("--no-values")
    args.append(str(apk_path))
    return _run_aapt2(args, aapt2_path=aapt2_path)


def aapt2_dump_packagename(
    apk_path: Path | str,
    *,
    aapt2_path: Path | str | None = None,
) -> str:
    return _run_aapt2(
        ["dump", "packagename", str(apk_path)], aapt2_path=aapt2_path
    ).strip()


def _find_debug_apk(android_dir: Path) -> Path | None:
    preferred = android_dir / "app" / "build" / "outputs" / "apk" / "debug" / "app-debug.apk"
    if preferred.is_file():
        return preferred
    debug_dir = android_dir / "app" / "build" / "outputs" / "apk" / "debug"
    if debug_dir.is_dir():
        apks = sorted(debug_dir.glob("*.apk"))
        if apks:
            return apks[0]
    return None


def run_android_build(
    android_dir: Path | str,
    aapt2_path: Path | str | None = None,
    timeout_sec: float = 300.0,
) -> AndroidBuildResult:
    """Run `gradle assembleDebug` in `android_dir` and inspect the resulting debug APK."""
    root = Path(android_dir)
    if not root.is_dir():
        raise FileNotFoundError(f"Android module directory does not exist: {root}")

    cmd = [*resolve_gradle_cmd(root), "assembleDebug"]
    started = time.monotonic()
    proc = subprocess.run(
        cmd,
        cwd=str(root),
        capture_output=True,
        text=True,
        timeout=timeout_sec,
        check=False,
    )
    duration = time.monotonic() - started

    resolved_aapt2 = Path(aapt2_path) if aapt2_path is not None else discover_aapt2()
    apk_path = _find_debug_apk(root) if proc.returncode == 0 else None
    zip_report = inspect_apk_zip(apk_path) if apk_path is not None else None
    badging: str | None = None
    permissions: str | None = None
    if apk_path is not None and resolved_aapt2 is not None and resolved_aapt2.is_file():
        badging = aapt2_dump_badging(apk_path, aapt2_path=resolved_aapt2)
        permissions = aapt2_dump_permissions(apk_path, aapt2_path=resolved_aapt2)

    return AndroidBuildResult(
        android_dir=root,
        command=tuple(cmd),
        returncode=proc.returncode,
        duration_sec=duration,
        stdout=proc.stdout,
        stderr=proc.stderr,
        apk_path=apk_path,
        zip_report=zip_report,
        aapt2_path=resolved_aapt2,
        badging=badging,
        permissions=permissions,
    )


def run_android_unit_tests(
    android_dir: Path | str,
    timeout_sec: float = 300.0,
) -> AndroidTestResult:
    """Run `gradle testDebugUnitTest` in `android_dir` and parse JUnit XML reports."""
    root = Path(android_dir)
    if not root.is_dir():
        raise FileNotFoundError(f"Android module directory does not exist: {root}")

    cmd = [*resolve_gradle_cmd(root), "testDebugUnitTest"]
    started = time.monotonic()
    proc = subprocess.run(
        cmd,
        cwd=str(root),
        capture_output=True,
        text=True,
        timeout=timeout_sec,
        check=False,
    )
    duration = time.monotonic() - started

    junit_dir = root / "app" / "build" / "test-results" / "testDebugUnitTest"
    junit_report = parse_junit_xml_dir(junit_dir) if junit_dir.is_dir() else None

    return AndroidTestResult(
        android_dir=root,
        command=tuple(cmd),
        returncode=proc.returncode,
        duration_sec=duration,
        stdout=proc.stdout,
        stderr=proc.stderr,
        junit_dir=junit_dir,
        junit_report=junit_report,
    )
