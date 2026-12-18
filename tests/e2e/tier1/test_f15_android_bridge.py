"""Tier 1 — F15: Native Android Unified M3 App & OS Guarded Bridge (`android/`)."""

from __future__ import annotations

import json
import re
from collections.abc import Callable

import pytest

from harness.android_helpers import (
    AndroidBuildResult,
    AndroidTestResult,
    aapt2_dump_badging,
    aapt2_dump_packagename,
    aapt2_dump_permissions,
    aapt2_dump_xmltree,
)
from harness.api_client import GuardianContext, PairedDeviceContext
from harness.processes import AgentProcess, ServerProcess
from tier1._helpers import (
    is_valid_iso8601,
    parse_aapt2_xmltree_elements,
    poll_until,
    wait_agent_ready,
    wait_device_presence,
)


@pytest.mark.android
@pytest.mark.slow
def test_f15_gradle_assemble_debug_produces_valid_apk(
    android_build_result: AndroidBuildResult,
) -> None:
    """`gradle assembleDebug` produces a valid debug APK for `com.yueguard.android` with DEX and Manifest."""
    assert android_build_result.returncode == 0, (
        f"Android assembleDebug failed (rc={android_build_result.returncode}): "
        f"{android_build_result.stderr[-2000:]}"
    )
    assert android_build_result.apk_path is not None
    assert android_build_result.apk_path.is_file()
    assert android_build_result.zip_report is not None
    assert android_build_result.zip_report.size_bytes > 0
    assert android_build_result.zip_report.has_android_manifest is True
    assert android_build_result.zip_report.has_classes_dex is True
    assert len(android_build_result.zip_report.dex_files) >= 1
    assert android_build_result.aapt2_path is not None

    pkg_name = aapt2_dump_packagename(
        android_build_result.apk_path,
        aapt2_path=android_build_result.aapt2_path,
    )
    assert pkg_name == "com.yueguard.android"


@pytest.mark.android
@pytest.mark.slow
def test_f15_apk_manifest_declares_permissions_and_os_components(
    android_build_result: AndroidBuildResult,
) -> None:
    """APK manifest declares usage-stats/internet permissions, AccessibilityService, Standby receiver, and Lock activity."""
    assert android_build_result.returncode == 0
    assert android_build_result.apk_path is not None
    assert android_build_result.aapt2_path is not None

    perms = android_build_result.permissions or aapt2_dump_permissions(
        android_build_result.apk_path,
        aapt2_path=android_build_result.aapt2_path,
    )
    assert "android.permission.PACKAGE_USAGE_STATS" in perms
    assert "android.permission.INTERNET" in perms

    xmltree = aapt2_dump_xmltree(
        android_build_result.apk_path,
        "AndroidManifest.xml",
        aapt2_path=android_build_result.aapt2_path,
    )

    services = parse_aapt2_xmltree_elements(xmltree, "service")
    assert any(
        "BIND_ACCESSIBILITY_SERVICE" in block
        or "android.accessibilityservice.AccessibilityService" in block
        for block in services
    ), f"Expected AccessibilityService <service> declaration in manifest; found {len(services)} services"

    receivers = parse_aapt2_xmltree_elements(xmltree, "receiver")
    assert any(
        re.search(r"standby|screen|idle|power|boot", block, re.I)
        for block in receivers
    ), f"Expected Standby <receiver> declaration in manifest; found {len(receivers)} receivers"

    activities = parse_aapt2_xmltree_elements(xmltree, "activity")
    has_main_launcher = any(
        "android.intent.action.MAIN" in block
        and "android.intent.category.LAUNCHER" in block
        for block in activities
    )
    has_lock_shield = any(
        re.search(r"lock|shield|block", block, re.I) for block in activities
    )
    assert has_main_launcher, "Expected MAIN/LAUNCHER <activity> in AndroidManifest.xml"
    assert has_lock_shield, (
        "Expected dedicated Lock Shield <activity> declaration in AndroidManifest.xml"
    )


@pytest.mark.android
@pytest.mark.slow
def test_f15_apk_zero_ndk_so_binaries_and_valid_sdk_versions(
    android_build_result: AndroidBuildResult,
) -> None:
    """APK strictly contains ZERO NDK `.so` binaries and declares valid minSdk/targetSdk versions."""
    assert android_build_result.returncode == 0
    assert android_build_result.apk_path is not None
    assert android_build_result.zip_report is not None
    assert android_build_result.aapt2_path is not None

    zip_report = android_build_result.zip_report
    assert zip_report.has_native_so is False
    assert zip_report.has_ndk_libs is False
    assert zip_report.native_so_files == ()
    assert all(not entry.lower().endswith(".so") for entry in zip_report.entries)

    badging = android_build_result.badging or aapt2_dump_badging(
        android_build_result.apk_path,
        aapt2_path=android_build_result.aapt2_path,
    )
    assert "native-code:" not in badging

    min_match = re.search(r"(?:minSdkVersion|sdkVersion):'(\d+)'", badging)
    target_match = re.search(r"targetSdkVersion:'(\d+)'", badging)
    assert min_match is not None, (
        f"Missing minSdkVersion/sdkVersion in badging: {badging[:500]!r}"
    )
    assert target_match is not None, (
        f"Missing targetSdkVersion in badging: {badging[:500]!r}"
    )
    min_sdk = int(min_match.group(1))
    target_sdk = int(target_match.group(1))
    assert 21 <= min_sdk <= target_sdk
    assert 30 <= target_sdk <= 36


@pytest.mark.android
@pytest.mark.slow
def test_f15_gradle_unit_tests_pass_with_junit_xml_reports(
    android_test_result: AndroidTestResult,
) -> None:
    """`gradle testDebugUnitTest` executes JVM unit tests with 100% pass rate and JUnit XML reports."""
    assert android_test_result.returncode == 0, (
        f"Android unit tests failed (rc={android_test_result.returncode}): "
        f"{android_test_result.stderr[-2000:]}"
    )
    report = android_test_result.junit_report
    assert report is not None
    assert len(report.xml_files) >= 1
    assert report.total_tests >= 1
    assert report.failures == 0
    assert report.errors == 0
    assert report.skipped == 0
    assert report.passed == report.total_tests


def test_f15_android_platform_pairing_and_api30_last_exit_info_recovery(
    admin_guardian: GuardianContext,
    pair_device_factory: Callable[..., PairedDeviceContext],
) -> None:
    """`platform="android"` pairing + API 30+ `ApplicationExitInfo` `last_exit_info` persists in interruption log."""
    android_dev = pair_device_factory(
        admin_guardian,
        device_name="Pixel-Android-35",
        platform="android",
        app_version="1.0.0",
        capabilities=["app_usage.v1"],
    )
    assert android_dev.device["platform"] == "android"

    with android_dev.ws_device() as ws1:
        ws1.send_hello()
        ws1.recv_type("hello_ack", timeout=5.0)
        wait_device_presence(admin_guardian.client, android_dev.device_id, "ACTIVE")
        ws1.send_client_terminating(reason="app_killed")
        ws1.close()

    wait_device_presence(
        admin_guardian.client,
        android_dev.device_id,
        "INTERRUPTED_KILLED",
        timeout=5.0,
    )

    api30_exit_info = {
        "reason": "REASON_LOW_MEMORY",
        "reason_code": 3,
        "status": 9,
        "description": "lmkd killed com.yueguard.android",
        "timestamp": "2026-12-18T10:00:00Z",
    }
    with android_dev.ws_device() as ws2:
        ws2.send_hello(last_exit_info=api30_exit_info)
        ws2.recv_type("hello_ack", timeout=5.0)
        wait_device_presence(admin_guardian.client, android_dev.device_id, "ACTIVE")

        def _find_android_exit_log() -> dict[str, object] | None:
            items = admin_guardian.client.get_interruptions(
                android_dev.device_id
            ).assert_status(200).json()["interruptions"]
            for entry in items:
                raw_exit = entry.get("last_exit_info")
                if raw_exit and entry.get("recovered_at"):
                    return entry
            return None

        recovered = poll_until(
            _find_android_exit_log,
            timeout=5.0,
            description="Android interruption log carrying API 30+ last_exit_info",
        )
        assert is_valid_iso8601(recovered["recovered_at"])
        assert int(recovered.get("downtime_ms") or 0) >= 0
        raw_exit = recovered["last_exit_info"]
        serialized = raw_exit if isinstance(raw_exit, str) else json.dumps(raw_exit)
        assert "REASON_LOW_MEMORY" in serialized


def test_f15_android_platform_agent_provisions_permissions_and_fleet_metadata(
    running_server: ServerProcess,
    admin_guardian: GuardianContext,
    agent_factory: Callable[..., AgentProcess],
) -> None:
    """`yueguard-agent --platform android` pairs, reports OS permission flags, and surfaces in Fleet Inspector."""
    tok = admin_guardian.client.create_pairing_token(
        admin_guardian.group_id, ttl_sec=600
    ).assert_status(201).json()
    agent = agent_factory(
        running_server.base_url,
        pair_code=tok["code"],
        device_name="Android-Bridge-Sim",
        platform="android",
    )
    status = wait_agent_ready(agent, timeout=10.0)
    device_id = status["device_id"]

    perms = status["permissions"]
    assert isinstance(perms, dict)
    assert perms["usage_stats"] is True
    assert perms["overlay"] is True
    assert perms["accessibility"] is True

    detail = wait_device_presence(admin_guardian.client, device_id, "ACTIVE", timeout=5.0)
    assert detail["platform"] == "android"
    assert detail["presence_state"] == "ACTIVE"

    fleet = admin_guardian.client.admin_fleet().assert_status(200).json()["devices"]
    item = next(
        (d for d in fleet if (d.get("id") or d.get("device_id")) == device_id),
        None,
    )
    assert item is not None
    assert item.get("platform") == "android"
    assert item["presence_state"] == "ACTIVE"
