"""Tier 2 APK integrity, manifest, JUnit, and Android protocol edge-case tests for F15:
Native Android Unified M3 App & OS Guarded Bridge (android/).
"""

from __future__ import annotations

import json
import re
import time
import uuid
from collections.abc import Callable
from typing import Any

import pytest
import websocket

from harness.android_helpers import (
    AndroidBuildResult,
    AndroidTestResult,
    aapt2_dump_badging,
    aapt2_dump_packagename,
    aapt2_dump_permissions,
    aapt2_dump_xmltree,
    inspect_apk_zip,
)
from harness.api_client import (
    GuardianContext,
    GuardianWSClient,
    PairedDeviceContext,
    WSClosedError,
    YueGuardAPIClient,
)
from harness.crypto_helpers import (
    SUPPORTED_UNLOCK_BUCKETS,
    match_offline_unlock_code,
    verify_offline_unlock_code,
)
from tier2._helpers import (
    iso_utc_offset,
    poll_until,
    wait_device_presence,
    wait_for_slot_safety_margin,
)


@pytest.mark.android
@pytest.mark.slow
def test_f15_apk_zip_and_badging_zero_ndk_valid_sdks(
    android_build_result: AndroidBuildResult,
) -> None:
    """Debug APK contains DEX + manifest, strictly zero NDK .so binaries, and valid SDK levels."""
    assert android_build_result.returncode == 0, (
        f"Gradle assembleDebug failed:\n{android_build_result.stderr}"
    )
    apk = android_build_result.apk_path
    assert apk is not None and apk.is_file(), "Expected compiled debug APK file"

    report = inspect_apk_zip(apk)
    assert report.size_bytes > 0
    assert report.has_android_manifest is True
    assert report.has_classes_dex is True and len(report.dex_files) >= 1
    assert not report.has_native_so, (
        f"Forbidden NDK .so libraries found in APK: {report.native_so_files!r}"
    )
    assert not report.has_ndk_libs
    assert report.native_so_files == ()

    aapt2 = android_build_result.aapt2_path
    badging = aapt2_dump_badging(apk, aapt2_path=aapt2)
    pkg = aapt2_dump_packagename(apk, aapt2_path=aapt2)
    assert pkg == "com.yueguard.android", f"Unexpected APK package name: {pkg!r}"

    min_match = re.search(r"(?:minSdkVersion|sdkVersion):'(\d+)'", badging)
    tgt_match = re.search(r"targetSdkVersion:'(\d+)'", badging)
    assert min_match is not None, f"minSdkVersion/sdkVersion missing from badging:\n{badging}"
    assert tgt_match is not None, f"targetSdkVersion missing from badging:\n{badging}"

    min_sdk = int(min_match.group(1))
    target_sdk = int(tgt_match.group(1))
    assert min_sdk >= 21, f"Expected minSdkVersion >= 21, got {min_sdk}"
    assert target_sdk >= 34, f"Expected targetSdkVersion >= 34, got {target_sdk}"
    assert target_sdk >= min_sdk


@pytest.mark.android
@pytest.mark.slow
def test_f15_apk_manifest_permissions_and_scoped_accessibility_metadata(
    android_build_result: AndroidBuildResult,
) -> None:
    """APK declares required permissions, AccessibilityService binding, and scoped event metadata."""
    assert android_build_result.returncode == 0, (
        f"Gradle assembleDebug failed:\n{android_build_result.stderr}"
    )
    apk = android_build_result.apk_path
    assert apk is not None and apk.is_file()
    aapt2 = android_build_result.aapt2_path

    perms = aapt2_dump_permissions(apk, aapt2_path=aapt2)
    manifest = aapt2_dump_xmltree(apk, "AndroidManifest.xml", aapt2_path=aapt2)

    assert "android.permission.INTERNET" in perms
    assert "android.permission.PACKAGE_USAGE_STATS" in perms
    assert "android.permission.BIND_ACCESSIBILITY_SERVICE" in manifest
    assert "android.accessibilityservice.AccessibilityService" in manifest
    assert "android.accessibilityservice" in manifest

    # Verify compiled res/xml(-v*)/*.xml accessibility config enables TYPE_WINDOW_STATE_CHANGED (not typeAllMask).
    zip_report = inspect_apk_zip(apk)
    xml_entries = [
        e for e in zip_report.entries if re.match(r"^res/xml(?:-[^/]+)?/.*\.xml$", e)
    ]
    assert xml_entries, "Expected at least one compiled res/xml/*.xml entry in APK"

    found_accessibility_xml = False
    for entry in xml_entries:
        tree = aapt2_dump_xmltree(apk, entry, aapt2_path=aapt2)
        if "accessibility-service" in tree:
            found_accessibility_xml = True
            ev_match = re.search(
                r"accessibilityEventTypes\([^)]*\)=\s*(?:\(type\s+0x[0-9a-fA-F]+\))?([^\s]+)",
                tree,
            )
            assert ev_match is not None, (
                f"Accessibility XML {entry} missing accessibilityEventTypes attribute:\n{tree}"
            )
            ev_raw = ev_match.group(1).strip().strip('"')
            ev_lower = ev_raw.lower()
            assert "typeallmask" not in ev_lower and ev_lower != "0xffffffff", (
                f"Accessibility XML {entry} must NOT use unscoped typeAllMask "
                f"(accessibilityEventTypes={ev_raw!r}):\n{tree}"
            )
            try:
                ev_mask = int(ev_raw, 0)
            except ValueError:
                assert "typewindowstatechanged" in ev_lower, (
                    f"Accessibility XML {entry} must enable TYPE_WINDOW_STATE_CHANGED "
                    f"(accessibilityEventTypes={ev_raw!r}):\n{tree}"
                )
            else:
                assert ev_mask != 0xFFFFFFFF and ev_mask != -1, (
                    f"Accessibility XML {entry} must NOT use unscoped 0xffffffff mask:\n{tree}"
                )
                assert (ev_mask & 0x20) != 0, (
                    f"Accessibility XML {entry} must enable TYPE_WINDOW_STATE_CHANGED (0x20), "
                    f"got {ev_raw!r} ({ev_mask:#x}):\n{tree}"
                )

    assert found_accessibility_xml, (
        f"No compiled res/xml/*.xml accessibility-service config found among {xml_entries!r}"
    )


@pytest.mark.android
@pytest.mark.slow
def test_f15_gradle_unit_tests_junit_report_zero_failures_and_skips(
    android_test_result: AndroidTestResult,
) -> None:
    """Android JVM unit tests exit 0 with >0 tests and strictly zero failures, errors, or skips."""
    assert android_test_result.returncode == 0, (
        f"Gradle testDebugUnitTest failed:\n{android_test_result.stderr}"
    )
    report = android_test_result.junit_report
    assert report is not None and len(report.xml_files) >= 1
    assert report.total_tests > 0
    assert report.failures == 0
    assert report.errors == 0
    assert report.skipped == 0
    assert report.passed == report.total_tests
    assert all(tc.status == "passed" for tc in report.testcases)


def test_f15_android_last_exit_info_edge_cases_and_interruption_logs(
    admin_guardian: GuardianContext,
    pair_device_factory: Callable[..., PairedDeviceContext],
    api_client: YueGuardAPIClient,
) -> None:
    """Android platform handles REASON_LOW_MEMORY, REASON_CRASH, {}, explicit null, and 8KB exit info."""
    dev = pair_device_factory(
        admin_guardian, device_name="Pixel-ExitInfo", platform="android"
    )

    def _trigger_abrupt_kill() -> None:
        ws = dev.ws_device()
        try:
            ws.send_hello()
            ws.recv_type("hello_ack", timeout=5.0)
            ws.abort_socket()
        finally:
            ws.close()
        wait_device_presence(admin_guardian, dev.device_id, "INTERRUPTED_KILLED", timeout=5.0)

    # Case 1: API 30+ REASON_LOW_MEMORY recorded in interruption logs on recovery.
    _trigger_abrupt_kill()
    with dev.ws_device() as ws_lmk:
        ws_lmk.send_hello(
            last_exit_info={
                "reason": "REASON_LOW_MEMORY",
                "status": 9,
                "description": "LMK low memory kill",
            }
        )
        ws_lmk.recv_type("hello_ack", timeout=5.0)
        wait_device_presence(admin_guardian, dev.device_id, "ACTIVE")

    poll_until(
        lambda: admin_guardian.client.get_interruptions(dev.device_id)
        .assert_status(200)
        .json()["interruptions"],
        lambda items: "REASON_LOW_MEMORY" in json.dumps(items),
        timeout=5.0,
        desc="REASON_LOW_MEMORY persisted in interruption logs",
    )

    # Case 2: REASON_CRASH recorded in interruption logs on recovery.
    _trigger_abrupt_kill()
    with dev.ws_device() as ws_crash:
        ws_crash.send_hello(
            last_exit_info={
                "reason": "REASON_CRASH",
                "status": 1,
                "description": "Unhandled RuntimeException",
            }
        )
        ws_crash.recv_type("hello_ack", timeout=5.0)
        wait_device_presence(admin_guardian, dev.device_id, "ACTIVE")

    poll_until(
        lambda: admin_guardian.client.get_interruptions(dev.device_id)
        .assert_status(200)
        .json()["interruptions"],
        lambda items: "REASON_CRASH" in json.dumps(items),
        timeout=5.0,
        desc="REASON_CRASH persisted in interruption logs",
    )

    # Case 3: Empty {} last_exit_info object accepted cleanly.
    with dev.ws_device() as ws_empty:
        ws_empty.send_hello(last_exit_info={})
        ws_empty.recv_type("hello_ack", timeout=5.0)

    # Case 4: Explicit JSON `"last_exit_info": null` sent directly via send_json().
    with dev.ws_device() as ws_null:
        ws_null.send_json(
            {
                "type": "hello",
                "connection_id": f"android-null-{uuid.uuid4().hex[:8]}",
                "capabilities": ["app_usage.v1"],
                "policy_version": 0,
                "timezone_offset_min": 0,
                "device_wall_time": iso_utc_offset(0),
                "monotonic_uptime_ms": 1000,
                "permissions": {
                    "usage_stats": True,
                    "overlay": True,
                    "accessibility": True,
                },
                "last_exit_info": None,
            }
        )
        ws_null.recv_type("hello_ack", timeout=5.0)

    # Case 5: Oversized 8KB detail string handled cleanly without crashing the server.
    with dev.ws_device() as ws_huge:
        try:
            ws_huge.send_hello(
                last_exit_info={
                    "reason": "REASON_CRASH_NATIVE",
                    "description": "A" * 8192,
                }
            )
            ws_huge.recv_type("hello_ack", timeout=5.0)
        except (
            WSClosedError,
            ConnectionError,
            websocket.WebSocketConnectionClosedException,
        ):
            # Clean socket close on oversized metadata is acceptable as long as server stays up.
            pass

    api_client.healthz().assert_status(200)
    with dev.ws_device() as ws_after:
        ws_after.send_hello()
        ws_after.recv_type("hello_ack", timeout=5.0)


def test_f15_android_partial_permission_revocations_and_recovery(
    admin_guardian: GuardianContext,
    pair_device_factory: Callable[..., PairedDeviceContext],
) -> None:
    """Revoking usage_stats, overlay, or accessibility individually triggers PERMISSION_REVOKED & recovers."""
    dev = pair_device_factory(
        admin_guardian, device_name="Pixel-Perms", platform="android"
    )

    with admin_guardian.ws_guardian(auth_mode="header") as gws:
        gws.wait_for_snapshot(timeout=5.0)

        with dev.ws_device() as dws:
            dws.send_hello(
                permissions={
                    "usage_stats": True,
                    "overlay": True,
                    "accessibility": True,
                }
            )
            dws.recv_type("hello_ack", timeout=5.0)
            wait_device_presence(admin_guardian, dev.device_id, "ACTIVE")

            def _ws_event_name(msg: dict[str, Any]) -> str:
                return str(msg.get("type") or msg.get("event") or "")

            def _extract_presence_target_state(msg: dict[str, Any]) -> str | None:
                containers: list[dict[str, Any]] = [msg]
                for nested_key in ("payload", "data", "device"):
                    nested = msg.get(nested_key)
                    if isinstance(nested, dict):
                        containers.append(nested)
                for container in containers:
                    for key in ("to_state", "new_state", "presence_state", "state"):
                        val = container.get(key)
                        if isinstance(val, str) and val.strip():
                            return val.strip().upper()
                return None

            def _wait_presence_and_alert_unordered(
                ws: GuardianWSClient,
                device_id: str,
                target_state: str,
                *,
                start_idx: int,
                timeout: float = 5.0,
            ) -> tuple[dict[str, Any], dict[str, Any]]:
                deadline = time.monotonic() + timeout
                while True:
                    ws.recv_all_buffered()
                    presence_ev: dict[str, Any] | None = None
                    alert_ev: dict[str, Any] | None = None
                    for m in ws.history[start_idx:]:
                        ev_name = _ws_event_name(m)
                        if (
                            presence_ev is None
                            and ev_name == "device.presence_changed"
                            and device_id in json.dumps(m)
                            and _extract_presence_target_state(m) == target_state
                        ):
                            presence_ev = m
                        elif (
                            alert_ev is None
                            and ev_name == "alert.created"
                            and device_id in json.dumps(m)
                        ):
                            alert_ev = m
                    if presence_ev is not None and alert_ev is not None:
                        return presence_ev, alert_ev
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise AssertionError(
                            f"Timed out after {timeout:.2f}s waiting for both "
                            f"device.presence_changed({target_state}) and alert.created "
                            f"for device {device_id}; presence_ev={presence_ev!r}, "
                            f"alert_ev={alert_ev!r}, seen={ws.history[start_idx:]!r}"
                        )
                    try:
                        ws.recv_json(timeout=min(remaining, 0.5))
                    except (TimeoutError, json.JSONDecodeError):
                        continue

            def _wait_presence_target(
                ws: GuardianWSClient,
                device_id: str,
                target_state: str,
                *,
                start_idx: int,
                timeout: float = 5.0,
            ) -> dict[str, Any]:
                deadline = time.monotonic() + timeout
                while True:
                    ws.recv_all_buffered()
                    for m in ws.history[start_idx:]:
                        if (
                            _ws_event_name(m) == "device.presence_changed"
                            and device_id in json.dumps(m)
                            and _extract_presence_target_state(m) == target_state
                        ):
                            return m
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise AssertionError(
                            f"Timed out after {timeout:.2f}s waiting for "
                            f"device.presence_changed({target_state}) for device {device_id}; "
                            f"seen={ws.history[start_idx:]!r}"
                        )
                    try:
                        ws.recv_json(timeout=min(remaining, 0.5))
                    except (TimeoutError, json.JSONDecodeError):
                        continue

            seq = 1
            for perm in ("usage_stats", "overlay", "accessibility"):
                alerts_before = len(
                    admin_guardian.client.list_alerts(
                        admin_guardian.group_id, device_id=dev.device_id
                    )
                    .assert_status(200)
                    .json()["alerts"]
                )
                gws.recv_all_buffered()
                rev_start_idx = len(gws.history)

                dws.send_state_transition(
                    "PERMISSION_REVOKED",
                    state_seq=seq,
                    reason=f"{perm}_revoked",
                    missing_permissions=[perm],
                )
                seq += 1

                ev_rev, ev_alert = _wait_presence_and_alert_unordered(
                    gws,
                    dev.device_id,
                    "PERMISSION_REVOKED",
                    start_idx=rev_start_idx,
                    timeout=5.0,
                )
                assert dev.device_id in json.dumps(ev_rev)
                assert dev.device_id in json.dumps(ev_alert)
                poll_until(
                    lambda: admin_guardian.client.list_alerts(
                        admin_guardian.group_id, device_id=dev.device_id
                    )
                    .assert_status(200)
                    .json()["alerts"],
                    lambda items, prev=alerts_before: len(items) > prev,
                    timeout=5.0,
                    desc=f"persisted alert for revoked permission {perm}",
                )
                wait_device_presence(admin_guardian, dev.device_id, "PERMISSION_REVOKED")

                # Restore permission -> ACTIVE.
                gws.recv_all_buffered()
                restore_start_idx = len(gws.history)
                dws.send_state_transition(
                    "ACTIVE",
                    state_seq=seq,
                    reason=f"{perm}_restored",
                    missing_permissions=[],
                )
                seq += 1
                ev_active = _wait_presence_target(
                    gws,
                    dev.device_id,
                    "ACTIVE",
                    start_idx=restore_start_idx,
                    timeout=5.0,
                )
                assert _extract_presence_target_state(ev_active) == "ACTIVE"
                wait_device_presence(admin_guardian, dev.device_id, "ACTIVE")

        # Boot-time hello with a single missing permission (accessibility=False) -> PERMISSION_REVOKED.
        with dev.ws_device() as dws_boot:
            dws_boot.send_hello(
                permissions={
                    "usage_stats": True,
                    "overlay": True,
                    "accessibility": False,
                }
            )
            dws_boot.recv_type("hello_ack", timeout=5.0)
            wait_device_presence(admin_guardian, dev.device_id, "PERMISSION_REVOKED")

        # Re-hello with all permissions restored -> ACTIVE.
        with dev.ws_device() as dws_ok:
            dws_ok.send_hello(
                permissions={
                    "usage_stats": True,
                    "overlay": True,
                    "accessibility": True,
                }
            )
            dws_ok.recv_type("hello_ack", timeout=5.0)
            wait_device_presence(admin_guardian, dev.device_id, "ACTIVE")


def test_f15_android_offline_unlock_bucket_boundaries(
    admin_guardian: GuardianContext,
    pair_device_factory: Callable[..., PairedDeviceContext],
) -> None:
    """Android platform offline unlock accepts 15/30/60 with single-use HMAC and rejects bad buckets."""
    dev = pair_device_factory(
        admin_guardian, device_name="Pixel-Offline", platform="android"
    )
    assert dev.platform == "android"
    assert dev.offline_unlock_secret

    wait_for_slot_safety_margin(15)
    redeemed: set[tuple[int, str]] = set()

    for bucket in SUPPORTED_UNLOCK_BUCKETS:
        data = (
            admin_guardian.client.generate_offline_unlock_code(
                dev.device_id, duration_bucket_min=bucket
            )
            .assert_status(200)
            .json()
        )
        code = data["code"]
        assert len(code) == 8 and code.isascii() and code.isdigit()
        assert data["duration_bucket_min"] == bucket

        matched = match_offline_unlock_code(
            dev.offline_unlock_secret,
            dev.device_id,
            code,
            duration_bucket_min=bucket,
        )
        assert matched is not None and matched.duration_bucket_min == bucket

        # First local verification succeeds and records single-use redemption; replay returns False.
        assert (
            verify_offline_unlock_code(
                dev.offline_unlock_secret,
                dev.device_id,
                code,
                duration_bucket_min=bucket,
                redeemed=redeemed,
                record_redemption=True,
            )
            is True
        )
        assert (
            verify_offline_unlock_code(
                dev.offline_unlock_secret,
                dev.device_id,
                code,
                duration_bucket_min=bucket,
                redeemed=redeemed,
                record_redemption=True,
            )
            is False
        )

    for bad_bucket in (0, -5, -1, 1, 14, 45, 90, 120, 999):
        admin_guardian.client.generate_offline_unlock_code(
            dev.device_id, duration_bucket_min=bad_bucket
        ).assert_error(400)

    # Android device_token cannot self-issue offline unlock codes (403).
    dev.client.generate_offline_unlock_code(dev.device_id, 15).assert_error(403)
