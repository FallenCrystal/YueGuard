"""Tier 3 pairwise E2E tests: Unified M3 Web App & Native Android Bridge.

Covered feature pairs (2 tests):
- F12+F13: Unified Guardian+Guarded App & PIN-gated mode switch × Authentic @yueguard/m3 system (`@pytest.mark.ui`)
- F06+F15: Native Android APK/Gradle/aapt2 build & unit tests × Android permission & ApplicationExitInfo alerts (`@pytest.mark.android`, `@pytest.mark.slow`)
"""

from __future__ import annotations

import time
from collections.abc import Callable
from typing import TYPE_CHECKING

import pytest

if TYPE_CHECKING:
    from conftest import AuditedPage
from harness import (
    AndroidBuildResult,
    AndroidTestResult,
    GuardianContext,
    PairedDeviceContext,
    ServerProcess,
    aapt2_dump_xmltree,
    assert_light_dark_luminance_flip,
    assert_m3_surface_tokens,
    assert_navigation_bar_layout,
    assert_no_horizontal_overflow,
    assert_surface_container_hierarchy,
    read_m3_color_tokens,
)
from tier3._helpers import (
    assert_navigation_bar_layout_any,
    enter_guarded_mode_ui,
    event_matches,
    login_surface_ui,
    poll_until,
    return_to_guardian_mode_with_pin_ui,
    switch_theme_mode,
    wait_for_spa_ready,
    wait_server_presence,
    wait_ws_event,
)


@pytest.mark.ui
def test_t3_f12_f13_unified_app_role_modes_and_pin_guard_with_m3_design_system(
    running_server: ServerProcess,
    admin_guardian: GuardianContext,
    audited_page: AuditedPage,
) -> None:
    """F12+F13: Unified Guardian/Guarded app & PIN switch preserve authentic M3 tokens, theming & responsive nav."""
    admin_guardian.client.set_protection_pin(
        admin_guardian.group_id, "246810"
    ).assert_status(200)
    pair_tok = (
        admin_guardian.client.create_pairing_token(
            admin_guardian.group_id, ttl_sec=600, label="unified-web-guarded"
        )
        .assert_status(201)
        .json()["code"]
    )

    page, audit = audited_page
    page.set_viewport_size({"width": 390, "height": 844})

    # Verify M3 tokens and zero overflow on initial /app entry before authentication.
    page.goto(f"{running_server.base_url}/app", wait_until="domcontentloaded")
    wait_for_spa_ready(page)
    assert_m3_surface_tokens(page)
    assert_no_horizontal_overflow(page)

    # Sign in to Guardian Mode through accessible ARIA/HTML form controls.
    login_data = login_surface_ui(
        page,
        running_server.base_url,
        surface="app",
        email=admin_guardian.email,
        password=admin_guardian.password,
        entry_path="/app",
    )
    browser_access = str(login_data.get("access_token") or "")
    browser_refresh = str(login_data.get("refresh_token") or "")
    assert browser_access, "Browser login response must include a non-empty access_token"

    # Responsive M3 navigation geometry & zero horizontal overflow across all 3 breakpoints.
    page.set_viewport_size({"width": 390, "height": 844})
    poll_until(
        lambda: assert_navigation_bar_layout(page, "bottom_bar"),
        timeout=2.0,
        desc="Compact 390x844 M3NavigationBar layout",
    )
    assert_no_horizontal_overflow(page)

    page.set_viewport_size({"width": 768, "height": 1024})
    poll_until(
        lambda: assert_navigation_bar_layout(page, "rail"),
        timeout=2.0,
        desc="Medium 768x1024 M3NavigationRail layout",
    )
    assert_no_horizontal_overflow(page)

    page.set_viewport_size({"width": 1280, "height": 800})
    poll_until(
        lambda: assert_navigation_bar_layout_any(page, ("rail", "drawer")),
        timeout=2.0,
        desc="Expanded 1280x800 M3NavigationRail/Drawer layout",
    )
    assert_no_horizontal_overflow(page)

    # Light -> Dark luminance flip, tonal surface container hierarchy, and reload persistence.
    light_colors = switch_theme_mode(page, "light")
    assert_surface_container_hierarchy(light_colors, mode="light", page=page)

    switch_theme_mode(page, "dark")
    page.reload(wait_until="domcontentloaded")
    wait_for_spa_ready(page)

    dark_colors = read_m3_color_tokens(page)
    assert_light_dark_luminance_flip(
        light_colors["--md-sys-color-surface"],
        dark_colors["--md-sys-color-surface"],
        page=page,
    )
    assert_surface_container_hierarchy(dark_colors, mode="dark", page=page)

    # Unified single-app switch to Guarded Mode on Compact mobile viewport:
    # must preserve M3 tokens, persisted Dark theme, zero overflow, and purge Guardian JWT.
    page.set_viewport_size({"width": 390, "height": 844})
    enter_guarded_mode_ui(page, pairing_code=pair_tok)
    assert page.url.startswith(running_server.base_url)
    guarded_tokens = assert_m3_surface_tokens(page)
    assert_light_dark_luminance_flip(
        light_colors["--md-sys-color-surface"],
        guarded_tokens["colors"]["--md-sys-color-surface"],
        page=page,
    )
    assert_no_horizontal_overflow(page)

    # F12 contract: Guardian JWT (access + refresh) must be purged on Guarded Mode entry.
    stored_dump = page.evaluate(
        """() => {
            const vals = [];
            for (let i = 0; i < localStorage.length; i++) {
                vals.push(localStorage.getItem(localStorage.key(i)) || "");
            }
            for (let i = 0; i < sessionStorage.length; i++) {
                vals.push(sessionStorage.getItem(sessionStorage.key(i)) || "");
            }
            if (document.cookie) {
                vals.push(document.cookie);
            }
            return vals.join("\\n");
        }"""
    )
    assert browser_access not in stored_dump, (
        "Browser Guardian access_token remained in storage after entering Guarded Mode"
    )
    if browser_refresh:
        assert browser_refresh not in stored_dump, (
            "Browser Guardian refresh_token remained in storage after entering Guarded Mode"
        )
    assert admin_guardian.access_token not in stored_dump, (
        "Guardian access_token remained in browser storage after entering Guarded Mode"
    )

    # Returning from Guarded Mode to Guardian Mode is gated by Guardian Protection PIN.
    return_to_guardian_mode_with_pin_ui(page, "246810")
    assert_m3_surface_tokens(page)
    assert_no_horizontal_overflow(page)

    # Assert zero pageerror, zero console error, zero HTTP 5xx, and zero external CDN requests.
    audit.assert_clean()


@pytest.mark.android
@pytest.mark.slow
def test_t3_f06_f15_android_apk_and_unit_tests_with_exit_info_and_permission_alerts(
    android_build_result: AndroidBuildResult,
    android_test_result: AndroidTestResult,
    admin_guardian: GuardianContext,
    pair_device_factory: Callable[..., PairedDeviceContext],
) -> None:
    """F06+F15: Native Android APK/Gradle/aapt2 & unit tests integrate with Android exit-info & permission alerts."""
    # 1) Verify native Android debug APK build, zero NDK .so libraries, and manifest components.
    assert android_build_result.returncode == 0, (
        f"gradle assembleDebug failed (rc={android_build_result.returncode}):\n"
        f"{android_build_result.stderr[-2000:]}"
    )
    apk = android_build_result.apk_path
    assert apk is not None and apk.exists(), "Expected compiled debug APK artifact"

    zr = android_build_result.zip_report
    assert zr is not None
    assert zr.has_android_manifest is True
    assert zr.has_classes_dex is True
    assert zr.has_native_so is False
    assert zr.has_ndk_libs is False
    assert zr.native_so_files == ()

    perms_dump = android_build_result.permissions or ""
    manifest_xml = aapt2_dump_xmltree(
        apk, "AndroidManifest.xml", aapt2_path=android_build_result.aapt2_path
    )
    combined_manifest = f"{perms_dump}\n{manifest_xml}"
    assert "android.permission.PACKAGE_USAGE_STATS" in combined_manifest
    assert "android.permission.INTERNET" in combined_manifest
    assert "BIND_ACCESSIBILITY_SERVICE" in manifest_xml
    assert "receiver" in manifest_xml.lower()
    assert "activity" in manifest_xml.lower()

    # 2) Verify native Android JVM unit tests pass cleanly with JUnit XML evidence.
    assert android_test_result.returncode == 0, (
        f"gradle testDebugUnitTest failed (rc={android_test_result.returncode}):\n"
        f"{android_test_result.stderr[-2000:]}"
    )
    jr = android_test_result.junit_report
    assert jr is not None
    assert jr.total_tests > 0
    assert jr.failures == 0
    assert jr.errors == 0
    assert jr.skipped == 0
    assert jr.passed == jr.total_tests

    # 3) Android platform permission revocation + API 30+ ApplicationExitInfo kill/recovery pipeline.
    dev = pair_device_factory(
        admin_guardian,
        device_name="Pixel 9 Pro",
        platform="android",
        capabilities=["app_usage.v1"],
    )
    assert dev.device["platform"] == "android"

    with admin_guardian.ws_guardian() as gws:
        gws.wait_for_snapshot(timeout=5.0)

        with dev.ws_device() as ws1:
            ws1.send_hello(
                connection_id="android-c1",
                permissions={
                    "usage_stats": True,
                    "overlay": True,
                    "accessibility": True,
                },
            )
            ws1.recv_type("hello_ack", timeout=5.0)
            wait_server_presence(admin_guardian, dev.device_id, "ACTIVE", timeout=4.0)

            # Android usage_stats permission revoked -> immediate PERMISSION_REVOKED alert.
            since_perm = len(gws.history)
            ws1.send_state_transition(
                "PERMISSION_REVOKED",
                state_seq=1,
                reason="usage_stats_revoked",
                missing_permissions=["usage_stats"],
            )
            wait_ws_event(
                gws,
                "alert.created",
                lambda m: event_matches(
                    m, device_id=dev.device_id, keywords=("usage_stats",)
                )
                or event_matches(
                    m, device_id=dev.device_id, presence_state="PERMISSION_REVOKED"
                ),
                since_idx=since_perm,
                timeout=5.0,
            )
            wait_server_presence(
                admin_guardian, dev.device_id, "PERMISSION_REVOKED", timeout=4.0
            )

            # Restore Android permissions -> ACTIVE.
            ws1.send_state_transition(
                "ACTIVE",
                state_seq=2,
                reason="permissions_restored",
                missing_permissions=[],
            )
            wait_server_presence(admin_guardian, dev.device_id, "ACTIVE", timeout=4.0)

            # Simulate OS force-stop / LMK abrupt termination -> INTERRUPTED_KILLED after grace window.
            since_kill = len(gws.history)
            ws1.abort_socket()

        wait_ws_event(
            gws,
            "alert.created",
            lambda m: event_matches(
                m, device_id=dev.device_id, presence_state="INTERRUPTED_KILLED"
            )
            or event_matches(m, device_id=dev.device_id, keywords=("killed",)),
            since_idx=since_kill,
            timeout=5.0,
        )
        wait_server_presence(
            admin_guardian, dev.device_id, "INTERRUPTED_KILLED", timeout=4.0
        )

        # Android relaunch reports API 30+ ApplicationExitInfo -> ACTIVE + persistent audit record.
        time.sleep(0.25)
        with dev.ws_device() as ws2:
            ws2.send_hello(
                connection_id="android-c2",
                permissions={
                    "usage_stats": True,
                    "overlay": True,
                    "accessibility": True,
                },
                last_exit_info={
                    "reason": "REASON_USER_STOPPED",
                    "status": 9,
                    "importance": "IMPORTANCE_FOREGROUND",
                    "description": "User force-stopped YueGuard",
                },
            )
            ws2.recv_type("hello_ack", timeout=5.0)
            wait_server_presence(admin_guardian, dev.device_id, "ACTIVE", timeout=4.0)

        interruptions = (
            admin_guardian.client.get_interruptions(dev.device_id)
            .assert_status(200)
            .json()["interruptions"]
        )
        killed_recs = [
            r
            for r in interruptions
            if r.get("state_entered") == "INTERRUPTED_KILLED" and r.get("recovered_at")
        ]
        assert len(killed_recs) >= 1
        assert int(killed_recs[0].get("downtime_ms", 0)) > 0
        assert "REASON_USER_STOPPED" in str(killed_recs[0].get("last_exit_info", ""))
