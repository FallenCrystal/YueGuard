"""Tier 2 PIN boundary, 3-strike lockout, isolation, and XSS tests for F12:
Unified Guardian + Guarded Single App & PIN-Protected Mode Switch / Anti-Tamper.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import TYPE_CHECKING

import pytest

from harness.api_client import GuardianContext, PairedDeviceContext, YueGuardAPIClient
from harness.counting_proxy import CountingProxy
from harness.processes import AgentProcess, ServerProcess
from tier2._helpers import (
    find_clickable_nav_destinations,
    login_via_m3_ui,
    poll_until,
    spawn_paired_agent,
    wait_agent_policy_version,
    wait_for_m3_surface_ready,
)

if TYPE_CHECKING:
    from conftest import AuditedPage


def _has_auth_failed_alert(alerts: list[dict[str, object]]) -> bool:
    return any("tamper.auth_failed" in json.dumps(a) for a in alerts)


def test_f12_pin_length_boundaries_3_4_12_13(
    admin_guardian: GuardianContext,
    paired_device: PairedDeviceContext,
) -> None:
    """PIN lengths 0/3/13/256 fail 400; exact boundaries 4 and 12 succeed and validate online."""
    gid = admin_guardian.group_id
    dev_id = paired_device.device_id

    admin_guardian.client.set_protection_pin(gid, "").assert_error(400)
    admin_guardian.client.set_protection_pin(gid, "123").assert_error(400)

    # Exact lower boundary: length 4.
    r4 = admin_guardian.client.set_protection_pin(gid, "1234").assert_status(200).json()
    assert r4["has_protection_pin"] is True
    assert (
        paired_device.client.verify_pin(dev_id, "1234").assert_status(200).json()["valid"]
        is True
    )

    # Exact upper boundary: length 12 replaces previous PIN.
    r12 = (
        admin_guardian.client.set_protection_pin(gid, "123456789012")
        .assert_status(200)
        .json()
    )
    assert r12["has_protection_pin"] is True
    assert (
        paired_device.client.verify_pin(dev_id, "123456789012")
        .assert_status(200)
        .json()["valid"]
        is True
    )
    paired_device.client.verify_pin(dev_id, "1234").assert_error(
        401, code="INVALID_PIN"
    )

    # Outside upper boundary: length 13 and 256 rejected without altering active PIN.
    admin_guardian.client.set_protection_pin(gid, "1234567890123").assert_error(400)
    admin_guardian.client.set_protection_pin(gid, "1" * 256).assert_error(400)

    assert (
        paired_device.client.verify_pin(dev_id, "123456789012")
        .assert_status(200)
        .json()["valid"]
        is True
    )


def test_f12_wrong_pin_attempts_remaining_and_3_strike_lockout_alert(
    admin_guardian: GuardianContext,
    paired_device: PairedDeviceContext,
) -> None:
    """3 wrong PINs trigger 429 PIN_LOCKED (blocking even valid PIN) + critical tamper.auth_failed."""
    gid = admin_guardian.group_id
    dev_id = paired_device.device_id
    admin_guardian.client.set_protection_pin(gid, "246810").assert_status(200)

    with admin_guardian.ws_guardian(auth_mode="header") as gws:
        gws.wait_for_snapshot(timeout=5.0)

        d1 = paired_device.client.verify_pin(dev_id, "000000").assert_error(
            401, code="INVALID_PIN"
        )
        assert d1["attempts_remaining"] == 2

        d2 = paired_device.client.verify_pin(dev_id, "111111").assert_error(
            401, code="INVALID_PIN"
        )
        assert d2["attempts_remaining"] == 1

        r3 = paired_device.client.verify_pin(dev_id, "999999")
        if r3.status == 429:
            d3 = r3.assert_error(429, code="PIN_LOCKED")
            assert d3["retry_after_sec"] > 0
        else:
            d3 = r3.assert_error(401, code="INVALID_PIN")
            assert d3["attempts_remaining"] == 0

        # Subsequent attempt — even with the CORRECT PIN — must be locked with 429 PIN_LOCKED.
        d4 = paired_device.client.verify_pin(dev_id, "246810").assert_error(
            429, code="PIN_LOCKED"
        )
        assert d4["retry_after_sec"] > 0

        # Real-time WS critical tamper.auth_failed alert arrives immediately.
        ws_ev = gws.wait_for_event(
            "alert.created",
            predicate=lambda m: "tamper.auth_failed" in json.dumps(m),
            timeout=5.0,
        )
        assert dev_id in json.dumps(ws_ev)

    alerts = (
        admin_guardian.client.list_alerts(gid, severity="critical", device_id=dev_id)
        .assert_status(200)
        .json()["alerts"]
    )
    assert _has_auth_failed_alert(alerts), (
        f"Expected persisted critical tamper.auth_failed alert, got {alerts!r}"
    )


def test_f12_offline_agent_pin_lockout_and_reconciled_tamper_alert(
    counting_proxy: CountingProxy,
    admin_guardian: GuardianContext,
    agent_factory: Callable[..., AgentProcess],
) -> None:
    """Offline agent enforces 3-strike Argon2id lockout with 0 proxy bytes and reconciles tamper alert."""
    agent, dev_id = spawn_paired_agent(
        admin_guardian,
        counting_proxy.base_url,
        agent_factory,
        device_name="Offline PIN Lockout Agent",
    )
    v_before = int(agent.control.status().assert_status(200).json()["policy_version"])

    admin_guardian.client.set_protection_pin(
        admin_guardian.group_id, "864209"
    ).assert_status(200)
    wait_agent_policy_version(agent, v_before + 1)

    counting_proxy.cut_network()
    snap = counting_proxy.snapshot()

    # Three consecutive wrong PINs offline.
    agent.control.verify_pin("000000").assert_error(401, code="INVALID_PIN")
    agent.control.verify_pin("111111").assert_error(401, code="INVALID_PIN")
    r3 = agent.control.verify_pin("222222")
    if r3.status == 429:
        d3 = r3.assert_error(429, code="PIN_LOCKED")
        assert d3["retry_after_sec"] > 0
    else:
        r3.assert_error(401, code="INVALID_PIN")

    # Even the valid PIN is now locked offline.
    locked = agent.control.verify_pin("864209").assert_error(429, code="PIN_LOCKED")
    assert locked["retry_after_sec"] > 0
    assert counting_proxy.delta_since(snap).total_bytes == 0

    # Restoring network reconciles buffered tamper.auth_failed alert to server.
    counting_proxy.restore_network()
    poll_until(
        lambda: admin_guardian.client.list_alerts(
            admin_guardian.group_id, device_id=dev_id
        )
        .assert_status(200)
        .json()["alerts"],
        _has_auth_failed_alert,
        timeout=8.0,
        desc="reconciled tamper.auth_failed alert after offline PIN lockout",
    )


def test_f12_device_token_and_cross_tenant_pin_isolation(
    admin_guardian: GuardianContext,
    guardian_factory: Callable[..., GuardianContext],
    pair_device_factory: Callable[..., PairedDeviceContext],
    api_client: YueGuardAPIClient,
) -> None:
    """device_token and foreign tenants cannot set or verify another group's protection PIN."""
    dev_a = pair_device_factory(admin_guardian, device_name="PIN Dev A")
    admin_guardian.client.set_protection_pin(
        admin_guardian.group_id, "777777"
    ).assert_status(200)

    family_b = guardian_factory(group_name="Family B PIN")
    assert family_b.is_admin is False
    dev_b = pair_device_factory(family_b, device_name="PIN Dev B")

    # device_token cannot set group PIN (403).
    dev_a.client.set_protection_pin(admin_guardian.group_id, "1111").assert_error(403)

    # Cross-tenant Guardian and device cannot set or verify Family A's PIN (403).
    family_b.client.set_protection_pin(admin_guardian.group_id, "1111").assert_error(403)
    family_b.client.verify_pin(dev_a.device_id, "777777").assert_error(403)
    dev_b.client.verify_pin(dev_a.device_id, "777777").assert_error(403)

    # Unauthenticated -> 401.
    api_client.set_protection_pin(admin_guardian.group_id, "1111").assert_error(401)
    api_client.verify_pin(dev_a.device_id, "777777").assert_error(401)

    # Family A's PIN remains intact and valid.
    assert (
        dev_a.client.verify_pin(dev_a.device_id, "777777")
        .assert_status(200)
        .json()["valid"]
        is True
    )


def test_f12_unconfigured_pin_and_device_unpair_pin_enforcement(
    admin_guardian: GuardianContext,
    paired_device: PairedDeviceContext,
) -> None:
    """Unconfigured PIN rejects verify_pin cleanly; device self-unpair requires matching PIN."""
    dev_id = paired_device.device_id

    # Before any PIN is set, verify_pin must fail with 4xx (never 200 valid=True or 500).
    paired_device.client.verify_pin(dev_id, "1234").assert_error((400, 404, 409))

    admin_guardian.client.set_protection_pin(
        admin_guardian.group_id, "4321"
    ).assert_status(200)

    # Self-unpair omitting PIN or supplying wrong PIN is rejected and leaves device paired.
    paired_device.client.unpair_device(dev_id).assert_error((400, 401, 403))
    assert (
        admin_guardian.client.get_device(dev_id)
        .assert_status(200)
        .json()["presence_state"]
        != "UNPAIRED"
    )
    paired_device.client.unpair_device(dev_id, pin="9999").assert_error((401, 403))
    assert (
        admin_guardian.client.get_device(dev_id)
        .assert_status(200)
        .json()["presence_state"]
        != "UNPAIRED"
    )

    # Valid PIN permits self-unpair -> UNPAIRED.
    res = paired_device.client.unpair_device(dev_id, pin="4321").assert_status(200).json()
    assert res["presence_state"] == "UNPAIRED"


@pytest.mark.ui
def test_f12_xss_payloads_escaped_in_surface_a_dom(
    running_server: ServerProcess,
    guardian_factory: Callable[..., GuardianContext],
    pair_device_factory: Callable[..., PairedDeviceContext],
    audited_page: AuditedPage,
) -> None:
    """XSS payloads in group/user/device/app/app-group names are escaped safely in Surface A DOM."""
    xss_guardian = guardian_factory(
        display_name='<script>window.__xss=2</script>GuardianX',
        group_name='<img src=x onerror="window.__xss=1">FamilyX',
    )
    xss_dev = pair_device_factory(
        xss_guardian,
        device_name='<img src=x onerror="window.__xss=3">PhoneX',
    )
    xss_dev.client.sync_apps(
        xss_dev.device_id,
        [
            {
                "package_id": "com.f12.xssgame",
                "display_name": '<svg/onload="window.__xss=4">GameX',
                "category": "games",
                "is_system_app": False,
                "version_name": "1.0.0",
            }
        ],
    ).assert_status(200)
    xss_guardian.client.create_app_group(
        xss_guardian.group_id,
        '<script>window.__xss=5</script>GroupX',
        ["com.f12.xssgame"],
    ).assert_status(201)

    page, audit = audited_page
    login_via_m3_ui(
        page,
        running_server.base_url,
        "/app",
        xss_guardian.email,
        xss_guardian.password,
    )

    seen_text_chunks: list[str] = []

    def _assert_no_xss_execution() -> None:
        assert page.evaluate("() => window.__xss ?? null") is None
        assert (
            page.evaluate(
                "() => document.querySelectorAll('img[onerror], svg[onload]').length"
            )
            == 0
        )
        assert (
            page.evaluate(
                "() => Array.from(document.scripts).some("
                "s => (s.textContent || '').includes('window.__xss'))"
            )
            is False
        )
        seen_text_chunks.append(page.evaluate("() => document.body.innerText || ''"))

    _assert_no_xss_execution()

    # Traverse visible accessible navigation destinations to inspect rendered fleet/app views.
    dests = find_clickable_nav_destinations(page)
    assert len(dests) > 0, "Expected visible clickable navigation destinations on Surface A"
    for idx in range(min(len(dests), 6)):
        items = find_clickable_nav_destinations(page)
        if idx >= len(items):
            break
        items[idx].click()
        wait_for_m3_surface_ready(page)
        page.wait_for_timeout(200)
        _assert_no_xss_execution()

    combined_text = "\n".join(seen_text_chunks)
    assert any(marker in combined_text for marker in ("PhoneX", "FamilyX")), (
        "Expected escaped <img onerror> entity ('PhoneX' or 'FamilyX') to be visibly "
        "rendered in Surface A DOM"
    )
    audit.assert_clean()
