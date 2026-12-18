"""Tier 3 pairwise E2E tests: Auth/Groups, Device Pairing, Presence FSM & Guardian PIN.

Covered feature pairs (3 tests):
- F01+F02: Guard Group RBAC & tenant isolation × Device pairing & scoped tokens
- F01+F12: Guard Group isolation × Guardian Protection PIN & 3-strike tamper lockout
- F02+F05: Device pairing / unpair × 8-state Presence FSM (`connection_id` fencing, `4002`, `4003`)
"""

from __future__ import annotations

import time
from collections.abc import Callable

from harness import (
    GuardianContext,
    PairedDeviceContext,
    WSClosedError,
    WSHandshakeError,
)
from tier3._helpers import event_matches, wait_ws_event


def test_t3_f01_f02_group_role_isolation_with_device_pairing_and_scoped_tokens(
    guardian_factory: Callable[..., GuardianContext],
    pair_device_factory: Callable[..., PairedDeviceContext],
) -> None:
    """F01+F02: Guard Group roles & tenant boundaries govern pairing & device_token scope."""
    owner_a = guardian_factory(display_name="Owner Alpha", group_name="Family Alpha")
    co_guardian_reg = guardian_factory(
        display_name="Co-Guardian Alpha", group_name="Temp Solo Group"
    )
    owner_b = guardian_factory(display_name="Owner Beta", group_name="Family Beta")

    owner_a.client.add_group_member(
        owner_a.group_id, co_guardian_reg.email, role="GUARDIAN"
    ).assert_status(201)

    co_login = (
        owner_a.client.login(co_guardian_reg.email, co_guardian_reg.password)
        .assert_status(200)
        .json()
    )
    co_client = owner_a.client.with_token(co_login["access_token"])

    group_detail = owner_a.client.get_group(owner_a.group_id).assert_status(200).json()
    member_emails = {
        m.get("email") for m in group_detail.get("members", []) if isinstance(m, dict)
    }
    assert owner_a.email in member_emails
    assert co_guardian_reg.email in member_emails

    # Invited co-guardian mints a pairing code for Family Alpha.
    tok = (
        co_client.create_pairing_token(owner_a.group_id, ttl_sec=300, label="study-tablet")
        .assert_status(201)
        .json()
    )
    assert isinstance(tok.get("code"), str) and len(tok["code"]) >= 4
    assert "yueguard://pair" in str(tok.get("qr_uri", ""))

    # Public pairing claim consumes the single-use token and provisions scoped credentials.
    paired = (
        owner_a.client.pair_device(
            tok["code"],
            "Family Alpha Tablet",
            platform="linux",
            capabilities=["app_usage.v1"],
        )
        .assert_status(201)
        .json()
    )
    dev_a_id = paired["device"]["id"]
    dev_a_token = paired["device_token"]
    assert isinstance(dev_a_token, str) and len(dev_a_token) > 10
    assert isinstance(paired.get("offline_unlock_secret"), str) and paired["offline_unlock_secret"]
    assert isinstance(paired.get("policy_bundle"), dict)

    # Single-use replay across the pairing boundary is rejected with 409 PAIRING_CODE_USED.
    owner_a.client.pair_device(tok["code"], "Replay Attempt").assert_error(
        409, "PAIRING_CODE_USED"
    )

    # Both Owner and Co-Guardian share visibility of Family Alpha's paired device.
    owner_ids = {
        d["id"]
        for d in owner_a.client.list_devices(owner_a.group_id)
        .assert_status(200)
        .json()["devices"]
    }
    co_ids = {
        d["id"]
        for d in co_client.list_devices(owner_a.group_id)
        .assert_status(200)
        .json()["devices"]
    }
    assert dev_a_id in owner_ids
    assert dev_a_id in co_ids

    dev_a_client = owner_a.client.with_token(dev_a_token)
    assert dev_a_client.get_device(dev_a_id).assert_status(200).json()["id"] == dev_a_id

    # Pair an isolated device under Family Beta.
    dev_b = pair_device_factory(owner_b, device_name="Family Beta Phone")

    # Cross-tenant Guardian isolation: Family Beta cannot inspect, mint, or unpair Family Alpha.
    owner_b.client.list_devices(owner_a.group_id).assert_error(403)
    owner_b.client.get_device(dev_a_id).assert_error(403)
    owner_b.client.create_pairing_token(owner_a.group_id).assert_error(403)
    owner_b.client.unpair_device(dev_a_id).assert_error(403)

    # Least-privilege device_token isolation: cannot access other devices, group fleet, or admin.
    dev_a_client.get_device(dev_b.device_id).assert_error(403)
    dev_a_client.list_devices(owner_a.group_id).assert_error(403)
    dev_a_client.create_pairing_token(owner_a.group_id).assert_error(403)
    dev_a_client.admin_overview().assert_error(403)

    # Role isolation: non-owner GUARDIAN cannot add members to Family Alpha.
    co_client.add_group_member(
        owner_a.group_id, owner_b.email, role="GUARDIAN"
    ).assert_error(403)

    # Refresh token rotation preserves fleet access while invalidating the consumed refresh token.
    rotated = owner_a.client.refresh(owner_a.refresh_token).assert_status(200).json()
    assert rotated["access_token"]
    assert rotated["refresh_token"] != owner_a.refresh_token
    owner_a.client.refresh(owner_a.refresh_token).assert_error(401)
    rotated_client = owner_a.client.with_token(rotated["access_token"])
    assert rotated_client.get_device(dev_a_id).assert_status(200).json()["id"] == dev_a_id


def test_t3_f01_f12_group_isolation_with_protection_pin_and_lockout_tamper_alert(
    guardian_factory: Callable[..., GuardianContext],
    pair_device_factory: Callable[..., PairedDeviceContext],
) -> None:
    """F01+F12: Group-scoped Protection PIN bumps policy and routes 3-strike tamper alerts privately."""
    fam_a = guardian_factory(display_name="PIN Guardian A", group_name="PIN Family A")
    fam_b = guardian_factory(display_name="PIN Guardian B", group_name="PIN Family B")
    dev_a = pair_device_factory(fam_a, device_name="PIN Guarded A")
    dev_b = pair_device_factory(fam_b, device_name="PIN Guarded B")

    with fam_a.ws_guardian() as ws_a, fam_b.ws_guardian() as ws_b:
        ws_a.wait_for_snapshot(timeout=5.0)
        ws_b.wait_for_snapshot(timeout=5.0)

        # Neither a foreign guardian nor a device token may configure Family A's Protection PIN.
        fam_b.client.set_protection_pin(fam_a.group_id, "999999").assert_error(403)
        dev_a.client.set_protection_pin(fam_a.group_id, "999999").assert_error(403)

        v0 = (
            fam_a.client.get_policy(dev_a.device_id)
            .assert_status(200)
            .json()["policy_version"]
        )

        pin_res = (
            fam_a.client.set_protection_pin(fam_a.group_id, "654321")
            .assert_status(200)
            .json()
        )
        assert pin_res["has_protection_pin"] is True
        assert pin_res.get("pin_updated_at")

        assert fam_a.client.get_group(fam_a.group_id).assert_status(200).json()[
            "has_protection_pin"
        ] is True
        assert fam_b.client.get_group(fam_b.group_id).assert_status(200).json()[
            "has_protection_pin"
        ] is False

        # Setting the group PIN updates policy metadata so guarded devices sync offline PIN hash.
        v1 = (
            fam_a.client.get_policy(dev_a.device_id)
            .assert_status(200)
            .json()["policy_version"]
        )
        assert v1 > v0

        # Valid PIN succeeds for owning device; cross-tenant callers are rejected with 403.
        assert (
            dev_a.client.verify_pin(dev_a.device_id, "654321")
            .assert_status(200)
            .json()["valid"]
            is True
        )
        fam_b.client.verify_pin(dev_a.device_id, "654321").assert_error(403)
        dev_b.client.verify_pin(dev_a.device_id, "654321").assert_error(403)

        # 3-strike wrong PIN triggers lockout (429 PIN_LOCKED) and immediate tamper.auth_failed alert.
        since_a = len(ws_a.history)
        r1 = dev_a.client.verify_pin(dev_a.device_id, "000001").assert_error(
            401, "INVALID_PIN"
        )
        assert r1.get("attempts_remaining") == 2

        r2 = dev_a.client.verify_pin(dev_a.device_id, "000002").assert_error(
            401, "INVALID_PIN"
        )
        assert r2.get("attempts_remaining") == 1

        resp3 = dev_a.client.verify_pin(dev_a.device_id, "000003")
        assert resp3.status in (401, 429), f"Expected 401 or 429 on 3rd failure, got {resp3.status}"
        if resp3.status == 401:
            r3 = resp3.assert_error(401, "INVALID_PIN")
            assert r3.get("attempts_remaining") == 0
            r4 = dev_a.client.verify_pin(dev_a.device_id, "000004").assert_error(
                429, "PIN_LOCKED"
            )
            assert int(r4.get("retry_after_sec", 0)) > 0
        else:
            r3 = resp3.assert_error(429, "PIN_LOCKED")
            assert int(r3.get("retry_after_sec", 0)) > 0

        # Even the correct PIN is blocked while the lockout window is active.
        locked_valid = dev_a.client.verify_pin(dev_a.device_id, "654321").assert_error(
            429, "PIN_LOCKED"
        )
        assert int(locked_valid.get("retry_after_sec", 0)) > 0

        # Immediate critical tamper.auth_failed alert delivered to Family A WS and persisted.
        ws_alert = wait_ws_event(
            ws_a,
            "alert.created",
            lambda m: event_matches(
                m,
                device_id=dev_a.device_id,
                severity="critical",
                keywords=("tamper.auth_failed",),
            ),
            since_idx=since_a,
            timeout=5.0,
        )
        assert ws_alert is not None

        persisted_a = (
            fam_a.client.list_alerts(
                fam_a.group_id, device_id=dev_a.device_id, severity="critical"
            )
            .assert_status(200)
            .json()["alerts"]
        )
        assert any(
            event_matches(a, device_id=dev_a.device_id, keywords=("tamper.auth_failed",))
            for a in persisted_a
        )

        # Strict tenant isolation: zero leakage to Family B WS or alert inbox.
        time.sleep(0.3)
        ws_b.recv_all_buffered()
        for msg in ws_b.history:
            assert not event_matches(
                msg, device_id=dev_a.device_id, keywords=("tamper.auth_failed",)
            )
        fam_b_alerts = (
            fam_b.client.list_alerts(fam_b.group_id)
            .assert_status(200)
            .json()["alerts"]
        )
        assert not any(
            event_matches(a, device_id=dev_a.device_id) for a in fam_b_alerts
        )

        # Guarded device cannot self-unpair without a valid PIN.
        dev_a.client.unpair_device(dev_a.device_id).assert_error((400, 401, 403, 429))


def test_t3_f02_f05_device_pairing_and_unpair_with_presence_fsm_and_close_4003(
    admin_guardian: GuardianContext,
    pair_device_factory: Callable[..., PairedDeviceContext],
) -> None:
    """F02+F05: Paired device enters ACTIVE FSM, fences superseded conn (4002), and unpairs (4003)."""
    dev = pair_device_factory(admin_guardian, device_name="FSM Paired Phone")

    with dev.ws_device() as ws1:
        ws1.send_hello(connection_id="conn-pair-1", capabilities=["app_usage.v1"])
        ack1 = ws1.recv_type("hello_ack", timeout=5.0)
        assert isinstance(ack1.get("config"), dict)
        assert (
            admin_guardian.client.get_device(dev.device_id)
            .assert_status(200)
            .json()["presence_state"]
            == "ACTIVE"
        )

        # Superseded connection: new connection_id closes old WS with 4002 and fences stale close.
        with dev.ws_device() as ws2:
            ws2.send_hello(connection_id="conn-pair-2", capabilities=["app_usage.v1"])
            ws2.recv_type("hello_ack", timeout=5.0)

            code1, _reason1 = ws1.wait_for_close(timeout=4.0)
            assert code1 == 4002, f"Expected 4002 SUPERSEDED_CONNECTION, got {code1}"

            # Wait past YUEGUARD_GRACE_WINDOW_SEC=1 to confirm stale socket close did NOT kill device.
            time.sleep(1.5)
            assert (
                admin_guardian.client.get_device(dev.device_id)
                .assert_status(200)
                .json()["presence_state"]
                == "ACTIVE"
            )
            alerts = (
                admin_guardian.client.list_alerts(
                    admin_guardian.group_id, device_id=dev.device_id
                )
                .assert_status(200)
                .json()["alerts"]
            )
            assert not any(
                event_matches(a, keywords=("INTERRUPTED_KILLED",)) for a in alerts
            )

            # Unpair transitions device to UNPAIRED, closes live WS with 4003, and revokes token.
            unp = (
                admin_guardian.client.unpair_device(dev.device_id)
                .assert_status(200)
                .json()
            )
            assert unp["presence_state"] == "UNPAIRED"

            code2, _reason2 = ws2.wait_for_close(timeout=4.0)
            assert code2 == 4003, f"Expected 4003 DEVICE_UNPAIRED, got {code2}"

    # Revoked device_token is rejected on both REST and WebSocket endpoints.
    dev.client.get_device(dev.device_id).assert_error(401)

    ws_rejected = False
    try:
        with dev.ws_device() as ws_revoked:
            close_code, _ = ws_revoked.wait_for_close(timeout=3.0)
            assert close_code in (4003, 4004), (
                f"Expected close code 4003/4004 for revoked token, got {close_code}"
            )
            ws_rejected = True
    except WSHandshakeError as exc:
        assert exc.status_code in (401, 403), (
            f"Expected HTTP 401/403 handshake rejection, got {exc.status_code}"
        )
        ws_rejected = True
    except WSClosedError as exc:
        assert exc.code in (4003, 4004), (
            f"Expected WS close 4003/4004, got {exc.code}"
        )
        ws_rejected = True

    assert ws_rejected is True
    assert (
        admin_guardian.client.get_device(dev.device_id)
        .assert_status(200)
        .json()["presence_state"]
        == "UNPAIRED"
    )
