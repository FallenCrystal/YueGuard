"""Tier 2 boundary, replay, tampering, and time-window tests for F11:
Extra-Time Unlock Workflow & Offline 8-Digit HMAC Unlock Codes.
"""

from __future__ import annotations

import time
from collections.abc import Callable

from harness.api_client import GuardianContext, PairedDeviceContext, YueGuardAPIClient
from harness.counting_proxy import CountingProxy
from harness.crypto_helpers import (
    SUPPORTED_UNLOCK_BUCKETS,
    compute_slot,
    generate_offline_unlock_code,
    match_offline_unlock_code,
    verify_offline_unlock_code,
)
from harness.processes import AgentProcess
from tier2._helpers import (
    spawn_paired_agent,
    wait_agent_policy_version,
    wait_for_slot_safety_margin,
)


def _add_all_day_block(
    guardian: GuardianContext,
    device_id: str,
    package_id: str,
) -> int:
    """Install two complementary half-open schedule_block rules covering all 1,440 minutes/day."""
    guardian.client.create_policy_rule(
        device_id,
        "app_usage",
        "schedule_block",
        {
            "package_id": package_id,
            "start_local_time": "00:00",
            "end_local_time": "13:00",
            "days_of_week": [1, 2, 3, 4, 5, 6, 7],
            "action": "HARD_BLOCK",
        },
    ).assert_status(201)
    resp2 = (
        guardian.client.create_policy_rule(
            device_id,
            "app_usage",
            "schedule_block",
            {
                "package_id": package_id,
                "start_local_time": "12:00",
                "end_local_time": "01:00",
                "days_of_week": [1, 2, 3, 4, 5, 6, 7],
                "action": "HARD_BLOCK",
            },
        )
        .assert_status(201)
        .json()
    )
    return int(resp2["policy_version"])


def test_f11_device_token_and_cross_tenant_forbidden_on_decision_and_offline_code(
    admin_guardian: GuardianContext,
    guardian_factory: Callable[..., GuardianContext],
    pair_device_factory: Callable[..., PairedDeviceContext],
    api_client: YueGuardAPIClient,
) -> None:
    """device_token and cross-tenant Guardians get 403 on /decision & /offline-unlock-code; unauth 401."""
    dev_a = pair_device_factory(admin_guardian, device_name="Unlock Auth Dev A")
    other_guardian = guardian_factory(group_name="Family B Unlock")
    assert other_guardian.is_admin is False

    req = (
        dev_a.client.create_unlock_request(
            dev_a.device_id, "com.f11.game", 900, reason="Need 15 more minutes"
        )
        .assert_status(201)
        .json()
    )
    rid = req["id"]

    # Device cannot approve its own unlock request or mint offline unlock codes (403).
    dev_a.client.decide_unlock_request(rid, "approve", granted_sec=900).assert_error(
        403
    )
    dev_a.client.generate_offline_unlock_code(dev_a.device_id, 15).assert_error(403)

    # Cross-tenant Guardian -> 403.
    other_guardian.client.decide_unlock_request(
        rid, "approve", granted_sec=900
    ).assert_error(403)
    other_guardian.client.generate_offline_unlock_code(dev_a.device_id, 15).assert_error(
        403
    )

    # Unauthenticated -> 401.
    api_client.decide_unlock_request(rid, "approve", granted_sec=900).assert_error(401)
    api_client.generate_offline_unlock_code(dev_a.device_id, 15).assert_error(401)

    # Unlock request remains pending in owning group.
    pending = (
        admin_guardian.client.list_unlock_requests(
            admin_guardian.group_id, status="pending"
        )
        .assert_status(200)
        .json()["unlock_requests"]
    )
    assert any(r["id"] == rid for r in pending)


def test_f11_offline_code_single_use_replay_rejected_locally(
    counting_proxy: CountingProxy,
    admin_guardian: GuardianContext,
    agent_factory: Callable[..., AgentProcess],
) -> None:
    """Offline 8-digit HMAC code redeems once with 0 network bytes; replays fail locally."""
    agent, dev_id = spawn_paired_agent(
        admin_guardian,
        counting_proxy.base_url,
        agent_factory,
        device_name="Offline Replay Agent",
    )
    _add_all_day_block(admin_guardian, dev_id, "com.f11.replay")
    v_latest = _add_all_day_block(admin_guardian, dev_id, "com.f11.replay2")
    wait_agent_policy_version(agent, v_latest)

    wait_for_slot_safety_margin(15)
    code = (
        admin_guardian.client.generate_offline_unlock_code(dev_id, 15)
        .assert_status(200)
        .json()["code"]
    )

    counting_proxy.cut_network()
    snap = counting_proxy.snapshot()

    assert (
        agent.control.app_switch("com.f11.replay").assert_status(200).json()["decision"]
        == "HARD_BLOCK"
    )

    # First redemption succeeds completely offline.
    agent.control.offline_unlock(code, "com.f11.replay").assert_status(200)
    assert (
        agent.control.app_switch("com.f11.replay").assert_status(200).json()["decision"]
        == "ALLOW"
    )

    # Second redemption on same package is rejected locally.
    agent.control.offline_unlock(code, "com.f11.replay").assert_error((400, 401, 409))

    # Third redemption on a different package is also rejected locally and stays blocked.
    agent.control.offline_unlock(code, "com.f11.replay2").assert_error((400, 401, 409))
    assert (
        agent.control.app_switch("com.f11.replay2").assert_status(200).json()["decision"]
        == "HARD_BLOCK"
    )

    assert counting_proxy.delta_since(snap).total_bytes == 0


def test_f11_offline_code_tampered_digit_and_wrong_secret_rejected(
    counting_proxy: CountingProxy,
    admin_guardian: GuardianContext,
    pair_device_factory: Callable[..., PairedDeviceContext],
    agent_factory: Callable[..., AgentProcess],
) -> None:
    """Tampered digits, malformed formats, other-device codes, and wrong secrets fail offline."""
    agent, dev_id = spawn_paired_agent(
        admin_guardian,
        counting_proxy.base_url,
        agent_factory,
        device_name="Offline Tamper Agent",
    )
    other_dev = pair_device_factory(admin_guardian, device_name="Other Unlock Dev")
    v_latest = _add_all_day_block(admin_guardian, dev_id, "com.f11.tamper")
    wait_agent_policy_version(agent, v_latest)

    wait_for_slot_safety_margin(15)
    code_a = (
        admin_guardian.client.generate_offline_unlock_code(dev_id, 15)
        .assert_status(200)
        .json()["code"]
    )
    code_b = (
        admin_guardian.client.generate_offline_unlock_code(other_dev.device_id, 15)
        .assert_status(200)
        .json()["code"]
    )

    counting_proxy.cut_network()

    tampered_first = str((int(code_a[0]) + 1) % 10) + code_a[1:]
    tampered_last = code_a[:-1] + str((int(code_a[-1]) + 1) % 10)
    wrong_secret_code = generate_offline_unlock_code(
        "wrong-secret-0000000000", dev_id, 15
    )

    rejected_codes = [
        tampered_first,
        tampered_last,
        "1234567",
        "123456789",
        "abcdefgh",
        "",
        code_b,
        wrong_secret_code,
    ]
    for bad_code in rejected_codes:
        agent.control.offline_unlock(bad_code, "com.f11.tamper").assert_error(
            (400, 401)
        )

    assert (
        agent.control.app_switch("com.f11.tamper").assert_status(200).json()["decision"]
        == "HARD_BLOCK"
    )

    # Genuine unmodified code still succeeds offline.
    agent.control.offline_unlock(code_a, "com.f11.tamper").assert_status(200)
    assert (
        agent.control.app_switch("com.f11.tamper").assert_status(200).json()["decision"]
        == "ALLOW"
    )


def test_f11_offline_code_time_window_slot_minus_1_vs_slot_minus_2(
    counting_proxy: CountingProxy,
    admin_guardian: GuardianContext,
    paired_device: PairedDeviceContext,
    agent_factory: Callable[..., AgentProcess],
) -> None:
    """Offline HMAC verifier accepts current slot & slot-1 and strictly rejects expired slot-2."""
    # Part A: Contract cross-check via harness crypto_helpers against paired_device secret.
    wait_for_slot_safety_margin(20)
    now = time.time()
    slot_now = compute_slot(unix_now=now)
    srv_code = (
        admin_guardian.client.generate_offline_unlock_code(paired_device.device_id, 15)
        .assert_status(200)
        .json()["code"]
    )
    secret = paired_device.offline_unlock_secret
    dev_id_a = paired_device.device_id

    assert (
        verify_offline_unlock_code(
            secret, dev_id_a, srv_code, duration_bucket_min=15, unix_now=now
        )
        is True
    )
    assert (
        verify_offline_unlock_code(
            secret,
            dev_id_a,
            srv_code,
            duration_bucket_min=15,
            slot=slot_now + 1,
            record_redemption=False,
        )
        is True
    )
    assert (
        verify_offline_unlock_code(
            secret,
            dev_id_a,
            srv_code,
            duration_bucket_min=15,
            slot=slot_now + 2,
            record_redemption=False,
        )
        is False
    )
    expired_code = generate_offline_unlock_code(
        secret, dev_id_a, 15, unix_now=now, slot_offset=-2
    )
    assert (
        verify_offline_unlock_code(
            secret, dev_id_a, expired_code, duration_bucket_min=15, unix_now=now
        )
        is False
    )

    # Part B: Live offline yueguard-agent slot window check (zero pre-ticks -> zero drift).
    agent, agent_dev_id = spawn_paired_agent(
        admin_guardian,
        counting_proxy.base_url,
        agent_factory,
        device_name="Offline Window Agent",
    )
    _add_all_day_block(admin_guardian, agent_dev_id, "com.f11.s0")
    _add_all_day_block(admin_guardian, agent_dev_id, "com.f11.s1")
    v_last = _add_all_day_block(admin_guardian, agent_dev_id, "com.f11.s2")
    wait_agent_policy_version(agent, v_last)

    wait_for_slot_safety_margin(20)
    c15 = (
        admin_guardian.client.generate_offline_unlock_code(agent_dev_id, 15)
        .assert_status(200)
        .json()["code"]
    )
    c30 = (
        admin_guardian.client.generate_offline_unlock_code(agent_dev_id, 30)
        .assert_status(200)
        .json()["code"]
    )
    c60 = (
        admin_guardian.client.generate_offline_unlock_code(agent_dev_id, 60)
        .assert_status(200)
        .json()["code"]
    )

    counting_proxy.cut_network()

    # Current slot (S): c15 accepted.
    agent.control.offline_unlock(c15, "com.f11.s0").assert_status(200)
    assert (
        agent.control.app_switch("com.f11.s0").assert_status(200).json()["decision"]
        == "ALLOW"
    )

    # Advance +300s to slot S+1 -> c30 is slot - 1 -> accepted.
    agent.control.app_switch("com.f11.idle").assert_status(200)
    agent.control.tick(300).assert_status(200)
    agent.control.offline_unlock(c30, "com.f11.s1").assert_status(200)
    assert (
        agent.control.app_switch("com.f11.s1").assert_status(200).json()["decision"]
        == "ALLOW"
    )

    # Advance another +300s to slot S+2 -> c60 is slot - 2 (expired) -> rejected.
    agent.control.app_switch("com.f11.idle").assert_status(200)
    agent.control.tick(300).assert_status(200)
    agent.control.offline_unlock(c60, "com.f11.s2").assert_error((400, 401, 410))
    assert (
        agent.control.app_switch("com.f11.s2").assert_status(200).json()["decision"]
        == "HARD_BLOCK"
    )


def test_f11_unlock_duration_buckets_supported_vs_unsupported(
    admin_guardian: GuardianContext,
    paired_device: PairedDeviceContext,
) -> None:
    """Buckets 15/30/60 produce valid 8-digit HMAC codes; unsupported buckets and bad requests fail 400."""
    wait_for_slot_safety_margin(15)
    dev_id = paired_device.device_id

    for bucket in SUPPORTED_UNLOCK_BUCKETS:
        data = (
            admin_guardian.client.generate_offline_unlock_code(dev_id, bucket)
            .assert_status(200)
            .json()
        )
        code = data["code"]
        assert len(code) == 8 and code.isascii() and code.isdigit()
        assert data["duration_bucket_min"] == bucket
        assert data.get("valid_until")
        matched = match_offline_unlock_code(
            paired_device.offline_unlock_secret,
            dev_id,
            code,
            duration_bucket_min=bucket,
        )
        assert matched is not None and matched.duration_bucket_min == bucket

    for bad_bucket in (0, -1, -15, 1, 14, 45, 90, 120, 999):
        admin_guardian.client.generate_offline_unlock_code(
            dev_id, bad_bucket
        ).assert_error(400)

    # Invalid unlock-request inputs return 400.
    paired_device.client.create_unlock_request(dev_id, "com.f11.game", 0).assert_error(
        400
    )
    paired_device.client.create_unlock_request(
        dev_id, "com.f11.game", -60
    ).assert_error(400)
    paired_device.client.create_unlock_request(dev_id, "", 600).assert_error(400)


def test_f11_double_decision_conflict_409_and_unknown_rid_404(
    admin_guardian: GuardianContext,
    paired_device: PairedDeviceContext,
) -> None:
    """Re-deciding approved/denied requests returns 409; unknown rid returns 404; bad enum returns 400."""
    dev_id = paired_device.device_id

    # Approve then re-decide -> 409 with policy_version unchanged.
    rid1 = (
        paired_device.client.create_unlock_request(dev_id, "com.f11.app1", 900)
        .assert_status(201)
        .json()["id"]
    )
    d1 = (
        admin_guardian.client.decide_unlock_request(rid1, "approve", granted_sec=600)
        .assert_status(200)
        .json()
    )
    assert d1["unlock_request"]["status"] == "approved"
    assert d1["grant"] is not None
    v1 = int(d1["policy_version"])

    admin_guardian.client.decide_unlock_request(
        rid1, "approve", granted_sec=300
    ).assert_error(409)
    admin_guardian.client.decide_unlock_request(rid1, "deny").assert_error(409)
    assert (
        int(
            admin_guardian.client.get_policy(dev_id)
            .assert_status(200)
            .json()["policy_version"]
        )
        == v1
    )

    # Deny then re-decide -> 409.
    rid2 = (
        paired_device.client.create_unlock_request(dev_id, "com.f11.app2", 600)
        .assert_status(201)
        .json()["id"]
    )
    d2 = (
        admin_guardian.client.decide_unlock_request(rid2, "deny", note="homework")
        .assert_status(200)
        .json()
    )
    assert d2["unlock_request"]["status"] == "denied"
    assert d2["grant"] is None
    admin_guardian.client.decide_unlock_request(
        rid2, "approve", granted_sec=300
    ).assert_error(409)

    # Unknown unlock request ID -> 404.
    admin_guardian.client.decide_unlock_request(
        "nonexistent-rid-000", "approve", granted_sec=300
    ).assert_error(404)

    # Invalid decision enum -> 400.
    rid3 = (
        paired_device.client.create_unlock_request(dev_id, "com.f11.app3", 600)
        .assert_status(201)
        .json()["id"]
    )
    admin_guardian.client.decide_unlock_request(rid3, "maybe").assert_error(400)
    admin_guardian.client.decide_unlock_request(rid3, "").assert_error(400)
