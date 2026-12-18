"""Tier 1 — F04: Versioned Policy Engine, ETag Conditional Sync & Optimistic Concurrency."""

from __future__ import annotations

from harness.api_client import GuardianContext, PairedDeviceContext
from tier1._helpers import wait_device_presence


def test_f04_get_policy_returns_etag_and_if_none_match_returns_304_zero_bytes(
    admin_guardian: GuardianContext,
    paired_device: PairedDeviceContext,
) -> None:
    """`GET /policy` returns `ETag` matching `policy_hash`, and matching `If-None-Match` yields 304 (0 bytes)."""
    resp = paired_device.client.get_policy(paired_device.device_id).assert_status(200)
    etag = resp.etag
    bundle = resp.json()

    assert isinstance(etag, str) and len(etag.strip('"')) >= 16
    assert etag.strip('"') == bundle["policy_hash"]
    assert isinstance(bundle["policy_version"], int)
    assert isinstance(bundle.get("rules", []), list)

    not_modified_dev = paired_device.client.get_policy(
        paired_device.device_id, if_none_match=etag
    ).assert_status(304)
    assert not_modified_dev.body == b""

    not_modified_guardian = admin_guardian.client.get_policy(
        paired_device.device_id, if_none_match=etag
    ).assert_status(304)
    assert not_modified_guardian.body == b""


def test_f04_create_rule_increments_version_changes_hash_and_invalidates_etag(
    admin_guardian: GuardianContext,
    paired_device: PairedDeviceContext,
) -> None:
    """Creating a rule increments `policy_version`, mutates `policy_hash`, and invalidates stale ETag."""
    base_resp = paired_device.client.get_policy(paired_device.device_id).assert_status(200)
    etag0 = base_resp.etag
    base_bundle = base_resp.json()
    v0 = base_bundle["policy_version"]
    h0 = base_bundle["policy_hash"]

    created = admin_guardian.client.create_policy_rule(
        paired_device.device_id,
        "app_usage",
        "app_block",
        {"package_id": "com.example.game", "action": "HARD_BLOCK"},
        expected_policy_version=v0,
    ).assert_status(201).json()

    rule = created["rule"]
    v1 = created["policy_version"]
    h1 = created["policy_hash"]
    assert isinstance(rule.get("id"), str) and rule["id"]
    assert v1 > v0
    assert h1 != h0

    refetched = paired_device.client.get_policy(
        paired_device.device_id, if_none_match=etag0
    ).assert_status(200)
    etag1 = refetched.etag
    assert etag1 is not None and etag1 != etag0
    assert etag1.strip('"') == h1
    body1 = refetched.json()
    assert body1["policy_version"] == v1
    assert any(r.get("id") == rule["id"] for r in body1["rules"])

    cached = paired_device.client.get_policy(
        paired_device.device_id, if_none_match=etag1
    ).assert_status(304)
    assert cached.body == b""


def test_f04_update_and_delete_rule_with_if_match_advance_policy_version(
    admin_guardian: GuardianContext,
    paired_device: PairedDeviceContext,
) -> None:
    """`PUT` and `DELETE` rule endpoints honor `If-Match`, bump `policy_version`, and mutate stored rules."""
    created = admin_guardian.client.create_policy_rule(
        paired_device.device_id,
        "app_usage",
        "app_block",
        {"package_id": "com.example.chat", "action": "HARD_BLOCK"},
        priority=100,
    ).assert_status(201).json()
    rule_id = created["rule"]["id"]
    v1 = created["policy_version"]
    h1 = created["policy_hash"]

    etag1 = admin_guardian.client.get_policy(
        paired_device.device_id
    ).assert_status(200).etag
    assert etag1 is not None

    updated = admin_guardian.client.update_policy_rule(
        paired_device.device_id,
        rule_id,
        {
            "module_id": "app_usage",
            "rule_type": "app_block",
            "schema_version": 1,
            "enabled": False,
            "priority": 250,
            "payload": {"package_id": "com.example.chat", "action": "SOFT_BLOCK"},
        },
        if_match=etag1,
    ).assert_status(200).json()
    v2 = updated["policy_version"]
    h2 = updated["policy_hash"]
    assert v2 > v1
    assert h2 != h1
    assert updated["rule"]["enabled"] is False
    assert updated["rule"]["priority"] == 250

    after_put = admin_guardian.client.get_policy(paired_device.device_id).assert_status(200)
    etag2 = after_put.etag
    assert etag2 is not None and etag2 != etag1
    stored_rule = next(r for r in after_put.json()["rules"] if r["id"] == rule_id)
    assert stored_rule["enabled"] is False
    assert stored_rule["priority"] == 250

    deleted = admin_guardian.client.delete_policy_rule(
        paired_device.device_id,
        rule_id,
        if_match=etag2,
    ).assert_status(200).json()
    assert deleted["policy_version"] > v2
    assert deleted["policy_hash"] != h2

    after_del = paired_device.client.get_policy(
        paired_device.device_id
    ).assert_status(200).json()
    assert after_del["policy_version"] == deleted["policy_version"]
    assert all(r.get("id") != rule_id for r in after_del["rules"])


def test_f04_active_device_receives_live_ws_policy_update_and_sends_ack(
    admin_guardian: GuardianContext,
    paired_device: PairedDeviceContext,
) -> None:
    """Editing policy for an `ACTIVE` device pushes `policy_update` over WS and accepts `policy_ack`."""
    with paired_device.ws_device() as ws:
        ws.send_hello(policy_version=0)
        ack = ws.recv_type("hello_ack", timeout=5.0)
        ack_bundle = ack.get("policy_bundle")
        if isinstance(ack_bundle, dict) and "policy_version" in ack_bundle:
            initial_ver = ack_bundle["policy_version"]
        else:
            assert ack.get("policy_up_to_date") is True
            initial_ver = paired_device.policy_bundle["policy_version"]

        created = admin_guardian.client.create_policy_rule(
            paired_device.device_id,
            "app_usage",
            "app_block",
            {"package_id": "com.example.livepush", "action": "HARD_BLOCK"},
        ).assert_status(201).json()
        expected_ver = created["policy_version"]
        rule_id = created["rule"]["id"]
        assert expected_ver > initial_ver

        push = ws.recv_type("policy_update", timeout=5.0)
        pushed_bundle = push["policy_bundle"]
        assert pushed_bundle["policy_version"] == expected_ver
        assert any(r.get("id") == rule_id for r in pushed_bundle["rules"])

        ws.send_policy_ack(expected_ver)
        ws.send_ping(seq=42)
        pong = ws.recv_type("pong", timeout=5.0)
        assert pong["seq"] == 42


def test_f04_standby_device_queues_policy_edit_and_syncs_in_hello_ack_on_wake(
    admin_guardian: GuardianContext,
    paired_device: PairedDeviceContext,
) -> None:
    """Policy mutations made while a device is `STANDBY` queue silently and sync via `hello_ack` on wake."""
    with paired_device.ws_device() as ws:
        ws.send_hello(policy_version=0)
        ack0 = ws.recv_type("hello_ack", timeout=5.0)
        ack0_bundle = ack0.get("policy_bundle")
        if isinstance(ack0_bundle, dict) and "policy_version" in ack0_bundle:
            v0 = ack0_bundle["policy_version"]
        else:
            assert ack0.get("policy_up_to_date") is True
            v0 = paired_device.policy_bundle["policy_version"]

        ws.send_state_transition("STANDBY", state_seq=1, reason="screen_off")
        standby_ack = ws.recv_type("standby_ack", timeout=5.0)
        assert standby_ack["state_seq"] == 1
        ws.close(code=4001, reason="STANDBY_QUIESCE")

    wait_device_presence(
        admin_guardian.client, paired_device.device_id, "STANDBY", timeout=5.0
    )

    created = admin_guardian.client.create_policy_rule(
        paired_device.device_id,
        "app_usage",
        "app_block",
        {"package_id": "com.example.standbyqueue", "action": "HARD_BLOCK"},
    ).assert_status(201).json()
    v1 = created["policy_version"]
    rule_id = created["rule"]["id"]
    assert v1 > v0

    with paired_device.ws_device() as wake_ws:
        wake_ws.send_hello(policy_version=v0)
        wake_ack = wake_ws.recv_type("hello_ack", timeout=5.0)
        assert wake_ack["policy_up_to_date"] is False
        bundle = wake_ack["policy_bundle"]
        assert bundle["policy_version"] == v1
        assert any(r.get("id") == rule_id for r in bundle["rules"])

    with paired_device.ws_device() as synced_ws:
        synced_ws.send_hello(policy_version=v1)
        synced_ack = synced_ws.recv_type("hello_ack", timeout=5.0)
        assert synced_ack["policy_up_to_date"] is True
