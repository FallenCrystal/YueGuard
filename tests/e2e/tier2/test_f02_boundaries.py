"""Tier 2 boundary, replay, expiry, and isolation tests for F02:
Device Pairing & Scoped Provisioning.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from datetime import datetime, timezone

from harness.api_client import GuardianContext, PairedDeviceContext, YueGuardAPIClient
from tier2._helpers import JSON_HEADERS


def test_f02_pairing_code_replay_rejected_409_pairing_code_used(
    admin_guardian: GuardianContext,
    api_client: YueGuardAPIClient,
) -> None:
    """Single-use pairing code rejects a second claim with 409 PAIRING_CODE_USED."""
    tok = (
        admin_guardian.client.create_pairing_token(admin_guardian.group_id, ttl_sec=300)
        .assert_status(201)
        .json()
    )
    first = api_client.pair_device(tok["code"], "First Phone").assert_status(201).json()

    api_client.pair_device(tok["code"], "Replay Phone").assert_error(
        409, code="PAIRING_CODE_USED"
    )

    devices = (
        admin_guardian.client.list_devices(admin_guardian.group_id)
        .assert_status(200)
        .json()["devices"]
    )
    assert len(devices) == 1
    assert devices[0]["id"] == first["device"]["id"]

    # Original device token stays valid after rejected replay.
    api_client.with_token(first["device_token"]).get_device(
        first["device"]["id"]
    ).assert_status(200)


def test_f02_expired_pairing_code_rejected_410_pairing_code_expired(
    admin_guardian: GuardianContext,
    api_client: YueGuardAPIClient,
) -> None:
    """Expired pairing code is rejected with 410 PAIRING_CODE_EXPIRED and creates no device."""
    tok = (
        admin_guardian.client.create_pairing_token(admin_guardian.group_id, ttl_sec=1)
        .assert_status(201)
        .json()
    )
    time.sleep(1.5)

    api_client.pair_device(tok["code"], "Expired Phone").assert_error(
        410, code="PAIRING_CODE_EXPIRED"
    )

    devices = (
        admin_guardian.client.list_devices(admin_guardian.group_id)
        .assert_status(200)
        .json()["devices"]
    )
    assert devices == []


def test_f02_unknown_code_device_404_and_invalid_pairing_inputs_400(
    admin_guardian: GuardianContext,
    api_client: YueGuardAPIClient,
) -> None:
    """Unknown codes/devices return 404; invalid TTL, empty names, and broken JSON return 400."""
    # Unknown pairing codes and nonexistent device IDs -> 404.
    api_client.pair_device("YUE-ZZZZ-99", "Ghost Device 1").assert_error(404)
    api_client.pair_device("YUE-0000-00", "Ghost Device 2").assert_error(404)
    api_client.pair_device("", "Empty Code Device").assert_error((400, 404))
    admin_guardian.client.get_device("dev-nonexistent-404").assert_error(404)
    admin_guardian.client.unpair_device("dev-nonexistent-404").assert_error(404)

    # Negative and wrong-type ttl_sec -> strictly 400.
    admin_guardian.client.create_pairing_token(
        admin_guardian.group_id, ttl_sec=-60
    ).assert_error(400)
    admin_guardian.client.request(
        "POST",
        f"/api/v1/groups/{admin_guardian.group_id}/pairing-tokens",
        json_body={"ttl_sec": "ten"},
    ).assert_error(400)

    # Zero and oversized TTL must either reject 400 OR clamp/default safely (<= 86400s), never 500.
    for edge_ttl in (0, 99_999_999):
        resp = admin_guardian.client.create_pairing_token(
            admin_guardian.group_id, ttl_sec=edge_ttl
        )
        assert resp.status in (201, 400), f"Unexpected status {resp.status} for ttl={edge_ttl}"
        if resp.status == 400:
            resp.assert_error(400)
        else:
            expires_raw = resp.json().get("expires_at", "")
            assert expires_raw, "201 pairing token must include expires_at"
            expires_dt = datetime.fromisoformat(expires_raw.replace("Z", "+00:00"))
            delta = (expires_dt - datetime.now(timezone.utc)).total_seconds()
            assert 0 < delta <= 86_400 + 60, (
                f"Expected bounded TTL <= 86400s for input {edge_ttl}, got {delta:.1f}s"
            )

    # Empty and whitespace device names rejected with 400.
    fresh = (
        admin_guardian.client.create_pairing_token(admin_guardian.group_id, ttl_sec=300)
        .assert_status(201)
        .json()
    )
    api_client.pair_device(fresh["code"], "").assert_error(400)
    api_client.pair_device(fresh["code"], "   ").assert_error(400)

    # Malformed JSON bodies on pairing routes return 400 cleanly.
    admin_guardian.client.request(
        "POST",
        f"/api/v1/groups/{admin_guardian.group_id}/pairing-tokens",
        raw_body=b'{"ttl_sec": 600',
        headers=JSON_HEADERS,
    ).assert_error(400)
    api_client.request(
        "POST",
        "/api/v1/devices/pair",
        raw_body=b'{"code":"YUE-1234',
        headers=JSON_HEADERS,
    ).assert_error(400)

    api_client.healthz().assert_status(200)


def test_f02_unpaired_revoked_device_token_401_and_self_unpair_pin_guard(
    admin_guardian: GuardianContext,
    paired_device: PairedDeviceContext,
    pair_device_factory: Callable[..., PairedDeviceContext],
) -> None:
    """Unpairing immediately revokes device_token (401); self-unpair enforces Guardian PIN."""
    paired_device.client.get_device(paired_device.device_id).assert_status(200)

    unpaired = (
        admin_guardian.client.unpair_device(paired_device.device_id)
        .assert_status(200)
        .json()
    )
    assert unpaired["presence_state"] == "UNPAIRED"

    # Revoked device token is immediately rejected across all device-authenticated endpoints.
    paired_device.client.get_device(paired_device.device_id).assert_error(401)
    paired_device.client.get_policy(paired_device.device_id).assert_error(401)
    paired_device.client.post_telemetry(paired_device.device_id, []).assert_error(401)
    paired_device.client.sync_apps(paired_device.device_id, []).assert_error(401)

    # Self-unpair with device_token requires a valid Guardian Protection PIN.
    admin_guardian.client.set_protection_pin(
        admin_guardian.group_id, "246810"
    ).assert_status(200)
    guarded_dev = pair_device_factory(admin_guardian, device_name="PIN Guarded Phone")

    guarded_dev.client.unpair_device(guarded_dev.device_id).assert_error(
        (400, 401, 403)
    )
    guarded_dev.client.unpair_device(guarded_dev.device_id, pin="000000").assert_error(
        (401, 403)
    )

    # Device remains paired after blocked self-unpair attempts.
    detail = guarded_dev.client.get_device(guarded_dev.device_id).assert_status(200).json()
    assert detail["presence_state"] != "UNPAIRED"


def test_f02_cross_tenant_pairing_device_detail_and_unpair_rejected_403(
    admin_guardian: GuardianContext,
    guardian_factory: Callable[..., GuardianContext],
    paired_device: PairedDeviceContext,
) -> None:
    """Non-admin Guardian from another group cannot create tokens, view, or unpair foreign devices."""
    guardian_b = guardian_factory(group_name="Family Beta")
    assert guardian_b.is_admin is False

    guardian_b.client.create_pairing_token(admin_guardian.group_id).assert_error(403)
    guardian_b.client.list_devices(admin_guardian.group_id).assert_error(403)
    guardian_b.client.get_device(paired_device.device_id).assert_error(403)
    guardian_b.client.unpair_device(paired_device.device_id).assert_error(403)

    # Original device stays intact and accessible to its owner and itself.
    paired_device.client.get_device(paired_device.device_id).assert_status(200)
    admin_guardian.client.get_device(paired_device.device_id).assert_status(200)
