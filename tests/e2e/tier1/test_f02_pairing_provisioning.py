"""Tier 1 — F02: Device Pairing & Scoped Provisioning (happy paths)."""

from __future__ import annotations

import urllib.parse
from collections.abc import Callable
from datetime import datetime, timezone

from harness.api_client import (
    GuardianContext,
    PairedDeviceContext,
    YueGuardAPIClient,
)
from tier1._helpers import is_valid_iso8601

_VALID_FSM_STATES = frozenset(
    {
        "UNPAIRED",
        "ACTIVE",
        "STANDBY",
        "DISCONNECT_GRACE",
        "INTERRUPTED_KILLED",
        "OFFLINE_TIMEOUT",
        "PERMISSION_REVOKED",
        "PAUSED",
    }
)


def test_f02_create_pairing_token_returns_unique_code_qr_uri_and_future_expiry(
    admin_guardian: GuardianContext,
) -> None:
    """Generating pairing tokens yields unique codes, valid `yueguard://pair` QR URI, and future expiry."""
    tok1 = admin_guardian.client.create_pairing_token(
        admin_guardian.group_id,
        ttl_sec=300,
        label="Study Tablet",
    ).assert_status(201).json()

    code1 = tok1["code"]
    qr_uri = tok1["qr_uri"]
    expires_at = tok1["expires_at"]
    assert isinstance(code1, str) and len(code1) >= 4
    assert isinstance(qr_uri, str) and qr_uri.startswith("yueguard://pair?")

    parsed = urllib.parse.urlsplit(qr_uri)
    assert parsed.scheme == "yueguard"
    assert parsed.netloc == "pair"
    query = urllib.parse.parse_qs(parsed.query)
    assert query.get("code") == [code1]

    assert is_valid_iso8601(expires_at)
    exp_dt = datetime.fromisoformat(expires_at.replace("Z", "+00:00"))
    assert exp_dt > datetime.now(timezone.utc)

    tok2 = admin_guardian.client.create_pairing_token(
        admin_guardian.group_id,
        ttl_sec=300,
        label="Backup Phone",
    ).assert_status(201).json()
    assert tok2["code"] != code1


def test_f02_pair_device_consumes_code_and_provisions_credentials_and_policy(
    admin_guardian: GuardianContext,
    api_client: YueGuardAPIClient,
) -> None:
    """Public `POST /api/v1/devices/pair` issues scoped device token, offline unlock secret, and PolicyBundle."""
    tok = admin_guardian.client.create_pairing_token(
        admin_guardian.group_id, ttl_sec=600
    ).assert_status(201).json()

    paired = api_client.pair_device(
        tok["code"],
        "Kid Study Phone",
        platform="android",
        app_version="1.2.3",
        capabilities=["app_usage.v1"],
    ).assert_status(201).json()

    device = paired["device"]
    assert isinstance(device.get("id"), str) and device["id"]
    assert device.get("platform") == "android"
    assert (device.get("name") or device.get("device_name")) == "Kid Study Phone"

    device_token = paired["device_token"]
    offline_secret = paired["offline_unlock_secret"]
    bundle = paired["policy_bundle"]
    assert isinstance(device_token, str) and len(device_token) >= 16
    assert isinstance(offline_secret, str) and len(offline_secret) >= 16
    assert isinstance(bundle, dict)
    assert isinstance(bundle.get("policy_version"), int) and bundle["policy_version"] >= 0

    policy_resp = api_client.with_token(device_token).get_policy(
        device["id"]
    ).assert_status(200)
    assert policy_resp.json()["policy_version"] == bundle["policy_version"]


def test_f02_list_group_devices_returns_all_paired_devices_across_platforms(
    admin_guardian: GuardianContext,
    pair_device_factory: Callable[..., PairedDeviceContext],
) -> None:
    """`GET /api/v1/groups/{gid}/devices` returns every paired device with platform metadata."""
    dev_android = pair_device_factory(
        admin_guardian,
        device_name="Android Tablet",
        platform="android",
        app_version="1.0.0",
    )
    dev_linux = pair_device_factory(
        admin_guardian,
        device_name="Linux Workstation",
        platform="linux",
        app_version="1.0.1",
    )
    dev_web = pair_device_factory(
        admin_guardian,
        device_name="Web Guarded Client",
        platform="web",
        app_version="1.0.2",
    )

    listing = admin_guardian.client.list_devices(
        admin_guardian.group_id
    ).assert_status(200).json()
    devices = listing["devices"]
    by_id = {d["id"]: d for d in devices}

    assert dev_android.device_id in by_id
    assert dev_linux.device_id in by_id
    assert dev_web.device_id in by_id
    assert by_id[dev_android.device_id]["platform"] == "android"
    assert by_id[dev_linux.device_id]["platform"] == "linux"
    assert by_id[dev_web.device_id]["platform"] == "web"


def test_f02_device_detail_readable_by_owning_guardian_and_self_device_token(
    admin_guardian: GuardianContext,
    paired_device: PairedDeviceContext,
) -> None:
    """Both owning Guardian JWT and self `device_token` can fetch `GET /api/v1/devices/{id}`."""
    guardian_view = admin_guardian.client.get_device(
        paired_device.device_id
    ).assert_status(200).json()
    device_view = paired_device.client.get_device(
        paired_device.device_id
    ).assert_status(200).json()

    assert guardian_view["id"] == paired_device.device_id
    assert device_view["id"] == paired_device.device_id
    assert guardian_view["platform"] == paired_device.platform
    assert device_view["platform"] == paired_device.platform
    assert guardian_view["presence_state"] in _VALID_FSM_STATES
    assert device_view["presence_state"] == guardian_view["presence_state"]


def test_f02_guardian_unpair_sets_unpaired_and_revokes_device_token(
    admin_guardian: GuardianContext,
    paired_device: PairedDeviceContext,
) -> None:
    """Guardian unpair transitions device to `UNPAIRED` and immediately revokes its device token."""
    paired_device.client.get_device(paired_device.device_id).assert_status(200)

    unpaired = admin_guardian.client.unpair_device(
        paired_device.device_id
    ).assert_status(200).json()
    assert unpaired["presence_state"] == "UNPAIRED"

    detail = admin_guardian.client.get_device(
        paired_device.device_id
    ).assert_status(200).json()
    assert detail["presence_state"] == "UNPAIRED"

    paired_device.client.get_device(paired_device.device_id).assert_error(401)
    paired_device.client.get_policy(paired_device.device_id).assert_error(401)
