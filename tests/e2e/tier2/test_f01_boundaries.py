"""Tier 2 boundary, authorization, and negative tests for F01:
Guardian Auth, Guard Groups & Role Isolation.
"""

from __future__ import annotations

import base64
import json
from collections.abc import Callable

from harness.api_client import GuardianContext, PairedDeviceContext, YueGuardAPIClient
from tier2._helpers import JSON_HEADERS


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def test_f01_duplicate_email_and_invalid_registration_inputs(
    api_client: YueGuardAPIClient,
    admin_guardian: GuardianContext,
) -> None:
    """Duplicate registration returns 409; invalid inputs return 400 without corrupting state."""
    api_client.register(
        admin_guardian.email,
        "DifferentPass#2026!",
        "Duplicate User",
    ).assert_error(409)

    invalid_cases = [
        ("", "ValidPass#2026!", "No Email"),
        ("not-an-email", "ValidPass#2026!", "Malformed Email"),
        ("empty_pw@yueguard.test", "", "No Password"),
        ("empty_name@yueguard.test", "ValidPass#2026!", ""),
    ]
    for email, password, display_name in invalid_cases:
        api_client.register(email, password, display_name).assert_error(400)

    # Original account remains untouched and can still authenticate.
    login_data = (
        api_client.login(admin_guardian.email, admin_guardian.password)
        .assert_status(200)
        .json()
    )
    assert login_data["user"]["id"] == admin_guardian.user_id
    assert login_data["access_token"]


def test_f01_wrong_password_and_unknown_email_login_rejected(
    api_client: YueGuardAPIClient,
    admin_guardian: GuardianContext,
) -> None:
    """Wrong password, unknown email, and empty login fields return 4xx and leak zero tokens."""
    err_wrong_pw = api_client.login(
        admin_guardian.email, "WrongPass#999!"
    ).assert_error(401)
    err_unknown = api_client.login(
        "unknown_nonexistent@yueguard.test", "GuardianPass#2026!"
    ).assert_error(401)
    err_empty_pw = api_client.login(admin_guardian.email, "").assert_error((400, 401))
    err_empty_email = api_client.login("", "GuardianPass#2026!").assert_error(
        (400, 401)
    )

    for payload in (err_wrong_pw, err_unknown, err_empty_pw, err_empty_email):
        assert "access_token" not in payload
        assert "refresh_token" not in payload

    # Valid credentials still succeed cleanly.
    api_client.login(admin_guardian.email, admin_guardian.password).assert_status(200)


def test_f01_revoked_rotated_refresh_token_and_post_logout_replay_rejected(
    api_client: YueGuardAPIClient,
    guardian_factory: Callable[..., GuardianContext],
) -> None:
    """Refresh rotation invalidates the prior token; logout revokes the active refresh token."""
    guardian = guardian_factory(group_name="Refresh Rotation Group")
    rt1 = guardian.refresh_token

    rotated = api_client.refresh(rt1).assert_status(200).json()
    rt2 = rotated["refresh_token"]
    at2 = rotated["access_token"]
    assert rt2 and rt2 != rt1
    api_client.with_token(at2).me().assert_status(200)

    # Replaying the already-rotated refresh token must fail with 401.
    api_client.refresh(rt1).assert_error(401)

    # Logout revokes the active refresh token.
    api_client.with_token(at2).logout(refresh_token=rt2).assert_status(204)
    api_client.refresh(rt2).assert_error(401)

    # Bogus and empty refresh tokens are rejected with structured error envelopes.
    api_client.refresh("totally.bogus.refresh.token").assert_error(401)
    api_client.refresh("").assert_error((400, 401))


def test_f01_cross_group_isolation_and_non_owner_member_addition_rejected(
    guardian_factory: Callable[..., GuardianContext],
    pair_device_factory: Callable[..., PairedDeviceContext],
) -> None:
    """Cross-group Guardians receive 403; non-OWNER GUARDIAN members cannot add group members."""
    guardian_a = guardian_factory(group_name="Family A")
    guardian_b = guardian_factory(group_name="Family B")
    guardian_c = guardian_factory(group_name="Family C")
    assert guardian_b.is_admin is False
    assert guardian_c.is_admin is False

    dev_a = pair_device_factory(guardian_a, device_name="Alpha Phone")

    # Outsider Guardian B cannot read or mutate Family A resources.
    guardian_b.client.get_group(guardian_a.group_id).assert_error(403)
    guardian_b.client.list_devices(guardian_a.group_id).assert_error(403)
    guardian_b.client.get_device(dev_a.device_id).assert_error(403)
    guardian_b.client.add_group_member(
        guardian_a.group_id, guardian_c.email, role="GUARDIAN"
    ).assert_error(403)
    guardian_b.client.set_protection_pin(guardian_a.group_id, "246810").assert_error(
        403
    )

    # Owner A adds C as GUARDIAN; C can read Group A but cannot add further members (OWNER-only).
    guardian_a.client.add_group_member(
        guardian_a.group_id, guardian_c.email, role="GUARDIAN"
    ).assert_status(201)
    c_login = (
        guardian_c.client.login(guardian_c.email, guardian_c.password)
        .assert_status(200)
        .json()
    )
    c_client = guardian_c.client.with_token(c_login["access_token"])

    c_client.get_group(guardian_a.group_id).assert_status(200)
    c_client.add_group_member(
        guardian_a.group_id, guardian_b.email, role="GUARDIAN"
    ).assert_error(403)

    group_a_data = guardian_a.client.get_group(guardian_a.group_id).assert_status(200).json()
    member_emails = [m.get("email") for m in group_a_data.get("members", [])]
    assert guardian_b.email not in member_emails


def test_f01_device_token_privilege_escalation_rejected_403(
    admin_guardian: GuardianContext,
    guardian_factory: Callable[..., GuardianContext],
    pair_device_factory: Callable[..., PairedDeviceContext],
) -> None:
    """Scoped device_token is strictly rejected with 403 on Guardian, Admin, and other-device routes."""
    dev_a1 = pair_device_factory(admin_guardian, device_name="Dev A1")
    dev_a2 = pair_device_factory(admin_guardian, device_name="Dev A2")
    guardian_b = guardian_factory(group_name="Family B")
    dev_b1 = pair_device_factory(guardian_b, device_name="Dev B1")

    # Guardian group management & alert routes -> 403.
    dev_a1.client.get_group(admin_guardian.group_id).assert_error(403)
    dev_a1.client.add_group_member(
        admin_guardian.group_id, guardian_b.email, role="GUARDIAN"
    ).assert_error(403)
    dev_a1.client.set_protection_pin(admin_guardian.group_id, "123456").assert_error(403)
    dev_a1.client.create_pairing_token(admin_guardian.group_id).assert_error(403)
    dev_a1.client.list_devices(admin_guardian.group_id).assert_error(403)
    dev_a1.client.list_alerts(admin_guardian.group_id).assert_error(403)

    # Admin routes -> 403.
    dev_a1.client.admin_overview().assert_error(403)
    dev_a1.client.admin_fleet().assert_error(403)
    dev_a1.client.admin_audit().assert_error(403)
    dev_a1.client.admin_metrics().assert_error(403)
    dev_a1.client.admin_revoke_device(dev_a1.device_id).assert_error(403)

    # Same-group sibling device & cross-group device routes -> 403.
    dev_a1.client.get_device(dev_a2.device_id).assert_error(403)
    dev_a1.client.get_policy(dev_a2.device_id).assert_error(403)
    dev_a1.client.post_telemetry(dev_a2.device_id, []).assert_error(403)
    dev_a1.client.get_device(dev_b1.device_id).assert_error(403)
    dev_a1.client.get_policy(dev_b1.device_id).assert_error(403)

    # Guardian-only control actions on self device -> 403.
    dev_a1.client.pause_device(dev_a1.device_id).assert_error(403)
    dev_a1.client.resume_device(dev_a1.device_id).assert_error(403)
    dev_a1.client.get_interruptions(dev_a1.device_id).assert_error(403)

    # Positive control: least-privilege self read succeeds.
    self_dev = dev_a1.client.get_device(dev_a1.device_id).assert_status(200).json()
    assert self_dev["id"] == dev_a1.device_id


def test_f01_unauthenticated_malformed_tampered_jwt_and_malformed_json(
    api_client: YueGuardAPIClient,
    admin_guardian: GuardianContext,
) -> None:
    """Missing/malformed/tampered/alg=none JWTs return 401; malformed JSON returns 400 (never 500)."""
    # Missing Authorization header.
    api_client.me().assert_error(401)
    api_client.get_group(admin_guardian.group_id).assert_error(401)
    api_client.list_devices(admin_guardian.group_id).assert_error(401)
    api_client.logout().assert_error(401)

    # Malformed Authorization header formats.
    for header_val in (
        "Basic dXNlcjpwYXNz",
        "Bearer",
        "Bearer not-a-jwt",
        "Bearer part1.part2",
    ):
        api_client.request(
            "GET",
            "/api/v1/auth/me",
            headers={"Authorization": header_val},
        ).assert_error(401)

    # Tampered signature on a real JWT.
    parts = admin_guardian.access_token.split(".")
    assert len(parts) == 3, "Expected standard 3-segment JWT"
    flipped_sig_char = "A" if parts[2][-1] != "A" else "B"
    tampered_sig_jwt = f"{parts[0]}.{parts[1]}.{parts[2][:-1]}{flipped_sig_char}"
    api_client.with_token(tampered_sig_jwt).me().assert_error(401)

    # Tampered payload with original signature.
    forged_payload = _b64url(
        json.dumps(
            {
                "sub": admin_guardian.user_id,
                "group_id": admin_guardian.group_id,
                "role": "ADMIN",
                "is_admin": True,
                "exp": 4102444800,
            }
        ).encode("utf-8")
    )
    tampered_payload_jwt = f"{parts[0]}.{forged_payload}.{parts[2]}"
    api_client.with_token(tampered_payload_jwt).me().assert_error(401)

    # Unsigned alg=none JWT attack.
    alg_none_header = _b64url(json.dumps({"alg": "none", "typ": "JWT"}).encode("utf-8"))
    alg_none_jwt = f"{alg_none_header}.{forged_payload}."
    api_client.with_token(alg_none_jwt).me().assert_error(401)

    # Malformed JSON bodies on auth and group endpoints return 400 cleanly.
    broken_json = b'{"email":"broken'
    for method, path, client in (
        ("POST", "/api/v1/auth/register", api_client),
        ("POST", "/api/v1/auth/login", api_client),
        ("POST", "/api/v1/auth/refresh", api_client),
        (
            "POST",
            f"/api/v1/groups/{admin_guardian.group_id}/members",
            admin_guardian.client,
        ),
    ):
        client.request(
            method,
            path,
            raw_body=broken_json,
            headers=JSON_HEADERS,
        ).assert_error(400)

    api_client.healthz().assert_status(200)
