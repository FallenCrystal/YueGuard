"""Tier 2 RBAC, SPA fallback, revoke, and ops boundary tests for F14:
Backend M3 Management Console (/admin) & Single-Binary Ops.
"""

from __future__ import annotations

from collections.abc import Callable

from harness.api_client import (
    AdminWSClient,
    GuardianContext,
    PairedDeviceContext,
    YueGuardAPIClient,
)
from harness.processes import ServerProcess
from tier2._helpers import assert_ws_auth_rejected


def test_f14_non_admin_guardian_and_device_token_rejected_403_on_admin_rest_and_ws(
    running_server: ServerProcess,
    admin_guardian: GuardianContext,
    guardian_factory: Callable[..., GuardianContext],
    paired_device: PairedDeviceContext,
) -> None:
    """Non-admin Guardian JWT and device_token receive 403 on all /api/v1/admin/* and WS /ws/admin."""
    assert admin_guardian.is_admin is True
    non_admin = guardian_factory(
        display_name="NonAdmin Guardian", group_name="Family Beta AdminRBAC"
    )
    assert non_admin.is_admin is False

    # Non-admin Guardian -> 403 on all 5 Admin REST endpoints and Admin WS (query & header).
    for client in (non_admin.client, paired_device.client):
        client.admin_overview().assert_error(403)
        client.admin_fleet().assert_error(403)
        client.admin_audit().assert_error(403)
        client.admin_metrics().assert_error(403)
        client.admin_revoke_device(paired_device.device_id).assert_error(403)

    # Non-admin Guardian WS: strict 403 on ?token= (PROJECT.md §3.3), (401, 403) on header auth.
    assert_ws_auth_rejected(
        lambda: non_admin.ws_admin(auth_mode="query"),
        allowed_http=(403,),
        allow_close_4004=True,
    )
    assert_ws_auth_rejected(
        lambda: non_admin.ws_admin(auth_mode="header"),
        allowed_http=(401, 403),
        allow_close_4004=True,
    )

    # Opaque non-JWT device_token rejected with (401, 403) or close 4004 on WS /api/v1/ws/admin.
    for mode in ("query", "header"):
        assert_ws_auth_rejected(
            lambda m=mode: AdminWSClient(
                running_server.base_url,
                token=paired_device.device_token,
                auth_mode=m,
            ),
            allowed_http=(401, 403),
            allow_close_4004=True,
        )

    # Paired device remains unaffected by forbidden revoke attempts.
    detail = (
        admin_guardian.client.get_device(paired_device.device_id)
        .assert_status(200)
        .json()
    )
    assert detail["presence_state"] != "UNPAIRED"


def test_f14_unauthenticated_rejected_401_on_all_admin_rest_and_ws(
    running_server: ServerProcess,
    api_client: YueGuardAPIClient,
    paired_device: PairedDeviceContext,
) -> None:
    """Missing and malformed JWTs receive 401 on all /api/v1/admin/* endpoints and WS /ws/admin."""
    bogus_client = api_client.with_token("bad.jwt.token")
    for client in (api_client, bogus_client):
        client.admin_overview().assert_error(401)
        client.admin_fleet().assert_error(401)
        client.admin_audit().assert_error(401)
        client.admin_metrics().assert_error(401)
        client.admin_revoke_device(paired_device.device_id).assert_error(401)

    for token, mode in (
        (None, "none"),
        ("bad.jwt.token", "query"),
        ("bad.jwt.token", "header"),
    ):
        assert_ws_auth_rejected(
            lambda t=token, m=mode: AdminWSClient(
                running_server.base_url, token=t, auth_mode=m
            ),
            allowed_http=(401,),
            allow_close_4004=True,
        )


def test_f14_admin_revoke_unknown_device_404_and_double_revoke_behavior(
    admin_guardian: GuardianContext,
    pair_device_factory: Callable[..., PairedDeviceContext],
) -> None:
    """Revoking unknown device returns 404; revoking live device closes WS 4003; 2nd revoke never 500."""
    admin_guardian.client.admin_revoke_device(
        "00000000-0000-0000-0000-000000000404"
    ).assert_error(404)

    dev = pair_device_factory(admin_guardian, device_name="Admin Revoke Target")
    with dev.ws_device() as dws:
        dws.send_hello()
        dws.recv_type("hello_ack", timeout=5.0)

        r1 = (
            admin_guardian.client.admin_revoke_device(dev.device_id)
            .assert_status(200)
            .json()
        )
        assert r1["presence_state"] == "UNPAIRED"

        code, _ = dws.wait_for_close(timeout=5.0)
        assert code == 4003, f"Expected WS close code 4003 on admin revoke, got {code!r}"

    # Revoked device token is immediately rejected with 401.
    dev.client.get_device(dev.device_id).assert_error(401)

    # Second (double) revoke: idempotent 200 (UNPAIRED) OR structured 409, never 500.
    r2 = admin_guardian.client.admin_revoke_device(dev.device_id)
    assert r2.status in (200, 409), f"Unexpected double-revoke status {r2.status}"
    if r2.status == 200:
        assert r2.json()["presence_state"] == "UNPAIRED"
    else:
        r2.assert_error(409)

    fleet = admin_guardian.client.admin_fleet().assert_status(200).json()["devices"]
    matched = [d for d in fleet if d.get("id") == dev.device_id or d.get("device_id") == dev.device_id]
    assert matched and matched[0]["presence_state"] == "UNPAIRED"


def test_f14_spa_fallback_html_vs_unknown_api_json_404(
    api_client: YueGuardAPIClient,
    admin_guardian: GuardianContext,
) -> None:
    """Nested /app/* and /admin/* serve HTML 200 while unknown /api/v1/* always return JSON 404."""
    spa_paths = (
        "/",
        "/app",
        "/app/some/route",
        "/app/devices/123/rules",
        "/admin",
        "/admin/some/route",
        "/admin/fleet/123",
    )
    for path in spa_paths:
        resp = api_client.request(
            "GET", path, headers={"Accept": "text/html"}
        ).assert_status(200)
        assert "text/html" in (resp.content_type or "").lower(), (
            f"Expected text/html for SPA path {path}, got {resp.content_type!r}"
        )
        lower_html = resp.text.lower()
        assert "<!doctype html" in lower_html or "<html" in lower_html, (
            f"SPA route {path} did not return HTML document"
        )

    # Authenticated admin receives strict JSON 404 on all unknown API paths.
    for path in (
        "/api/v1/nonexistent",
        "/api/v1/nonexistent/deep",
        "/api/v1/admin/nonexistent",
    ):
        resp = admin_guardian.client.request("GET", path)
        resp.assert_error(404)
        assert "application/json" in (resp.content_type or "").lower(), (
            f"Unknown API route {path} returned non-JSON content-type {resp.content_type!r}"
        )

    # Unauthenticated client receives JSON 404 on public unknown API routes, and JSON 401/404 under /api/v1/admin/*.
    for path in ("/api/v1/nonexistent", "/api/v1/nonexistent/deep"):
        resp = api_client.request("GET", path)
        resp.assert_error(404)
        assert "application/json" in (resp.content_type or "").lower(), (
            f"Unknown API route {path} returned non-JSON content-type {resp.content_type!r}"
        )

    unauth_admin_404 = api_client.request("GET", "/api/v1/admin/nonexistent")
    unauth_admin_404.assert_error((401, 404))
    assert "application/json" in (unauth_admin_404.content_type or "").lower(), (
        f"Unauth /api/v1/admin/nonexistent returned non-JSON content-type "
        f"{unauth_admin_404.content_type!r}"
    )

    post_404 = admin_guardian.client.request(
        "POST", "/api/v1/nonexistent", json_body={}
    )
    post_404.assert_error(404)
    assert "application/json" in (post_404.content_type or "").lower()


def test_f14_admin_audit_query_bounds_and_health_method_safety(
    admin_guardian: GuardianContext,
    api_client: YueGuardAPIClient,
) -> None:
    """/admin/audit enforces query bounds gracefully; /healthz & /api/v1/health match and resist POST."""
    # Non-integer limit rejected with 400.
    admin_guardian.client.request(
        "GET", "/api/v1/admin/audit", params={"limit": "abc"}
    ).assert_error(400)

    # Zero, negative, and oversized limits: 400 error envelope OR safely bounded 200, never 500.
    for edge_limit in (0, -5, 999_999):
        resp = admin_guardian.client.admin_audit(limit=edge_limit)
        assert resp.status in (200, 400), (
            f"Unexpected /admin/audit status {resp.status} for limit={edge_limit}"
        )
        if resp.status == 400:
            resp.assert_error(400)
        else:
            events = resp.json()["events"]
            assert isinstance(events, list)
            if edge_limit == 999_999:
                assert len(events) <= 500

    # Non-matching filter returns empty 200 list.
    empty_audit = (
        admin_guardian.client.admin_audit(
            device_id="nonexistent-dev", module_id="nonexistent_mod"
        )
        .assert_status(200)
        .json()
    )
    assert empty_audit["events"] == []

    # Health endpoint parity across /healthz and /api/v1/health.
    h1 = api_client.healthz().assert_status(200).json()
    h2 = api_client.health().assert_status(200).json()
    for health_payload in (h1, h2):
        assert health_payload["status"] == "ok"
        assert health_payload["db"] == "ok"
        assert "app_usage" in health_payload["registered_modules"]

    # Unsupported HTTP method on /healthz returns 404/405, never 500.
    post_health = api_client.request("POST", "/healthz")
    assert post_health.status in (404, 405), (
        f"Unexpected POST /healthz status {post_health.status}"
    )
