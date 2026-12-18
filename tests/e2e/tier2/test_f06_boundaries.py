"""Tier 2 boundary, multi-tenant stream isolation, and webhook resilience tests for F06:
Immediate Kill, Timeout & Permission-Revocation Detection + Real-Time Alerts.
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable

import pytest

from harness.api_client import (
    GuardianContext,
    GuardianSSEClient,
    GuardianWSClient,
    PairedDeviceContext,
    SSEConnectionError,
    YueGuardAPIClient,
)
from harness.processes import ServerProcess, allocate_free_port
from harness.webhook_spy import WebhookSpy
from tier2._helpers import assert_ws_auth_rejected, poll_until


def test_f06_reconnect_within_grace_window_suppresses_false_kill_alert(
    server_factory: Callable[..., ServerProcess],
    guardian_factory: Callable[..., GuardianContext],
    pair_device_factory: Callable[..., PairedDeviceContext],
) -> None:
    """Abrupt TCP RST followed by reconnect within grace_window_sec emits zero kill alerts."""
    srv = server_factory(
        env_overrides={
            "YUEGUARD_GRACE_WINDOW_SEC": "3",
            "YUEGUARD_HEARTBEAT_INTERVAL_SEC": "1",
            "YUEGUARD_HEARTBEAT_TIMEOUT_SEC": "4",
        }
    )
    guardian = guardian_factory(server_url=srv.base_url)
    dev = pair_device_factory(guardian, device_name="Grace Reconnect Phone")

    ws1 = dev.ws_device()
    try:
        ws1.send_hello(connection_id="grace-c1")
        ws1.recv_type("hello_ack", timeout=5.0)
        ws1.abort_socket()
    finally:
        ws1.close()

    time.sleep(0.4)

    with dev.ws_device() as ws2:
        ws2.send_hello(connection_id="grace-c2")
        ws2.recv_type("hello_ack", timeout=5.0)

        # Hold ws2 alive past the original 3-second grace deadline.
        for seq in range(1, 5):
            time.sleep(0.9)
            ws2.send_ping(seq)
            assert ws2.recv_type("pong", timeout=5.0)["seq"] == seq

        detail = guardian.client.get_device(dev.device_id).assert_status(200).json()
        assert detail["presence_state"] == "ACTIVE"

        alerts = (
            guardian.client.list_alerts(guardian.group_id, device_id=dev.device_id)
            .assert_status(200)
            .json()["alerts"]
        )
        assert alerts == [], f"Expected zero kill alerts within grace window, got {alerts!r}"

        interruptions = (
            guardian.client.get_interruptions(dev.device_id)
            .assert_status(200)
            .json()["interruptions"]
        )
        assert interruptions == [], (
            f"Expected zero interruption records within grace window, got {interruptions!r}"
        )


def test_f06_cross_group_alert_list_ack_and_interruptions_isolation_403(
    admin_guardian: GuardianContext,
    guardian_factory: Callable[..., GuardianContext],
    paired_device: PairedDeviceContext,
) -> None:
    """Non-admin Guardian from another group gets 403 on alert listing, ack, ack-all, and interruptions."""
    with paired_device.ws_device() as ws:
        ws.send_hello()
        ws.recv_type("hello_ack", timeout=5.0)
        ws.send_client_terminating("task_removed")

    alerts_a = poll_until(
        lambda: (
            admin_guardian.client.list_alerts(
                admin_guardian.group_id, device_id=paired_device.device_id
            )
            .assert_status(200)
            .json()
        ),
        lambda d: len(d.get("alerts", [])) >= 1,
        timeout=5.0,
        desc="Family A kill alert persisted",
    )
    alert_id = alerts_a["alerts"][0]["id"]

    guardian_b = guardian_factory(group_name="Family Beta")
    assert guardian_b.is_admin is False

    guardian_b.client.list_alerts(admin_guardian.group_id).assert_error(403)
    guardian_b.client.ack_alert(alert_id).assert_error(403)
    guardian_b.client.ack_all_alerts(admin_guardian.group_id).assert_error(403)
    guardian_b.client.get_interruptions(paired_device.device_id).assert_error(403)

    # Family A alert remains unacknowledged; Family B has zero alerts.
    after_a = (
        admin_guardian.client.list_alerts(
            admin_guardian.group_id, device_id=paired_device.device_id
        )
        .assert_status(200)
        .json()
    )
    assert after_a["unacknowledged_count"] >= 1
    after_b = (
        guardian_b.client.list_alerts(guardian_b.group_id).assert_status(200).json()
    )
    assert after_b["alerts"] == []


def test_f06_unknown_alert_id_404_and_double_ack_boundaries(
    admin_guardian: GuardianContext,
    paired_device: PairedDeviceContext,
) -> None:
    """Unknown alert ack returns 404; double ack and empty ack-all behave cleanly without 500."""
    admin_guardian.client.ack_alert("alert-unknown-404").assert_error(404)

    with paired_device.ws_device() as ws:
        ws.send_hello()
        ws.recv_type("hello_ack", timeout=5.0)
        ws.send_client_terminating("task_removed")

    alerts_data = poll_until(
        lambda: (
            admin_guardian.client.list_alerts(
                admin_guardian.group_id, device_id=paired_device.device_id
            )
            .assert_status(200)
            .json()
        ),
        lambda d: len(d.get("alerts", [])) >= 1,
        timeout=5.0,
        desc="alert created for double-ack test",
    )
    alert_id = alerts_data["alerts"][0]["id"]

    # First ack succeeds and drops unacknowledged count to 0.
    admin_guardian.client.ack_alert(alert_id).assert_status(200)
    mid = (
        admin_guardian.client.list_alerts(admin_guardian.group_id)
        .assert_status(200)
        .json()
    )
    assert mid["unacknowledged_count"] == 0

    # Second ack on same alert: idempotent 200 OR 409, never 500.
    r2 = admin_guardian.client.ack_alert(alert_id)
    assert r2.status in (200, 409), f"Unexpected double-ack status {r2.status}"
    if r2.status == 409:
        r2.assert_error(409)

    after_double = (
        admin_guardian.client.list_alerts(admin_guardian.group_id)
        .assert_status(200)
        .json()
    )
    assert after_double["unacknowledged_count"] == 0

    # ack-all when 0 alerts remain returns 200 with acknowledged == 0.
    ack_all = (
        admin_guardian.client.ack_all_alerts(admin_guardian.group_id)
        .assert_status(200)
        .json()
    )
    assert ack_all["acknowledged"] == 0


def test_f06_unauthenticated_and_device_token_rejected_on_guardian_ws_and_sse(
    running_server: ServerProcess,
    paired_device: PairedDeviceContext,
) -> None:
    """Guardian WS and SSE streams reject unauthenticated, bogus JWT, and device_token callers."""
    base = running_server.base_url

    # Guardian WS rejections.
    assert_ws_auth_rejected(
        lambda: GuardianWSClient(base, token=None, auth_mode="none"),
        allowed_http=(401,),
    )
    for mode in ("header", "query"):
        assert_ws_auth_rejected(
            lambda m=mode: GuardianWSClient(base, token="bad.jwt.value", auth_mode=m),
            allowed_http=(401,),
        )
        assert_ws_auth_rejected(
            lambda m=mode: GuardianWSClient(
                base, token=paired_device.device_token, auth_mode=m
            ),
            allowed_http=(401, 403),
        )

    def _assert_sse_error_envelope(
        exc: SSEConnectionError, allowed_statuses: tuple[int, ...]
    ) -> None:
        assert exc.status in allowed_statuses, (
            f"Expected SSE rejection status in {allowed_statuses}, got {exc.status}: {exc.text!r}"
        )
        err_body = exc.json()
        assert isinstance(err_body, dict), f"Expected JSON dict error body, got {err_body!r}"
        err = err_body.get("error")
        assert isinstance(err, dict), f"Missing 'error' object in SSE error body: {err_body!r}"
        assert isinstance(err.get("code"), str) and err["code"].strip(), (
            f"Missing non-empty error.code in SSE error body: {err_body!r}"
        )
        assert isinstance(err.get("message"), str) and err["message"].strip(), (
            f"Missing non-empty error.message in SSE error body: {err_body!r}"
        )

    # Guardian SSE rejections (SSEConnectionError exposes `.status`).
    with pytest.raises(SSEConnectionError) as exc_none:
        GuardianSSEClient(base, token=None, auth_mode="none")
    _assert_sse_error_envelope(exc_none.value, (401,))

    for mode in ("header", "query"):
        with pytest.raises(SSEConnectionError) as exc_bad:
            GuardianSSEClient(base, token="bad.jwt.value", auth_mode=mode)
        _assert_sse_error_envelope(exc_bad.value, (401,))

        with pytest.raises(SSEConnectionError) as exc_dev:
            GuardianSSEClient(base, token=paired_device.device_token, auth_mode=mode)
        _assert_sse_error_envelope(exc_dev.value, (401, 403))


def test_f06_multi_tenant_live_ws_and_sse_alert_isolation(
    admin_guardian: GuardianContext,
    guardian_factory: Callable[..., GuardianContext],
    pair_device_factory: Callable[..., PairedDeviceContext],
) -> None:
    """Real-time WS and SSE alert broadcasts are strictly isolated to the owning group_id."""
    guardian_b = guardian_factory(group_name="Tenant Beta")
    assert guardian_b.is_admin is False

    dev_a = pair_device_factory(admin_guardian, device_name="Alpha Device")
    _ = pair_device_factory(guardian_b, device_name="Beta Device")

    with (
        admin_guardian.ws_guardian(auth_mode="header") as ws_a,
        admin_guardian.sse_guardian(auth_mode="header") as sse_a,
        guardian_b.ws_guardian(auth_mode="header") as ws_b,
        guardian_b.sse_guardian(auth_mode="header") as sse_b,
    ):
        ws_a.wait_for_snapshot(timeout=5.0)
        ws_b.wait_for_snapshot(timeout=5.0)

        with dev_a.ws_device() as dws:
            dws.send_hello()
            dws.recv_type("hello_ack", timeout=5.0)
            dws.send_state_transition(
                "PERMISSION_REVOKED",
                state_seq=1,
                reason="perm_lost",
                missing_permissions=["accessibility"],
            )
            dws.send_client_terminating("task_removed")

        # Tenant A receives live alert.created on BOTH WS and SSE.
        ev_ws_a = ws_a.wait_for_event("alert.created", timeout=5.0)
        assert dev_a.device_id in json.dumps(ev_ws_a)

        ev_sse_a = sse_a.wait_for(
            lambda ev: (
                ev.event == "alert.created" or "alert.created" in ev.data
            )
            and dev_a.device_id in ev.data,
            timeout=5.0,
        )
        assert dev_a.device_id in ev_sse_a.data

        # Give any erroneous cross-tenant fan-out time to arrive, then assert zero leakage.
        time.sleep(0.5)
        leaked_ws_b = [
            msg
            for msg in ws_b.recv_all_buffered()
            if msg.get("type") == "alert.created"
            or msg.get("event") == "alert.created"
            or dev_a.device_id in json.dumps(msg)
        ]
        assert leaked_ws_b == [], f"Cross-tenant WS leakage to Tenant B: {leaked_ws_b!r}"

        leaked_sse_b = [
            ev
            for ev in sse_b.events
            if ev.event == "alert.created"
            or "alert.created" in ev.data
            or dev_a.device_id in ev.data
        ]
        assert leaked_sse_b == [], (
            f"Cross-tenant SSE leakage to Tenant B: {leaked_sse_b!r}"
        )

    assert (
        guardian_b.client.list_alerts(guardian_b.group_id).assert_status(200).json()["alerts"]
        == []
    )


def test_f06_failing_reset_and_unreachable_webhook_do_not_disrupt_alerts_or_ws(
    server_factory: Callable[..., ServerProcess],
    webhook_spy: WebhookSpy,
    guardian_factory: Callable[..., GuardianContext],
    pair_device_factory: Callable[..., PairedDeviceContext],
) -> None:
    """HTTP 500, TCP RST, and unreachable webhook endpoints never disrupt WS delivery or DB alerts."""
    # Part A: HTTP 500 then TCP RST on live WebhookSpy.
    webhook_spy.set_failure(status=500)
    srv1 = server_factory(webhook_url=webhook_spy.url)
    g1 = guardian_factory(server_url=srv1.base_url)
    d1 = pair_device_factory(g1, device_name="Webhook Resilience Dev 1")

    with g1.ws_guardian(auth_mode="header") as ws_g1:
        ws_g1.wait_for_snapshot(timeout=5.0)

        with d1.ws_device() as dws1:
            dws1.send_hello()
            dws1.recv_type("hello_ack", timeout=5.0)
            dws1.send_client_terminating("task_removed")

        ev500 = webhook_spy.wait_for(timeout=5.0)
        assert ev500.status_returned == 500
        ws_g1.wait_for_event("alert.created", timeout=5.0)

        alerts_after_500 = poll_until(
            lambda: g1.client.list_alerts(g1.group_id, device_id=d1.device_id)
            .assert_status(200)
            .json()["alerts"],
            lambda items: len(items) >= 1,
            timeout=5.0,
            desc="alert persisted despite webhook 500",
        )
        count_after_500 = len(alerts_after_500)

        # Inject hard TCP RST on webhook receiver using set_response(reset_connection=True).
        webhook_spy.set_response(500, reset_connection=True)
        webhook_spy.clear()

        with d1.ws_device() as dws2:
            dws2.send_hello()
            dws2.recv_type("hello_ack", timeout=5.0)
            dws2.send_state_transition(
                "PERMISSION_REVOKED",
                state_seq=1,
                reason="perm_lost",
                missing_permissions=["overlay"],
            )

            ev_rst = webhook_spy.wait_for(timeout=5.0)
            assert ev_rst.status_returned == 0
            ws_g1.wait_for_event("alert.created", timeout=5.0)

            poll_until(
                lambda: g1.client.list_alerts(g1.group_id, device_id=d1.device_id)
                .assert_status(200)
                .json()["alerts"],
                lambda items: len(items) > count_after_500,
                timeout=5.0,
                desc="alert persisted despite webhook TCP RST",
            )

    # Part B: Completely unreachable webhook port (connection refused).
    dead_port = allocate_free_port()
    srv2 = server_factory(webhook_url=f"http://127.0.0.1:{dead_port}/webhook")
    g2 = guardian_factory(server_url=srv2.base_url)
    d2 = pair_device_factory(g2, device_name="Webhook Unreachable Dev 2")

    with g2.ws_guardian(auth_mode="header") as ws_g2:
        ws_g2.wait_for_snapshot(timeout=5.0)

        with d2.ws_device() as dws3:
            dws3.send_hello()
            dws3.recv_type("hello_ack", timeout=5.0)
            dws3.send_client_terminating("task_removed")

        ws_g2.wait_for_event("alert.created", timeout=5.0)

    poll_until(
        lambda: g2.client.list_alerts(g2.group_id, device_id=d2.device_id)
        .assert_status(200)
        .json()["alerts"],
        lambda items: len(items) >= 1,
        timeout=5.0,
        desc="alert persisted despite unreachable webhook port",
    )
    YueGuardAPIClient(srv2.base_url).healthz().assert_status(200)
