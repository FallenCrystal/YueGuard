"""Tier 1 — F06: Immediate Kill, Timeout & Permission-Revocation Detection + Real-Time Alerts."""

from __future__ import annotations

import json
import time
from collections.abc import Callable

from harness.api_client import GuardianContext, PairedDeviceContext
from harness.processes import AgentProcess, ServerProcess
from harness.webhook_spy import WebhookSpy
from tier1._helpers import (
    extract_field,
    is_valid_iso8601,
    msg_mentions_device,
    poll_until,
    wait_agent_ready,
    wait_device_presence,
    wait_ws_event,
)


def test_f06_real_sigkill_triggers_interrupted_killed_ws_alert_and_interruption_log(
    running_server: ServerProcess,
    admin_guardian: GuardianContext,
    agent_factory: Callable[..., AgentProcess],
) -> None:
    """Real OS `SIGKILL` of active `yueguard-agent` triggers `INTERRUPTED_KILLED`, WS alert, and interruption log."""
    tok = admin_guardian.client.create_pairing_token(
        admin_guardian.group_id, ttl_sec=600
    ).assert_status(201).json()
    agent = agent_factory(
        running_server.base_url,
        pair_code=tok["code"],
        device_name="KillTarget-Agent",
    )
    status = wait_agent_ready(agent, timeout=10.0)
    device_id = status["device_id"]
    wait_device_presence(admin_guardian.client, device_id, "ACTIVE", timeout=5.0)

    with admin_guardian.ws_guardian() as gws:
        gws.wait_for_snapshot(timeout=5.0)
        ws_start = len(gws.history)

        t0 = time.monotonic()
        rc = agent.sigkill(timeout=5.0)
        assert rc != 0

        presence_msg = wait_ws_event(
            gws,
            "device.presence_changed",
            predicate=lambda m: (
                msg_mentions_device(m, device_id)
                and extract_field(m, "presence_state", "to_state", "state")
                == "INTERRUPTED_KILLED"
            ),
            timeout=5.0,
            start_index=ws_start,
        )
        alert_msg = wait_ws_event(
            gws,
            "alert.created",
            predicate=lambda m: (
                msg_mentions_device(m, device_id)
                and str(extract_field(m, "severity") or "").lower() == "critical"
            ),
            timeout=5.0,
            start_index=ws_start,
        )
        elapsed = time.monotonic() - t0
        assert elapsed < 5.0
        assert presence_msg is not None
        assert alert_msg is not None

    detail = admin_guardian.client.get_device(device_id).assert_status(200).json()
    assert detail["presence_state"] == "INTERRUPTED_KILLED"

    alerts = admin_guardian.client.list_alerts(
        admin_guardian.group_id,
        device_id=device_id,
        severity="critical",
    ).assert_status(200).json()["alerts"]
    assert len(alerts) >= 1

    interruptions = admin_guardian.client.get_interruptions(
        device_id
    ).assert_status(200).json()["interruptions"]
    assert any(i.get("state_entered") == "INTERRUPTED_KILLED" for i in interruptions)


def test_f06_client_terminating_skips_grace_window_for_immediate_kill_alert(
    server_factory: Callable[..., ServerProcess],
    guardian_factory: Callable[..., GuardianContext],
    pair_device_factory: Callable[..., PairedDeviceContext],
) -> None:
    """`client_terminating` bypasses an 8-second grace window and alerts Guardians immediately (< 3s)."""
    srv = server_factory(env_overrides={"YUEGUARD_GRACE_WINDOW_SEC": 8})
    guardian = guardian_factory(server_url=srv.base_url)
    device = pair_device_factory(guardian, device_name="SkipGrace-Device")

    with guardian.ws_guardian() as gws:
        gws.wait_for_snapshot(timeout=5.0)
        ws_start = len(gws.history)

        with device.ws_device() as dws:
            dws.send_hello()
            dws.recv_type("hello_ack", timeout=5.0)
            wait_device_presence(guardian.client, device.device_id, "ACTIVE")

            t0 = time.monotonic()
            dws.send_client_terminating(reason="task_removed")
            dws.close()

        alert_msg = wait_ws_event(
            gws,
            "alert.created",
            predicate=lambda m: (
                msg_mentions_device(m, device.device_id)
                and str(extract_field(m, "severity") or "").lower() == "critical"
            ),
            timeout=3.0,
            start_index=ws_start,
        )
        detail = wait_device_presence(
            guardian.client, device.device_id, "INTERRUPTED_KILLED", timeout=3.0
        )
        elapsed = time.monotonic() - t0

        assert alert_msg is not None
        assert detail["presence_state"] == "INTERRUPTED_KILLED"
        assert elapsed < 3.0, (
            f"client_terminating took {elapsed:.2f}s (expected 0s skip-grace, << 8s)"
        )


def test_f06_silent_active_heartbeat_expiry_triggers_offline_timeout_and_alert(
    admin_guardian: GuardianContext,
    paired_device: PairedDeviceContext,
) -> None:
    """An active WS connection that stops sending pings expires into `OFFLINE_TIMEOUT` with critical alert."""
    with admin_guardian.ws_guardian() as gws:
        gws.wait_for_snapshot(timeout=5.0)
        ws_start = len(gws.history)

        with paired_device.ws_device() as dws:
            dws.send_hello()
            dws.recv_type("hello_ack", timeout=5.0)
            wait_device_presence(admin_guardian.client, paired_device.device_id, "ACTIVE")

            # Stay silent past accelerated YUEGUARD_HEARTBEAT_TIMEOUT_SEC=3.
            timed_out = wait_device_presence(
                admin_guardian.client,
                paired_device.device_id,
                "OFFLINE_TIMEOUT",
                timeout=7.0,
            )
            assert timed_out["presence_state"] == "OFFLINE_TIMEOUT"

            alert_msg = wait_ws_event(
                gws,
                "alert.created",
                predicate=lambda m: (
                    msg_mentions_device(m, paired_device.device_id)
                    and str(extract_field(m, "severity") or "").lower() == "critical"
                ),
                timeout=5.0,
                start_index=ws_start,
            )
            assert alert_msg is not None

    alerts = admin_guardian.client.list_alerts(
        admin_guardian.group_id,
        device_id=paired_device.device_id,
        severity="critical",
    ).assert_status(200).json()["alerts"]
    assert len(alerts) >= 1


def test_f06_permission_revocation_emits_immediate_critical_alert(
    admin_guardian: GuardianContext,
    paired_device: PairedDeviceContext,
) -> None:
    """Revoking required OS permissions transitions to `PERMISSION_REVOKED` and emits critical alert."""
    with admin_guardian.ws_guardian() as gws:
        gws.wait_for_snapshot(timeout=5.0)
        ws_start = len(gws.history)

        with paired_device.ws_device() as dws:
            dws.send_hello()
            dws.recv_type("hello_ack", timeout=5.0)
            wait_device_presence(admin_guardian.client, paired_device.device_id, "ACTIVE")

            dws.send_state_transition(
                "PERMISSION_REVOKED",
                state_seq=1,
                reason="usage_stats_revoked",
                missing_permissions=["usage_stats"],
            )

            alert_msg = wait_ws_event(
                gws,
                "alert.created",
                predicate=lambda m: (
                    msg_mentions_device(m, paired_device.device_id)
                    and str(extract_field(m, "severity") or "").lower() == "critical"
                ),
                timeout=3.0,
                start_index=ws_start,
            )
            assert alert_msg is not None

            detail = admin_guardian.client.get_device(
                paired_device.device_id
            ).assert_status(200).json()
            assert detail["presence_state"] == "PERMISSION_REVOKED"

    alerts = admin_guardian.client.list_alerts(
        admin_guardian.group_id,
        device_id=paired_device.device_id,
        severity="critical",
    ).assert_status(200).json()["alerts"]
    assert len(alerts) >= 1


def test_f06_recovery_records_positive_downtime_and_last_exit_info(
    admin_guardian: GuardianContext,
    paired_device: PairedDeviceContext,
) -> None:
    """Reconnecting after `INTERRUPTED_KILLED` closes the interruption log with `downtime_ms > 0` and `last_exit_info`."""
    with paired_device.ws_device() as ws1:
        ws1.send_hello()
        ws1.recv_type("hello_ack", timeout=5.0)
        wait_device_presence(admin_guardian.client, paired_device.device_id, "ACTIVE")
        ws1.abort_socket()

    wait_device_presence(
        admin_guardian.client,
        paired_device.device_id,
        "INTERRUPTED_KILLED",
        timeout=4.0,
    )
    time.sleep(0.3)

    exit_info = {
        "reason": "REASON_USER_REQUESTED",
        "description": "force_stopped_by_user",
    }
    with paired_device.ws_device() as ws2:
        ws2.send_hello(last_exit_info=exit_info)
        ws2.recv_type("hello_ack", timeout=5.0)
        wait_device_presence(
            admin_guardian.client, paired_device.device_id, "ACTIVE", timeout=5.0
        )

        def _find_recovered() -> dict[str, object] | None:
            items = admin_guardian.client.get_interruptions(
                paired_device.device_id
            ).assert_status(200).json()["interruptions"]
            for entry in items:
                if entry.get("recovered_at") and int(entry.get("downtime_ms") or 0) > 0:
                    return entry
            return None

        recovered = poll_until(
            _find_recovered,
            timeout=5.0,
            description="recovered interruption log with downtime_ms > 0",
        )
        assert is_valid_iso8601(recovered["started_at"])
        assert is_valid_iso8601(recovered["recovered_at"])
        assert int(recovered["downtime_ms"]) > 0
        raw_exit = recovered.get("last_exit_info")
        assert raw_exit is not None
        serialized = raw_exit if isinstance(raw_exit, str) else json.dumps(raw_exit)
        assert "REASON_USER_REQUESTED" in serialized


def test_f06_sse_webhook_delivery_and_alert_ack_and_ack_all(
    server_factory: Callable[..., ServerProcess],
    webhook_spy: WebhookSpy,
    guardian_factory: Callable[..., GuardianContext],
    pair_device_factory: Callable[..., PairedDeviceContext],
) -> None:
    """Alerts fan out to Guardian SSE and Webhook channel, and support single `ack` and `ack-all`."""
    srv = server_factory(webhook_url=webhook_spy.url)
    guardian = guardian_factory(server_url=srv.base_url)
    device = pair_device_factory(guardian, device_name="Fanout-Device")

    with guardian.sse_guardian() as sse:
        with device.ws_device() as dws:
            dws.send_hello()
            dws.recv_type("hello_ack", timeout=5.0)
            wait_device_presence(guardian.client, device.device_id, "ACTIVE")

            # Alert 1: permission revocation
            dws.send_state_transition(
                "PERMISSION_REVOKED",
                state_seq=1,
                reason="accessibility_revoked",
                missing_permissions=["accessibility"],
            )
            wait_device_presence(
                guardian.client, device.device_id, "PERMISSION_REVOKED", timeout=5.0
            )
            dws.send_state_transition("ACTIVE", state_seq=2, reason="restored")
            wait_device_presence(guardian.client, device.device_id, "ACTIVE", timeout=5.0)

            # Alert 2: immediate client termination
            dws.send_client_terminating(reason="task_removed")
            dws.close()

        sse_alert = sse.wait_for(
            lambda ev: (
                ev.event == "alert.created" or '"alert.created"' in ev.data
            )
            and device.device_id in ev.data,
            timeout=5.0,
        )
        assert device.device_id in sse_alert.data

        hook_ev = webhook_spy.wait_for(
            lambda ev: (
                ev.method == "POST"
                and isinstance(ev.json_body, dict)
                and device.device_id in json.dumps(ev.json_body)
            ),
            timeout=5.0,
        )
        assert hook_ev.status_returned == 200

        unacked = poll_until(
            lambda: (
                data
                if (
                    (
                        data := guardian.client.list_alerts(
                            guardian.group_id, acknowledged=False
                        )
                        .assert_status(200)
                        .json()
                    )["unacknowledged_count"]
                    >= 2
                    and len(data.get("alerts", [])) >= 2
                )
                else None
            ),
            timeout=5.0,
            description="at least 2 unacknowledged alerts",
        )
        initial_unacked = unacked["unacknowledged_count"]
        first_alert_id = unacked["alerts"][0]["id"]

        acked = guardian.client.ack_alert(first_alert_id).assert_status(200).json()
        assert acked.get("id") == first_alert_id
        assert acked.get("acknowledged") is True or bool(acked.get("acknowledged_at"))

        sse_ack = sse.wait_for(
            lambda ev: (
                ev.event == "alert.acknowledged" or '"alert.acknowledged"' in ev.data
            )
            and first_alert_id in ev.data,
            timeout=5.0,
        )
        assert first_alert_id in sse_ack.data

        after_one = guardian.client.list_alerts(
            guardian.group_id, acknowledged=False
        ).assert_status(200).json()
        assert after_one["unacknowledged_count"] == initial_unacked - 1

        ack_all = guardian.client.ack_all_alerts(guardian.group_id).assert_status(200).json()
        assert ack_all["acknowledged"] >= 1

        after_all = guardian.client.list_alerts(
            guardian.group_id, acknowledged=False
        ).assert_status(200).json()
        assert after_all["unacknowledged_count"] == 0
