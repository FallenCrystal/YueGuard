"""Tier 1 — F05: 8-State Device Presence FSM, Connection-ID Fencing & Pause/Resume."""

from __future__ import annotations

import time

from harness.api_client import GuardianContext, PairedDeviceContext
from tier1._helpers import is_valid_iso8601, wait_device_presence


def test_f05_ws_hello_transitions_active_returns_server_timers_and_pong(
    admin_guardian: GuardianContext,
    paired_device: PairedDeviceContext,
) -> None:
    """Device WS `hello` moves device to `ACTIVE`, delivers server timers, and answers `ping` with `pong`."""
    with paired_device.ws_device(auth_mode="header") as ws:
        ws.send_hello(policy_version=0)
        ack = ws.recv_type("hello_ack", timeout=5.0)

        assert is_valid_iso8601(ack.get("server_time"))
        assert isinstance(ack.get("clock_skew_ms"), (int, float))

        cfg = ack["config"]
        assert isinstance(cfg, dict)
        assert cfg["heartbeat_interval_sec"] == 1
        assert cfg["batch_flush_interval_sec"] == 2
        assert cfg["batch_max_events"] == 20
        assert cfg["standby_debounce_ms"] == 100
        assert cfg["standby_flush_timeout_ms"] == 500

        detail = wait_device_presence(
            admin_guardian.client, paired_device.device_id, "ACTIVE", timeout=5.0
        )
        assert detail["presence_state"] == "ACTIVE"

        ws.send_ping(seq=7)
        pong = ws.recv_type("pong", timeout=5.0)
        assert pong["seq"] == 7
        assert is_valid_iso8601(pong.get("server_time"))


def test_f05_graceful_standby_ack_close_4001_and_query_auth_wake(
    admin_guardian: GuardianContext,
    paired_device: PairedDeviceContext,
) -> None:
    """Graceful `STANDBY` transition receives `standby_ack`, suppresses grace kill, and wakes via `?token=` auth."""
    with paired_device.ws_device(auth_mode="header") as ws:
        ws.send_hello()
        ws.recv_type("hello_ack", timeout=5.0)
        wait_device_presence(admin_guardian.client, paired_device.device_id, "ACTIVE")

        ws.send_state_transition("STANDBY", state_seq=1, reason="screen_off")
        s_ack = ws.recv_type("standby_ack", timeout=5.0)
        assert s_ack["state_seq"] == 1
        assert is_valid_iso8601(s_ack.get("standby_since"))

        ws.close(code=4001, reason="STANDBY_QUIESCE")

    # Wait strictly past accelerated YUEGUARD_GRACE_WINDOW_SEC=1 to confirm no false kill.
    time.sleep(1.6)
    standby_detail = admin_guardian.client.get_device(
        paired_device.device_id
    ).assert_status(200).json()
    assert standby_detail["presence_state"] == "STANDBY"

    alerts = admin_guardian.client.list_alerts(
        admin_guardian.group_id,
        device_id=paired_device.device_id,
        severity="critical",
    ).assert_status(200).json()["alerts"]
    assert len(alerts) == 0

    with paired_device.ws_device(auth_mode="query") as wake_ws:
        wake_ws.send_hello()
        wake_ws.recv_type("hello_ack", timeout=5.0)
        awake_detail = wait_device_presence(
            admin_guardian.client, paired_device.device_id, "ACTIVE"
        )
        assert awake_detail["presence_state"] == "ACTIVE"


def test_f05_guardian_pause_closes_ws_4005_and_resume_restores_connection(
    admin_guardian: GuardianContext,
    paired_device: PairedDeviceContext,
) -> None:
    """Guardian `/pause` closes live device WS with `4005 MONITORING_PAUSED`; `/resume` permits reconnection."""
    with paired_device.ws_device() as ws:
        ws.send_hello()
        ws.recv_type("hello_ack", timeout=5.0)
        wait_device_presence(admin_guardian.client, paired_device.device_id, "ACTIVE")

        paused = admin_guardian.client.pause_device(
            paired_device.device_id,
            duration_sec=1800,
            reason="Study break",
        ).assert_status(200).json()
        assert paused["presence_state"] == "PAUSED"
        assert is_valid_iso8601(paused.get("resume_at"))

        close_code, _ = ws.wait_for_close(timeout=5.0)
        assert close_code == 4005

    paused_detail = admin_guardian.client.get_device(
        paired_device.device_id
    ).assert_status(200).json()
    assert paused_detail["presence_state"] == "PAUSED"

    resumed = admin_guardian.client.resume_device(
        paired_device.device_id
    ).assert_status(200).json()
    assert resumed["presence_state"] in ("ACTIVE", "OFFLINE_TIMEOUT")

    with paired_device.ws_device() as ws2:
        ws2.send_hello()
        ws2.recv_type("hello_ack", timeout=5.0)
        active_detail = wait_device_presence(
            admin_guardian.client, paired_device.device_id, "ACTIVE"
        )
        assert active_detail["presence_state"] == "ACTIVE"


def test_f05_superseded_connection_closes_old_socket_with_4002(
    admin_guardian: GuardianContext,
    paired_device: PairedDeviceContext,
) -> None:
    """A newer `connection_id` supersedes the prior device socket and closes it with `4002`."""
    with paired_device.ws_device() as ws1:
        ws1.send_hello(connection_id="conn-old-001")
        ws1.recv_type("hello_ack", timeout=5.0)

        with paired_device.ws_device() as ws2:
            ws2.send_hello(connection_id="conn-new-002")
            ws2.recv_type("hello_ack", timeout=5.0)

            close_code, _ = ws1.wait_for_close(timeout=5.0)
            assert close_code == 4002

            ws2.send_ping(seq=9)
            pong = ws2.recv_type("pong", timeout=5.0)
            assert pong["seq"] == 9

            detail = admin_guardian.client.get_device(
                paired_device.device_id
            ).assert_status(200).json()
            assert detail["presence_state"] == "ACTIVE"


def test_f05_connection_id_fencing_ignores_abrupt_stale_socket_close(
    admin_guardian: GuardianContext,
    paired_device: PairedDeviceContext,
) -> None:
    """Abrupt TCP RST on a superseded stale socket MUST NOT mark the active device killed."""
    with paired_device.ws_device() as ws1:
        ws1.send_hello(connection_id="conn-stale-101")
        ws1.recv_type("hello_ack", timeout=5.0)

        with paired_device.ws_device() as ws2:
            ws2.send_hello(connection_id="conn-live-202")
            ws2.recv_type("hello_ack", timeout=5.0)

            ws1.abort_socket()

            # Keep ws2 healthy past accelerated GRACE_WINDOW_SEC=1.
            time.sleep(0.9)
            ws2.send_ping(seq=11)
            assert ws2.recv_type("pong", timeout=5.0)["seq"] == 11
            time.sleep(0.9)
            ws2.send_ping(seq=12)
            assert ws2.recv_type("pong", timeout=5.0)["seq"] == 12

            detail = admin_guardian.client.get_device(
                paired_device.device_id
            ).assert_status(200).json()
            assert detail["presence_state"] == "ACTIVE"

            interruptions = admin_guardian.client.get_interruptions(
                paired_device.device_id
            ).assert_status(200).json()["interruptions"]
            assert len(interruptions) == 0

            alerts = admin_guardian.client.list_alerts(
                admin_guardian.group_id,
                device_id=paired_device.device_id,
                severity="critical",
            ).assert_status(200).json()["alerts"]
            assert len(alerts) == 0


def test_f05_permission_revoked_and_restore_fsm_transitions(
    admin_guardian: GuardianContext,
    paired_device: PairedDeviceContext,
) -> None:
    """Device WS transitions cleanly between `ACTIVE` -> `PERMISSION_REVOKED` -> `ACTIVE`."""
    with paired_device.ws_device() as ws:
        ws.send_hello()
        ws.recv_type("hello_ack", timeout=5.0)
        wait_device_presence(admin_guardian.client, paired_device.device_id, "ACTIVE")

        ws.send_state_transition(
            "PERMISSION_REVOKED",
            state_seq=1,
            reason="overlay_revoked",
            missing_permissions=["overlay"],
        )
        revoked = wait_device_presence(
            admin_guardian.client,
            paired_device.device_id,
            "PERMISSION_REVOKED",
            timeout=5.0,
        )
        assert revoked["presence_state"] == "PERMISSION_REVOKED"

        ws.send_state_transition(
            "ACTIVE",
            state_seq=2,
            reason="permissions_restored",
            missing_permissions=[],
        )
        restored = wait_device_presence(
            admin_guardian.client,
            paired_device.device_id,
            "ACTIVE",
            timeout=5.0,
        )
        assert restored["presence_state"] == "ACTIVE"
