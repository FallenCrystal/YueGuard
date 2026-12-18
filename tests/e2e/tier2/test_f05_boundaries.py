"""Tier 2 boundary, fencing, close-code, and resilience tests for F05:
8-State Device Presence FSM, Connection-ID Fencing & Pause/Resume.
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable
from datetime import datetime, timezone

from harness.api_client import (
    DeviceWSClient,
    GuardianContext,
    PairedDeviceContext,
    YueGuardAPIClient,
)
from harness.processes import ServerProcess
from tier2._helpers import (
    JSON_HEADERS,
    assert_ws_auth_rejected,
    wait_device_presence,
)


def test_f05_invalid_missing_and_revoked_ws_device_auth_rejected(
    running_server: ServerProcess,
    admin_guardian: GuardianContext,
    pair_device_factory: Callable[..., PairedDeviceContext],
) -> None:
    """Missing, bogus, Guardian-JWT, and revoked device tokens are rejected on /api/v1/ws/device."""
    base = running_server.base_url

    # Missing auth.
    assert_ws_auth_rejected(
        lambda: DeviceWSClient(base, token=None, auth_mode="none"),
        allowed_http=(401,),
        send_hello_on_connect=True,
    )

    # Bogus device tokens via both Authorization header and ?token= query.
    for mode in ("header", "query"):
        assert_ws_auth_rejected(
            lambda m=mode: DeviceWSClient(base, token="bogus-device-token", auth_mode=m),
            allowed_http=(401,),
            send_hello_on_connect=True,
        )

    # Guardian JWT must NOT authenticate as a device on /api/v1/ws/device.
    for mode in ("header", "query"):
        assert_ws_auth_rejected(
            lambda m=mode: DeviceWSClient(
                base, token=admin_guardian.access_token, auth_mode=m
            ),
            allowed_http=(401, 403),
            send_hello_on_connect=True,
        )

    # Revoked device token after unpair must be rejected via both header and query.
    dev = pair_device_factory(admin_guardian, device_name="Revoked WS Device")
    admin_guardian.client.unpair_device(dev.device_id).assert_status(200)
    for mode in ("header", "query"):
        assert_ws_auth_rejected(
            lambda m=mode: dev.ws_device(auth_mode=m),
            allowed_http=(401,),
            send_hello_on_connect=True,
        )


def test_f05_unpairing_active_ws_device_closes_with_4003_device_unpaired(
    admin_guardian: GuardianContext,
    paired_device: PairedDeviceContext,
) -> None:
    """Unpairing a live ACTIVE device immediately closes its WS with code 4003."""
    with paired_device.ws_device() as ws:
        ws.send_hello()
        ws.recv_type("hello_ack", timeout=5.0)
        wait_device_presence(admin_guardian, paired_device.device_id, "ACTIVE")

        admin_guardian.client.unpair_device(paired_device.device_id).assert_status(200)
        code, _ = ws.wait_for_close(timeout=5.0)
        assert code == 4003, f"Expected close code 4003 (DEVICE_UNPAIRED), got {code!r}"

    detail = (
        admin_guardian.client.get_device(paired_device.device_id)
        .assert_status(200)
        .json()
    )
    assert detail["presence_state"] == "UNPAIRED"

    # Reconnecting with the unpaired device's token is rejected.
    assert_ws_auth_rejected(
        lambda: paired_device.ws_device(auth_mode="header"),
        allowed_http=(401,),
        send_hello_on_connect=True,
    )


def test_f05_malformed_oversized_and_unknown_ws_frames_do_not_crash_server(
    admin_guardian: GuardianContext,
    paired_device: PairedDeviceContext,
    api_client: YueGuardAPIClient,
) -> None:
    """Hostile WS frames (unknown op, bad JSON, array, binary, 512KB) never crash the server."""
    hostile_frames: list[tuple[str, str | bytes]] = [
        ("unknown_type", json.dumps({"type": "unknown_op_xyz", "data": 123})),
        ("malformed_json", "{broken json!!!"),
        ("non_object_json", "[]"),
        ("binary_garbage", b"\x00\xff\xfe\xfd\x80"),
        ("oversized_512kb", json.dumps({"type": "ping", "seq": 9, "pad": "A" * (512 * 1024)})),
    ]

    # Send every hostile frame on a live hello-ed connection (reconnecting if server closed it).
    for _, payload in hostile_frames:
        with paired_device.ws_device() as ws:
            ws.send_hello()
            ws.recv_type("hello_ack", timeout=5.0)
            try:
                ws.send_raw(payload)
            except Exception:
                # Defensive close on oversized or binary frame is acceptable.
                pass
            time.sleep(0.05)

    # Server stays healthy and accepts a normal WS session immediately afterward.
    api_client.healthz().assert_status(200)
    with paired_device.ws_device() as clean_ws:
        clean_ws.send_hello()
        clean_ws.recv_type("hello_ack", timeout=5.0)
        clean_ws.send_ping(1)
        pong = clean_ws.recv_type("pong", timeout=5.0)
        assert pong["seq"] == 1
        wait_device_presence(admin_guardian, paired_device.device_id, "ACTIVE")


def test_f05_double_pause_double_resume_and_invalid_duration_boundaries(
    admin_guardian: GuardianContext,
    paired_device: PairedDeviceContext,
) -> None:
    """Invalid pause durations return 400; pause closes WS 4005; double pause/resume never 500."""
    with paired_device.ws_device() as ws:
        ws.send_hello()
        ws.recv_type("hello_ack", timeout=5.0)

        # Strictly invalid durations (negative, wrong type, malformed JSON) -> 400 while WS stays open.
        admin_guardian.client.pause_device(
            paired_device.device_id, duration_sec=-300
        ).assert_error(400)
        admin_guardian.client.request(
            "POST",
            f"/api/v1/devices/{paired_device.device_id}/pause",
            json_body={"duration_sec": "bad"},
        ).assert_error(400)
        admin_guardian.client.request(
            "POST",
            f"/api/v1/devices/{paired_device.device_id}/pause",
            raw_body=b'{"duration_sec":',
            headers=JSON_HEADERS,
        ).assert_error(400)

        ws.send_ping(1)
        assert ws.recv_type("pong", timeout=5.0)["seq"] == 1

        # First valid pause transitions to PAUSED and closes live WS with 4005.
        p1 = (
            admin_guardian.client.pause_device(
                paired_device.device_id, duration_sec=600, reason="study"
            )
            .assert_status(200)
            .json()
        )
        assert p1["presence_state"] == "PAUSED"
        assert p1.get("resume_at")

        code, _ = ws.wait_for_close(timeout=5.0)
        assert code == 4005, f"Expected close code 4005 (MONITORING_PAUSED), got {code!r}"

    # Double pause while already PAUSED: idempotent 200 (PAUSED) OR structured 409, never 500.
    p2 = admin_guardian.client.pause_device(paired_device.device_id, duration_sec=900)
    assert p2.status in (200, 409), f"Unexpected double-pause status {p2.status}"
    if p2.status == 200:
        assert p2.json()["presence_state"] == "PAUSED"
    else:
        p2.assert_error(409)

    # First resume exits PAUSED cleanly.
    r1 = admin_guardian.client.resume_device(paired_device.device_id).assert_status(200).json()
    assert r1["presence_state"] in ("ACTIVE", "OFFLINE_TIMEOUT")

    # Double resume while not PAUSED: idempotent 200 OR structured 409, never 500.
    r2 = admin_guardian.client.resume_device(paired_device.device_id)
    assert r2.status in (200, 409), f"Unexpected double-resume status {r2.status}"
    if r2.status == 409:
        r2.assert_error(409)

    # Go zero-value duration_sec=0 boundary: either structured 400 OR bounded default 200 PAUSED.
    p_zero = admin_guardian.client.pause_device(paired_device.device_id, duration_sec=0)
    assert p_zero.status in (200, 400), f"Unexpected duration_sec=0 status {p_zero.status}"
    if p_zero.status == 400:
        p_zero.assert_error(400)
    else:
        p_zero_data = p_zero.json()
        assert p_zero_data["presence_state"] == "PAUSED"
        resume_raw = p_zero_data.get("resume_at", "")
        assert resume_raw, "200 PAUSED default for duration_sec=0 must include resume_at"
        resume_dt = datetime.fromisoformat(resume_raw.replace("Z", "+00:00"))
        delta_sec = (resume_dt - datetime.now(timezone.utc)).total_seconds()
        assert 0 < delta_sec <= 86_400 + 60, (
            f"Expected bounded default pause duration for duration_sec=0, got {delta_sec:.1f}s"
        )
        admin_guardian.client.resume_device(paired_device.device_id).assert_status(200)


def test_f05_rapid_connection_id_superseding_4002_fencing_prevents_false_kill(
    admin_guardian: GuardianContext,
    paired_device: PairedDeviceContext,
) -> None:
    """Newer connection_id supersedes prior socket (4002); abrupt RST on stale socket never triggers kill."""
    ws1 = paired_device.ws_device()
    ws2: DeviceWSClient | None = None
    ws3: DeviceWSClient | None = None
    try:
        ws1.send_hello(connection_id="conn-1")
        ws1.recv_type("hello_ack", timeout=5.0)

        ws2 = paired_device.ws_device()
        ws2.send_hello(connection_id="conn-2")
        ws2.recv_type("hello_ack", timeout=5.0)

        code1, _ = ws1.wait_for_close(timeout=5.0)
        assert code1 == 4002, (
            f"Expected superseded socket close code 4002, got {code1!r}"
        )

        # Rapid supersede + immediate abrupt TCP RST on stale socket ws2.
        ws3 = paired_device.ws_device()
        ws3.send_hello(connection_id="conn-3")
        ws3.recv_type("hello_ack", timeout=5.0)
        ws2.abort_socket()

        # Keep ws3 healthy past YUEGUARD_GRACE_WINDOW_SEC=1s.
        for seq in range(1, 4):
            time.sleep(0.6)
            ws3.send_ping(seq)
            pong = ws3.recv_type("pong", timeout=5.0)
            assert pong["seq"] == seq

        detail = (
            admin_guardian.client.get_device(paired_device.device_id)
            .assert_status(200)
            .json()
        )
        assert detail["presence_state"] == "ACTIVE"

        alerts = (
            admin_guardian.client.list_alerts(
                admin_guardian.group_id, device_id=paired_device.device_id
            )
            .assert_status(200)
            .json()["alerts"]
        )
        assert alerts == [], f"Fencing failed — unexpected alerts: {alerts!r}"

        interruptions = (
            admin_guardian.client.get_interruptions(paired_device.device_id)
            .assert_status(200)
            .json()["interruptions"]
        )
        assert interruptions == [], (
            f"Fencing failed — unexpected interruptions: {interruptions!r}"
        )
    finally:
        ws1.close()
        if ws2 is not None:
            ws2.close()
        if ws3 is not None:
            ws3.close()


def test_f05_stale_state_seq_and_invalid_state_transition_fenced(
    admin_guardian: GuardianContext,
    paired_device: PairedDeviceContext,
) -> None:
    """Out-of-order state_seq and unknown target states are ignored without altering presence or alerts."""
    with paired_device.ws_device() as ws:
        ws.send_hello()
        ws.recv_type("hello_ack", timeout=5.0)

        ws.send_state_transition(
            "PERMISSION_REVOKED",
            state_seq=5,
            reason="revoked",
            missing_permissions=["accessibility"],
        )
        wait_device_presence(admin_guardian, paired_device.device_id, "PERMISSION_REVOKED")

        ws.send_state_transition("ACTIVE", state_seq=10, reason="restored")
        wait_device_presence(admin_guardian, paired_device.device_id, "ACTIVE")

        alerts_before = len(
            admin_guardian.client.list_alerts(
                admin_guardian.group_id, device_id=paired_device.device_id
            )
            .assert_status(200)
            .json()["alerts"]
        )

        # Stale state_seq (3 < 10) and bogus target state must both be fenced/ignored.
        ws.send_state_transition(
            "PERMISSION_REVOKED",
            state_seq=3,
            reason="stale_replay",
            missing_permissions=["accessibility"],
        )
        ws.send_state_transition(
            "NONEXISTENT_STATE",
            state_seq=11,
            reason="invalid_target",
        )

        # Round-trip ping/pong barrier confirms server processed preceding frames.
        ws.send_ping(42)
        assert ws.recv_type("pong", timeout=5.0)["seq"] == 42

        detail = (
            admin_guardian.client.get_device(paired_device.device_id)
            .assert_status(200)
            .json()
        )
        assert detail["presence_state"] == "ACTIVE"

        alerts_after = len(
            admin_guardian.client.list_alerts(
                admin_guardian.group_id, device_id=paired_device.device_id
            )
            .assert_status(200)
            .json()["alerts"]
        )
        assert alerts_after == alerts_before
