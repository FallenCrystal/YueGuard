"""Tier 3 pairwise E2E tests: Presence FSM, Zero-Standby NetworkGate & Offline Enforcement.

Covered feature pairs (4 tests):
- F04+F07: Mid-standby policy queuing × Zero-Standby NetworkGate & HELLO_ACK wake sync
- F05+F06: Presence FSM grace, connection_id fencing, 0s skip-grace & timeout × Alerts & audit
- F05+F07: Presence FSM STANDBY (4001) & PAUSED (4005) × NetworkGate 409 & zero-byte isolation
- F07+F10: Offline NetworkGate (proxy.cut_network) × Local quota enforcement & outbox sync
"""

from __future__ import annotations

import time
from collections.abc import Callable

import pytest

from harness import (
    AgentProcess,
    CountingProxy,
    GuardianContext,
    PairedDeviceContext,
    ServerProcess,
)
from tier3._helpers import (
    STANDBY_FAST_SERVER_ENV,
    assert_zero_offline_forwarded_traffic,
    assert_zero_proxy_traffic,
    event_matches,
    poll_until,
    spawn_paired_agent,
    wait_agent_active,
    wait_agent_policy_version,
    wait_server_presence,
    wait_ws_event,
)


@pytest.mark.slow
def test_t3_f04_f07_policy_standby_queuing_with_zero_network_gate_and_wake_sync(
    server_factory: Callable[..., ServerProcess],
    counting_proxy_factory: Callable[..., CountingProxy],
    guardian_factory: Callable[..., GuardianContext],
    agent_factory: Callable[..., AgentProcess],
) -> None:
    """F04+F07: Policy edits during STANDBY queue with strictly 0 proxy bytes and sync in HELLO_ACK on wake."""
    srv = server_factory(env_overrides=STANDBY_FAST_SERVER_ENV)
    proxy = counting_proxy_factory(srv.host, srv.port)
    guardian = guardian_factory(
        display_name="Standby Policy Guardian",
        group_name="Standby Policy Family",
        server_url=srv.base_url,
    )

    # Route ONLY yueguard-agent through CountingProxy; Guardian talks directly to srv.
    agent, device_id = spawn_paired_agent(
        guardian,
        agent_factory,
        proxy.base_url,
        device_name="Standby Policy Tablet",
    )
    v0 = int(agent.control.status().assert_status(200).json()["policy_version"])
    pre = proxy.snapshot()
    assert pre.total_bytes > 0 and pre.active_connections >= 1

    # Enter STANDBY_SILENT and wait for full socket close + server STANDBY before reset().
    enter = agent.control.standby_enter().assert_status(200).json()
    assert enter["network_gate_state"] == "STANDBY_SILENT"
    assert enter["standby_ack_received"] is True
    proxy.wait_for(lambda s: s.active_connections == 0, timeout=3.0)
    wait_server_presence(guardian, device_id, "STANDBY", timeout=4.0)

    proxy.reset()
    snap_zero = proxy.snapshot()
    hold_t0 = time.monotonic()

    # Guardian mutates policy while the device is strictly in STANDBY_SILENT.
    rule_res = (
        guardian.client.create_policy_rule(
            device_id,
            "app_usage",
            "daily_quota",
            {
                "package_id": "com.standby.game",
                "daily_limit_sec": 300,
                "weekday_limit_sec": 300,
                "weekend_limit_sec": 300,
                "warn_thresholds_sec": [60],
                "action": "HARD_BLOCK",
            },
        )
        .assert_status(201)
        .json()
    )
    v1 = int(rule_res["policy_version"])
    assert v1 > v0

    # Forced outbound flush attempt is synchronously blocked by NetworkGate.
    agent.control.flush().assert_error(409, "STANDBY_NETWORK_BLOCKED")

    # Hold STANDBY >= 3.5x both active heartbeat (1s) and batch flush (1s) intervals (> 3s timeout).
    remaining = 3.5 - (time.monotonic() - hold_t0)
    if remaining > 0:
        time.sleep(remaining)

    delta = proxy.delta_since(snap_zero)
    assert_zero_proxy_traffic(delta, label="F04+F07 standby hold")

    assert (
        guardian.client.get_device(device_id)
        .assert_status(200)
        .json()["presence_state"]
        == "STANDBY"
    )
    standby_alerts = (
        guardian.client.list_alerts(guardian.group_id, device_id=device_id)
        .assert_status(200)
        .json()["alerts"]
    )
    assert not any(
        event_matches(a, keywords=("INTERRUPTED_KILLED",))
        or event_matches(a, keywords=("OFFLINE_TIMEOUT",))
        for a in standby_alerts
    )

    # Wake agent -> reconnects, receives queued policy in HELLO_ACK, and enforces immediately.
    wake = agent.control.standby_wake().assert_status(200).json()
    assert wake["network_gate_state"] == "ACTIVE_ONLINE"
    wait_agent_policy_version(agent, v1, timeout=6.0)
    wait_agent_active(agent, timeout=6.0)
    assert proxy.delta_since(snap_zero).total_bytes > 0

    sw = (
        agent.control.app_switch(
            "com.standby.game", display_name="Standby Game", category="games"
        )
        .assert_status(200)
        .json()
    )
    assert sw["decision"] == "ALLOW"
    tick_res = agent.control.tick(305).assert_status(200).json()
    assert tick_res["decision"] == "HARD_BLOCK"


@pytest.mark.slow
def test_t3_f05_f06_presence_fsm_grace_skip_grace_and_fencing_with_interruption_alerts(
    server_factory: Callable[..., ServerProcess],
    guardian_factory: Callable[..., GuardianContext],
    pair_device_factory: Callable[..., PairedDeviceContext],
) -> None:
    """F05+F06: Grace fencing suppresses false kills; client_terminating skips grace; heartbeat expiry alerts."""
    srv = server_factory(
        env_overrides={
            "YUEGUARD_GRACE_WINDOW_SEC": "3",
            "YUEGUARD_HEARTBEAT_INTERVAL_SEC": "1",
            "YUEGUARD_HEARTBEAT_TIMEOUT_SEC": "3",
        }
    )
    guardian = guardian_factory(
        display_name="FSM Alert Guardian",
        group_name="FSM Alert Family",
        server_url=srv.base_url,
    )
    dev = pair_device_factory(guardian, device_name="FSM Lifecycle Phone")

    with guardian.ws_guardian() as gws:
        gws.wait_for_snapshot(timeout=5.0)

        # 1) Reconnect within grace window with new connection_id suppresses false kill alert.
        with dev.ws_device() as ws1:
            ws1.send_hello(connection_id="c-grace-1")
            ws1.recv_type("hello_ack", timeout=5.0)
            ws1.abort_socket()

        time.sleep(0.2)
        with dev.ws_device() as ws2:
            ws2.send_hello(connection_id="c-grace-2")
            ws2.recv_type("hello_ack", timeout=5.0)

            # Actively ping/pong over ~3.4s so ws2 stays ACTIVE past c-grace-1's 3s
            # grace window without tripping YUEGUARD_HEARTBEAT_TIMEOUT_SEC=3.
            for seq in range(1, 5):
                time.sleep(0.85)
                ws2.send_ping(seq=seq)
                pong = ws2.recv_type("pong", timeout=2.0)
                assert int(pong.get("seq", -1)) == seq
            assert (
                guardian.client.get_device(dev.device_id)
                .assert_status(200)
                .json()["presence_state"]
                == "ACTIVE"
            )
            assert (
                guardian.client.get_interruptions(dev.device_id)
                .assert_status(200)
                .json()["interruptions"]
                == []
            )
            alerts_clean = (
                guardian.client.list_alerts(guardian.group_id, device_id=dev.device_id)
                .assert_status(200)
                .json()["alerts"]
            )
            assert not any(
                event_matches(a, keywords=("INTERRUPTED_KILLED",)) for a in alerts_clean
            )

            # 2) 0-second client_terminating skip-grace fires strictly faster than 3s grace window.
            since_term = len(gws.history)
            term_t0 = time.monotonic()
            ws2.send_client_terminating(reason="task_removed")
            ws2.close()

            wait_ws_event(
                gws,
                ("device.presence_changed", "alert.created"),
                lambda m: event_matches(
                    m, device_id=dev.device_id, presence_state="INTERRUPTED_KILLED"
                )
                or event_matches(m, device_id=dev.device_id, keywords=("killed",)),
                since_idx=since_term,
                timeout=2.5,
            )
            elapsed_skip = time.monotonic() - term_t0
            assert elapsed_skip < 2.2, (
                f"Expected 0s skip-grace (<2.2s vs 3s grace), took {elapsed_skip:.2f}s"
            )
            wait_server_presence(guardian, dev.device_id, "INTERRUPTED_KILLED", timeout=2.0)

        # 3) Reconnect with last_exit_info populates persistent interruption recovery audit.
        time.sleep(0.25)
        with dev.ws_device() as ws3:
            ws3.send_hello(
                connection_id="c-grace-3",
                last_exit_info={
                    "reason": "REASON_USER_REQUESTED",
                    "description": "task swiped",
                },
            )
            ws3.recv_type("hello_ack", timeout=5.0)
            wait_server_presence(guardian, dev.device_id, "ACTIVE", timeout=4.0)

            interruptions = (
                guardian.client.get_interruptions(dev.device_id)
                .assert_status(200)
                .json()["interruptions"]
            )
            recovered = [
                r
                for r in interruptions
                if r.get("state_entered") == "INTERRUPTED_KILLED"
                and r.get("recovered_at")
            ]
            assert len(recovered) >= 1
            assert int(recovered[0].get("downtime_ms", 0)) > 0
            assert "REASON_USER_REQUESTED" in str(recovered[0].get("last_exit_info", ""))

            # 4) Silent open socket without pings expires after HEARTBEAT_TIMEOUT_SEC=3 -> OFFLINE_TIMEOUT.
            since_hb = len(gws.history)
            wait_ws_event(
                gws,
                ("device.presence_changed", "alert.created"),
                lambda m: event_matches(
                    m, device_id=dev.device_id, presence_state="OFFLINE_TIMEOUT"
                )
                or event_matches(m, device_id=dev.device_id, keywords=("timeout",)),
                since_idx=since_hb,
                timeout=6.5,
            )
            wait_server_presence(guardian, dev.device_id, "OFFLINE_TIMEOUT", timeout=3.0)


@pytest.mark.slow
def test_t3_f05_f07_presence_standby_4001_and_pause_4005_with_network_gate_isolation(
    server_factory: Callable[..., ServerProcess],
    counting_proxy_factory: Callable[..., CountingProxy],
    guardian_factory: Callable[..., GuardianContext],
    pair_device_factory: Callable[..., PairedDeviceContext],
    agent_factory: Callable[..., AgentProcess],
) -> None:
    """F05+F07: STANDBY (4001) & PAUSED (4005) disarm kill timers and align with NetworkGate 0-byte isolation."""
    srv = server_factory(env_overrides=STANDBY_FAST_SERVER_ENV)
    proxy = counting_proxy_factory(srv.host, srv.port)
    guardian = guardian_factory(
        display_name="Quiesce Guardian",
        group_name="Quiesce Family",
        server_url=srv.base_url,
    )

    # Part 1: Protocol-level STANDBY (4001) and PAUSED (4005) suppress false kill alerts.
    dev_p = pair_device_factory(guardian, device_name="Proto Quiesce Device")
    with dev_p.ws_device() as ws1:
        ws1.send_hello(connection_id="conn-quiesce-1")
        ws1.recv_type("hello_ack", timeout=5.0)
        ws1.send_state_transition("STANDBY", state_seq=1, reason="screen_off")
        sb_ack = ws1.recv_type("standby_ack", timeout=5.0)
        assert sb_ack.get("state_seq") == 1
        assert sb_ack.get("standby_since")
        ws1.close(code=4001, reason="STANDBY_QUIESCE")

    wait_server_presence(guardian, dev_p.device_id, "STANDBY", timeout=4.0)
    time.sleep(1.8)  # > YUEGUARD_GRACE_WINDOW_SEC=1
    assert (
        guardian.client.get_device(dev_p.device_id)
        .assert_status(200)
        .json()["presence_state"]
        == "STANDBY"
    )
    assert not any(
        event_matches(a, keywords=("INTERRUPTED_KILLED",))
        for a in guardian.client.list_alerts(
            guardian.group_id, device_id=dev_p.device_id
        )
        .assert_status(200)
        .json()["alerts"]
    )

    with dev_p.ws_device() as ws2:
        ws2.send_hello(connection_id="conn-quiesce-2")
        ws2.recv_type("hello_ack", timeout=5.0)
        wait_server_presence(guardian, dev_p.device_id, "ACTIVE", timeout=4.0)

        paused = (
            guardian.client.pause_device(
                dev_p.device_id, duration_sec=600, reason="class"
            )
            .assert_status(200)
            .json()
        )
        assert paused["presence_state"] == "PAUSED"
        assert paused.get("resume_at")
        close_code, _ = ws2.wait_for_close(timeout=4.0)
        assert close_code == 4005, f"Expected 4005 MONITORING_PAUSED, got {close_code}"

    time.sleep(1.8)
    assert not any(
        event_matches(a, keywords=("INTERRUPTED_KILLED",))
        for a in guardian.client.list_alerts(
            guardian.group_id, device_id=dev_p.device_id
        )
        .assert_status(200)
        .json()["alerts"]
    )
    resumed = guardian.client.resume_device(dev_p.device_id).assert_status(200).json()
    assert resumed["presence_state"] in ("ACTIVE", "OFFLINE_TIMEOUT")

    # Part 2: Real yueguard-agent NetworkGate + CountingProxy 0-byte invariant & standby metrics.
    m0 = guardian.client.admin_metrics().assert_status(200).json()
    agent, agent_dev_id = spawn_paired_agent(
        guardian,
        agent_factory,
        proxy.base_url,
        device_name="Agent Quiesce Device",
    )

    enter = agent.control.standby_enter().assert_status(200).json()
    assert enter["network_gate_state"] == "STANDBY_SILENT"
    assert enter["standby_ack_received"] is True
    proxy.wait_for(lambda s: s.active_connections == 0, timeout=3.0)
    wait_server_presence(guardian, agent_dev_id, "STANDBY", timeout=4.0)
    proxy.reset()
    hold_t0 = time.monotonic()

    # Local activity & explicit flush during STANDBY must emit 0 bytes and increment standby_blocked_attempts.
    agent.control.flush().assert_error(409, "STANDBY_NETWORK_BLOCKED")
    agent.control.app_switch("com.local.reader", category="reading").assert_status(200)
    agent.control.tick(15).assert_status(200)

    remaining = 3.5 - (time.monotonic() - hold_t0)
    if remaining > 0:
        time.sleep(remaining)

    assert_zero_proxy_traffic(proxy.snapshot(), label="F05+F07 standby hold")
    agent_status = agent.control.status().assert_status(200).json()
    assert int(agent_status.get("standby_blocked_attempts", 0)) >= 1

    m1 = guardian.client.admin_metrics().assert_status(200).json()
    assert int(m1["standby_transitions"]) > int(m0["standby_transitions"])

    agent_alerts = (
        guardian.client.list_alerts(guardian.group_id, device_id=agent_dev_id)
        .assert_status(200)
        .json()["alerts"]
    )
    assert not any(
        event_matches(a, keywords=("INTERRUPTED_KILLED",))
        or event_matches(a, keywords=("OFFLINE_TIMEOUT",))
        for a in agent_alerts
    )


def test_t3_f07_f10_offline_network_cut_with_local_quota_enforcement_and_outbox_sync(
    counting_proxy: CountingProxy,
    admin_guardian: GuardianContext,
    agent_factory: Callable[..., AgentProcess],
) -> None:
    """F07+F10: Hard network cut proves 100% offline WARN->HARD_BLOCK enforcement and outbox reconciliation."""
    agent, device_id = spawn_paired_agent(
        admin_guardian,
        agent_factory,
        counting_proxy.base_url,
        device_name="Offline Quota Tablet",
    )

    rule = (
        admin_guardian.client.create_policy_rule(
            device_id,
            "app_usage",
            "daily_quota",
            {
                "package_id": "com.offline.game",
                "daily_limit_sec": 120,
                "weekday_limit_sec": 120,
                "weekend_limit_sec": 120,
                "warn_thresholds_sec": [30],
                "action": "HARD_BLOCK",
            },
        )
        .assert_status(201)
        .json()
    )
    wait_agent_policy_version(agent, int(rule["policy_version"]), timeout=6.0)

    # Simulate airplane mode via CountingProxy.cut_network().
    counting_proxy.cut_network()
    assert counting_proxy.is_network_cut is True
    assert counting_proxy.snapshot().active_connections == 0
    counting_proxy.reset()

    # Local quota progression while 100% offline: ALLOW -> WARN -> HARD_BLOCK.
    sw = (
        agent.control.app_switch(
            "com.offline.game", display_name="Offline Game", category="games"
        )
        .assert_status(200)
        .json()
    )
    assert sw["decision"] == "ALLOW"

    t1 = agent.control.tick(95).assert_status(200).json()
    assert t1["decision"] == "WARN"
    assert int(t1["used_today_sec"]) >= 95

    t2 = agent.control.tick(30).assert_status(200).json()
    assert t2["decision"] == "HARD_BLOCK"
    assert int(t2["remaining_sec"]) == 0

    # Switch away to close and buffer the offline session in durable outbox.
    agent.control.app_switch(
        "com.safe.notes", display_name="Notes", category="productivity"
    ).assert_status(200)

    assert_zero_offline_forwarded_traffic(
        counting_proxy.snapshot(), label="F07+F10 offline quota enforcement"
    )
    offline_status = agent.control.status().assert_status(200).json()
    assert int(offline_status.get("outbox_len", 0)) > 0

    # Restore network and verify outbox reconciles cleanly into server usage analytics.
    counting_proxy.restore_network()
    wait_agent_active(agent, timeout=10.0)
    if int(agent.control.status().assert_status(200).json().get("outbox_len", 0)) > 0:
        agent.control.flush().assert_status(200)

    poll_until(
        lambda: int(agent.control.status().assert_status(200).json().get("outbox_len", 0))
        == 0,
        timeout=6.0,
        desc="agent outbox drained after network restore",
    )

    def _usage_synced() -> dict | None:
        summary = (
            admin_guardian.client.get_usage_summary(device_id, period="daily")
            .assert_status(200)
            .json()
        )
        for app in summary.get("by_app", []):
            if (
                app.get("package_id") == "com.offline.game"
                and int(app.get("duration_ms", 0)) >= 120_000
            ):
                return app
        return None

    app_entry = poll_until(
        _usage_synced,
        timeout=6.0,
        desc="reconciled offline usage summary >= 120000ms",
    )
    assert int(app_entry["duration_ms"]) >= 120_000
