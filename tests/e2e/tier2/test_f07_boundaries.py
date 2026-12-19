"""Tier 2 zero-standby-network, flapping, and backoff-abort tests for F07:
Zero-Standby-Network (NetworkGate) & Active Low-Power Engine.
"""

from __future__ import annotations

import time
from collections.abc import Callable

import pytest

from harness.api_client import GuardianContext
from harness.counting_proxy import CountingProxy
from harness.processes import AgentProcess
from tier2._helpers import (
    assert_proxy_zero,
    enter_standby_and_quiesce,
    spawn_paired_agent,
    wait_agent_active,
    wait_agent_policy_version,
    wait_device_presence,
)


@pytest.mark.slow
def test_f07_extended_standby_zero_bytes_and_zero_false_kill_alerts(
    counting_proxy: CountingProxy,
    admin_guardian: GuardianContext,
    agent_factory: Callable[..., AgentProcess],
) -> None:
    """Extended standby (>=3x active heartbeat timeout) sends 0 bytes and fires 0 false kill alerts."""
    agent, device_id = spawn_paired_agent(
        admin_guardian,
        counting_proxy.base_url,
        agent_factory,
        device_name="Extended Standby Agent",
    )
    enter_standby_and_quiesce(agent, counting_proxy, expect_ack=True)
    wait_device_presence(admin_guardian, device_id, "STANDBY")

    # Accelerated defaults: HEARTBEAT_TIMEOUT_SEC=3, BATCH_FLUSH_INTERVAL_SEC=2.
    # Hold standby for 9.5s (>3x heartbeat timeout, >4x batch interval).
    time.sleep(9.5)

    assert_proxy_zero(counting_proxy)

    detail = admin_guardian.client.get_device(device_id).assert_status(200).json()
    assert detail["presence_state"] == "STANDBY"
    assert (
        admin_guardian.client.list_alerts(admin_guardian.group_id, device_id=device_id)
        .assert_status(200)
        .json()["alerts"]
        == []
    )
    assert (
        admin_guardian.client.get_interruptions(device_id)
        .assert_status(200)
        .json()["interruptions"]
        == []
    )


def test_f07_mid_standby_policy_edit_zero_bytes_and_syncs_on_wake(
    counting_proxy: CountingProxy,
    admin_guardian: GuardianContext,
    agent_factory: Callable[..., AgentProcess],
) -> None:
    """Policy edits during standby transmit 0 bytes until wake, then sync in HELLO_ACK and enforce."""
    agent, device_id = spawn_paired_agent(
        admin_guardian,
        counting_proxy.base_url,
        agent_factory,
        device_name="Mid-Standby Policy Agent",
    )
    v0 = int(agent.control.status().assert_status(200).json()["policy_version"])

    enter_standby_and_quiesce(agent, counting_proxy, expect_ack=True)

    # Guardian mutates policy twice while agent is in STANDBY_SILENT.
    admin_guardian.client.create_policy_rule(
        device_id,
        "app_usage",
        "blocklist",
        {"package_id": "com.example.standbyblock", "action": "HARD_BLOCK"},
    ).assert_status(201)
    r2 = (
        admin_guardian.client.create_policy_rule(
            device_id,
            "app_usage",
            "allowlist",
            {"package_id": "com.example.standbysafe"},
        )
        .assert_status(201)
        .json()
    )
    v_new = int(r2["policy_version"])
    assert v_new >= v0 + 2

    time.sleep(2.5)
    assert_proxy_zero(counting_proxy)
    assert int(agent.control.status().assert_status(200).json()["policy_version"]) == v0

    # Natural wake reconnects, receives queued PolicyBundle, and immediately enforces new rule.
    wake = agent.control.standby_wake().assert_status(200).json()
    assert wake["network_gate_state"] == "ACTIVE_ONLINE"

    wait_agent_active(agent)
    wait_agent_policy_version(agent, v_new)

    decision = (
        agent.control.app_switch(
            "com.example.standbyblock", display_name="Blocked Game", category="games"
        )
        .assert_status(200)
        .json()
    )
    assert decision["decision"] == "HARD_BLOCK"


def test_f07_rapid_standby_wake_flapping_settles_active_without_ghost_kills(
    counting_proxy: CountingProxy,
    admin_guardian: GuardianContext,
    agent_factory: Callable[..., AgentProcess],
) -> None:
    """Four rapid standby/wake cycles settle cleanly in ACTIVE with zero ghost kill alerts."""
    agent, device_id = spawn_paired_agent(
        admin_guardian,
        counting_proxy.base_url,
        agent_factory,
        device_name="Flapping Agent",
    )

    for cycle in range(4):
        st = agent.control.standby_enter().assert_status(200).json()
        assert st["network_gate_state"] == "STANDBY_SILENT"
        time.sleep(0.15)
        wk = agent.control.standby_wake().assert_status(200).json()
        assert wk["network_gate_state"] == "ACTIVE_ONLINE"
        if cycle < 3:
            time.sleep(0.2)

    wait_agent_active(agent, timeout=8.0)

    # Wait past accelerated grace window (1s) to rule out delayed ghost kill alerts.
    time.sleep(1.8)
    detail = admin_guardian.client.get_device(device_id).assert_status(200).json()
    assert detail["presence_state"] == "ACTIVE"
    assert (
        admin_guardian.client.list_alerts(admin_guardian.group_id, device_id=device_id)
        .assert_status(200)
        .json()["alerts"]
        == []
    )
    assert (
        admin_guardian.client.get_interruptions(device_id)
        .assert_status(200)
        .json()["interruptions"]
        == []
    )


def test_f07_active_reconnect_backoff_aborts_immediately_on_standby_while_network_cut(
    counting_proxy: CountingProxy,
    admin_guardian: GuardianContext,
    agent_factory: Callable[..., AgentProcess],
) -> None:
    """Active exponential reconnect backoff stops immediately upon entering STANDBY_SILENT."""
    agent, _ = spawn_paired_agent(
        admin_guardian,
        counting_proxy.base_url,
        agent_factory,
        device_name="Backoff Abort Agent",
    )

    # Cut network -> agent enters active reconnect backoff loop.
    counting_proxy.cut_network()
    counting_proxy.wait_for(lambda s: s.dropped_connections >= 1, timeout=4.0)

    # Enter standby while network is still severed -> backoff must cancel immediately.
    st = agent.control.standby_enter().assert_status(200).json()
    assert st["network_gate_state"] == "STANDBY_SILENT"

    time.sleep(0.15)
    counting_proxy.reset()

    # Zero reconnect attempts while cut in standby.
    time.sleep(3.5)
    snap_cut = counting_proxy.snapshot()
    assert snap_cut.total_connections == 0, f"Backoff not aborted in standby: {snap_cut}"
    assert snap_cut.dropped_connections == 0, f"Unexpected dropped conns: {snap_cut}"
    assert snap_cut.total_bytes == 0
    assert snap_cut.http_requests == 0

    # Restoring network while STILL in standby must still produce 0 network activity.
    counting_proxy.restore_network()
    time.sleep(1.5)
    assert_proxy_zero(counting_proxy)

    # Waking reconnects cleanly to ACTIVE.
    agent.control.standby_wake().assert_status(200)
    wait_agent_active(agent, timeout=8.0)


def test_f07_proxy_zero_byte_invariant_across_app_switch_tick_and_flush_in_standby(
    counting_proxy: CountingProxy,
    admin_guardian: GuardianContext,
    agent_factory: Callable[..., AgentProcess],
) -> None:
    """App switches, urgent block events, ticks, and forced flushes in standby transmit 0 bytes."""
    agent, device_id = spawn_paired_agent(
        admin_guardian,
        counting_proxy.base_url,
        agent_factory,
        device_name="Standby Block & Flush Agent",
    )
    created = (
        admin_guardian.client.create_policy_rule(
            device_id,
            "app_usage",
            "blocklist",
            {"package_id": "com.example.localblocked", "action": "HARD_BLOCK"},
        )
        .assert_status(201)
        .json()
    )
    wait_agent_policy_version(agent, int(created["policy_version"]))

    enter_standby_and_quiesce(agent, counting_proxy, expect_ack=True)
    blocked_before = int(
        agent.control.status().assert_status(200).json()["standby_blocked_attempts"]
    )

    # Trigger local session activity, an urgent HARD_BLOCK event, and explicit flush attempts.
    agent.control.app_switch(
        "com.example.localapp", display_name="Local App", category="games"
    ).assert_status(200)
    agent.control.tick(60).assert_status(200)
    blk = (
        agent.control.app_switch(
            "com.example.localblocked", display_name="Blocked App", category="games"
        )
        .assert_status(200)
        .json()
    )
    assert blk["decision"] == "HARD_BLOCK"
    agent.control.tick(30).assert_status(200)

    # Explicit flush attempts must fail synchronously with 409 STANDBY_NETWORK_BLOCKED.
    agent.control.flush().assert_error(409, code="STANDBY_NETWORK_BLOCKED")
    agent.control.flush().assert_error(409, code="STANDBY_NETWORK_BLOCKED")

    time.sleep(1.0)
    st = agent.control.status().assert_status(200).json()
    assert st["network_gate_state"] == "STANDBY_SILENT"
    assert int(st["standby_blocked_attempts"]) >= blocked_before + 2
    assert int(st["outbox_len"]) >= 1
    assert_proxy_zero(counting_proxy)

    # Wake restores network and flushes buffered outbox cleanly.
    agent.control.standby_wake().assert_status(200)
    wait_agent_active(agent, timeout=8.0)
    agent.control.flush().assert_status(200)
