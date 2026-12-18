"""Tier 1 — F07: Zero-Standby-Network (`NetworkGate`) & Active Low-Power Engine."""

from __future__ import annotations

import json
import time
from collections.abc import Callable

from harness.api_client import GuardianContext
from harness.counting_proxy import CountingProxy
from harness.processes import AgentProcess, ServerProcess
from tier1._helpers import (
    msg_mentions_device,
    poll_until,
    wait_agent_outbox_empty,
    wait_agent_ready,
    wait_device_presence,
    wait_ws_predicate,
)


def test_f07_standby_enter_flushes_receives_ack_closes_ws_4001_and_enters_standby_silent(
    counting_proxy: CountingProxy,
    admin_guardian: GuardianContext,
    agent_factory: Callable[..., AgentProcess],
) -> None:
    """Entering standby flushes active session, gets `standby_ack`, closes WS, and enters `STANDBY_SILENT`."""
    tok = admin_guardian.client.create_pairing_token(
        admin_guardian.group_id, ttl_sec=600
    ).assert_status(201).json()
    agent = agent_factory(
        counting_proxy.base_url,
        pair_code=tok["code"],
        device_name="Standby-Enter-Agent",
    )
    status0 = wait_agent_ready(agent, timeout=10.0)
    device_id = status0["device_id"]
    assert status0["network_gate_state"] == "ACTIVE_ONLINE"
    wait_device_presence(admin_guardian.client, device_id, "ACTIVE", timeout=5.0)

    agent.control.app_switch(
        "com.example.browser",
        display_name="Browser",
        category="productivity",
        advance_sec=10,
    ).assert_status(200)

    entered = agent.control.standby_enter().assert_status(200).json()
    assert entered["network_gate_state"] == "STANDBY_SILENT"
    assert entered["standby_ack_received"] is True

    status_after = agent.control.status().assert_status(200).json()
    assert status_after["network_gate_state"] == "STANDBY_SILENT"
    assert status_after["ws_connected"] is False

    proxy_stats = counting_proxy.wait_for(
        lambda s: s.active_connections == 0, timeout=3.0
    )
    assert proxy_stats.active_connections == 0

    server_dev = wait_device_presence(
        admin_guardian.client, device_id, "STANDBY", timeout=5.0
    )
    assert server_dev["presence_state"] == "STANDBY"

    metrics = admin_guardian.client.admin_metrics().assert_status(200).json()
    assert metrics["standby_transitions"] >= 1


def test_f07_standby_zero_network_bytes_requests_and_connections_over_3x_interval(
    counting_proxy: CountingProxy,
    admin_guardian: GuardianContext,
    agent_factory: Callable[..., AgentProcess],
) -> None:
    """Counting proxy proves strictly 0 connections, 0 requests, 0 frames, and 0 bytes during standby."""
    tok = admin_guardian.client.create_pairing_token(
        admin_guardian.group_id, ttl_sec=600
    ).assert_status(201).json()
    agent = agent_factory(
        counting_proxy.base_url,
        pair_code=tok["code"],
        device_name="ZeroNet-Standby-Agent",
    )
    status0 = wait_agent_ready(agent, timeout=10.0)
    device_id = status0["device_id"]

    entered = agent.control.standby_enter().assert_status(200).json()
    assert entered["network_gate_state"] == "STANDBY_SILENT"
    counting_proxy.wait_for(lambda s: s.active_connections == 0, timeout=3.0)

    counting_proxy.reset()

    # Hold >= 3x accelerated heartbeat interval (1s) and past batch flush interval (2s).
    time.sleep(3.5)

    after = counting_proxy.snapshot()
    assert after.total_connections == 0
    assert after.active_connections == 0
    assert after.http_requests == 0
    assert after.bytes_client_to_server == 0
    assert after.bytes_server_to_client == 0
    assert after.total_bytes == 0
    assert after.ws_frames_client_to_server == 0
    assert after.ws_frames_server_to_client == 0
    assert after.request_log == ()

    detail = admin_guardian.client.get_device(device_id).assert_status(200).json()
    assert detail["presence_state"] == "STANDBY"


def test_f07_standby_flush_rejected_409_and_increments_blocked_attempts(
    counting_proxy: CountingProxy,
    admin_guardian: GuardianContext,
    agent_factory: Callable[..., AgentProcess],
) -> None:
    """Manual `/control/flush` in `STANDBY_SILENT` returns `409 STANDBY_NETWORK_BLOCKED` with 0 proxy traffic."""
    tok = admin_guardian.client.create_pairing_token(
        admin_guardian.group_id, ttl_sec=600
    ).assert_status(201).json()
    agent = agent_factory(
        counting_proxy.base_url,
        pair_code=tok["code"],
        device_name="BlockedFlush-Agent",
    )
    wait_agent_ready(agent, timeout=10.0)

    agent.control.standby_enter().assert_status(200)
    counting_proxy.wait_for(lambda s: s.active_connections == 0, timeout=3.0)
    counting_proxy.reset()

    before_blocked = agent.control.status().assert_status(200).json()[
        "standby_blocked_attempts"
    ]

    agent.control.flush().assert_error(409, "STANDBY_NETWORK_BLOCKED")
    agent.control.flush().assert_error(409, "STANDBY_NETWORK_BLOCKED")

    after_blocked = agent.control.status().assert_status(200).json()[
        "standby_blocked_attempts"
    ]
    assert after_blocked >= before_blocked + 2

    snap = counting_proxy.snapshot()
    assert snap.total_connections == 0
    assert snap.http_requests == 0
    assert snap.total_bytes == 0


def test_f07_standby_wake_reconnects_active_online_and_flushes_outbox(
    counting_proxy: CountingProxy,
    admin_guardian: GuardianContext,
    agent_factory: Callable[..., AgentProcess],
) -> None:
    """Waking from `STANDBY_SILENT` reconnects to `ACTIVE_ONLINE` and drains locally buffered outbox."""
    tok = admin_guardian.client.create_pairing_token(
        admin_guardian.group_id, ttl_sec=600
    ).assert_status(201).json()
    agent = agent_factory(
        counting_proxy.base_url,
        pair_code=tok["code"],
        device_name="WakeFlush-Agent",
    )
    status0 = wait_agent_ready(agent, timeout=10.0)
    device_id = status0["device_id"]

    agent.control.standby_enter().assert_status(200)
    counting_proxy.wait_for(lambda s: s.active_connections == 0, timeout=3.0)
    counting_proxy.reset()

    # Record activity locally while silenced; outbox buffers without touching network.
    agent.control.app_switch(
        "com.example.reader", display_name="Reader", category="reading"
    ).assert_status(200)
    agent.control.tick(90).assert_status(200)
    agent.control.app_switch(
        "com.example.home", display_name="Home", category="system"
    ).assert_status(200)

    standby_status = agent.control.status().assert_status(200).json()
    assert standby_status["outbox_len"] > 0
    assert counting_proxy.snapshot().total_bytes == 0

    wake = agent.control.standby_wake().assert_status(200).json()
    assert wake["network_gate_state"] == "ACTIVE_ONLINE"
    assert isinstance(wake["policy_version"], int)

    wait_agent_ready(agent, timeout=6.0)
    drained = wait_agent_outbox_empty(agent, timeout=6.0)
    assert drained["network_gate_state"] == "ACTIVE_ONLINE"
    assert drained["ws_connected"] is True
    assert drained["outbox_len"] == 0

    server_dev = wait_device_presence(
        admin_guardian.client, device_id, "ACTIVE", timeout=5.0
    )
    assert server_dev["presence_state"] == "ACTIVE"
    assert counting_proxy.snapshot().total_bytes > 0


def test_f07_active_coalesced_telemetry_batching_reduces_network_writes(
    server_factory: Callable[..., ServerProcess],
    counting_proxy_factory: Callable[..., CountingProxy],
    guardian_factory: Callable[..., GuardianContext],
    agent_factory: Callable[..., AgentProcess],
) -> None:
    """Coalesced telemetry batching sends 12 rapid app switches in far fewer network writes."""
    srv = server_factory(
        env_overrides={
            "YUEGUARD_HEARTBEAT_INTERVAL_SEC": 30,
            "YUEGUARD_HEARTBEAT_TIMEOUT_SEC": 90,
            "YUEGUARD_BATCH_FLUSH_INTERVAL_SEC": 2,
            "YUEGUARD_BATCH_MAX_EVENTS": 20,
        }
    )
    proxy = counting_proxy_factory(srv.host, srv.port)
    guardian = guardian_factory(server_url=srv.base_url)
    tok = guardian.client.create_pairing_token(
        guardian.group_id, ttl_sec=600
    ).assert_status(201).json()

    agent = agent_factory(
        proxy.base_url,
        pair_code=tok["code"],
        device_name="Coalesce-Agent",
    )
    wait_agent_ready(agent, timeout=10.0)
    time.sleep(0.3)

    snap = proxy.snapshot()
    metrics_before = guardian.client.admin_metrics().assert_status(200).json()

    for idx in range(12):
        agent.control.app_switch(
            f"com.example.app{idx}",
            display_name=f"App {idx}",
            category="productivity",
            advance_sec=5,
        ).assert_status(200)

    def _batch_flushed() -> bool:
        st = agent.control.status().assert_status(200).json()
        delta = proxy.delta_since(snap)
        tx = delta.http_requests + delta.ws_frames_client_to_server
        return st["outbox_len"] == 0 and tx >= 1

    poll_until(
        _batch_flushed,
        timeout=6.0,
        description="coalesced telemetry batch flushed to server",
    )

    delta = proxy.delta_since(snap)
    total_writes = delta.http_requests + delta.ws_frames_client_to_server
    assert 1 <= total_writes <= 4, (
        f"Expected coalesced writes in [1, 4] for 12 events, observed {total_writes} "
        f"(http={delta.http_requests}, ws_c2s={delta.ws_frames_client_to_server})"
    )

    metrics_after = guardian.client.admin_metrics().assert_status(200).json()
    assert (
        metrics_after["total_events_ingested"]
        > metrics_before["total_events_ingested"]
    )


def test_f07_urgent_unlock_request_bypasses_long_batch_interval(
    server_factory: Callable[..., ServerProcess],
    counting_proxy_factory: Callable[..., CountingProxy],
    guardian_factory: Callable[..., GuardianContext],
    agent_factory: Callable[..., AgentProcess],
) -> None:
    """Urgent unlock request bypasses a 30-second normal batch window and alerts Guardian in < 4s."""
    srv = server_factory(
        env_overrides={
            "YUEGUARD_HEARTBEAT_INTERVAL_SEC": 30,
            "YUEGUARD_HEARTBEAT_TIMEOUT_SEC": 90,
            "YUEGUARD_BATCH_FLUSH_INTERVAL_SEC": 30,
            "YUEGUARD_BATCH_MAX_EVENTS": 50,
        }
    )
    proxy = counting_proxy_factory(srv.host, srv.port)
    guardian = guardian_factory(server_url=srv.base_url)
    tok = guardian.client.create_pairing_token(
        guardian.group_id, ttl_sec=600
    ).assert_status(201).json()

    agent = agent_factory(
        proxy.base_url,
        pair_code=tok["code"],
        device_name="UrgentBypass-Agent",
    )
    status0 = wait_agent_ready(agent, timeout=10.0)
    device_id = status0["device_id"]

    with guardian.ws_guardian() as gws:
        gws.wait_for_snapshot(timeout=5.0)
        ws_start = len(gws.history)

        t0 = time.monotonic()
        agent.control.unlock_request(
            "com.example.game",
            requested_sec=900,
            reason="Need 15 more minutes",
        ).assert_status(200, 201)

        msg = wait_ws_predicate(
            gws,
            lambda m: (
                m.get("type") in ("unlock_request.created", "alert.created")
                or m.get("event") in ("unlock_request.created", "alert.created")
            )
            and (
                msg_mentions_device(m, device_id)
                or "com.example.game" in json.dumps(m)
            ),
            timeout=4.0,
            start_index=ws_start,
        )
        elapsed = time.monotonic() - t0
        assert msg is not None
        assert elapsed < 4.0

    pending = guardian.client.list_unlock_requests(
        guardian.group_id, status="pending"
    ).assert_status(200).json()["unlock_requests"]
    assert any(
        r.get("device_id") == device_id and r.get("package_id") == "com.example.game"
        for r in pending
    )
