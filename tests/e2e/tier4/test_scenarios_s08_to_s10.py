"""Tier 4 real-world E2E scenarios S8-S10.

- S8: Multi-tenant Family A vs Family B isolation + Unified App PIN 3-strike lockout & strictly scoped tamper alert
- S9: Active low-power coalesced telemetry batching (15 switches -> minimal uploads) + ETag 304 metrics audit
- S10: OS permission revocation + Guardian /pause (4005) & /resume + 0-second client_terminating skip-grace terminate
"""

from __future__ import annotations

import http.client
import json
import time
from collections.abc import Callable

import pytest

from harness import (
    AgentProcess,
    CountingProxy,
    GuardianContext,
    PairedDeviceContext,
    ServerProcess,
    WSClosedError,
    WSHandshakeError,
    WebhookSpy,
)
from tier4._helpers import (
    event_matches,
    poll_until,
    spawn_paired_agent,
    wait_agent_active,
    wait_agent_policy_version,
    wait_server_presence,
    wait_ws_event,
)


def test_s08_multi_tenant_family_isolation_and_pin_three_strike_lockout_alert(
    running_server: ServerProcess,
    guardian_factory: Callable[..., GuardianContext],
    pair_device_factory: Callable[..., PairedDeviceContext],
    agent_factory: Callable[..., AgentProcess],
) -> None:
    """S8: Family A/B tenant isolation (all 403) + 3-strike PIN 429 lockout & strictly scoped tamper.auth_failed alert."""
    family_a = guardian_factory(display_name="Parent A", group_name="Family A")
    family_b = guardian_factory(display_name="Parent B", group_name="Family B")
    assert family_a.is_admin is True
    assert family_b.is_admin is False

    pin_res = (
        family_a.client.set_protection_pin(family_a.group_id, "246810")
        .assert_status(200)
        .json()
    )
    assert pin_res["has_protection_pin"] is True

    agent_a, device_a_id = spawn_paired_agent(
        family_a,
        agent_factory,
        running_server.base_url,
        device_name="FamilyA-Guarded-Agent",
    )
    pin_ver = int(
        family_a.client.get_policy(device_a_id)
        .assert_status(200)
        .json()["policy_version"]
    )
    wait_agent_policy_version(agent_a, pin_ver, timeout=6.0)

    device_a2 = pair_device_factory(family_a, device_name="FamilyA-Secondary-Device")
    device_b = pair_device_factory(family_b, device_name="FamilyB-Device")

    with family_a.ws_guardian() as ws_a, family_b.ws_guardian() as ws_b:
        ws_a.wait_for_snapshot(timeout=5.0)
        ws_b.wait_for_snapshot(timeout=5.0)

        # 1) Exhaustive cross-tenant Family B -> Family A probes (ALL 403).
        family_b.client.get_group(family_a.group_id).assert_error(403)
        family_b.client.list_devices(family_a.group_id).assert_error(403)
        family_b.client.get_device(device_a_id).assert_error(403)
        family_b.client.get_policy(device_a_id).assert_error(403)
        family_b.client.create_policy_rule(
            device_a_id,
            "app_usage",
            "app_block",
            {"package_id": "com.intruder.app", "action": "HARD_BLOCK"},
        ).assert_error(403)
        family_b.client.list_alerts(family_a.group_id).assert_error(403)
        family_b.client.get_usage_summary(device_a_id, period="daily").assert_error(403)
        family_b.client.set_protection_pin(family_a.group_id, "111111").assert_error(403)
        family_b.client.pause_device(device_a_id, duration_sec=300).assert_error(403)
        family_b.client.unpair_device(device_a_id).assert_error(403)

        # 2) Non-admin Family B blocked from all Admin REST & Admin WS endpoints.
        family_b.client.admin_overview().assert_error(403)
        family_b.client.admin_fleet().assert_error(403)
        family_b.client.admin_audit().assert_error(403)
        family_b.client.admin_metrics().assert_error(403)
        family_b.client.admin_revoke_device(device_a_id).assert_error(403)

        admin_ws_blocked = False
        try:
            with family_b.ws_admin() as bad_aws:
                code, _ = bad_aws.wait_for_close(timeout=3.0)
                assert code in (4003, 4004)
                admin_ws_blocked = True
        except WSHandshakeError as exc:
            assert exc.status_code in (401, 403)
            admin_ws_blocked = True
        except WSClosedError as exc:
            assert exc.code in (4003, 4004)
            admin_ws_blocked = True
        assert admin_ws_blocked is True

        # 3) Least-privilege device_token blocked from foreign devices, policy writes & admin.
        device_b.client.get_device(device_a_id).assert_error(403)
        device_b.client.create_policy_rule(
            device_b.device_id,
            "app_usage",
            "app_block",
            {"package_id": "com.self.mod", "action": "HARD_BLOCK"},
        ).assert_error(403)
        device_b.client.admin_overview().assert_error(403)

        # 4) 3-strike wrong Protection PIN on agent_a -> 429 PIN_LOCKED + critical tamper.auth_failed.
        since_a = len(ws_a.history)
        r1 = agent_a.control.verify_pin("000001").assert_error(401, "INVALID_PIN")
        assert r1.get("attempts_remaining") == 2

        r2 = agent_a.control.verify_pin("000002").assert_error(401, "INVALID_PIN")
        assert r2.get("attempts_remaining") == 1

        resp3 = agent_a.control.verify_pin("000003")
        assert resp3.status in (401, 429), f"Expected 401 or 429 on strike 3, got {resp3.status}"
        if resp3.status == 401:
            r3 = resp3.assert_error(401, "INVALID_PIN")
            assert r3.get("attempts_remaining") == 0
            r4 = agent_a.control.verify_pin("000004").assert_error(429, "PIN_LOCKED")
            assert int(r4.get("retry_after_sec", 0)) > 0
        else:
            r3 = resp3.assert_error(429, "PIN_LOCKED")
            assert int(r3.get("retry_after_sec", 0)) > 0

        # Even the valid PIN is rejected with 429 PIN_LOCKED while agent_a is locked out.
        locked_valid = agent_a.control.verify_pin("246810").assert_error(
            429, "PIN_LOCKED"
        )
        assert int(locked_valid.get("retry_after_sec", 0)) > 0

        # Immediate critical tamper.auth_failed alert delivered ONLY to Family A.
        wait_ws_event(
            ws_a,
            "alert.created",
            lambda m: event_matches(
                m,
                device_id=device_a_id,
                severity="critical",
                keywords=("tamper.auth_failed",),
            ),
            since_idx=since_a,
            timeout=5.0,
        )

        fam_a_alerts = (
            family_a.client.list_alerts(family_a.group_id, device_id=device_a_id)
            .assert_status(200)
            .json()["alerts"]
        )
        tamper_alert = next(
            (
                a
                for a in fam_a_alerts
                if event_matches(
                    a, device_id=device_a_id, keywords=("tamper.auth_failed",)
                )
            ),
            None,
        )
        assert tamper_alert is not None
        assert str(tamper_alert.get("severity", "")).lower() == "critical"

        # Zero leakage to Family B WS, alert list, or alert ack endpoint.
        time.sleep(0.3)
        ws_b.recv_all_buffered()
        for msg in ws_b.history:
            serialized = json.dumps(msg)
            assert device_a_id not in serialized
            assert family_a.group_id not in serialized
            assert "tamper.auth_failed" not in serialized

        fam_b_alerts = (
            family_b.client.list_alerts(family_b.group_id)
            .assert_status(200)
            .json()["alerts"]
        )
        assert not any(
            event_matches(a, device_id=device_a_id) for a in fam_b_alerts
        )
        family_b.client.ack_alert(tamper_alert["id"]).assert_error(403)

    # 5) Valid PIN verification on unlocked Family A device succeeds (2-arg verify_pin signature!).
    assert (
        device_a2.client.verify_pin(device_a2.device_id, "246810")
        .assert_status(200)
        .json()["valid"]
        is True
    )


@pytest.mark.slow
def test_s09_active_low_power_coalesced_batching_and_etag_304_metrics(
    server_factory: Callable[..., ServerProcess],
    counting_proxy_factory: Callable[..., CountingProxy],
    guardian_factory: Callable[..., GuardianContext],
    agent_factory: Callable[..., AgentProcess],
) -> None:
    """S9: 15 rapid foreground app switches coalesce into minimal wire writes; ETag 304 increments policy_304_hits."""
    srv = server_factory(
        env_overrides={
            "YUEGUARD_BATCH_FLUSH_INTERVAL_SEC": "3",
            "YUEGUARD_BATCH_MAX_EVENTS": "20",
            "YUEGUARD_HEARTBEAT_INTERVAL_SEC": "10",
            "YUEGUARD_HEARTBEAT_TIMEOUT_SEC": "25",
        }
    )
    proxy = counting_proxy_factory(srv.host, srv.port)
    guardian = guardian_factory(
        display_name="LowPower Admin",
        group_name="Coalescing Metrics Family",
        server_url=srv.base_url,
    )
    agent, device_id = spawn_paired_agent(
        guardian,
        agent_factory,
        proxy.base_url,
        device_name="Coalesce-Agent-S9",
    )

    time.sleep(0.2)
    m0 = guardian.client.admin_metrics().assert_status(200).json()
    snap0 = proxy.snapshot()

    # Perform 15 rapid foreground app switches well inside a single 3-second batch window.
    burst_t0 = time.monotonic()
    for idx in range(1, 16):
        agent.control.app_switch(
            f"com.study.app{idx:02d}",
            display_name=f"Study App {idx}",
            category="education",
            advance_sec=5,
        ).assert_status(200)
    assert (time.monotonic() - burst_t0) < 2.0

    # Wait for the single coalesced batch upload to land in server metrics.
    def _batch_ingested() -> dict | None:
        m = guardian.client.admin_metrics().assert_status(200).json()
        if int(m["total_events_ingested"]) >= int(m0["total_events_ingested"]) + 14:
            return m
        return None

    m1 = poll_until(
        _batch_ingested,
        timeout=6.5,
        desc="coalesced ingestion of >= 14 foreground switch events",
    )
    delta = proxy.delta_since(snap0)

    events_delta = int(m1["total_events_ingested"]) - int(m0["total_events_ingested"])
    batches_delta = int(m1["total_telemetry_batches"]) - int(
        m0["total_telemetry_batches"]
    )
    outbound_writes = delta.http_requests + delta.ws_frames_client_to_server

    assert events_delta >= 14
    assert 1 <= batches_delta <= 3, (
        f"Expected coalesced batching (1..3 batches for 15 switches), got {batches_delta}"
    )
    assert 1 <= outbound_writes <= 5, (
        f"Expected coalesced proxy outbound writes (1..5), got {outbound_writes} ({delta!r})"
    )

    # Conditional GET /policy with matching If-None-Match returns 304 (0 body bytes) & bumps policy_304_hits.
    hits0 = int(m1["policy_304_hits"])
    r200 = guardian.client.get_policy(device_id).assert_status(200)
    assert r200.etag and len(r200.body) > 0

    for _ in range(2):
        r304 = guardian.client.get_policy(
            device_id, if_none_match=r200.etag
        ).assert_status(304)
        assert r304.body == b""

    m2 = guardian.client.admin_metrics().assert_status(200).json()
    assert int(m2["policy_304_hits"]) >= hits0 + 2

    # Mutating policy invalidates old ETag and returns 200 with a fresh ETag.
    guardian.client.create_policy_rule(
        device_id,
        "app_usage",
        "whitelist",
        {"package_id": "com.study.app01"},
    ).assert_status(201)
    r_mutated = guardian.client.get_policy(
        device_id, if_none_match=r200.etag
    ).assert_status(200)
    assert r_mutated.etag and r_mutated.etag != r200.etag


@pytest.mark.slow
def test_s10_permission_revocation_pause_resume_and_zero_sec_skip_grace_terminate(
    webhook_spy: WebhookSpy,
    server_factory: Callable[..., ServerProcess],
    guardian_factory: Callable[..., GuardianContext],
    pair_device_factory: Callable[..., PairedDeviceContext],
    agent_factory: Callable[..., AgentProcess],
) -> None:
    """S10: Permission revocation/recovery, Guardian /pause (4005) & /resume, and 0s client_terminating skip-grace."""
    srv = server_factory(
        webhook_url=webhook_spy.url,
        env_overrides={
            "YUEGUARD_GRACE_WINDOW_SEC": "4",
            "YUEGUARD_HEARTBEAT_INTERVAL_SEC": "1",
            "YUEGUARD_HEARTBEAT_TIMEOUT_SEC": "4",
        },
    )
    guardian = guardian_factory(
        display_name="Lifecycle Guardian",
        group_name="Lifecycle Family",
        server_url=srv.base_url,
    )
    agent, device_id = spawn_paired_agent(
        guardian,
        agent_factory,
        srv.base_url,
        device_name="Lifecycle-Agent-S10",
    )

    with guardian.ws_guardian() as gws, guardian.ws_admin() as aws:
        gws.wait_for_snapshot(timeout=5.0)
        aws.wait_for_snapshot(timeout=5.0)

        # --- Phase 1: OS Permission Revocation & Recovery ---
        since_perm = len(gws.history)
        agent.control.set_permissions(
            usage_stats=True, overlay=True, accessibility=False
        ).assert_status(200)

        wait_ws_event(
            gws,
            "device.presence_changed",
            lambda m: event_matches(
                m, device_id=device_id, presence_state="PERMISSION_REVOKED"
            ),
            since_idx=since_perm,
            timeout=5.0,
        )
        wait_ws_event(
            gws,
            "alert.created",
            lambda m: event_matches(
                m, device_id=device_id, keywords=("accessibility",)
            )
            or event_matches(
                m, device_id=device_id, presence_state="PERMISSION_REVOKED"
            ),
            since_idx=since_perm,
            timeout=5.0,
        )
        assert (
            guardian.client.get_device(device_id)
            .assert_status(200)
            .json()["presence_state"]
            == "PERMISSION_REVOKED"
        )
        assert (
            int(
                guardian.client.admin_overview()
                .assert_status(200)
                .json()["by_state"]
                .get("PERMISSION_REVOKED", 0)
            )
            >= 1
        )

        agent.control.set_permissions(
            usage_stats=True, overlay=True, accessibility=True
        ).assert_status(200)
        wait_server_presence(guardian, device_id, "ACTIVE", timeout=6.0)

        # --- Phase 2: Guardian /pause (exact WS 4005 MONITORING_PAUSED) & /resume ---
        probe = pair_device_factory(guardian, device_name="Pause-4005-Probe")
        with probe.ws_device() as pws:
            pws.send_hello(connection_id="conn-pause-4005")
            pws.recv_type("hello_ack", timeout=5.0)
            guardian.client.pause_device(
                probe.device_id, duration_sec=300, reason="verify 4005 close code"
            ).assert_status(200)
            pause_close_code, _ = pws.wait_for_close(timeout=4.0)
            assert pause_close_code == 4005, (
                f"Expected WS close 4005 MONITORING_PAUSED, got {pause_close_code}"
            )

        paused = (
            guardian.client.pause_device(
                device_id, duration_sec=600, reason="周末临时放行"
            )
            .assert_status(200)
            .json()
        )
        assert paused["presence_state"] == "PAUSED"
        assert paused.get("resume_at")

        poll_until(
            lambda: agent.control.status().assert_status(200).json().get("ws_connected")
            is False,
            timeout=5.0,
            desc="agent ws disconnected after Guardian /pause",
        )
        assert (
            guardian.client.get_device(device_id)
            .assert_status(200)
            .json()["presence_state"]
            == "PAUSED"
        )
        assert not any(
            event_matches(a, keywords=("INTERRUPTED_KILLED",))
            for a in guardian.client.list_alerts(guardian.group_id, device_id=device_id)
            .assert_status(200)
            .json()["alerts"]
        )

        resumed = guardian.client.resume_device(device_id).assert_status(200).json()
        assert resumed["presence_state"] in ("ACTIVE", "OFFLINE_TIMEOUT")

        # Allow natural post-pause reconnect; if battery-friendly 4005 left agent idle, wake then restart.
        try:
            wait_agent_active(agent, timeout=3.0)
        except AssertionError:
            agent.control.standby_wake()
            try:
                wait_agent_active(agent, timeout=3.0)
            except AssertionError:
                agent.restart()
                wait_agent_active(agent, timeout=8.0)
        wait_server_presence(guardian, device_id, "ACTIVE", timeout=6.0)

        # --- Phase 3: Graceful task-removal (client_terminating 0-second skip-grace < 2.0s vs 4s grace) ---
        webhook_spy.clear()
        since_term = len(gws.history)
        since_aws_term = len(aws.history)
        term_t0 = time.monotonic()

        try:
            term_resp = agent.control.terminate(reason="task_removed")
            assert term_resp.status in (200, 202, 204)
        except (OSError, http.client.HTTPException):
            # Agent may exit immediately after transmitting client_terminating frame.
            pass

        exit_rc = agent.wait(timeout=5.0)
        assert exit_rc == 0, f"Expected clean exit code 0 on /control/terminate, got {exit_rc}"

        wait_ws_event(
            gws,
            "device.presence_changed",
            lambda m: event_matches(
                m, device_id=device_id, presence_state="INTERRUPTED_KILLED"
            ),
            since_idx=since_term,
            timeout=2.5,
        )
        wait_ws_event(
            gws,
            "alert.created",
            lambda m: event_matches(
                m, device_id=device_id, presence_state="INTERRUPTED_KILLED"
            )
            or event_matches(m, device_id=device_id, keywords=("killed",)),
            since_idx=since_term,
            timeout=2.5,
        )
        skip_grace_elapsed = time.monotonic() - term_t0
        assert skip_grace_elapsed < 2.0, (
            f"Expected 0s skip-grace (<2.0s vs YUEGUARD_GRACE_WINDOW_SEC=4), "
            f"took {skip_grace_elapsed:.2f}s"
        )

        wait_ws_event(
            aws,
            ("device.presence_changed", "alert.created"),
            lambda m: event_matches(
                m, device_id=device_id, presence_state="INTERRUPTED_KILLED"
            )
            or event_matches(m, device_id=device_id, keywords=("killed",)),
            since_idx=since_aws_term,
            timeout=3.0,
        )

        wh_term = webhook_spy.wait_for(
            lambda e: isinstance(e.json_body, dict)
            and (
                event_matches(
                    e.json_body,
                    device_id=device_id,
                    presence_state="INTERRUPTED_KILLED",
                )
                or event_matches(
                    e.json_body,
                    device_id=device_id,
                    keywords=("killed",),
                )
            ),
            timeout=2.5,
        )
        assert (wh_term.monotonic_at - term_t0) < 2.5

        assert (
            guardian.client.get_device(device_id)
            .assert_status(200)
            .json()["presence_state"]
            == "INTERRUPTED_KILLED"
        )

        # Complete interruption history records both recovered PERMISSION_REVOKED and INTERRUPTED_KILLED.
        interruptions = (
            guardian.client.get_interruptions(device_id)
            .assert_status(200)
            .json()["interruptions"]
        )
        states_logged = {str(r.get("state_entered", "")) for r in interruptions}
        assert "PERMISSION_REVOKED" in states_logged
        assert "INTERRUPTED_KILLED" in states_logged
