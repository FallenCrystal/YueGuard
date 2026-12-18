"""Tier 4 real-world E2E scenarios S1-S4.

- S1: Bedtime "月宝乖乖睡觉" overnight schedule + daily quota + extra-time request + approval + analytics & CSV export
- S2: Strict 0-byte / 0-request / 0-connection counting-proxy standby audit + mid-standby policy edit + wake sync
- S3: Real OS SIGKILL (< 4.0s) across Guardian WS, Webhook, live /app & /admin UIs (no reload) + restart recovery audit
- S4: Silent network blackhole (SIGSTOP) active heartbeat timeout -> OFFLINE_TIMEOUT + SIGCONT recovery audit
"""

from __future__ import annotations

import csv
import io
import signal
import time
from collections.abc import Callable

import pytest
from playwright.sync_api import BrowserContext

from harness import (
    AgentProcess,
    BrowserAuditCollector,
    CountingProxy,
    GuardianContext,
    ServerProcess,
    WebhookSpy,
)
from tier4._helpers import (
    KILL_INDICATOR_RE,
    NAV_DEVICES,
    STANDBY_FAST_SERVER_ENV,
    assert_live_dom_contains_without_reload,
    assert_zero_proxy_traffic,
    capture_live_dom_baseline,
    compute_active_overnight_window,
    event_matches,
    login_surface_ui,
    navigate_to_section,
    poll_until,
    spawn_paired_agent,
    wait_agent_active,
    wait_agent_policy_version,
    wait_server_presence,
    wait_ws_event,
)


def test_s01_bedtime_schedule_quota_extra_time_approval_and_analytics_csv(
    server_factory: Callable[..., ServerProcess],
    guardian_factory: Callable[..., GuardianContext],
    agent_factory: Callable[..., AgentProcess],
) -> None:
    """S1: Bedtime overnight schedule, quota block, +15m unlock request, +10m approval, analytics & CSV export."""
    srv = server_factory(
        env_overrides={
            "YUEGUARD_BATCH_FLUSH_INTERVAL_SEC": "1",
            "YUEGUARD_BATCH_MAX_EVENTS": "10",
        }
    )
    guardian = guardian_factory(
        display_name="月宝家长",
        group_name="月宝守护之家",
        server_url=srv.base_url,
    )
    agent, device_id = spawn_paired_agent(
        guardian,
        agent_factory,
        srv.base_url,
        device_name="月宝平板",
    )

    with guardian.ws_guardian() as gws:
        gws.wait_for_snapshot(timeout=5.0)

        # 1) Wall-clock-safe overnight bedtime "月宝乖乖睡觉" schedule (start_time > end_time).
        start_time, end_time = compute_active_overnight_window()
        bedtime_rule = (
            guardian.client.create_policy_rule(
                device_id,
                "app_usage",
                "schedule_block",
                {
                    "label": "月宝乖乖睡觉",
                    "package_id": "com.yueguard.game.bedtime",
                    "start_local_time": start_time,
                    "end_local_time": end_time,
                    "days_of_week": [1, 2, 3, 4, 5, 6, 7],
                    "action": "HARD_BLOCK",
                },
                priority=100,
            )
            .assert_status(201)
            .json()
        )
        wait_agent_policy_version(agent, int(bedtime_rule["policy_version"]), timeout=6.0)
        bedtime_decision = (
            agent.control.app_switch(
                "com.yueguard.game.bedtime",
                display_name="深夜游戏",
                category="games",
            )
            .assert_status(200)
            .json()
        )
        assert bedtime_decision["decision"] == "HARD_BLOCK"

        # 2) Daily quota on game app: ALLOW -> WARN (remaining 60s) -> HARD_BLOCK (remaining 0s).
        quota_rule = (
            guardian.client.create_policy_rule(
                device_id,
                "app_usage",
                "daily_quota",
                {
                    "package_id": "com.yueguard.game.starrail",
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
        wait_agent_policy_version(agent, int(quota_rule["policy_version"]), timeout=6.0)

        sw = (
            agent.control.app_switch(
                "com.yueguard.game.starrail",
                display_name="星穹冒险",
                category="games",
            )
            .assert_status(200)
            .json()
        )
        assert sw["decision"] == "ALLOW"
        assert 295 <= int(sw["remaining_sec"]) <= 300

        warn_tick = agent.control.tick(240).assert_status(200).json()
        assert warn_tick["decision"] == "WARN"
        assert 240 <= int(warn_tick["used_today_sec"]) <= 245
        assert 55 <= int(warn_tick["remaining_sec"]) <= 60

        block_tick = agent.control.tick(60).assert_status(200).json()
        assert block_tick["decision"] == "HARD_BLOCK"
        assert int(block_tick["used_today_sec"]) >= 300
        assert int(block_tick["remaining_sec"]) == 0

        # 3) Guarded submits +15m extra-time request -> Guardian real-time WS -> approves +10m.
        since_req = len(gws.history)
        agent.control.unlock_request(
            "com.yueguard.game.starrail",
            requested_sec=900,
            reason="快打完副本了",
        ).assert_status(200, 201)

        wait_ws_event(
            gws,
            "unlock_request.created",
            lambda m: event_matches(
                m, device_id=device_id, keywords=("com.yueguard.game.starrail",)
            ),
            since_idx=since_req,
            timeout=5.0,
        )

        pending = (
            guardian.client.list_unlock_requests(guardian.group_id, status="pending")
            .assert_status(200)
            .json()["unlock_requests"]
        )
        req = next(
            r
            for r in pending
            if r.get("device_id") == device_id
            and r.get("package_id") == "com.yueguard.game.starrail"
        )
        assert int(req["requested_sec"]) == 900

        decision = (
            guardian.client.decide_unlock_request(
                req["id"], "approve", granted_sec=600, note="同意10分钟"
            )
            .assert_status(200)
            .json()
        )
        assert decision["grant"] is not None
        assert decision["unlock_request"]["status"] == "approved"
        wait_agent_policy_version(agent, int(decision["policy_version"]), timeout=6.0)

        # 4) Live TemporaryGrant unlocks app -> finish 180s session -> flush -> analytics & CSV export.
        unlocked = (
            agent.control.app_switch(
                "com.yueguard.game.starrail",
                display_name="星穹冒险",
                category="games",
            )
            .assert_status(200)
            .json()
        )
        assert unlocked["decision"] == "ALLOW"
        agent.control.tick(180).assert_status(200)
        agent.control.app_switch(
            "com.android.launcher3", display_name="Launcher", category="system"
        ).assert_status(200)
        agent.control.flush().assert_status(200)

        def _summary_converged() -> dict | None:
            summary = (
                guardian.client.get_usage_summary(device_id, period="daily")
                .assert_status(200)
                .json()
            )
            if int(summary.get("total_duration_ms", 0)) < 480_000:
                return None
            for app in summary.get("by_app", []):
                if (
                    app.get("package_id") == "com.yueguard.game.starrail"
                    and int(app.get("duration_ms", 0)) >= 480_000
                ):
                    return summary
            return None

        daily = poll_until(
            _summary_converged,
            timeout=6.0,
            desc="daily summary >= 480000ms for com.yueguard.game.starrail",
        )
        assert len(daily["hourly_ms"]) == 24

        timeline = (
            guardian.client.get_usage_timeline(
                device_id, package_id="com.yueguard.game.starrail"
            )
            .assert_status(200)
            .json()
        )
        assert len(timeline["items"]) >= 1

        csv_resp = guardian.client.export_usage(device_id, fmt="csv").assert_status(200)
        assert "text/csv" in (csv_resp.content_type or "").lower()
        rows = list(csv.DictReader(io.StringIO(csv_resp.text)))
        assert len(rows) >= 1
        assert any("com.yueguard.game.starrail" in str(r) for r in rows)


@pytest.mark.slow
def test_s02_strict_zero_standby_network_mid_standby_edit_and_wake_sync(
    server_factory: Callable[..., ServerProcess],
    counting_proxy_factory: Callable[..., CountingProxy],
    guardian_factory: Callable[..., GuardianContext],
    agent_factory: Callable[..., AgentProcess],
) -> None:
    """S2: Strictly 0 proxy bytes/requests/conns in standby (>=4s), mid-standby edit, 0 false kills, wake sync."""
    srv = server_factory(env_overrides=STANDBY_FAST_SERVER_ENV)
    proxy = counting_proxy_factory(srv.host, srv.port)
    guardian = guardian_factory(
        display_name="Standby Auditor",
        group_name="ZeroByte Family",
        server_url=srv.base_url,
    )

    with guardian.ws_guardian() as gws:
        gws.wait_for_snapshot(timeout=5.0)

        # Route ONLY yueguard-agent through CountingProxy.
        agent, device_id = spawn_paired_agent(
            guardian,
            agent_factory,
            proxy.base_url,
            device_name="Standby-ZeroByte-S2",
        )
        pre = proxy.snapshot()
        assert pre.total_bytes > 0 and pre.active_connections >= 1

        # Enter STANDBY_SILENT and wait for full socket closure + server STANDBY before reset().
        since_sb = len(gws.history)
        sb = agent.control.standby_enter().assert_status(200).json()
        assert sb["network_gate_state"] == "STANDBY_SILENT"
        assert sb["standby_ack_received"] is True

        proxy.wait_for(lambda s: s.active_connections == 0, timeout=3.0)
        wait_server_presence(guardian, device_id, "STANDBY", timeout=4.0)
        wait_ws_event(
            gws,
            "device.presence_changed",
            lambda m: event_matches(m, device_id=device_id, presence_state="STANDBY"),
            since_idx=since_sb,
            timeout=4.0,
        )

        proxy.reset()
        since_hold = len(gws.history)
        hold_t0 = time.monotonic()
        blocked0 = int(
            agent.control.status().assert_status(200).json()["standby_blocked_attempts"]
        )

        # Mid-standby Guardian policy edit must queue silently on server without waking device.
        time.sleep(0.4)
        queued_rule = (
            guardian.client.create_policy_rule(
                device_id,
                "app_usage",
                "app_block",
                {"package_id": "com.standby.queued.game", "action": "HARD_BLOCK"},
            )
            .assert_status(201)
            .json()
        )
        queued_ver = int(queued_rule["policy_version"])

        # Explicit flush attempt while STANDBY_SILENT is synchronously blocked by NetworkGate.
        time.sleep(0.6)
        agent.control.flush().assert_error(409, "STANDBY_NETWORK_BLOCKED")
        blocked1 = int(
            agent.control.status().assert_status(200).json()["standby_blocked_attempts"]
        )
        assert blocked1 > blocked0

        # Hold standby for >= 4.0s (>= 4x 1s heartbeat/batch interval and > 3s timeout).
        remaining = 4.0 - (time.monotonic() - hold_t0)
        if remaining > 0:
            time.sleep(remaining)

        # Strict zero-traffic & zero-false-kill verification.
        assert_zero_proxy_traffic(proxy.snapshot(), label="S2 4s standby audit")
        gws.recv_all_buffered()
        for ws_msg in gws.history[since_hold:]:
            assert not event_matches(
                ws_msg, device_id=device_id, presence_state="INTERRUPTED_KILLED"
            )
            assert not event_matches(
                ws_msg, device_id=device_id, presence_state="OFFLINE_TIMEOUT"
            )
        assert (
            guardian.client.get_device(device_id)
            .assert_status(200)
            .json()["presence_state"]
            == "STANDBY"
        )
        assert (
            guardian.client.get_interruptions(device_id)
            .assert_status(200)
            .json()["interruptions"]
            == []
        )
        alerts = (
            guardian.client.list_alerts(guardian.group_id, device_id=device_id)
            .assert_status(200)
            .json()["alerts"]
        )
        assert not any(
            event_matches(a, keywords=("INTERRUPTED_KILLED",))
            or event_matches(a, keywords=("OFFLINE_TIMEOUT",))
            for a in alerts
        )

        # Natural wake reconnects, receives queued policy_version in HELLO_ACK, and enforces immediately.
        since_wake = len(gws.history)
        wake = agent.control.standby_wake().assert_status(200).json()
        assert wake["network_gate_state"] == "ACTIVE_ONLINE"
        wait_agent_policy_version(agent, queued_ver, timeout=6.0)
        wait_agent_active(agent, timeout=6.0)
        wait_server_presence(guardian, device_id, "ACTIVE", timeout=5.0)
        wait_ws_event(
            gws,
            "device.presence_changed",
            lambda m: event_matches(m, device_id=device_id, presence_state="ACTIVE"),
            since_idx=since_wake,
            timeout=5.0,
        )

        post = proxy.snapshot()
        assert post.total_bytes > 0 and post.active_connections >= 1

        enforced = (
            agent.control.app_switch(
                "com.standby.queued.game",
                display_name="Queued Game",
                category="games",
            )
            .assert_status(200)
            .json()
        )
        assert enforced["decision"] == "HARD_BLOCK"


@pytest.mark.ui
@pytest.mark.slow
def test_s03_real_sigkill_under_4s_dual_ui_no_reload_and_restart_recovery(
    webhook_spy: WebhookSpy,
    server_factory: Callable[..., ServerProcess],
    guardian_factory: Callable[..., GuardianContext],
    agent_factory: Callable[..., AgentProcess],
    browser_context_factory: Callable[..., BrowserContext],
) -> None:
    """S3: Real OS SIGKILL triggers <4s kill alerts in WS, Webhook, /app & /admin (no reload) + restart recovery."""
    srv = server_factory(
        webhook_url=webhook_spy.url,
        env_overrides={
            "YUEGUARD_GRACE_WINDOW_SEC": "1",
            "YUEGUARD_HEARTBEAT_INTERVAL_SEC": "1",
            "YUEGUARD_HEARTBEAT_TIMEOUT_SEC": "3",
        },
    )
    guardian = guardian_factory(
        display_name="S3 Admin Guardian",
        group_name="KillWatch Family",
        server_url=srv.base_url,
    )
    assert guardian.is_admin is True

    agent, device_id = spawn_paired_agent(
        guardian,
        agent_factory,
        srv.base_url,
        device_name="YueBao-KillTarget-S3",
    )
    old_pid = agent.pid
    assert old_pid is not None

    with guardian.ws_guardian() as gws, guardian.ws_admin() as aws:
        gws.wait_for_snapshot(timeout=5.0)
        aws.wait_for_snapshot(timeout=5.0)

        app_ctx = browser_context_factory(viewport={"width": 1280, "height": 800})
        admin_ctx = browser_context_factory(viewport={"width": 1280, "height": 800})
        app_page = app_ctx.new_page()
        admin_page = admin_ctx.new_page()

        with (
            BrowserAuditCollector(app_page) as app_audit,
            BrowserAuditCollector(admin_page) as admin_audit,
        ):
            # Surface A (/app): login, open Devices view showing target device, install no-reload sentinel.
            login_surface_ui(
                app_page,
                srv.base_url,
                surface="app",
                email=guardian.email,
                password=guardian.password,
                entry_path="/app",
            )
            navigate_to_section(app_page, NAV_DEVICES)
            app_page.get_by_text("YueBao-KillTarget-S3").first.wait_for(
                state="visible", timeout=10000
            )
            app_baseline = capture_live_dom_baseline(
                app_page, KILL_INDICATOR_RE, device_name="YueBao-KillTarget-S3"
            )
            assert not app_baseline["deviceContainerMatched"], (
                f"Device container on /app already matched kill indicator before SIGKILL: {app_baseline!r}"
            )
            app_page.evaluate('() => { window.__s3NoReload = "app-alive"; }')

            # Surface B (/admin): login, open Fleet view showing target device, install no-reload sentinel.
            login_surface_ui(
                admin_page,
                srv.base_url,
                surface="admin",
                email=guardian.email,
                password=guardian.password,
                entry_path="/admin",
            )
            navigate_to_section(admin_page, NAV_DEVICES)
            admin_page.get_by_text("YueBao-KillTarget-S3").first.wait_for(
                state="visible", timeout=10000
            )
            admin_baseline = capture_live_dom_baseline(
                admin_page, KILL_INDICATOR_RE, device_name="YueBao-KillTarget-S3"
            )
            assert not admin_baseline["deviceContainerMatched"], (
                f"Device container on /admin already matched kill indicator before SIGKILL: {admin_baseline!r}"
            )
            admin_page.evaluate('() => { window.__s3NoReload = "admin-alive"; }')

            webhook_spy.clear()
            since_gws = len(gws.history)
            since_aws = len(aws.history)

            # Execute real OS SIGKILL on yueguard-agent process.
            kill_t0 = time.monotonic()
            rc = agent.sigkill()
            assert rc == -signal.SIGKILL

            def _remaining_budget(floor_sec: float = 0.25) -> float:
                return max(floor_sec, 4.0 - (time.monotonic() - kill_t0))

            # Channel 1: Guardian WS receives both presence transition and critical alert in < 4.0s.
            wait_ws_event(
                gws,
                "device.presence_changed",
                lambda m: event_matches(
                    m, device_id=device_id, presence_state="INTERRUPTED_KILLED"
                ),
                since_idx=since_gws,
                timeout=_remaining_budget(),
            )
            wait_ws_event(
                gws,
                "alert.created",
                lambda m: event_matches(
                    m, device_id=device_id, keywords=("killed",)
                )
                or event_matches(
                    m, device_id=device_id, presence_state="INTERRUPTED_KILLED"
                ),
                since_idx=since_gws,
                timeout=_remaining_budget(),
            )
            assert (time.monotonic() - kill_t0) < 4.0

            # Channel 2: WebhookSpy receives kill alert in < 4.0s (verified via handler monotonic_at).
            wh_evt = webhook_spy.wait_for(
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
                timeout=_remaining_budget(),
            )
            assert (wh_evt.monotonic_at - kill_t0) < 4.0

            # Channel 3: Live Guardian M3 App (/app) reflects kill status WITHOUT page reload (< 4.0s).
            assert_live_dom_contains_without_reload(
                app_page,
                KILL_INDICATOR_RE,
                sentinel_key="__s3NoReload",
                sentinel_val="app-alive",
                timeout_ms=int(_remaining_budget() * 1000),
                device_name="YueBao-KillTarget-S3",
                before_count=int(app_baseline["matchCount"]),
            )
            assert (time.monotonic() - kill_t0) < 4.0

            # Channel 4: Live Admin M3 Console (/admin) reflects kill status WITHOUT reload (< 4.0s).
            assert_live_dom_contains_without_reload(
                admin_page,
                KILL_INDICATOR_RE,
                sentinel_key="__s3NoReload",
                sentinel_val="admin-alive",
                timeout_ms=int(_remaining_budget() * 1000),
                device_name="YueBao-KillTarget-S3",
                before_count=int(admin_baseline["matchCount"]),
            )
            assert (time.monotonic() - kill_t0) < 4.0

            # Also confirm Admin WS stream and REST device state match INTERRUPTED_KILLED.
            wait_ws_event(
                aws,
                ("device.presence_changed", "alert.created"),
                lambda m: event_matches(
                    m, device_id=device_id, presence_state="INTERRUPTED_KILLED"
                )
                or event_matches(m, device_id=device_id, keywords=("killed",)),
                since_idx=since_aws,
                timeout=3.0,
            )
            assert (
                guardian.client.get_device(device_id)
                .assert_status(200)
                .json()["presence_state"]
                == "INTERRUPTED_KILLED"
            )

            # Restart agent from preserved --data-dir (no pair_code) -> recovers ACTIVE + downtime_ms > 0.
            time.sleep(0.25)
            agent.restart()
            assert agent.pid != old_pid
            recovered_status = wait_agent_active(agent, timeout=10.0)
            assert recovered_status["device_id"] == device_id
            wait_server_presence(guardian, device_id, "ACTIVE", timeout=6.0)

            interruptions = (
                guardian.client.get_interruptions(device_id)
                .assert_status(200)
                .json()["interruptions"]
            )
            killed_rec = next(
                (
                    r
                    for r in interruptions
                    if r.get("state_entered") == "INTERRUPTED_KILLED"
                    and r.get("recovered_at")
                ),
                None,
            )
            assert killed_rec is not None, f"Missing recovered kill audit log: {interruptions!r}"
            assert killed_rec.get("started_at")
            assert int(killed_rec.get("downtime_ms", 0)) > 0

            app_audit.assert_clean()
            admin_audit.assert_clean()


@pytest.mark.slow
def test_s04_silent_blackhole_sigstop_offline_timeout_and_sigcont_recovery(
    webhook_spy: WebhookSpy,
    server_factory: Callable[..., ServerProcess],
    guardian_factory: Callable[..., GuardianContext],
    agent_factory: Callable[..., AgentProcess],
) -> None:
    """S4: SIGSTOP freezes heartbeats without FIN/RST -> OFFLINE_TIMEOUT alert -> SIGCONT recovery audit."""
    srv = server_factory(
        webhook_url=webhook_spy.url,
        env_overrides={
            "YUEGUARD_HEARTBEAT_INTERVAL_SEC": "1",
            "YUEGUARD_HEARTBEAT_TIMEOUT_SEC": "4",
            "YUEGUARD_GRACE_WINDOW_SEC": "1",
        },
    )
    guardian = guardian_factory(
        display_name="Timeout Guardian",
        group_name="Blackhole Watch Family",
        server_url=srv.base_url,
    )
    agent, device_id = spawn_paired_agent(
        guardian,
        agent_factory,
        srv.base_url,
        device_name="Blackhole-Target-S4",
    )

    with guardian.ws_guardian() as gws, guardian.ws_admin() as aws:
        gws.wait_for_snapshot(timeout=5.0)
        aws.wait_for_snapshot(timeout=5.0)
        webhook_spy.clear()
        since_gws = len(gws.history)
        since_aws = len(aws.history)

        # Kernel-freeze the agent process: TCP socket stays open but heartbeats stop completely.
        stop_t0 = time.monotonic()
        agent.sigstop()
        assert agent.is_stopped is True

        wait_ws_event(
            gws,
            "device.presence_changed",
            lambda m: event_matches(
                m, device_id=device_id, presence_state="OFFLINE_TIMEOUT"
            ),
            since_idx=since_gws,
            timeout=8.0,
        )
        timeout_elapsed = time.monotonic() - stop_t0
        assert timeout_elapsed >= 2.0, (
            f"Expected heartbeat-timeout latency >=2.0s (timeout=4s), got {timeout_elapsed:.2f}s"
        )

        # Critical OFFLINE_TIMEOUT alert fans out to Guardian WS, Admin WS, Webhook, Fleet & Audit.
        wait_ws_event(
            gws,
            "alert.created",
            lambda m: event_matches(
                m, device_id=device_id, presence_state="OFFLINE_TIMEOUT"
            )
            or event_matches(m, device_id=device_id, keywords=("timeout",)),
            since_idx=since_gws,
            timeout=4.0,
        )
        wait_ws_event(
            aws,
            ("device.presence_changed", "alert.created"),
            lambda m: event_matches(
                m, device_id=device_id, presence_state="OFFLINE_TIMEOUT"
            )
            or event_matches(m, device_id=device_id, keywords=("timeout",)),
            since_idx=since_aws,
            timeout=4.0,
        )
        webhook_spy.wait_for(
            lambda e: isinstance(e.json_body, dict)
            and (
                event_matches(
                    e.json_body,
                    device_id=device_id,
                    presence_state="OFFLINE_TIMEOUT",
                )
                or event_matches(
                    e.json_body,
                    device_id=device_id,
                    keywords=("timeout",),
                )
            ),
            timeout=5.0,
        )

        assert (
            guardian.client.get_device(device_id)
            .assert_status(200)
            .json()["presence_state"]
            == "OFFLINE_TIMEOUT"
        )
        ov = guardian.client.admin_overview().assert_status(200).json()
        assert int(ov["by_state"].get("OFFLINE_TIMEOUT", 0)) >= 1
        audit_events = (
            guardian.client.admin_audit(device_id=device_id)
            .assert_status(200)
            .json()["events"]
        )
        assert any(
            event_matches(e, device_id=device_id, keywords=("timeout",))
            or event_matches(e, device_id=device_id, presence_state="OFFLINE_TIMEOUT")
            for e in audit_events
        )

        # Resume agent via SIGCONT -> reconnects cleanly and closes interruption audit with downtime_ms > 0.
        agent.sigcont()
        assert agent.is_stopped is False

        wait_server_presence(guardian, device_id, "ACTIVE", timeout=12.0)
        wait_agent_active(agent, timeout=10.0)

        interruptions = (
            guardian.client.get_interruptions(device_id)
            .assert_status(200)
            .json()["interruptions"]
        )
        timeout_rec = next(
            (
                r
                for r in interruptions
                if r.get("state_entered") == "OFFLINE_TIMEOUT"
                and r.get("recovered_at")
            ),
            None,
        )
        assert timeout_rec is not None, f"Missing recovered OFFLINE_TIMEOUT audit: {interruptions!r}"
        assert int(timeout_rec.get("downtime_ms", 0)) > 0
