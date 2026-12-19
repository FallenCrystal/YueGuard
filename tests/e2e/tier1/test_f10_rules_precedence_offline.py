"""Tier 1 — F10: App Usage Control Rules, 7-Tier Precedence & Offline Local Enforcement."""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime, timedelta, timezone

from harness.api_client import GuardianContext
from harness.counting_proxy import CountingProxy
from harness.processes import AgentProcess, ServerProcess
from tier1._helpers import (
    extract_alert_type,
    msg_mentions_device,
    poll_until,
    wait_agent_outbox_empty,
    wait_agent_policy_version,
    wait_agent_ready,
    wait_ws_event,
)


def _spawn_paired_agent(
    guardian: GuardianContext,
    agent_factory: Callable[..., AgentProcess],
    server_url: str,
    *,
    device_name: str,
) -> tuple[AgentProcess, str]:
    tok = guardian.client.create_pairing_token(
        guardian.group_id, ttl_sec=600
    ).assert_status(201).json()
    agent = agent_factory(server_url, pair_code=tok["code"], device_name=device_name)
    status = wait_agent_ready(agent, timeout=10.0)
    return agent, status["device_id"]


def test_f10_daily_quota_allow_warn_and_hard_block(
    running_server: ServerProcess,
    admin_guardian: GuardianContext,
    agent_factory: Callable[..., AgentProcess],
) -> None:
    """`daily_quota` rule transitions smoothly through `ALLOW` -> `WARN` -> `HARD_BLOCK`."""
    agent, device_id = _spawn_paired_agent(
        admin_guardian,
        agent_factory,
        running_server.base_url,
        device_name="DailyQuota-Agent",
    )

    is_weekend = datetime.now().astimezone().weekday() >= 5
    weekday_limit_sec = 300
    weekend_limit_sec = 420
    active_limit_sec = weekend_limit_sec if is_weekend else weekday_limit_sec
    warn_threshold_sec = 60

    created = admin_guardian.client.create_policy_rule(
        device_id,
        "app_usage",
        "daily_quota",
        {
            "package_id": "com.example.game",
            "daily_limit_sec": active_limit_sec,
            "weekday_limit_sec": weekday_limit_sec,
            "weekend_limit_sec": weekend_limit_sec,
            "warn_thresholds_sec": [warn_threshold_sec],
            "action": "HARD_BLOCK",
        },
    ).assert_status(201).json()
    wait_agent_policy_version(agent, created["policy_version"], timeout=6.0)

    sw = agent.control.app_switch(
        "com.example.game", display_name="Game", category="games"
    ).assert_status(200).json()
    assert sw["decision"] == "ALLOW"
    assert sw["remaining_sec"] == active_limit_sec

    warn_elapsed = active_limit_sec - (warn_threshold_sec - 10)
    warn_tick = agent.control.tick(warn_elapsed).assert_status(200).json()
    assert warn_tick["active_app"] == "com.example.game"
    assert warn_tick["decision"] == "WARN"
    assert warn_tick["used_today_sec"] == warn_elapsed
    assert warn_tick["remaining_sec"] == active_limit_sec - warn_elapsed

    block_tick = agent.control.tick(warn_threshold_sec).assert_status(200).json()
    assert block_tick["decision"] == "HARD_BLOCK"
    assert block_tick["remaining_sec"] == 0


def test_f10_session_limit_and_cooldown_recovery(
    running_server: ServerProcess,
    admin_guardian: GuardianContext,
    agent_factory: Callable[..., AgentProcess],
) -> None:
    """`session_limit` blocks after continuous duration, enforces cooldown, and recovers once cooldown elapses."""
    agent, device_id = _spawn_paired_agent(
        admin_guardian,
        agent_factory,
        running_server.base_url,
        device_name="SessionLimit-Agent",
    )

    created = admin_guardian.client.create_policy_rule(
        device_id,
        "app_usage",
        "session_limit",
        {
            "package_id": "com.example.video",
            "max_continuous_sec": 120,
            "cooldown_sec": 60,
            "warn_thresholds_sec": [30],
            "action": "HARD_BLOCK",
        },
    ).assert_status(201).json()
    wait_agent_policy_version(agent, created["policy_version"], timeout=6.0)

    sw1 = agent.control.app_switch(
        "com.example.video", display_name="Video", category="entertainment"
    ).assert_status(200).json()
    assert sw1["decision"] == "ALLOW"

    blocked = agent.control.tick(125).assert_status(200).json()
    assert blocked["decision"] == "HARD_BLOCK"

    # Switch away for only 30s (< 60s cooldown): returning must remain blocked.
    agent.control.app_switch(
        "com.example.home", display_name="Launcher", category="system"
    ).assert_status(200)
    agent.control.tick(30).assert_status(200)
    still_blocked = agent.control.app_switch(
        "com.example.video", display_name="Video", category="entertainment"
    ).assert_status(200).json()
    assert still_blocked["decision"] == "HARD_BLOCK"

    # Switch away for another 40s (total 70s > 60s cooldown): returning must be ALLOW.
    agent.control.app_switch(
        "com.example.home", display_name="Launcher", category="system"
    ).assert_status(200)
    agent.control.tick(40).assert_status(200)
    recovered = agent.control.app_switch(
        "com.example.video", display_name="Video", category="entertainment"
    ).assert_status(200).json()
    assert recovered["decision"] == "ALLOW"


def test_f10_schedule_block_overnight_window(
    running_server: ServerProcess,
    admin_guardian: GuardianContext,
    agent_factory: Callable[..., AgentProcess],
) -> None:
    """Overnight `blocklist` (`start_local_time > end_local_time`) is accepted, blocks when active, and unlocks after `end_local_time`."""
    agent, device_id = _spawn_paired_agent(
        admin_guardian,
        agent_factory,
        running_server.base_url,
        device_name="OvernightSchedule-Agent",
    )

    # First verify server accepts canonical overnight bedtime blocklist 22:00-07:00.
    bedtime = admin_guardian.client.create_policy_rule(
        device_id,
        "app_usage",
        "blocklist",
        {
            "package_id": "com.example.bedtime_literal",
            "start_local_time": "22:00",
            "end_local_time": "07:00",
            "days_of_week": [1, 2, 3, 4, 5, 6, 7],
            "action": "HARD_BLOCK",
        },
    ).assert_status(201).json()
    assert bedtime["rule"]["rule_type"] == "blocklist"

    # Compute an overnight-wrapping window (`start_time > end_time`) active right now
    # in the local timezone shared by host & agent, and advance virtual time past `end_time`.
    now_local = datetime.now().astimezone()
    minute_of_day = now_local.hour * 60 + now_local.minute
    if minute_of_day < 22 * 60:
        start_hhmm = "23:30"
        end_dt = now_local + timedelta(minutes=30)
        end_hhmm = end_dt.strftime("%H:%M")
        advance_sec = 40 * 60
    else:
        start_hhmm = "21:30"
        end_hhmm = "00:30"
        advance_sec = ((24 * 60 - minute_of_day) + 45) * 60

    assert start_hhmm > end_hhmm, (
        f"Expected overnight wrap start_time > end_time, got {start_hhmm}..{end_hhmm}"
    )

    active_sched = admin_guardian.client.create_policy_rule(
        device_id,
        "app_usage",
        "blocklist",
        {
            "package_id": "com.example.nightgame",
            "start_local_time": start_hhmm,
            "end_local_time": end_hhmm,
            "days_of_week": [1, 2, 3, 4, 5, 6, 7],
            "action": "HARD_BLOCK",
        },
    ).assert_status(201).json()
    wait_agent_policy_version(agent, active_sched["policy_version"], timeout=6.0)

    blocked = agent.control.app_switch(
        "com.example.nightgame", display_name="Night Game", category="games"
    ).assert_status(200).json()
    assert blocked["decision"] == "HARD_BLOCK"

    # Advance virtual clock past `end_time` on neutral launcher app, then re-enter game.
    agent.control.app_switch(
        "com.example.home", display_name="Launcher", category="system"
    ).assert_status(200)
    agent.control.tick(advance_sec).assert_status(200)

    unlocked = agent.control.app_switch(
        "com.example.nightgame", display_name="Night Game", category="games"
    ).assert_status(200).json()
    assert unlocked["decision"] == "ALLOW"


def test_f10_app_block_hard_and_soft_block_bypass_alert(
    running_server: ServerProcess,
    admin_guardian: GuardianContext,
    agent_factory: Callable[..., AgentProcess],
) -> None:
    """`blocklist` enforces `HARD_BLOCK` and `SOFT_BLOCK`, and soft-block bypass alerts Guardian immediately."""
    agent, device_id = _spawn_paired_agent(
        admin_guardian,
        agent_factory,
        running_server.base_url,
        device_name="AppBlock-Agent",
    )

    admin_guardian.client.create_policy_rule(
        device_id,
        "app_usage",
        "blocklist",
        {"package_id": "com.example.hard", "action": "HARD_BLOCK"},
    ).assert_status(201)
    r_soft = admin_guardian.client.create_policy_rule(
        device_id,
        "app_usage",
        "blocklist",
        {"package_id": "com.example.soft", "action": "SOFT_BLOCK"},
    ).assert_status(201).json()
    wait_agent_policy_version(agent, r_soft["policy_version"], timeout=6.0)

    hard_res = agent.control.app_switch(
        "com.example.hard", display_name="Hard Blocked", category="games"
    ).assert_status(200).json()
    assert hard_res["decision"] == "HARD_BLOCK"

    soft_res = agent.control.app_switch(
        "com.example.soft", display_name="Soft Blocked", category="social"
    ).assert_status(200).json()
    assert soft_res["decision"] == "SOFT_BLOCK"

    with admin_guardian.ws_guardian() as gws:
        gws.wait_for_snapshot(timeout=5.0)
        ws_start = len(gws.history)

        agent.control.soft_block_bypass("com.example.soft").assert_status(200)

        ws_alert = wait_ws_event(
            gws,
            "alert.created",
            predicate=lambda m: (
                msg_mentions_device(m, device_id)
                and (
                    extract_alert_type(m) == "app_usage.soft_block_bypassed"
                    or "soft_block_bypassed" in str(m)
                )
            ),
            timeout=5.0,
            start_index=ws_start,
        )
        assert ws_alert is not None

    alerts = admin_guardian.client.list_alerts(
        admin_guardian.group_id, device_id=device_id
    ).assert_status(200).json()["alerts"]
    assert any(
        extract_alert_type(a) == "app_usage.soft_block_bypassed"
        or "soft_block_bypassed" in str(a)
        for a in alerts
    )


def test_f10_nine_tier_precedence_and_system_mandatory_whitelist(
    running_server: ServerProcess,
    admin_guardian: GuardianContext,
    agent_factory: Callable[..., AgentProcess],
) -> None:
    """Enforces 7-tier precedence: Mandatory Whitelist > Grant > Allowlist/Blocklist > Daily Quota > Session Limit > Warn > Default."""
    agent, device_id = _spawn_paired_agent(
        admin_guardian,
        agent_factory,
        running_server.base_url,
        device_name="Precedence-Agent",
    )

    # Dynamic always-active window around current local time (immune to 23:59 boundary)
    now_local = datetime.now().astimezone()
    active_start_hhmm = (now_local - timedelta(hours=1)).strftime("%H:%M")
    active_end_hhmm = (now_local + timedelta(hours=1)).strftime("%H:%M")

    # Active scheduled blocklist (priority 100) covering allowlisted app
    admin_guardian.client.create_policy_rule(
        device_id,
        "app_usage",
        "blocklist",
        {
            "package_id": "com.example.whitelisted",
            "start_local_time": active_start_hhmm,
            "end_local_time": active_end_hhmm,
            "days_of_week": [1, 2, 3, 4, 5, 6, 7],
            "action": "HARD_BLOCK",
        },
        priority=100,
    ).assert_status(201)
    # Higher-priority allowlist (priority 200) MUST beat blocklist (priority 100)
    admin_guardian.client.create_policy_rule(
        device_id,
        "app_usage",
        "allowlist",
        {"package_id": "com.example.whitelisted"},
        priority=200,
    ).assert_status(201)
    # Hard blocklist overridden by TemporaryGrant(override_hard_block=True) (tier 2)
    admin_guardian.client.create_policy_rule(
        device_id,
        "app_usage",
        "blocklist",
        {"package_id": "com.example.grant_override", "action": "HARD_BLOCK"},
    ).assert_status(201)
    # Scheduled blocklist targeting mandatory system app (tier 1 MUST still ALLOW)
    admin_guardian.client.create_policy_rule(
        device_id,
        "app_usage",
        "blocklist",
        {
            "package_id": "com.yueguard.android",
            "start_local_time": active_start_hhmm,
            "end_local_time": active_end_hhmm,
            "days_of_week": [1, 2, 3, 4, 5, 6, 7],
            "action": "HARD_BLOCK",
        },
    ).assert_status(201)
    # Exhaustible daily_quota (tier 4) overridden later by standard TemporaryGrant (tier 2)
    r_quota = admin_guardian.client.create_policy_rule(
        device_id,
        "app_usage",
        "daily_quota",
        {
            "package_id": "com.example.quota_grant",
            "weekday_limit_sec": 60,
            "weekend_limit_sec": 60,
            "warn_thresholds_sec": [15],
            "action": "HARD_BLOCK",
        },
    ).assert_status(201).json()
    wait_agent_policy_version(agent, r_quota["policy_version"], timeout=6.0)

    # Tier 1: System Mandatory Whitelist
    assert (
        agent.control.app_switch(
            "com.yueguard.android", display_name="YueGuard", category="system"
        )
        .assert_status(200)
        .json()["decision"]
        == "ALLOW"
    )

    # Tier 3: Higher-priority allowlist overrides lower-priority blocklist
    assert (
        agent.control.app_switch(
            "com.example.whitelisted", display_name="Whitelisted", category="education"
        )
        .assert_status(200)
        .json()["decision"]
        == "ALLOW"
    )

    # Tier 3: blocklist currently blocks com.example.grant_override
    assert (
        agent.control.app_switch(
            "com.example.grant_override", display_name="HardApp", category="games"
        )
        .assert_status(200)
        .json()["decision"]
        == "HARD_BLOCK"
    )

    # Tier 6: Exhaust daily_quota on com.example.quota_grant
    assert (
        agent.control.app_switch(
            "com.example.quota_grant", display_name="QuotaApp", category="games"
        )
        .assert_status(200)
        .json()["decision"]
        == "ALLOW"
    )
    assert agent.control.tick(65).assert_status(200).json()["decision"] == "HARD_BLOCK"

    # Tier 2: Active TemporaryGrant overrides exhausted quota and (with override_hard_block=True) hard blocklist
    g1 = admin_guardian.client.create_grant(
        device_id,
        "app_usage",
        "extra_time",
        600,
        payload={"package_id": "com.example.quota_grant"},
        override_hard_block=False,
    ).assert_status(201).json()
    g2 = admin_guardian.client.create_grant(
        device_id,
        "app_usage",
        "extra_time",
        600,
        payload={"package_id": "com.example.grant_override"},
        override_hard_block=True,
    ).assert_status(201).json()
    wait_agent_policy_version(
        agent, max(g1["policy_version"], g2["policy_version"]), timeout=6.0
    )

    assert (
        agent.control.app_switch(
            "com.example.quota_grant", display_name="QuotaApp", category="games"
        )
        .assert_status(200)
        .json()["decision"]
        == "ALLOW"
    )
    assert (
        agent.control.app_switch(
            "com.example.grant_override", display_name="HardApp", category="games"
        )
        .assert_status(200)
        .json()["decision"]
        == "ALLOW"
    )

    # Tier 9: Default ALLOW for unconstrained app
    assert (
        agent.control.app_switch(
            "com.example.unconstrained", display_name="Notes", category="productivity"
        )
        .assert_status(200)
        .json()["decision"]
        == "ALLOW"
    )


def test_f10_offline_local_enforcement_and_outbox_reconciliation(
    counting_proxy: CountingProxy,
    admin_guardian: GuardianContext,
    agent_factory: Callable[..., AgentProcess],
) -> None:
    """With network cut (airplane mode), agent enforces quota locally and reconciles outbox upon reconnect."""
    agent, device_id = _spawn_paired_agent(
        admin_guardian,
        agent_factory,
        counting_proxy.base_url,
        device_name="OfflineEnforce-Agent",
    )

    created = admin_guardian.client.create_policy_rule(
        device_id,
        "app_usage",
        "daily_quota",
        {
            "package_id": "com.example.offlinegame",
            "daily_limit_sec": 180,
            "weekday_limit_sec": 180,
            "weekend_limit_sec": 180,
            "warn_thresholds_sec": [60],
            "action": "HARD_BLOCK",
        },
    ).assert_status(201).json()
    wait_agent_policy_version(agent, created["policy_version"], timeout=6.0)

    start_utc = datetime.now(timezone.utc)
    counting_proxy.cut_network()
    snap = counting_proxy.snapshot()

    sw = agent.control.app_switch(
        "com.example.offlinegame", display_name="Offline Game", category="games"
    ).assert_status(200).json()
    assert sw["decision"] == "ALLOW"

    warn = agent.control.tick(130).assert_status(200).json()
    assert warn["decision"] == "WARN"

    blocked = agent.control.tick(60).assert_status(200).json()
    assert blocked["decision"] == "HARD_BLOCK"

    agent.control.app_switch(
        "com.example.home", display_name="Launcher", category="system"
    ).assert_status(200)

    offline_status = agent.control.status().assert_status(200).json()
    assert offline_status["outbox_len"] > 0

    # Active-mode airplane check: zero bytes/requests/WS frames/active connections.
    delta = counting_proxy.delta_since(snap)
    assert delta.http_requests == 0
    assert delta.total_bytes == 0
    assert delta.ws_frames_client_to_server == 0
    assert delta.ws_frames_server_to_client == 0
    assert delta.active_connections == 0

    counting_proxy.restore_network()
    wait_agent_ready(agent, timeout=8.0)
    wait_agent_outbox_empty(agent, timeout=8.0)

    dates_to_query = sorted(
        {
            start_utc.strftime("%Y-%m-%d"),
            (start_utc + timedelta(minutes=5)).strftime("%Y-%m-%d"),
        }
    )

    def _reconciled() -> int | None:
        total_ms = 0
        for date_str in dates_to_query:
            summary = admin_guardian.client.get_usage_summary(
                device_id, period="daily", date=date_str
            ).assert_status(200).json()
            row = next(
                (
                    a
                    for a in summary.get("by_app", [])
                    if a.get("package_id") == "com.example.offlinegame"
                ),
                None,
            )
            if row:
                total_ms += int(row.get("duration_ms", 0))
        if total_ms >= 180_000:
            return total_ms
        return None

    reconciled_ms = poll_until(
        _reconciled,
        timeout=6.0,
        description="offline usage reconciled into server daily summary",
    )
    assert reconciled_ms >= 180_000
