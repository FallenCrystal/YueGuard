"""Tier 2 boundary, 9-tier precedence, and offline schedule tests for F10:
App Usage Control Rules, 9-Tier Precedence & Offline Local Enforcement.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime, timedelta, timezone

from harness.api_client import GuardianContext, PairedDeviceContext
from harness.counting_proxy import CountingProxy
from harness.processes import AgentProcess, ServerProcess
from tier2._helpers import spawn_paired_agent, wait_agent_policy_version


def test_f10_same_package_app_block_and_whitelist_conflict_409(
    admin_guardian: GuardianContext,
    paired_device: PairedDeviceContext,
) -> None:
    """Conflicting app_block + whitelist on the same package fails 409 in both orders."""
    dev_id = paired_device.device_id

    # Direction 1: app_block -> whitelist returns 409.
    blk = (
        admin_guardian.client.create_policy_rule(
            dev_id,
            "app_usage",
            "app_block",
            {"package_id": "com.f10.clash1", "action": "HARD_BLOCK"},
        )
        .assert_status(201)
        .json()
    )
    blk_id = blk["rule"]["id"]
    admin_guardian.client.create_policy_rule(
        dev_id,
        "app_usage",
        "whitelist",
        {"package_id": "com.f10.clash1"},
    ).assert_error(409)

    # Direction 2: whitelist -> app_block returns 409.
    admin_guardian.client.create_policy_rule(
        dev_id,
        "app_usage",
        "whitelist",
        {"package_id": "com.f10.clash2"},
    ).assert_status(201)
    admin_guardian.client.create_policy_rule(
        dev_id,
        "app_usage",
        "app_block",
        {"package_id": "com.f10.clash2", "action": "HARD_BLOCK"},
    ).assert_error(409)

    # Deleting the conflicting app_block unlocks creating the whitelist rule.
    admin_guardian.client.delete_policy_rule(dev_id, blk_id).assert_status(200)
    admin_guardian.client.create_policy_rule(
        dev_id,
        "app_usage",
        "whitelist",
        {"package_id": "com.f10.clash1"},
    ).assert_status(201)


def test_f10_daily_quota_remaining_sec_exact_boundaries(
    running_server: ServerProcess,
    admin_guardian: GuardianContext,
    agent_factory: Callable[..., AgentProcess],
) -> None:
    """Exact remaining_sec transitions: threshold+1 ALLOW, threshold WARN, 1 non-block, 0 HARD_BLOCK."""
    agent, dev_id = spawn_paired_agent(
        admin_guardian,
        running_server.base_url,
        agent_factory,
        device_name="Quota Boundary Agent",
    )

    rule_resp = (
        admin_guardian.client.create_policy_rule(
            dev_id,
            "app_usage",
            "daily_quota",
            {
                "package_id": "com.f10.quota",
                "weekday_limit_sec": 100,
                "weekend_limit_sec": 100,
                "warn_thresholds_sec": [20],
                "action": "HARD_BLOCK",
            },
        )
        .assert_status(201)
        .json()
    )
    wait_agent_policy_version(agent, int(rule_resp["policy_version"]))

    r0 = (
        agent.control.app_switch(
            "com.f10.quota", display_name="QuotaGame", category="games"
        )
        .assert_status(200)
        .json()
    )
    assert r0["decision"] == "ALLOW"
    assert int(r0["remaining_sec"]) == 100

    # remaining_sec == threshold + 1 (21) -> ALLOW.
    r_above = agent.control.tick(79).assert_status(200).json()
    assert r_above["decision"] == "ALLOW"
    assert int(r_above["remaining_sec"]) == 21

    # remaining_sec == threshold (20) -> WARN.
    r_warn = agent.control.tick(1).assert_status(200).json()
    assert r_warn["decision"] == "WARN"
    assert int(r_warn["remaining_sec"]) == 20

    # remaining_sec == 1 -> still not blocked.
    r_one = agent.control.tick(19).assert_status(200).json()
    assert r_one["decision"] in ("ALLOW", "WARN")
    assert int(r_one["remaining_sec"]) == 1

    # remaining_sec == 0 -> HARD_BLOCK.
    r_zero = agent.control.tick(1).assert_status(200).json()
    assert r_zero["decision"] == "HARD_BLOCK"
    assert int(r_zero["remaining_sec"]) == 0

    # Re-entering app remains HARD_BLOCK with 0 remaining.
    r_reenter = agent.control.app_switch("com.f10.quota").assert_status(200).json()
    assert r_reenter["decision"] == "HARD_BLOCK"
    assert int(r_reenter["remaining_sec"]) == 0


def test_f10_temporary_grant_override_hard_block_false_vs_true(
    running_server: ServerProcess,
    admin_guardian: GuardianContext,
    agent_factory: Callable[..., AgentProcess],
) -> None:
    """Tier 2 TemporaryGrant overrides Tier 4 app_block ONLY when override_hard_block=True."""
    agent, dev_id = spawn_paired_agent(
        admin_guardian,
        running_server.base_url,
        agent_factory,
        device_name="Grant Precedence Agent",
    )

    r_blk = (
        admin_guardian.client.create_policy_rule(
            dev_id,
            "app_usage",
            "app_block",
            {"package_id": "com.f10.hard", "action": "HARD_BLOCK"},
        )
        .assert_status(201)
        .json()
    )
    wait_agent_policy_version(agent, int(r_blk["policy_version"]))
    assert (
        agent.control.app_switch("com.f10.hard").assert_status(200).json()["decision"]
        == "HARD_BLOCK"
    )

    # Grant with override_hard_block=False must NOT lift app_block.
    g_no = (
        admin_guardian.client.create_grant(
            dev_id,
            "app_usage",
            "extra_time",
            600,
            payload={"package_id": "com.f10.hard"},
            override_hard_block=False,
        )
        .assert_status(201)
        .json()
    )
    wait_agent_policy_version(agent, int(g_no["policy_version"]))
    assert (
        agent.control.app_switch("com.f10.hard").assert_status(200).json()["decision"]
        == "HARD_BLOCK"
    )

    # Grant with override_hard_block=True overrides app_block -> ALLOW.
    g_yes = (
        admin_guardian.client.create_grant(
            dev_id,
            "app_usage",
            "extra_time",
            600,
            payload={"package_id": "com.f10.hard"},
            override_hard_block=True,
        )
        .assert_status(201)
        .json()
    )
    grant_yes_id = g_yes["grant"]["id"]
    wait_agent_policy_version(agent, int(g_yes["policy_version"]))
    assert (
        agent.control.app_switch("com.f10.hard").assert_status(200).json()["decision"]
        == "ALLOW"
    )

    # Deleting the overriding grant reverts immediately to HARD_BLOCK.
    del_resp = (
        admin_guardian.client.delete_grant(dev_id, grant_yes_id)
        .assert_status(200)
        .json()
    )
    wait_agent_policy_version(agent, int(del_resp["policy_version"]))
    assert (
        agent.control.app_switch("com.f10.hard").assert_status(200).json()["decision"]
        == "HARD_BLOCK"
    )


def test_f10_negative_zero_quota_and_invalid_schedule_rejected_400(
    admin_guardian: GuardianContext,
    paired_device: PairedDeviceContext,
) -> None:
    """Zero/negative quotas, bad schedule times, bad session limits, and unknown rule types fail 400."""
    dev_id = paired_device.device_id
    v0 = (
        admin_guardian.client.get_policy(dev_id)
        .assert_status(200)
        .json()["policy_version"]
    )

    # Zero and negative daily quotas.
    for bad_limit in (0, -60):
        admin_guardian.client.create_policy_rule(
            dev_id,
            "app_usage",
            "daily_quota",
            {
                "package_id": "com.f10.badquota",
                "weekday_limit_sec": bad_limit,
                "weekend_limit_sec": bad_limit,
                "warn_thresholds_sec": [10],
                "action": "HARD_BLOCK",
            },
        ).assert_error(400)

    # Invalid schedule_block start/end time boundaries.
    for start_t, end_t in (
        ("25:99", "07:00"),
        ("22:00", "24:60"),
        ("not-a-time", "07:00"),
        ("", "07:00"),
        ("22:00", "22:00"),
    ):
        admin_guardian.client.create_policy_rule(
            dev_id,
            "app_usage",
            "schedule_block",
            {
                "package_id": "com.f10.badsched",
                "start_local_time": start_t,
                "end_local_time": end_t,
                "days_of_week": [1, 2, 3, 4, 5, 6, 7],
                "action": "HARD_BLOCK",
            },
        ).assert_error(400)

    # Invalid session_limit values.
    for bad_session in (
        {"package_id": "com.f10.badsess", "max_continuous_sec": 0, "cooldown_sec": 60, "action": "HARD_BLOCK"},
        {"package_id": "com.f10.badsess", "max_continuous_sec": -30, "cooldown_sec": 60, "action": "HARD_BLOCK"},
        {"package_id": "com.f10.badsess", "max_continuous_sec": 300, "cooldown_sec": -10, "action": "HARD_BLOCK"},
    ):
        admin_guardian.client.create_policy_rule(
            dev_id, "app_usage", "session_limit", bad_session
        ).assert_error(400)

    # Unknown rule_type.
    admin_guardian.client.create_policy_rule(
        dev_id,
        "app_usage",
        "bogus_rule_type",
        {"package_id": "com.f10.bogus"},
    ).assert_error(400)

    v_after = (
        admin_guardian.client.get_policy(dev_id)
        .assert_status(200)
        .json()["policy_version"]
    )
    assert v_after == v0


def test_f10_overnight_schedule_block_wrap_boundary_minutes(
    counting_proxy: CountingProxy,
    admin_guardian: GuardianContext,
    agent_factory: Callable[..., AgentProcess],
) -> None:
    """Overnight 22:00-07:00 schedule evaluates exact boundaries: 21:59 ALLOW, 22:00/06:59 BLOCK, 07:00 ALLOW."""
    agent, dev_id = spawn_paired_agent(
        admin_guardian,
        counting_proxy.base_url,
        agent_factory,
        device_name="Overnight Schedule Agent",
        extra_env={"TZ": "UTC"},
    )

    sched = (
        admin_guardian.client.create_policy_rule(
            dev_id,
            "app_usage",
            "schedule_block",
            {
                "package_id": "com.f10.bedtime",
                "start_local_time": "22:00",
                "end_local_time": "07:00",
                "days_of_week": [1, 2, 3, 4, 5, 6, 7],
                "action": "HARD_BLOCK",
            },
        )
        .assert_status(201)
        .json()
    )
    wait_agent_policy_version(agent, int(sched["policy_version"]))

    # Cut network so server pong frames never recalibrate the agent's virtual wall clock.
    counting_proxy.cut_network()

    now_utc = datetime.now(timezone.utc)
    target_2159 = now_utc.replace(hour=21, minute=59, second=15, microsecond=0)
    if target_2159 <= now_utc + timedelta(seconds=10):
        target_2159 += timedelta(days=1)
    delta_to_2159 = int((target_2159 - now_utc).total_seconds())

    agent.control.app_switch("com.f10.idle", display_name="Idle", category="other").assert_status(200)
    agent.control.tick(delta_to_2159).assert_status(200)

    # 21:59:15 UTC -> ALLOW.
    at_2159 = agent.control.app_switch(
        "com.f10.bedtime", display_name="Bedtime Game", category="games"
    ).assert_status(200).json()
    assert at_2159["decision"] == "ALLOW"

    # +60s -> 22:00:15 UTC -> HARD_BLOCK.
    tick_2200 = agent.control.tick(60).assert_status(200).json()
    assert tick_2200["decision"] == "HARD_BLOCK"
    assert (
        agent.control.app_switch("com.f10.bedtime").assert_status(200).json()["decision"]
        == "HARD_BLOCK"
    )

    # Advance 8h 59m (32340s) -> 06:59:15 UTC next morning -> still HARD_BLOCK.
    agent.control.app_switch("com.f10.idle").assert_status(200)
    agent.control.tick(8 * 3600 + 59 * 60).assert_status(200)
    assert (
        agent.control.app_switch("com.f10.bedtime").assert_status(200).json()["decision"]
        == "HARD_BLOCK"
    )

    # +60s -> 07:00:15 UTC -> ALLOW.
    tick_0700 = agent.control.tick(60).assert_status(200).json()
    assert tick_0700["decision"] == "ALLOW"
    assert (
        agent.control.app_switch("com.f10.bedtime").assert_status(200).json()["decision"]
        == "ALLOW"
    )


def test_f10_system_mandatory_whitelist_cannot_be_blocked(
    running_server: ServerProcess,
    admin_guardian: GuardianContext,
    agent_factory: Callable[..., AgentProcess],
) -> None:
    """Tier 1 System Mandatory Whitelist guarantees com.yueguard.android can never be blocked."""
    agent, dev_id = spawn_paired_agent(
        admin_guardian,
        running_server.base_url,
        agent_factory,
        device_name="System Whitelist Agent",
    )

    attempted_rules = [
        ("app_block", {"package_id": "com.yueguard.android", "action": "HARD_BLOCK"}),
        (
            "daily_quota",
            {
                "package_id": "com.yueguard.android",
                "weekday_limit_sec": 10,
                "weekend_limit_sec": 10,
                "warn_thresholds_sec": [5],
                "action": "HARD_BLOCK",
            },
        ),
        (
            "schedule_block",
            {
                "package_id": "com.yueguard.android",
                "start_local_time": "00:00",
                "end_local_time": "13:00",
                "days_of_week": [1, 2, 3, 4, 5, 6, 7],
                "action": "HARD_BLOCK",
            },
        ),
        (
            "schedule_block",
            {
                "package_id": "com.yueguard.android",
                "start_local_time": "12:00",
                "end_local_time": "01:00",
                "days_of_week": [1, 2, 3, 4, 5, 6, 7],
                "action": "HARD_BLOCK",
            },
        ),
    ]

    latest_version = 0
    for rule_type, payload in attempted_rules:
        resp = admin_guardian.client.create_policy_rule(
            dev_id, "app_usage", rule_type, payload
        )
        assert resp.status in (201, 400, 409), (
            f"Unexpected status {resp.status} attempting {rule_type} on system package"
        )
        if resp.status == 201:
            latest_version = max(latest_version, int(resp.json()["policy_version"]))
        else:
            resp.assert_error((400, 409))

    if latest_version > 0:
        wait_agent_policy_version(agent, latest_version)

    sw = (
        agent.control.app_switch(
            "com.yueguard.android", display_name="YueGuard", category="system"
        )
        .assert_status(200)
        .json()
    )
    assert sw["decision"] == "ALLOW"

    tk = agent.control.tick(30).assert_status(200).json()
    assert tk["decision"] == "ALLOW"
