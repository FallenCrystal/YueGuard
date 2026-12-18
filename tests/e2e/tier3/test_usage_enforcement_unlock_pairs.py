"""Tier 3 pairwise E2E tests: Policy Precedence, Offline HMAC Unlock, Analytics & Tamper Telemetry.

Covered feature pairs (5 tests):
- F04+F10: Optimistic policy concurrency (If-Match/expected_policy_version) & conflict 409 × 9-tier enforcer
- F07+F11: Offline NetworkGate (proxy.cut_network) × 8-digit HMAC unlock & single-use replay guard
- F08+F09: App inventory, category overrides & idempotent deduplication × Analytics, Timeline & Export
- F08+F10: Clock-skew tamper detection & soft_block_bypass urgent telemetry × Enforcement & alerts
- F10+F11: 9-tier precedence (override_hard_block False vs True) × Extra-time unlock approve/deny workflow
"""

from __future__ import annotations

import csv
import io
import time
import uuid
from collections.abc import Callable
from datetime import datetime, timedelta, timezone

from harness import (
    AgentProcess,
    CountingProxy,
    GuardianContext,
    PairedDeviceContext,
    ServerProcess,
    verify_offline_unlock_code,
)
from tier3._helpers import (
    assert_zero_offline_forwarded_traffic,
    build_usage_session_event,
    event_matches,
    spawn_paired_agent,
    wait_agent_policy_version,
    wait_ws_event,
)


def test_t3_f04_f10_optimistic_policy_concurrency_and_push_with_nine_tier_enforcer(
    running_server: ServerProcess,
    admin_guardian: GuardianContext,
    agent_factory: Callable[..., AgentProcess],
) -> None:
    """F04+F10: If-Match / expected_policy_version concurrency & conflict 409s integrate with live 9-tier enforcement."""
    agent, device_id = spawn_paired_agent(
        admin_guardian,
        agent_factory,
        running_server.base_url,
        device_name="Policy Enforcer Device",
    )

    p0 = admin_guardian.client.get_policy(device_id).assert_status(200)
    v0 = int(p0.json()["policy_version"])
    etag0 = p0.etag
    assert etag0

    # Create HARD_BLOCK rule with matching If-Match header -> 201.
    r1 = (
        admin_guardian.client.create_policy_rule(
            device_id,
            "app_usage",
            "app_block",
            {"package_id": "com.blocked.app", "action": "HARD_BLOCK"},
            if_match=etag0,
        )
        .assert_status(201)
        .json()
    )
    rule_id = r1["rule"]["id"]
    v1 = int(r1["policy_version"])
    assert v1 == v0 + 1

    # Stale If-Match, stale expected_policy_version, and conflicting same-package whitelist all return 409.
    admin_guardian.client.create_policy_rule(
        device_id,
        "app_usage",
        "app_block",
        {"package_id": "com.other.app", "action": "HARD_BLOCK"},
        if_match=etag0,
    ).assert_error(409)
    admin_guardian.client.create_policy_rule(
        device_id,
        "app_usage",
        "app_block",
        {"package_id": "com.other.app", "action": "HARD_BLOCK"},
        expected_policy_version=v0,
    ).assert_error(409)
    admin_guardian.client.create_policy_rule(
        device_id,
        "app_usage",
        "whitelist",
        {"package_id": "com.blocked.app"},
    ).assert_error(409)

    # Confirm policy_version did not mutate across any rejected 409 request.
    assert (
        admin_guardian.client.get_policy(device_id)
        .assert_status(200)
        .json()["policy_version"]
        == v1
    )

    # Live WS push delivers v1; Tier 4 blocks com.blocked.app while Tier 1 mandatory whitelist stays ALLOW.
    wait_agent_policy_version(agent, v1, timeout=6.0)
    assert (
        agent.control.app_switch("com.blocked.app", category="games")
        .assert_status(200)
        .json()["decision"]
        == "HARD_BLOCK"
    )
    assert (
        agent.control.app_switch("com.yueguard.android", category="system")
        .assert_status(200)
        .json()["decision"]
        == "ALLOW"
    )

    # Update rule to SOFT_BLOCK with expected_policy_version=v1 -> v2 pushed live.
    r2 = (
        admin_guardian.client.update_policy_rule(
            device_id,
            rule_id,
            {
                "module_id": "app_usage",
                "rule_type": "app_block",
                "schema_version": 1,
                "enabled": True,
                "priority": 100,
                "payload": {"package_id": "com.blocked.app", "action": "SOFT_BLOCK"},
            },
            expected_policy_version=v1,
        )
        .assert_status(200)
        .json()
    )
    v2 = int(r2["policy_version"])
    assert v2 == v1 + 1
    wait_agent_policy_version(agent, v2, timeout=6.0)
    assert (
        agent.control.app_switch("com.blocked.app", category="games")
        .assert_status(200)
        .json()["decision"]
        == "SOFT_BLOCK"
    )

    # Delete rule with expected_policy_version=v2 -> v3 restores ALLOW.
    r3 = (
        admin_guardian.client.delete_policy_rule(
            device_id, rule_id, expected_policy_version=v2
        )
        .assert_status(200)
        .json()
    )
    v3 = int(r3["policy_version"])
    assert v3 == v2 + 1
    wait_agent_policy_version(agent, v3, timeout=6.0)
    assert (
        agent.control.app_switch("com.blocked.app", category="games")
        .assert_status(200)
        .json()["decision"]
        == "ALLOW"
    )


def test_t3_f07_f11_offline_network_cut_with_hmac_unlock_and_single_use_replay_guard(
    counting_proxy: CountingProxy,
    admin_guardian: GuardianContext,
    pair_device_factory: Callable[..., PairedDeviceContext],
    agent_factory: Callable[..., AgentProcess],
) -> None:
    """F07+F11: Guardian 8-digit HMAC code unlocks locally under cut_network with 0 bytes & replay guard."""
    agent, device_id = spawn_paired_agent(
        admin_guardian,
        agent_factory,
        counting_proxy.base_url,
        device_name="Offline HMAC Tablet",
    )

    rule = (
        admin_guardian.client.create_policy_rule(
            device_id,
            "app_usage",
            "daily_quota",
            {
                "package_id": "com.hmac.game",
                "daily_limit_sec": 60,
                "weekday_limit_sec": 60,
                "weekend_limit_sec": 60,
                "warn_thresholds_sec": [15],
                "action": "HARD_BLOCK",
            },
        )
        .assert_status(201)
        .json()
    )
    wait_agent_policy_version(agent, int(rule["policy_version"]), timeout=6.0)

    # Guardian generates 8-digit HMAC unlock code via public REST API (never reading agent data_dir).
    code_data = (
        admin_guardian.client.generate_offline_unlock_code(
            device_id, duration_bucket_min=15
        )
        .assert_status(200)
        .json()
    )
    code = str(code_data["code"])
    assert len(code) == 8 and code.isascii() and code.isdigit()

    # Cut network to isolate the agent in airplane mode.
    counting_proxy.cut_network()
    counting_proxy.reset()

    assert (
        agent.control.app_switch("com.hmac.game", category="games")
        .assert_status(200)
        .json()["decision"]
        == "ALLOW"
    )
    assert agent.control.tick(65).assert_status(200).json()["decision"] == "HARD_BLOCK"

    # Tampered 8-digit code is rejected locally and app remains HARD_BLOCK.
    tampered = code[:-1] + str((int(code[-1]) + 1) % 10)
    agent.control.offline_unlock(tampered, "com.hmac.game").assert_error(
        (400, 401, 403)
    )
    assert (
        agent.control.app_switch("com.hmac.game", category="games")
        .assert_status(200)
        .json()["decision"]
        == "HARD_BLOCK"
    )

    # Valid 8-digit code unlocks 100% offline with zero server round-trips.
    agent.control.offline_unlock(code, "com.hmac.game").assert_status(200)
    assert (
        agent.control.app_switch("com.hmac.game", category="games")
        .assert_status(200)
        .json()["decision"]
        == "ALLOW"
    )
    assert agent.control.tick(60).assert_status(200).json()["decision"] == "ALLOW"

    # Single-use replay of the same 8-digit code is rejected locally.
    agent.control.offline_unlock(code, "com.hmac.game").assert_error(
        (400, 401, 403, 409)
    )

    assert_zero_offline_forwarded_traffic(
        counting_proxy.snapshot(), label="F07+F11 offline HMAC unlock"
    )

    # Cross-check frozen PROJECT.md §4.2 HMAC-SHA256 contract using reference verifier.
    dev_ref = pair_device_factory(admin_guardian, device_name="HMAC Ref Device")
    ref_code = (
        admin_guardian.client.generate_offline_unlock_code(
            dev_ref.device_id, duration_bucket_min=15
        )
        .assert_status(200)
        .json()["code"]
    )
    redeemed: set[tuple[int, str]] = set()
    assert (
        verify_offline_unlock_code(
            dev_ref.offline_unlock_secret,
            dev_ref.device_id,
            ref_code,
            duration_bucket_min=15,
            redeemed=redeemed,
            record_redemption=True,
        )
        is True
    )
    assert (
        verify_offline_unlock_code(
            dev_ref.offline_unlock_secret,
            dev_ref.device_id,
            ref_code,
            duration_bucket_min=15,
            redeemed=redeemed,
            record_redemption=True,
        )
        is False
    )


def test_t3_f08_f09_inventory_deduplicated_sessions_with_analytics_timeline_and_export(
    admin_guardian: GuardianContext,
    pair_device_factory: Callable[..., PairedDeviceContext],
) -> None:
    """F08+F09: Inventory overrides & idempotent session deduplication drive exact analytics, timeline & exports."""
    dev = pair_device_factory(admin_guardian, device_name="Analytics Phone")

    sync_res = (
        dev.client.sync_apps(
            dev.device_id,
            [
                {
                    "package_id": "com.game.alpha",
                    "display_name": "Alpha Arena",
                    "category": "other",
                    "is_system_app": False,
                    "version_name": "2.1.0",
                },
                {
                    "package_id": "com.edu.math",
                    "display_name": "Math Studio",
                    "category": "education",
                    "is_system_app": False,
                    "version_name": "1.4.0",
                },
                {
                    "package_id": "com.vid.tube",
                    "display_name": "VidTube",
                    "category": "entertainment",
                    "is_system_app": False,
                    "version_name": "5.0.0",
                },
            ],
        )
        .assert_status(200)
        .json()
    )
    assert int(sync_res["synced"]) == 3

    # Guardian overrides category to "games", creates an App Group, and configures a 20-min quota.
    admin_guardian.client.update_app_category(
        dev.device_id, "com.game.alpha", "games"
    ).assert_status(200)
    listed_apps = (
        admin_guardian.client.list_apps(dev.device_id)
        .assert_status(200)
        .json()["apps"]
    )
    alpha_app = next(a for a in listed_apps if a["package_id"] == "com.game.alpha")
    assert alpha_app["category"] == "games"

    admin_guardian.client.create_app_group(
        admin_guardian.group_id, "Focus Set", ["com.game.alpha", "com.vid.tube"]
    ).assert_status(201)
    app_groups = (
        admin_guardian.client.list_app_groups(admin_guardian.group_id)
        .assert_status(200)
        .json()["app_groups"]
    )
    assert any(g.get("name") == "Focus Set" for g in app_groups)
    admin_guardian.client.create_policy_rule(
        dev.device_id,
        "app_usage",
        "daily_quota",
        {
            "package_id": "com.game.alpha",
            "daily_limit_sec": 1200,
            "weekday_limit_sec": 1200,
            "weekend_limit_sec": 1200,
            "warn_thresholds_sec": [120],
            "action": "HARD_BLOCK",
        },
    ).assert_status(201)

    # Anchor all sessions to yesterday UTC (and yesterday-7d) so timestamps are
    # strictly in the past 24/7/365 regardless of what UTC hour the suite runs.
    target_date = datetime.now(timezone.utc).date() - timedelta(days=1)
    target_date_str = target_date.isoformat()
    base_target = datetime(
        target_date.year, target_date.month, target_date.day, 10, 0, 0, tzinfo=timezone.utc
    )
    base_prior_week = base_target - timedelta(days=7)

    ev1_id = str(uuid.uuid4())
    ev2_id = str(uuid.uuid4())
    ev3_id = str(uuid.uuid4())
    ev4_id = str(uuid.uuid4())

    ev1 = build_usage_session_event(
        "com.game.alpha", "Alpha Arena", "games", base_target, 600_000, event_id=ev1_id
    )
    ev2 = build_usage_session_event(
        "com.edu.math",
        "Math Studio",
        "education",
        base_target + timedelta(hours=1),
        300_000,
        event_id=ev2_id,
    )
    ev3 = build_usage_session_event(
        "com.game.alpha",
        "Alpha Arena",
        "games",
        base_prior_week,
        180_000,
        event_id=ev3_id,
    )
    ev4 = build_usage_session_event(
        "com.vid.tube",
        "VidTube",
        "entertainment",
        base_target + timedelta(hours=2),
        120_000,
        event_id=ev4_id,
    )

    batch_1_id = str(uuid.uuid4())
    b1 = (
        dev.client.post_telemetry(dev.device_id, [ev1, ev2, ev3], batch_id=batch_1_id)
        .assert_status(200)
        .json()
    )
    assert int(b1["accepted"]) == 3
    assert int(b1["deduplicated"]) == 0

    # Replay exact same batch_id -> 0 accepted, 3 deduplicated.
    b1_replay = (
        dev.client.post_telemetry(dev.device_id, [ev1, ev2, ev3], batch_id=batch_1_id)
        .assert_status(200)
        .json()
    )
    assert int(b1_replay["accepted"]) == 0
    assert int(b1_replay["deduplicated"]) == 3

    # Distinct batch_id containing duplicate ev1 + brand-new ev4 -> 1 accepted, 1 deduplicated.
    b2 = (
        dev.client.post_telemetry(dev.device_id, [ev1, ev4], batch_id=str(uuid.uuid4()))
        .assert_status(200)
        .json()
    )
    assert int(b2["accepted"]) == 1
    assert int(b2["deduplicated"]) == 1

    # Daily summary reflects exact deduplicated totals, category override & 50% quota utilization.
    daily = (
        admin_guardian.client.get_usage_summary(
            dev.device_id, period="daily", date=target_date_str
        )
        .assert_status(200)
        .json()
    )
    assert int(daily["total_duration_ms"]) == 1_020_000
    assert len(daily["hourly_ms"]) == 24
    assert sum(int(h) for h in daily["hourly_ms"]) == 1_020_000

    by_app = {a["package_id"]: a for a in daily["by_app"]}
    alpha = by_app["com.game.alpha"]
    assert int(alpha["duration_ms"]) == 600_000
    assert alpha["category"] == "games"
    assert int(alpha["daily_limit_sec"]) == 1200
    assert 49.0 <= float(alpha["utilization_pct"]) <= 51.0

    by_cat = {c["category"]: int(c["duration_ms"]) for c in daily["by_category"]}
    assert by_cat["games"] == 600_000
    assert by_cat["education"] == 300_000
    assert by_cat["entertainment"] == 120_000

    # Weekly summary accurately reflects prior-week total (180,000 ms) and delta_ms.
    weekly = (
        admin_guardian.client.get_usage_summary(
            dev.device_id, period="weekly", date=target_date_str
        )
        .assert_status(200)
        .json()
    )
    assert int(weekly["prior_period_duration_ms"]) == 180_000
    assert int(weekly["delta_ms"]) == int(weekly["total_duration_ms"]) - 180_000

    # Cursor-paginated timeline yields distinct pages; package filter narrows strictly.
    # Pass explicit from_ts/to_ts covering 8-day-old prior-week ev3 so a 7-day default window never clips it.
    query_from_ts = (
        (base_prior_week - timedelta(days=1)).isoformat().replace("+00:00", "Z")
    )
    query_to_ts = (base_target + timedelta(days=1)).isoformat().replace("+00:00", "Z")

    page1 = (
        admin_guardian.client.get_usage_timeline(
            dev.device_id, from_ts=query_from_ts, to_ts=query_to_ts, limit=2
        )
        .assert_status(200)
        .json()
    )
    assert len(page1["items"]) == 2
    assert page1.get("next_cursor")
    page2 = (
        admin_guardian.client.get_usage_timeline(
            dev.device_id,
            from_ts=query_from_ts,
            to_ts=query_to_ts,
            limit=2,
            cursor=page1["next_cursor"],
        )
        .assert_status(200)
        .json()
    )
    assert len(page2["items"]) >= 1
    p1_ids = {item.get("id") or item.get("event_id") for item in page1["items"]}
    p2_ids = {item.get("id") or item.get("event_id") for item in page2["items"]}
    assert p1_ids.isdisjoint(p2_ids)

    filtered = (
        admin_guardian.client.get_usage_timeline(
            dev.device_id,
            from_ts=query_from_ts,
            to_ts=query_to_ts,
            package_id="com.game.alpha",
            limit=20,
        )
        .assert_status(200)
        .json()["items"]
    )
    assert len(filtered) >= 2
    assert all(item.get("package_id") == "com.game.alpha" for item in filtered)

    # JSON & CSV exports reflect exact deduplicated usage records.
    json_exp = admin_guardian.client.export_usage(
        dev.device_id, fmt="json", from_ts=query_from_ts, to_ts=query_to_ts
    ).assert_status(200)
    assert "com.game.alpha" in json_exp.text

    csv_exp = admin_guardian.client.export_usage(
        dev.device_id, fmt="csv", from_ts=query_from_ts, to_ts=query_to_ts
    ).assert_status(200)
    assert "text/csv" in (csv_exp.content_type or "").lower()
    rows = list(csv.DictReader(io.StringIO(csv_exp.text)))
    assert len(rows) >= 4
    assert any("com.game.alpha" in str(r) for r in rows)


def test_t3_f08_f10_clock_skew_and_soft_block_bypass_telemetry_with_enforcement_alerts(
    server_factory: Callable[..., ServerProcess],
    guardian_factory: Callable[..., GuardianContext],
    agent_factory: Callable[..., AgentProcess],
) -> None:
    """F08+F10: >60s clock skew emits tamper.clock_skew while SOFT_BLOCK bypass urgent-flushes <3s vs 10s batch."""
    srv = server_factory(
        env_overrides={"YUEGUARD_BATCH_FLUSH_INTERVAL_SEC": "10"}
    )
    guardian = guardian_factory(
        display_name="Tamper Guardian",
        group_name="Tamper Watch Family",
        server_url=srv.base_url,
    )
    agent, device_id = spawn_paired_agent(
        guardian,
        agent_factory,
        srv.base_url,
        device_name="Tamper & SoftBlock Phone",
    )

    with guardian.ws_guardian() as gws:
        gws.wait_for_snapshot(timeout=5.0)

        rule = (
            guardian.client.create_policy_rule(
                device_id,
                "app_usage",
                "app_block",
                {"package_id": "com.social.feed", "action": "SOFT_BLOCK"},
            )
            .assert_status(201)
            .json()
        )
        wait_agent_policy_version(agent, int(rule["policy_version"]), timeout=6.0)

        # 1) Wall-clock drift (-180s exceeds 60s threshold) -> immediate tamper.clock_skew alert.
        # Record a completed benign session before flush() so skewed telemetry is guaranteed in the batch.
        since_skew = len(gws.history)
        agent.control.set_clock_skew(-180).assert_status(200)
        agent.control.app_switch("com.safe.reader", category="reading").assert_status(200)
        agent.control.tick(5).assert_status(200)
        agent.control.app_switch("com.safe.home", category="system").assert_status(200)
        agent.control.flush().assert_status(200)

        wait_ws_event(
            gws,
            "alert.created",
            lambda m: event_matches(
                m, device_id=device_id, keywords=("clock_skew",)
            ),
            since_idx=since_skew,
            timeout=5.0,
        )
        skew_alerts = [
            a
            for a in guardian.client.list_alerts(
                guardian.group_id, device_id=device_id
            )
            .assert_status(200)
            .json()["alerts"]
            if event_matches(a, device_id=device_id, keywords=("clock_skew",))
        ]
        assert len(skew_alerts) >= 1
        # Reset simulated clock skew to 0 before Step 2 so the urgent bypass telemetry
        # batch does not inherit the -180s skew from Step 1.
        agent.control.set_clock_skew(0).assert_status(200)

        # 2) SOFT_BLOCK decision + urgent soft_block_bypassed alert delivered in < 3.0s
        # (strictly faster than YUEGUARD_BATCH_FLUSH_INTERVAL_SEC=10).
        sw = (
            agent.control.app_switch("com.social.feed", category="social")
            .assert_status(200)
            .json()
        )
        assert sw["decision"] == "SOFT_BLOCK"

        since_bypass = len(gws.history)
        bypass_t0 = time.monotonic()
        agent.control.soft_block_bypass("com.social.feed").assert_status(200)
        wait_ws_event(
            gws,
            "alert.created",
            lambda m: event_matches(
                m, device_id=device_id, keywords=("soft_block_bypass",)
            ),
            since_idx=since_bypass,
            timeout=3.0,
        )
        assert (time.monotonic() - bypass_t0) < 3.0

        bypass_persisted = (
            guardian.client.list_alerts(
                guardian.group_id, device_id=device_id, module_id="app_usage"
            )
            .assert_status(200)
            .json()["alerts"]
        )
        assert any(
            event_matches(a, device_id=device_id, keywords=("soft_block_bypass",))
            for a in bypass_persisted
        )

        # 3) Skew within 60s threshold (+30s) must NOT emit an additional tamper.clock_skew alert.
        # Snapshot baseline count immediately before Step 3.
        skew_count_before = len(
            [
                a
                for a in guardian.client.list_alerts(
                    guardian.group_id, device_id=device_id
                )
                .assert_status(200)
                .json()["alerts"]
                if event_matches(a, device_id=device_id, keywords=("clock_skew",))
            ]
        )
        agent.control.set_clock_skew(30).assert_status(200)
        agent.control.app_switch("com.safe.calc", category="tools").assert_status(200)
        agent.control.tick(5).assert_status(200)
        agent.control.app_switch("com.safe.home", category="system").assert_status(200)
        agent.control.flush().assert_status(200)
        time.sleep(0.5)

        skew_alerts_after = [
            a
            for a in guardian.client.list_alerts(
                guardian.group_id, device_id=device_id
            )
            .assert_status(200)
            .json()["alerts"]
            if event_matches(a, device_id=device_id, keywords=("clock_skew",))
        ]
        assert len(skew_alerts_after) == skew_count_before


def test_t3_f10_f11_nine_tier_precedence_with_extra_time_unlock_approval_and_denial(
    running_server: ServerProcess,
    admin_guardian: GuardianContext,
    agent_factory: Callable[..., AgentProcess],
) -> None:
    """F10+F11: Unlock approve/deny & TemporaryGrant override_hard_block enforce 9-tier precedence live."""
    agent, device_id = spawn_paired_agent(
        admin_guardian,
        agent_factory,
        running_server.base_url,
        device_name="Precedence Unlock Tablet",
    )

    with admin_guardian.ws_guardian() as gws:
        gws.wait_for_snapshot(timeout=5.0)

        admin_guardian.client.create_policy_rule(
            device_id,
            "app_usage",
            "daily_quota",
            {
                "package_id": "com.quota.game",
                "daily_limit_sec": 60,
                "weekday_limit_sec": 60,
                "weekend_limit_sec": 60,
                "warn_thresholds_sec": [15],
                "action": "HARD_BLOCK",
            },
        ).assert_status(201)
        r_block = (
            admin_guardian.client.create_policy_rule(
                device_id,
                "app_usage",
                "app_block",
                {"package_id": "com.hardblocked.game", "action": "HARD_BLOCK"},
            )
            .assert_status(201)
            .json()
        )
        wait_agent_policy_version(agent, int(r_block["policy_version"]), timeout=6.0)

        # 1) Exhaust daily_quota -> unlock request -> Guardian approves (+300s) -> live ALLOW.
        agent.control.app_switch("com.quota.game", category="games").assert_status(200)
        assert agent.control.tick(65).assert_status(200).json()["decision"] == "HARD_BLOCK"

        since_req1 = len(gws.history)
        agent.control.unlock_request(
            "com.quota.game", requested_sec=900, reason="finish level"
        ).assert_status(200, 201)
        wait_ws_event(
            gws,
            "unlock_request.created",
            lambda m: event_matches(m, device_id=device_id, keywords=("com.quota.game",)),
            since_idx=since_req1,
            timeout=5.0,
        )

        pending = (
            admin_guardian.client.list_unlock_requests(
                admin_guardian.group_id, status="pending"
            )
            .assert_status(200)
            .json()["unlock_requests"]
        )
        req1 = next(
            r
            for r in pending
            if r.get("device_id") == device_id and r.get("package_id") == "com.quota.game"
        )
        rid1 = req1["id"]

        since_res1 = len(gws.history)
        dec1 = (
            admin_guardian.client.decide_unlock_request(
                rid1, "approve", granted_sec=300, note="5 minutes"
            )
            .assert_status(200)
            .json()
        )
        assert dec1["grant"] is not None
        assert dec1["unlock_request"]["status"] == "approved"
        wait_ws_event(
            gws,
            "unlock_request.resolved",
            lambda m: event_matches(m, keywords=(rid1,)),
            since_idx=since_res1,
            timeout=5.0,
        )

        wait_agent_policy_version(agent, int(dec1["policy_version"]), timeout=6.0)
        assert (
            agent.control.app_switch("com.quota.game", category="games")
            .assert_status(200)
            .json()["decision"]
            == "ALLOW"
        )

        # Double-deciding an already-resolved unlock request returns 409 Conflict.
        admin_guardian.client.decide_unlock_request(rid1, "deny").assert_error(409)

        # 2) Hard-block unlock request -> Guardian denies -> grant=None & stays HARD_BLOCK.
        since_req2 = len(gws.history)
        agent.control.unlock_request(
            "com.hardblocked.game", requested_sec=600, reason="please"
        ).assert_status(200, 201)
        wait_ws_event(
            gws,
            "unlock_request.created",
            lambda m: event_matches(
                m, device_id=device_id, keywords=("com.hardblocked.game",)
            ),
            since_idx=since_req2,
            timeout=5.0,
        )

        pending2 = (
            admin_guardian.client.list_unlock_requests(
                admin_guardian.group_id, status="pending"
            )
            .assert_status(200)
            .json()["unlock_requests"]
        )
        req2 = next(
            r
            for r in pending2
            if r.get("device_id") == device_id
            and r.get("package_id") == "com.hardblocked.game"
        )
        den2 = (
            admin_guardian.client.decide_unlock_request(
                req2["id"], "deny", note="study time"
            )
            .assert_status(200)
            .json()
        )
        assert den2["grant"] is None
        assert den2["unlock_request"]["status"] == "denied"
        assert (
            agent.control.app_switch("com.hardblocked.game", category="games")
            .assert_status(200)
            .json()["decision"]
            == "HARD_BLOCK"
        )

        # 3) Tier 2 TemporaryGrant override_hard_block=False vs True against Tier 4 app_block.
        g_no = (
            admin_guardian.client.create_grant(
                device_id,
                "app_usage",
                "extra_time",
                600,
                {"package_id": "com.hardblocked.game"},
                override_hard_block=False,
            )
            .assert_status(201)
            .json()
        )
        wait_agent_policy_version(agent, int(g_no["policy_version"]), timeout=6.0)
        assert (
            agent.control.app_switch("com.hardblocked.game", category="games")
            .assert_status(200)
            .json()["decision"]
            == "HARD_BLOCK"
        )

        g_yes = (
            admin_guardian.client.create_grant(
                device_id,
                "app_usage",
                "extra_time",
                600,
                {"package_id": "com.hardblocked.game"},
                override_hard_block=True,
            )
            .assert_status(201)
            .json()
        )
        wait_agent_policy_version(agent, int(g_yes["policy_version"]), timeout=6.0)
        assert (
            agent.control.app_switch("com.hardblocked.game", category="games")
            .assert_status(200)
            .json()["decision"]
            == "ALLOW"
        )

        # Deleting the overriding grant immediately restores HARD_BLOCK.
        del_res = (
            admin_guardian.client.delete_grant(device_id, g_yes["grant"]["id"])
            .assert_status(200)
            .json()
        )
        wait_agent_policy_version(agent, int(del_res["policy_version"]), timeout=6.0)
        assert (
            agent.control.app_switch("com.hardblocked.game", category="games")
            .assert_status(200)
            .json()["decision"]
            == "HARD_BLOCK"
        )
