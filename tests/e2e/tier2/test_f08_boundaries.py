"""Tier 2 boundary, idempotency, clock-skew, and isolation tests for F08:
App Inventory, Monotonic Session Recording, Idempotent Telemetry & Clock-Skew Detection.
"""

from __future__ import annotations

import json
import time
import uuid
from collections.abc import Callable
from datetime import datetime, timezone

from harness.api_client import GuardianContext, PairedDeviceContext, YueGuardAPIClient
from harness.processes import AgentProcess, ServerProcess
from tier2._helpers import (
    JSON_HEADERS,
    iso_utc_offset,
    make_session_event,
    poll_until,
    spawn_paired_agent,
    wait_agent_active,
)


def _has_clock_skew_alert(alerts: list[dict[str, object]]) -> bool:
    return any("clock_skew" in json.dumps(a).lower() for a in alerts)


def test_f08_duplicate_event_id_across_distinct_batches_deduplicated_no_double_count(
    admin_guardian: GuardianContext,
    paired_device: PairedDeviceContext,
) -> None:
    """Replaying the same event_id across distinct HTTP and WS batch_ids deduplicates with 0 double-count."""
    paired_device.client.sync_apps(
        paired_device.device_id,
        [
            {
                "package_id": "com.example.dedup",
                "display_name": "Dedup Game",
                "category": "games",
                "is_system_app": False,
                "version_name": "1.0.0",
            }
        ],
    ).assert_status(200)

    ev1 = make_session_event(
        "com.example.dedup", 120_000, event_id=str(uuid.uuid4()), display_name="Dedup Game"
    )
    ev2 = make_session_event(
        "com.example.dedup", 60_000, event_id=str(uuid.uuid4()), display_name="Dedup Game"
    )
    today_utc = ev1["occurred_at"][:10]

    r1 = (
        paired_device.client.post_telemetry(
            paired_device.device_id, [ev1], batch_id=str(uuid.uuid4())
        )
        .assert_status(200)
        .json()
    )
    assert r1["accepted"] == 1 and r1["deduplicated"] == 0

    r2 = (
        paired_device.client.post_telemetry(
            paired_device.device_id, [ev1, ev2], batch_id=str(uuid.uuid4())
        )
        .assert_status(200)
        .json()
    )
    assert r2["accepted"] == 1 and r2["deduplicated"] == 1

    s2 = (
        admin_guardian.client.get_usage_summary(
            paired_device.device_id, period="daily", date=today_utc
        )
        .assert_status(200)
        .json()
    )
    assert s2["total_duration_ms"] > 0, (
        f"Expected positive aggregated duration after ingesting ev1+ev2, got {s2!r}"
    )

    r3 = (
        paired_device.client.post_telemetry(
            paired_device.device_id, [ev1], batch_id=str(uuid.uuid4())
        )
        .assert_status(200)
        .json()
    )
    assert r3["accepted"] == 0 and r3["deduplicated"] == 1

    # Replay via Device WebSocket with a fresh batch_id.
    with paired_device.ws_device() as ws:
        ws.send_hello()
        ws.recv_type("hello_ack", timeout=5.0)
        ws.send_telemetry_batch([ev1], batch_id=str(uuid.uuid4()))
        ack = ws.recv_type("telemetry_ack", timeout=5.0)
        assert ack["accepted"] == 0 and ack["deduplicated"] == 1

    s4 = (
        admin_guardian.client.get_usage_summary(
            paired_device.device_id, period="daily", date=today_utc
        )
        .assert_status(200)
        .json()
    )
    assert s4["total_duration_ms"] == s2["total_duration_ms"]


def test_f08_negative_zero_duration_and_malformed_telemetry_rejected_400(
    admin_guardian: GuardianContext,
    paired_device: PairedDeviceContext,
    api_client: YueGuardAPIClient,
) -> None:
    """Malformed JSON, empty batch_id, missing envelope keys, and <=0 duration fail 400 cleanly."""
    dev_id = paired_device.device_id
    path = f"/api/v1/devices/{dev_id}/telemetry"

    # Malformed raw JSON.
    paired_device.client.request(
        "POST",
        path,
        raw_body=b'{"batch_id":"b1","events":[{',
        headers=JSON_HEADERS,
    ).assert_error(400)

    valid_ev = make_session_event("com.example.bad", 30_000)

    # Explicitly empty or missing batch_id (use raw request so client does not auto-fill UUID).
    paired_device.client.request(
        "POST", path, json_body={"batch_id": "", "events": [valid_ev]}
    ).assert_error(400)
    paired_device.client.request(
        "POST", path, json_body={"events": [valid_ev]}
    ).assert_error(400)

    # Missing event_id, module_id, or event_type.
    ev_no_id = dict(valid_ev)
    ev_no_id.pop("event_id")
    paired_device.client.post_telemetry(dev_id, [ev_no_id]).assert_error(400)

    ev_no_mod = dict(valid_ev)
    ev_no_mod["event_id"] = str(uuid.uuid4())
    ev_no_mod.pop("module_id")
    paired_device.client.post_telemetry(dev_id, [ev_no_mod]).assert_error(400)

    ev_no_type = dict(valid_ev)
    ev_no_type["event_id"] = str(uuid.uuid4())
    ev_no_type.pop("event_type")
    paired_device.client.post_telemetry(dev_id, [ev_no_type]).assert_error(400)

    # Negative and zero duration sessions rejected with 400.
    neg_ev = make_session_event("com.example.neg", -60_000)
    neg_ev["payload"]["duration_ms"] = -60_000
    paired_device.client.post_telemetry(dev_id, [neg_ev]).assert_error(400)

    zero_ev = make_session_event("com.example.zero", 0)
    zero_ev["payload"]["duration_ms"] = 0
    paired_device.client.post_telemetry(dev_id, [zero_ev]).assert_error(400)

    # Zero corrupted usage persisted and server remains healthy.
    today_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    summary = (
        admin_guardian.client.get_usage_summary(dev_id, period="daily", date=today_utc)
        .assert_status(200)
        .json()
    )
    assert summary["total_duration_ms"] == 0
    api_client.healthz().assert_status(200)


def test_f08_clock_skew_boundary_inside_le_60s_vs_outside_gt_60s(
    running_server: ServerProcess,
    admin_guardian: GuardianContext,
    pair_device_factory: Callable[..., PairedDeviceContext],
    agent_factory: Callable[..., AgentProcess],
) -> None:
    """Clock skew <=60s emits zero tamper alerts; >60s emits tamper.clock_skew via WS and agent."""
    # Inside / at boundary (<= 60s): +55s, +60s (slightly <=60s after transit), and -55s.
    dev_ok = pair_device_factory(admin_guardian, device_name="Skew Within Bound")
    for offset_sec in (55, 60, -55):
        with dev_ok.ws_device() as ws:
            ws.send_hello(device_wall_time=iso_utc_offset(offset_sec))
            ack = ws.recv_type("hello_ack", timeout=5.0)
            assert abs(int(ack["clock_skew_ms"])) <= 60_000

    time.sleep(0.3)
    ok_alerts = (
        admin_guardian.client.list_alerts(
            admin_guardian.group_id, device_id=dev_ok.device_id
        )
        .assert_status(200)
        .json()["alerts"]
    )
    assert not _has_clock_skew_alert(ok_alerts), (
        f"Unexpected clock_skew alert inside <=60s threshold: {ok_alerts!r}"
    )

    # Outside boundary (> 60s): -61s, +63s, -180s each trigger tamper.clock_skew alert.
    for idx, offset_sec in enumerate((-61, 63, -180)):
        dev_bad = pair_device_factory(
            admin_guardian, device_name=f"Skew Over Bound {idx}"
        )
        with dev_bad.ws_device() as ws:
            ws.send_hello(device_wall_time=iso_utc_offset(offset_sec))
            ack = ws.recv_type("hello_ack", timeout=5.0)
            assert abs(int(ack["clock_skew_ms"])) > 60_000

        poll_until(
            lambda d_id=dev_bad.device_id: (
                admin_guardian.client.list_alerts(
                    admin_guardian.group_id, device_id=d_id
                )
                .assert_status(200)
                .json()["alerts"]
            ),
            _has_clock_skew_alert,
            timeout=5.0,
            desc=f"tamper.clock_skew alert for offset={offset_sec}s",
        )

    # Real yueguard-agent `/control/clock-skew` boundary check.
    agent, agent_dev_id = spawn_paired_agent(
        admin_guardian,
        running_server.base_url,
        agent_factory,
        device_name="Agent Clock Skew",
    )
    agent.control.set_clock_skew(55).assert_status(200)
    agent.control.standby_enter().assert_status(200)
    agent.control.standby_wake().assert_status(200)
    wait_agent_active(agent)
    time.sleep(0.3)
    agent_ok_alerts = (
        admin_guardian.client.list_alerts(
            admin_guardian.group_id, device_id=agent_dev_id
        )
        .assert_status(200)
        .json()["alerts"]
    )
    assert not _has_clock_skew_alert(agent_ok_alerts)

    agent.control.set_clock_skew(-180).assert_status(200)
    agent.control.standby_enter().assert_status(200)
    agent.control.standby_wake().assert_status(200)
    wait_agent_active(agent)

    poll_until(
        lambda: (
            admin_guardian.client.list_alerts(
                admin_guardian.group_id, device_id=agent_dev_id
            )
            .assert_status(200)
            .json()["alerts"]
        ),
        _has_clock_skew_alert,
        timeout=5.0,
        desc="agent tamper.clock_skew alert at -180s",
    )


def test_f08_device_token_and_cross_group_isolation_on_apps_app_groups_and_telemetry(
    admin_guardian: GuardianContext,
    guardian_factory: Callable[..., GuardianContext],
    pair_device_factory: Callable[..., PairedDeviceContext],
) -> None:
    """device_token and cross-group Guardians receive 403 on unauthorized apps, app-groups, and telemetry."""
    dev_a1 = pair_device_factory(admin_guardian, device_name="Dev A1")
    dev_a2 = pair_device_factory(admin_guardian, device_name="Dev A2")

    ag_resp = (
        admin_guardian.client.create_app_group(
            admin_guardian.group_id, "Games", ["com.game.a"]
        )
        .assert_status(201)
        .json()
    )
    agid = ag_resp.get("id") or ag_resp.get("app_group", {}).get("id")
    assert agid

    dev_a2.client.sync_apps(
        dev_a2.device_id,
        [
            {
                "package_id": "com.game.a",
                "display_name": "Game A",
                "category": "games",
                "is_system_app": False,
                "version_name": "1.0",
            }
        ],
    ).assert_status(200)

    # device_token forbidden on App Groups CRUD, Guardian category edits, and sibling device routes.
    dev_a1.client.list_app_groups(admin_guardian.group_id).assert_error(403)
    dev_a1.client.create_app_group(
        admin_guardian.group_id, "X", ["com.x"]
    ).assert_error(403)
    dev_a1.client.update_app_group(
        admin_guardian.group_id, agid, "X", ["com.x"]
    ).assert_error(403)
    dev_a1.client.delete_app_group(admin_guardian.group_id, agid).assert_error(403)
    dev_a1.client.update_app_category(
        dev_a1.device_id, "com.game.a", "education"
    ).assert_error(403)
    dev_a1.client.sync_apps(dev_a2.device_id, []).assert_error(403)
    dev_a1.client.list_apps(dev_a2.device_id).assert_error(403)
    dev_a1.client.post_telemetry(dev_a2.device_id, []).assert_error(403)

    # Cross-group Guardian forbidden on Family A apps & app-groups.
    guardian_b = guardian_factory(group_name="Group B")
    assert guardian_b.is_admin is False
    guardian_b.client.list_apps(dev_a2.device_id).assert_error(403)
    guardian_b.client.update_app_category(
        dev_a2.device_id, "com.game.a", "other"
    ).assert_error(403)
    guardian_b.client.list_app_groups(admin_guardian.group_id).assert_error(403)
    guardian_b.client.create_app_group(
        admin_guardian.group_id, "Y", []
    ).assert_error(403)
    guardian_b.client.update_app_group(
        admin_guardian.group_id, agid, "Y", []
    ).assert_error(403)
    guardian_b.client.delete_app_group(admin_guardian.group_id, agid).assert_error(403)

    # Positive controls still succeed.
    dev_a1.client.list_apps(dev_a1.device_id).assert_status(200)
    admin_guardian.client.list_apps(dev_a2.device_id).assert_status(200)


def test_f08_empty_large_and_oversized_telemetry_batch_and_app_group_boundaries(
    admin_guardian: GuardianContext,
    paired_device: PairedDeviceContext,
    api_client: YueGuardAPIClient,
) -> None:
    """Empty, 250-event, and 2500-event telemetry batches and invalid app-group ops never return 500."""
    dev_id = paired_device.device_id

    # Empty telemetry batch: clean 200 (0 accepted) OR structured 400.
    r_empty = paired_device.client.post_telemetry(
        dev_id, [], batch_id=str(uuid.uuid4())
    )
    assert r_empty.status in (200, 400), f"Unexpected empty-batch status {r_empty.status}"
    if r_empty.status == 200:
        d_empty = r_empty.json()
        assert d_empty["accepted"] == 0 and d_empty["deduplicated"] == 0
    else:
        r_empty.assert_error(400)

    # Large batch (250 distinct events): 200 (accepted=250) OR 400/413, never 500.
    batch_250 = [
        make_session_event(f"com.example.bulk{i % 5}", 5_000, ended_offset_sec=-i)
        for i in range(250)
    ]
    r_large = paired_device.client.post_telemetry(
        dev_id, batch_250, batch_id=str(uuid.uuid4())
    )
    assert r_large.status in (200, 400, 413), (
        f"Unexpected 250-event batch status {r_large.status}"
    )
    if r_large.status == 200:
        d_large = r_large.json()
        assert d_large["accepted"] == 250 and d_large["deduplicated"] == 0
    else:
        r_large.assert_error((400, 413))

    # Oversized batch (2500 distinct events): 200/400/413, never 500.
    batch_2500 = [
        make_session_event(f"com.example.huge{i % 10}", 1_000, ended_offset_sec=-i)
        for i in range(2500)
    ]
    r_huge = paired_device.client.post_telemetry(
        dev_id, batch_2500, batch_id=str(uuid.uuid4())
    )
    assert r_huge.status in (200, 400, 413), (
        f"Unexpected 2500-event batch status {r_huge.status}"
    )
    if r_huge.status == 200:
        d_huge = r_huge.json()
        assert d_huge["accepted"] == 2500 and d_huge["deduplicated"] == 0
    else:
        r_huge.assert_error((400, 413))

    # Invalid App Group inputs and nonexistent IDs.
    admin_guardian.client.create_app_group(
        admin_guardian.group_id, "", ["com.a"]
    ).assert_error(400)
    admin_guardian.client.update_app_group(
        admin_guardian.group_id, "nonexistent-ag-404", "Updated", ["com.a"]
    ).assert_error(404)
    admin_guardian.client.delete_app_group(
        admin_guardian.group_id, "nonexistent-ag-404"
    ).assert_error(404)

    # Server stays healthy and ingests a normal single-event batch.
    api_client.healthz().assert_status(200)
    normal = (
        paired_device.client.post_telemetry(
            dev_id,
            [make_session_event("com.example.postcheck", 15_000)],
            batch_id=str(uuid.uuid4()),
        )
        .assert_status(200)
        .json()
    )
    assert normal["accepted"] == 1 and normal["deduplicated"] == 0
