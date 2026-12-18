"""Tier 1 — F08: App Inventory, Monotonic Session Recording, Idempotent Telemetry & Clock-Skew Detection."""

from __future__ import annotations

import uuid
from collections.abc import Callable
from datetime import datetime, timedelta, timezone

from harness.api_client import GuardianContext, PairedDeviceContext
from harness.processes import AgentProcess, ServerProcess
from tier1._helpers import (
    extract_alert_type,
    iso_utc,
    make_usage_session_event,
    poll_until,
    wait_agent_outbox_empty,
    wait_agent_ready,
)


def test_f08_sync_and_list_installed_apps(
    admin_guardian: GuardianContext,
    paired_device: PairedDeviceContext,
) -> None:
    """Device syncs installed app catalog; both Guardian and Device list it and re-sync updates without duplicates."""
    apps = [
        {
            "package_id": "com.example.game",
            "display_name": "Space Quest",
            "category": "games",
            "is_system_app": False,
            "version_name": "1.0.0",
        },
        {
            "package_id": "com.example.math",
            "display_name": "Math Tutor",
            "category": "education",
            "is_system_app": False,
            "version_name": "2.1.0",
        },
        {
            "package_id": "com.android.launcher3",
            "display_name": "System Launcher",
            "category": "system",
            "is_system_app": True,
            "version_name": "14.0",
        },
    ]

    synced = paired_device.client.sync_apps(
        paired_device.device_id, apps
    ).assert_status(200).json()
    assert synced["synced"] == 3

    for client in (admin_guardian.client, paired_device.client):
        listed = client.list_apps(paired_device.device_id).assert_status(200).json()["apps"]
        assert len(listed) == 3
        by_pkg = {a["package_id"]: a for a in listed}
        assert by_pkg["com.example.game"]["display_name"] == "Space Quest"
        assert by_pkg["com.example.game"]["category"] == "games"
        assert by_pkg["com.example.game"]["is_system_app"] is False
        assert by_pkg["com.example.game"]["version_name"] == "1.0.0"
        assert by_pkg["com.android.launcher3"]["is_system_app"] is True

    updated_apps = [dict(a) for a in apps]
    updated_apps[0]["version_name"] = "1.1.0"
    resync = paired_device.client.sync_apps(
        paired_device.device_id, updated_apps
    ).assert_status(200).json()
    assert resync["synced"] == 3

    after = admin_guardian.client.list_apps(
        paired_device.device_id
    ).assert_status(200).json()["apps"]
    assert len(after) == 3
    game = next(a for a in after if a["package_id"] == "com.example.game")
    assert game["version_name"] == "1.1.0"


def test_f08_update_app_category(
    admin_guardian: GuardianContext,
    paired_device: PairedDeviceContext,
) -> None:
    """Guardian updates a single app's category without altering sibling apps."""
    paired_device.client.sync_apps(
        paired_device.device_id,
        [
            {
                "package_id": "com.example.puzzle",
                "display_name": "Logic Puzzle",
                "category": "games",
                "is_system_app": False,
                "version_name": "1.0.0",
            },
            {
                "package_id": "com.example.arcade",
                "display_name": "Arcade Runner",
                "category": "games",
                "is_system_app": False,
                "version_name": "1.0.0",
            },
        ],
    ).assert_status(200)

    admin_guardian.client.update_app_category(
        paired_device.device_id, "com.example.puzzle", "education"
    ).assert_status(200)

    listed = admin_guardian.client.list_apps(
        paired_device.device_id
    ).assert_status(200).json()["apps"]
    by_pkg = {a["package_id"]: a for a in listed}
    assert by_pkg["com.example.puzzle"]["category"] == "education"
    assert by_pkg["com.example.arcade"]["category"] == "games"


def test_f08_app_groups_crud(
    admin_guardian: GuardianContext,
) -> None:
    """Guardian creates, lists, updates, and deletes custom App Groups cleanly."""
    gid = admin_guardian.group_id
    initial = admin_guardian.client.list_app_groups(gid).assert_status(200).json()
    assert isinstance(initial["app_groups"], list)

    created_raw = admin_guardian.client.create_app_group(
        gid, "Games", ["com.example.game1", "com.example.game2"]
    ).assert_status(201).json()
    ag = created_raw.get("app_group", created_raw)
    agid = ag["id"]
    assert isinstance(agid, str) and agid

    listed1 = admin_guardian.client.list_app_groups(gid).assert_status(200).json()[
        "app_groups"
    ]
    found1 = next((g for g in listed1 if g.get("id") == agid), None)
    assert found1 is not None
    assert found1["name"] == "Games"
    assert set(found1["packages"]) == {"com.example.game1", "com.example.game2"}

    admin_guardian.client.update_app_group(
        gid,
        agid,
        "Action Games",
        ["com.example.game1", "com.example.game3"],
    ).assert_status(200)

    listed2 = admin_guardian.client.list_app_groups(gid).assert_status(200).json()[
        "app_groups"
    ]
    found2 = next(g for g in listed2 if g.get("id") == agid)
    assert found2["name"] == "Action Games"
    assert set(found2["packages"]) == {"com.example.game1", "com.example.game3"}

    del_resp = admin_guardian.client.delete_app_group(gid, agid).assert_status(204)
    assert del_resp.body == b""

    listed3 = admin_guardian.client.list_app_groups(gid).assert_status(200).json()[
        "app_groups"
    ]
    assert all(g.get("id") != agid for g in listed3)


def test_f08_idempotent_telemetry_batch_http_and_ws(
    admin_guardian: GuardianContext,
    paired_device: PairedDeviceContext,
) -> None:
    """Replaying identical `batch_id`/`event_id` over HTTP and WS deduplicates without double-counting."""
    day = (datetime.now(timezone.utc) - timedelta(days=2)).replace(
        hour=9, minute=0, second=0, microsecond=0
    )
    date_str = day.strftime("%Y-%m-%d")

    http_batch_id = str(uuid.uuid4())
    http_events = [
        make_usage_session_event(
            package_id="com.example.http1",
            display_name="HTTP App 1",
            category="productivity",
            started_at=day,
            duration_ms=120_000,
        ),
        make_usage_session_event(
            package_id="com.example.http2",
            display_name="HTTP App 2",
            category="education",
            started_at=day + timedelta(minutes=5),
            duration_ms=180_000,
        ),
    ]

    first_http = paired_device.client.post_telemetry(
        paired_device.device_id, http_events, batch_id=http_batch_id
    ).assert_status(200).json()
    assert first_http["batch_id"] == http_batch_id
    assert first_http["accepted"] == 2
    assert first_http["deduplicated"] == 0

    replay_http = paired_device.client.post_telemetry(
        paired_device.device_id, http_events, batch_id=http_batch_id
    ).assert_status(200).json()
    assert replay_http["batch_id"] == http_batch_id
    assert replay_http["accepted"] == 0
    assert replay_http["deduplicated"] == 2

    ws_events = [
        make_usage_session_event(
            package_id="com.example.ws1",
            display_name="WS App 1",
            category="games",
            started_at=day + timedelta(minutes=20),
            duration_ms=60_000,
        ),
        make_usage_session_event(
            package_id="com.example.ws2",
            display_name="WS App 2",
            category="games",
            started_at=day + timedelta(minutes=25),
            duration_ms=90_000,
        ),
    ]
    with paired_device.ws_device() as ws:
        ws.send_hello(timezone_offset_min=0)
        ws.recv_type("hello_ack", timeout=5.0)

        ws_batch_id = ws.send_telemetry_batch(ws_events)
        ack1 = ws.recv_type("telemetry_ack", timeout=5.0)
        assert ack1["batch_id"] == ws_batch_id
        assert ack1["accepted"] == 2
        assert ack1["deduplicated"] == 0

        ws.send_telemetry_batch(ws_events, batch_id=ws_batch_id)
        ack2 = ws.recv_type("telemetry_ack", timeout=5.0)
        assert ack2["batch_id"] == ws_batch_id
        assert ack2["accepted"] == 0
        assert ack2["deduplicated"] == 2

    summary = admin_guardian.client.get_usage_summary(
        paired_device.device_id, period="daily", date=date_str
    ).assert_status(200).json()
    assert summary["total_duration_ms"] == 450_000


def test_f08_monotonic_session_recording_and_midnight_split(
    running_server: ServerProcess,
    admin_guardian: GuardianContext,
    paired_device: PairedDeviceContext,
    agent_factory: Callable[..., AgentProcess],
) -> None:
    """Real agent records monotonic duration sessions AND continuous cross-midnight sessions split cleanly across days."""
    # Part 1: Real yueguard-agent monotonic session recording
    tok = admin_guardian.client.create_pairing_token(
        admin_guardian.group_id, ttl_sec=600
    ).assert_status(201).json()
    agent = agent_factory(
        running_server.base_url,
        pair_code=tok["code"],
        device_name="Monotonic-Session-Agent",
    )
    agent_status = wait_agent_ready(agent, timeout=10.0)
    agent_dev_id = agent_status["device_id"]

    start_utc = datetime.now(timezone.utc)
    agent.control.app_switch(
        "com.example.study", display_name="Study App", category="education"
    ).assert_status(200)
    agent.control.tick(120).assert_status(200)
    agent.control.app_switch(
        "com.example.launcher", display_name="Launcher", category="system"
    ).assert_status(200)
    agent.control.flush().assert_status(200)
    wait_agent_outbox_empty(agent, timeout=6.0)

    dates_to_query = sorted(
        {
            start_utc.strftime("%Y-%m-%d"),
            (start_utc + timedelta(minutes=5)).strftime("%Y-%m-%d"),
        }
    )

    def _has_agent_usage() -> dict[str, int] | None:
        total_app_ms = 0
        total_all_ms = 0
        for date_str in dates_to_query:
            summary = admin_guardian.client.get_usage_summary(
                agent_dev_id, period="daily", date=date_str
            ).assert_status(200).json()
            total_all_ms += int(summary.get("total_duration_ms", 0))
            entry = next(
                (
                    a
                    for a in summary.get("by_app", [])
                    if a.get("package_id") == "com.example.study"
                ),
                None,
            )
            if entry:
                total_app_ms += int(entry.get("duration_ms", 0))
        if total_app_ms >= 120_000:
            return {"app_ms": total_app_ms, "total_duration_ms": total_all_ms}
        return None

    agent_summary = poll_until(
        _has_agent_usage,
        timeout=6.0,
        description="agent monotonic session reflected in daily summary",
    )
    assert agent_summary["app_ms"] >= 120_000
    assert agent_summary["total_duration_ms"] >= 120_000

    # Part 2: Lossless UTC midnight boundary split (23:55:00Z Day D -> 00:05:00Z Day D+1 = 600s)
    day_d = (datetime.now(timezone.utc) - timedelta(days=4)).replace(
        hour=23, minute=55, second=0, microsecond=0
    )
    day_d_str = day_d.strftime("%Y-%m-%d")
    day_next_str = (day_d + timedelta(days=1)).strftime("%Y-%m-%d")

    midnight_event = make_usage_session_event(
        package_id="com.example.midnight",
        display_name="Midnight Reader",
        category="reading",
        started_at=day_d,
        duration_ms=600_000,
        termination_reason="app_switched",
    )
    with paired_device.ws_device() as ws:
        ws.send_hello(timezone_offset_min=0)
        ws.recv_type("hello_ack", timeout=5.0)
        ws.send_telemetry_batch([midnight_event])
        ack = ws.recv_type("telemetry_ack", timeout=5.0)
        assert ack["accepted"] == 1

    sum_d = admin_guardian.client.get_usage_summary(
        paired_device.device_id, period="daily", date=day_d_str
    ).assert_status(200).json()
    sum_next = admin_guardian.client.get_usage_summary(
        paired_device.device_id, period="daily", date=day_next_str
    ).assert_status(200).json()

    assert sum_d["total_duration_ms"] == 300_000
    assert len(sum_d["hourly_ms"]) == 24
    assert sum_d["hourly_ms"][23] == 300_000

    assert sum_next["total_duration_ms"] == 300_000
    assert len(sum_next["hourly_ms"]) == 24
    assert sum_next["hourly_ms"][0] == 300_000
    assert sum_d["total_duration_ms"] + sum_next["total_duration_ms"] == 600_000


def test_f08_clock_skew_beyond_threshold_emits_tamper_alert(
    running_server: ServerProcess,
    admin_guardian: GuardianContext,
    paired_device: PairedDeviceContext,
    agent_factory: Callable[..., AgentProcess],
) -> None:
    """Wall-clock drift >60s reports `clock_skew_ms` in `hello_ack` and emits `tamper.clock_skew` alert."""
    skewed_wall = iso_utc(datetime.now(timezone.utc) - timedelta(seconds=180))
    with paired_device.ws_device() as ws:
        ws.send_hello(device_wall_time=skewed_wall)
        ack = ws.recv_type("hello_ack", timeout=5.0)
        assert abs(int(ack["clock_skew_ms"])) >= 120_000

    tok = admin_guardian.client.create_pairing_token(
        admin_guardian.group_id, ttl_sec=600
    ).assert_status(201).json()
    agent = agent_factory(
        running_server.base_url,
        pair_code=tok["code"],
        device_name="ClockSkew-Agent",
    )
    agent_status = wait_agent_ready(agent, timeout=10.0)
    agent_dev_id = agent_status["device_id"]

    agent.control.set_clock_skew(-180).assert_status(200)
    agent.control.app_switch(
        "com.example.clocktest", display_name="Clock Test", category="games"
    ).assert_status(200)
    agent.control.tick(10).assert_status(200)
    agent.control.app_switch(
        "com.example.home", display_name="Launcher", category="system"
    ).assert_status(200)
    agent.control.flush().assert_status(200)

    def _find_skew_alert() -> dict[str, object] | None:
        alerts = admin_guardian.client.list_alerts(
            admin_guardian.group_id, device_id=agent_dev_id
        ).assert_status(200).json()["alerts"]
        for alert in alerts:
            if extract_alert_type(alert) == "tamper.clock_skew" or "clock_skew" in str(alert):
                return alert
        return None

    skew_alert = poll_until(
        _find_skew_alert,
        timeout=6.0,
        description="tamper.clock_skew alert for skewed agent",
    )
    assert skew_alert["device_id"] == agent_dev_id
