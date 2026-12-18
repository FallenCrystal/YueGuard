"""Tier 1 — F09: App Usage Analytics, Aggregations, Timeline & Export."""

from __future__ import annotations

import csv
import io
import json
import uuid
from datetime import datetime, timedelta, timezone

from harness.api_client import GuardianContext, PairedDeviceContext
from tier1._helpers import iso_utc, make_usage_session_event


def _most_recent_past_wednesday() -> datetime:
    """Return midnight UTC of the most recent strictly past Wednesday.

    Anchoring on Wednesday aligns current-week (Tue/Wed) vs prior-week (prior Tue/Wed)
    identically across ISO Mon-Sun, US Sun-Sat, and rolling 7-day windows.
    """
    today_utc = datetime.now(timezone.utc).replace(
        hour=0, minute=0, second=0, microsecond=0
    )
    days_back = (today_utc.weekday() - 2) % 7 or 7
    return today_utc - timedelta(days=days_back)


def _twentieth_of_previous_month() -> tuple[datetime, datetime]:
    """Return (20th of month M-1, 15th of month M-2) in UTC midnight.

    Anchoring on the 20th of the previous month aligns current-period (15th & 20th)
    vs prior-period (15th of previous month) identically for calendar-month and
    rolling-30-day implementations.
    """
    now = datetime.now(timezone.utc)
    first_of_this_month = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    last_of_prev_month = first_of_this_month - timedelta(days=1)
    anchor_20th = last_of_prev_month.replace(day=20)
    first_of_prev_month = last_of_prev_month.replace(day=1)
    last_of_two_months_ago = first_of_prev_month - timedelta(days=1)
    prior_15th = last_of_two_months_ago.replace(day=15)
    return anchor_20th, prior_15th


def test_f09_daily_summary_totals_hourly_quota_and_categories(
    admin_guardian: GuardianContext,
    paired_device: PairedDeviceContext,
) -> None:
    """Daily summary aggregates total ms, 24-bucket hourly breakdown, quota %, and category rollups."""
    anchor = (datetime.now(timezone.utc) - timedelta(days=3)).replace(
        hour=0, minute=0, second=0, microsecond=0
    )
    date_str = anchor.strftime("%Y-%m-%d")

    paired_device.client.sync_apps(
        paired_device.device_id,
        [
            {
                "package_id": "com.example.game",
                "display_name": "Galaxy Quest",
                "category": "games",
                "is_system_app": False,
                "version_name": "1.0.0",
            },
            {
                "package_id": "com.example.edu",
                "display_name": "Coding Lab",
                "category": "education",
                "is_system_app": False,
                "version_name": "1.0.0",
            },
        ],
    ).assert_status(200)

    admin_guardian.client.create_policy_rule(
        paired_device.device_id,
        "app_usage",
        "daily_quota",
        {
            "package_id": "com.example.game",
            "daily_limit_sec": 600,
            "weekday_limit_sec": 600,
            "weekend_limit_sec": 600,
            "warn_thresholds_sec": [120],
            "action": "HARD_BLOCK",
        },
    ).assert_status(201)

    events = [
        make_usage_session_event(
            package_id="com.example.game",
            display_name="Galaxy Quest",
            category="games",
            started_at=anchor.replace(hour=10, minute=0),
            duration_ms=300_000,
        ),
        make_usage_session_event(
            package_id="com.example.edu",
            display_name="Coding Lab",
            category="education",
            started_at=anchor.replace(hour=14, minute=0),
            duration_ms=180_000,
        ),
    ]
    paired_device.client.post_telemetry(
        paired_device.device_id, events, batch_id=str(uuid.uuid4())
    ).assert_status(200)

    for client in (admin_guardian.client, paired_device.client):
        summary = client.get_usage_summary(
            paired_device.device_id, period="daily", date=date_str
        ).assert_status(200).json()

        assert summary["period"] == "daily"
        assert summary["date"] == date_str
        assert summary["total_duration_ms"] == 480_000

        hourly = summary["hourly_ms"]
        assert isinstance(hourly, list) and len(hourly) == 24
        assert sum(hourly) == 480_000
        assert hourly[10] == 300_000
        assert hourly[14] == 180_000

        by_app = {a["package_id"]: a for a in summary["by_app"]}
        assert "com.example.game" in by_app
        assert "com.example.edu" in by_app
        game_row = by_app["com.example.game"]
        assert game_row["duration_ms"] == 300_000
        assert game_row["launch_count"] >= 1
        assert game_row["daily_limit_sec"] == 600
        assert 49.0 <= float(game_row["utilization_pct"]) <= 51.0

        by_cat = {c["category"]: c for c in summary["by_category"]}
        assert by_cat["games"]["duration_ms"] == 300_000
        assert by_cat["education"]["duration_ms"] == 180_000


def test_f09_weekly_summary_breakdown_and_prior_week_delta(
    admin_guardian: GuardianContext,
    paired_device: PairedDeviceContext,
) -> None:
    """Weekly summary computes 7-day `daily_breakdown`, `prior_period_duration_ms`, and signed `delta_ms`."""
    wed = _most_recent_past_wednesday()
    date_str = wed.strftime("%Y-%m-%d")

    events = [
        # Current week: Tue + Wed = 600_000 ms
        make_usage_session_event(
            package_id="com.example.game",
            display_name="Game",
            category="games",
            started_at=(wed - timedelta(days=1)).replace(hour=11),
            duration_ms=240_000,
        ),
        make_usage_session_event(
            package_id="com.example.game",
            display_name="Game",
            category="games",
            started_at=wed.replace(hour=15),
            duration_ms=360_000,
        ),
        # Prior week: prior Tue + prior Wed = 240_000 ms
        make_usage_session_event(
            package_id="com.example.game",
            display_name="Game",
            category="games",
            started_at=(wed - timedelta(days=8)).replace(hour=10),
            duration_ms=120_000,
        ),
        make_usage_session_event(
            package_id="com.example.game",
            display_name="Game",
            category="games",
            started_at=(wed - timedelta(days=7)).replace(hour=12),
            duration_ms=120_000,
        ),
    ]
    paired_device.client.post_telemetry(
        paired_device.device_id, events, batch_id=str(uuid.uuid4())
    ).assert_status(200)

    summary = admin_guardian.client.get_usage_summary(
        paired_device.device_id, period="weekly", date=date_str
    ).assert_status(200).json()

    assert summary["period"] == "weekly"
    assert len(summary["daily_breakdown"]) == 7
    assert summary["total_duration_ms"] == 600_000
    assert summary["prior_period_duration_ms"] == 240_000
    assert summary["delta_ms"] == 360_000


def test_f09_monthly_summary_trend_and_prior_delta(
    admin_guardian: GuardianContext,
    paired_device: PairedDeviceContext,
) -> None:
    """Monthly summary computes daily trend, current total, prior-month total, and positive delta."""
    anchor_20th, prior_15th = _twentieth_of_previous_month()
    current_15th = anchor_20th.replace(day=15)
    date_str = anchor_20th.strftime("%Y-%m-%d")

    events = [
        # Current month: 15th + 20th = 540_000 ms
        make_usage_session_event(
            package_id="com.example.reader",
            display_name="Reader",
            category="reading",
            started_at=current_15th.replace(hour=9),
            duration_ms=240_000,
        ),
        make_usage_session_event(
            package_id="com.example.video",
            display_name="Video",
            category="entertainment",
            started_at=anchor_20th.replace(hour=16),
            duration_ms=300_000,
        ),
        # Prior month: 15th of M-2 = 180_000 ms
        make_usage_session_event(
            package_id="com.example.reader",
            display_name="Reader",
            category="reading",
            started_at=prior_15th.replace(hour=11),
            duration_ms=180_000,
        ),
    ]
    paired_device.client.post_telemetry(
        paired_device.device_id, events, batch_id=str(uuid.uuid4())
    ).assert_status(200)

    summary = admin_guardian.client.get_usage_summary(
        paired_device.device_id, period="monthly", date=date_str
    ).assert_status(200).json()

    assert summary["period"] == "monthly"
    assert 28 <= len(summary["daily_breakdown"]) <= 31
    assert summary["total_duration_ms"] == 540_000
    assert summary["prior_period_duration_ms"] == 180_000
    assert summary["delta_ms"] == 360_000
    assert len(summary["by_app"]) >= 2
    assert len(summary["by_category"]) >= 2


def test_f09_timeline_cursor_pagination_and_filters(
    admin_guardian: GuardianContext,
    paired_device: PairedDeviceContext,
) -> None:
    """Timeline supports lossless cursor pagination plus `package_id`, `category`, and time-range filters."""
    base = (datetime.now(timezone.utc) - timedelta(days=1)).replace(
        hour=10, minute=0, second=0, microsecond=0
    )
    seeded = [
        ("com.example.game", "Game", "games", base + timedelta(minutes=0), 60_000),
        ("com.example.edu", "Edu", "education", base + timedelta(minutes=10), 90_000),
        ("com.example.game", "Game", "games", base + timedelta(minutes=20), 120_000),
        ("com.example.edu", "Edu", "education", base + timedelta(minutes=30), 150_000),
        ("com.example.game", "Game", "games", base + timedelta(minutes=40), 180_000),
    ]
    events = [
        make_usage_session_event(
            package_id=pkg,
            display_name=name,
            category=cat,
            started_at=ts,
            duration_ms=dur,
        )
        for pkg, name, cat, ts, dur in seeded
    ]
    paired_device.client.post_telemetry(
        paired_device.device_id, events, batch_id=str(uuid.uuid4())
    ).assert_status(200)

    all_items: list[dict[str, object]] = []
    page_sizes: list[int] = []
    cursor: str | None = None
    for _ in range(10):
        page = admin_guardian.client.get_usage_timeline(
            paired_device.device_id,
            from_ts=iso_utc(base - timedelta(minutes=5)),
            to_ts=iso_utc(base + timedelta(hours=2)),
            cursor=cursor,
            limit=2,
        ).assert_status(200).json()
        items = page["items"]
        page_sizes.append(len(items))
        all_items.extend(items)
        cursor = page.get("next_cursor") or None
        if not cursor:
            break

    assert page_sizes == [2, 2, 1]
    assert len(all_items) == 5
    item_ids = [
        str(i.get("id") or i.get("event_id") or json.dumps(i, sort_keys=True))
        for i in all_items
    ]
    assert len(set(item_ids)) == 5

    by_pkg = admin_guardian.client.get_usage_timeline(
        paired_device.device_id, package_id="com.example.game", limit=50
    ).assert_status(200).json()["items"]
    assert len(by_pkg) == 3
    assert all(i.get("package_id") == "com.example.game" for i in by_pkg)

    by_cat = paired_device.client.get_usage_timeline(
        paired_device.device_id, category="education", limit=50
    ).assert_status(200).json()["items"]
    assert len(by_cat) == 2
    assert all(i.get("category") == "education" for i in by_cat)

    narrow = admin_guardian.client.get_usage_timeline(
        paired_device.device_id,
        from_ts=iso_utc(base + timedelta(minutes=15)),
        to_ts=iso_utc(base + timedelta(minutes=35)),
        limit=50,
    ).assert_status(200).json()["items"]
    assert len(narrow) == 2


def test_f09_export_json_scoped_range(
    admin_guardian: GuardianContext,
    paired_device: PairedDeviceContext,
) -> None:
    """`GET .../export?format=json` returns `application/json` scoped strictly to `[from, to]`."""
    day_in = (datetime.now(timezone.utc) - timedelta(days=2)).replace(
        hour=12, minute=0, second=0, microsecond=0
    )
    day_out = day_in - timedelta(days=10)

    events = [
        make_usage_session_event(
            package_id="com.example.inrange",
            display_name="In Range App",
            category="education",
            started_at=day_in,
            duration_ms=240_000,
        ),
        make_usage_session_event(
            package_id="com.example.outrange",
            display_name="Out Range App",
            category="games",
            started_at=day_out,
            duration_ms=180_000,
        ),
    ]
    paired_device.client.post_telemetry(
        paired_device.device_id, events, batch_id=str(uuid.uuid4())
    ).assert_status(200)

    resp = admin_guardian.client.export_usage(
        paired_device.device_id,
        fmt="json",
        from_ts=iso_utc(day_in - timedelta(hours=1)),
        to_ts=iso_utc(day_in + timedelta(hours=2)),
    ).assert_status(200)

    assert resp.content_type is not None
    assert "application/json" in resp.content_type.lower()
    exported = resp.json()
    serialized = json.dumps(exported)
    assert "com.example.inrange" in serialized
    assert "com.example.outrange" not in serialized
    assert "240000" in serialized


def test_f09_export_csv_valid_structure_and_range(
    admin_guardian: GuardianContext,
    paired_device: PairedDeviceContext,
) -> None:
    """`GET .../export?format=csv` returns parseable `text/csv` with header and exact in-range rows."""
    base = (datetime.now(timezone.utc) - timedelta(days=2)).replace(
        hour=14, minute=0, second=0, microsecond=0
    )
    events = [
        make_usage_session_event(
            package_id="com.example.csv_a",
            display_name="CSV App A",
            category="games",
            started_at=base,
            duration_ms=120_000,
        ),
        make_usage_session_event(
            package_id="com.example.csv_b",
            display_name="CSV App B",
            category="education",
            started_at=base + timedelta(minutes=10),
            duration_ms=180_000,
        ),
        make_usage_session_event(
            package_id="com.example.csv_a",
            display_name="CSV App A",
            category="games",
            started_at=base + timedelta(minutes=25),
            duration_ms=60_000,
        ),
    ]
    paired_device.client.post_telemetry(
        paired_device.device_id, events, batch_id=str(uuid.uuid4())
    ).assert_status(200)

    resp = admin_guardian.client.export_usage(
        paired_device.device_id,
        fmt="csv",
        from_ts=iso_utc(base - timedelta(minutes=5)),
        to_ts=iso_utc(base + timedelta(hours=2)),
    ).assert_status(200)

    assert resp.content_type is not None
    assert "text/csv" in resp.content_type.lower()

    reader = csv.DictReader(io.StringIO(resp.text))
    assert reader.fieldnames is not None and len(reader.fieldnames) >= 3
    lowered_headers = {h.strip().lower() for h in reader.fieldnames}
    assert any("package" in h or "app" in h for h in lowered_headers)
    assert any("duration" in h for h in lowered_headers)

    rows = list(reader)
    assert len(rows) == 3
    joined_rows = "\n".join(str(r) for r in rows)
    assert "com.example.csv_a" in joined_rows
    assert "com.example.csv_b" in joined_rows
