"""Tier 2 boundary, pagination, cross-tenant, and CSV-security tests for F09:
App Usage Analytics, Aggregations, Timeline & Export.
"""

from __future__ import annotations

import csv
import io
from collections.abc import Callable
from datetime import datetime, timezone

from harness.api_client import GuardianContext, PairedDeviceContext, YueGuardAPIClient
from harness.processes import AgentProcess, ServerProcess
from tier2._helpers import poll_until, spawn_paired_agent


def test_f09_invalid_query_params_400_and_unknown_device_404(
    admin_guardian: GuardianContext,
    paired_device: PairedDeviceContext,
    api_client: YueGuardAPIClient,
) -> None:
    """Invalid period/date/format/timestamp query params fail 400; unknown devices fail 404."""
    dev_id = paired_device.device_id

    for bad_period in ("yearly", "hourly", "DAILY_BAD", "../daily"):
        admin_guardian.client.get_usage_summary(dev_id, period=bad_period).assert_error(
            400
        )

    for bad_date in ("2026-13-45", "2026-02-30", "not-a-date", "2026/01/01", "20260101"):
        admin_guardian.client.get_usage_summary(
            dev_id, period="daily", date=bad_date
        ).assert_error(400)

    for bad_fmt in ("xml", "xlsx", "pdf", "csv;rm"):
        admin_guardian.client.export_usage(dev_id, fmt=bad_fmt).assert_error(400)

    # Empty query params may either fail 400 OR fall back to Go defaults ("daily" / "json").
    empty_period = admin_guardian.client.get_usage_summary(dev_id, period="")
    assert empty_period.status in (200, 400), (
        f"Unexpected status {empty_period.status} for empty period query param"
    )
    if empty_period.status == 400:
        empty_period.assert_error(400)
    else:
        empty_summary = empty_period.json()
        assert empty_summary.get("period") in ("daily", "weekly", "monthly")
        assert isinstance(empty_summary.get("hourly_ms"), list)

    empty_fmt = admin_guardian.client.export_usage(dev_id, fmt="")
    assert empty_fmt.status in (200, 400), (
        f"Unexpected status {empty_fmt.status} for empty format query param"
    )
    if empty_fmt.status == 400:
        empty_fmt.assert_error(400)
    else:
        ct = (empty_fmt.content_type or "").lower()
        assert "application/json" in ct or "text/csv" in ct
        if "application/json" in ct:
            assert empty_fmt.json() is not None
        else:
            assert len(list(csv.reader(io.StringIO(empty_fmt.text)))) >= 1

    admin_guardian.client.get_usage_timeline(
        dev_id, from_ts="not-a-timestamp"
    ).assert_error(400)
    admin_guardian.client.export_usage(
        dev_id, fmt="json", to_ts="bad-ts"
    ).assert_error(400)

    # Unknown device IDs return structured 404 across all analytics endpoints.
    ghost_id = "00000000-0000-0000-0000-000000000404"
    admin_guardian.client.get_usage_summary(ghost_id, period="daily").assert_error(404)
    admin_guardian.client.get_usage_timeline(ghost_id).assert_error(404)
    admin_guardian.client.export_usage(ghost_id, fmt="json").assert_error(404)
    admin_guardian.client.export_usage(ghost_id, fmt="csv").assert_error(404)

    api_client.healthz().assert_status(200)


def test_f09_empty_and_inverted_date_range_boundaries(
    admin_guardian: GuardianContext,
    paired_device: PairedDeviceContext,
) -> None:
    """Empty date ranges return valid zeroed schemas; inverted from > to never returns 500."""
    dev_id = paired_device.device_id

    daily = (
        admin_guardian.client.get_usage_summary(
            dev_id, period="daily", date="2020-01-01"
        )
        .assert_status(200)
        .json()
    )
    assert daily["period"] == "daily"
    assert daily["date"] == "2020-01-01"
    assert daily["total_duration_ms"] == 0
    assert isinstance(daily["hourly_ms"], list)
    assert len(daily["hourly_ms"]) == 24
    assert all(v == 0 for v in daily["hourly_ms"])
    assert daily["by_app"] == []
    assert daily["by_category"] == []

    for period in ("weekly", "monthly"):
        agg = (
            admin_guardian.client.get_usage_summary(
                dev_id, period=period, date="2020-01-01"
            )
            .assert_status(200)
            .json()
        )
        assert agg["period"] == period
        assert agg["total_duration_ms"] == 0
        assert agg["prior_period_duration_ms"] == 0
        assert agg["delta_ms"] == 0
        assert isinstance(agg["daily_breakdown"], list)

    empty_tl = (
        admin_guardian.client.get_usage_timeline(
            dev_id,
            from_ts="2020-01-01T00:00:00Z",
            to_ts="2020-01-02T00:00:00Z",
        )
        .assert_status(200)
        .json()
    )
    assert empty_tl["items"] == []
    assert not empty_tl.get("next_cursor")

    # Inverted range (from > to) must return either structured 400 OR empty 200, never 500.
    inv_tl = admin_guardian.client.get_usage_timeline(
        dev_id,
        from_ts="2026-12-31T23:59:59Z",
        to_ts="2026-01-01T00:00:00Z",
    )
    assert inv_tl.status in (200, 400), f"Unexpected inverted timeline status {inv_tl.status}"
    if inv_tl.status == 400:
        inv_tl.assert_error(400)
    else:
        assert inv_tl.json()["items"] == []

    inv_exp = admin_guardian.client.export_usage(
        dev_id,
        fmt="json",
        from_ts="2026-12-31T23:59:59Z",
        to_ts="2026-01-01T00:00:00Z",
    )
    assert inv_exp.status in (200, 400), f"Unexpected inverted export status {inv_exp.status}"
    if inv_exp.status == 400:
        inv_exp.assert_error(400)


def test_f09_timeline_cursor_and_limit_bounds(
    running_server: ServerProcess,
    admin_guardian: GuardianContext,
    agent_factory: Callable[..., AgentProcess],
) -> None:
    """Timeline rejects non-integer limits, bounds zero/negative/huge limits & bad cursors, and paginates limit=1."""
    agent, dev_id = spawn_paired_agent(
        admin_guardian,
        running_server.base_url,
        agent_factory,
        device_name="Timeline Bounds Agent",
    )

    for pkg, name in (
        ("com.f09.a", "App A"),
        ("com.f09.b", "App B"),
        ("com.f09.c", "App C"),
    ):
        agent.control.app_switch(pkg, display_name=name, category="games").assert_status(200)
        agent.control.tick(15).assert_status(200)
    agent.control.app_switch("com.f09.idle", display_name="Idle", category="other").assert_status(200)
    agent.control.flush().assert_status(200)

    poll_until(
        lambda: admin_guardian.client.get_usage_timeline(dev_id)
        .assert_status(200)
        .json()["items"],
        lambda items: len(items) >= 3,
        timeout=6.0,
        desc="at least 3 timeline items persisted",
    )

    # Zero and negative limits: 400 error envelope OR bounded 200, never 500.
    for edge_limit in (0, -1, -999):
        resp = admin_guardian.client.get_usage_timeline(dev_id, limit=edge_limit)
        assert resp.status in (200, 400), f"Unexpected status {resp.status} for limit={edge_limit}"
        if resp.status == 400:
            resp.assert_error(400)
        else:
            assert isinstance(resp.json()["items"], list)

    # Non-integer limit strictly rejected with 400.
    admin_guardian.client.request(
        "GET",
        f"/api/v1/modules/app_usage/devices/{dev_id}/timeline",
        params={"limit": "abc"},
    ).assert_error(400)

    # Oversized limit: 400 OR safely capped 200.
    r_big = admin_guardian.client.get_usage_timeline(dev_id, limit=999_999)
    assert r_big.status in (200, 400), f"Unexpected oversized limit status {r_big.status}"
    if r_big.status == 400:
        r_big.assert_error(400)
    else:
        assert len(r_big.json()["items"]) <= 200

    # Malformed cursors: 400 OR safe 200, never 500.
    for bad_cursor in ("!!!corrupt!!!", "../../etc/passwd", "9" * 128):
        rc = admin_guardian.client.get_usage_timeline(dev_id, cursor=bad_cursor)
        assert rc.status in (200, 400), f"Unexpected malformed cursor status {rc.status}"
        if rc.status == 400:
            rc.assert_error(400)
        else:
            assert isinstance(rc.json()["items"], list)

    # Exact limit=1 cursor walk terminates cleanly with >= 3 items and no cycles.
    collected: list[dict[str, object]] = []
    seen_cursors: set[str] = set()
    cursor: str | None = None
    for _ in range(20):
        page = (
            admin_guardian.client.get_usage_timeline(dev_id, cursor=cursor, limit=1)
            .assert_status(200)
            .json()
        )
        items = page["items"]
        assert len(items) <= 1
        collected.extend(items)
        next_c = page.get("next_cursor")
        if not next_c:
            break
        assert next_c not in seen_cursors, f"Cursor pagination cycle detected: {next_c!r}"
        seen_cursors.add(next_c)
        cursor = next_c
    else:
        raise AssertionError("Timeline limit=1 pagination did not terminate within 20 pages")

    assert len(collected) >= 3


def test_f09_cross_tenant_analytics_and_device_token_export_forbidden(
    admin_guardian: GuardianContext,
    guardian_factory: Callable[..., GuardianContext],
    pair_device_factory: Callable[..., PairedDeviceContext],
    api_client: YueGuardAPIClient,
) -> None:
    """Cross-tenant Guardians get 403; device_token gets 403 on export & foreign analytics; unauth gets 401."""
    dev_a = pair_device_factory(admin_guardian, device_name="Analytics Dev A")
    family_b = guardian_factory(group_name="Family Beta Analytics")
    assert family_b.is_admin is False
    dev_b = pair_device_factory(family_b, device_name="Analytics Dev B")

    # Cross-tenant Guardian -> 403 on all analytics routes.
    family_b.client.get_usage_summary(dev_a.device_id, period="daily").assert_error(403)
    family_b.client.get_usage_timeline(dev_a.device_id).assert_error(403)
    family_b.client.export_usage(dev_a.device_id, fmt="json").assert_error(403)
    family_b.client.export_usage(dev_a.device_id, fmt="csv").assert_error(403)

    # Self device_token cannot access Guardian-only export endpoint (403).
    dev_a.client.export_usage(dev_a.device_id, fmt="json").assert_error(403)
    dev_a.client.export_usage(dev_a.device_id, fmt="csv").assert_error(403)

    # Foreign device_token cannot read dev_a analytics or export (403).
    dev_b.client.get_usage_summary(dev_a.device_id, period="daily").assert_error(403)
    dev_b.client.get_usage_timeline(dev_a.device_id).assert_error(403)
    dev_b.client.export_usage(dev_a.device_id, fmt="json").assert_error(403)

    # Unauthenticated -> 401 across all analytics routes.
    api_client.get_usage_summary(dev_a.device_id, period="daily").assert_error(401)
    api_client.get_usage_timeline(dev_a.device_id).assert_error(401)
    api_client.export_usage(dev_a.device_id, fmt="json").assert_error(401)


def test_f09_csv_formula_injection_and_rfc4180_escaping(
    running_server: ServerProcess,
    admin_guardian: GuardianContext,
    agent_factory: Callable[..., AgentProcess],
) -> None:
    """CSV export neutralizes spreadsheet formula prefixes (=,+,@,-) and preserves RFC-4180 quoting."""
    agent, dev_id = spawn_paired_agent(
        admin_guardian,
        running_server.base_url,
        agent_factory,
        device_name="CSV Security Agent",
    )

    payloads = [
        ("com.f09.cmd", "=CMD|'/C calc'!A0", "games"),
        ("com.f09.plus", "+1+1", "games"),
        ("com.f09.at", "@SUM(A1:A2)", "social"),
        ("com.f09.minus", "-2+3", "social"),
        ("com.f09.rfc4180", 'Game, "Super" Edition\nLine2', "games"),
    ]
    for pkg, display_name, category in payloads:
        agent.control.app_switch(
            pkg, display_name=display_name, category=category
        ).assert_status(200)
        agent.control.tick(20).assert_status(200)

    agent.control.app_switch(
        "com.f09.benign", display_name="Benign", category="other"
    ).assert_status(200)
    agent.control.flush().assert_status(200)

    today_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    poll_until(
        lambda: admin_guardian.client.get_usage_summary(
            dev_id, period="daily", date=today_utc
        )
        .assert_status(200)
        .json()["total_duration_ms"],
        lambda total: int(total) >= 100_000,
        timeout=6.0,
        desc="CSV test sessions aggregated (>= 100s)",
    )

    resp = admin_guardian.client.export_usage(dev_id, fmt="csv").assert_status(200)
    assert "text/csv" in (resp.content_type or "").lower()

    rows = list(csv.reader(io.StringIO(resp.text)))
    assert len(rows) >= 6, f"Expected header + >=5 session rows, got {len(rows)}"
    header_len = len(rows[0])
    assert header_len >= 3
    assert all(len(row) == header_len for row in rows), (
        "RFC-4180 violation: embedded commas/quotes/newlines corrupted CSV column counts"
    )

    data_cells = [cell for row in rows[1:] for cell in row]

    # All 4 OWASP spreadsheet formula prefixes (=, +, -, @) must be present and neutralized.
    for marker in ("CMD", "1+1", "SUM(A1:A2)", "2+3"):
        matching_cells = [c for c in data_cells if marker in c]
        assert len(matching_cells) >= 1, (
            f"Expected exported CSV cell containing formula marker {marker!r}, "
            f"got cells: {data_cells!r}"
        )
        for cell in matching_cells:
            assert not cell.startswith(("=", "+", "-", "@")), (
                f"Unneutralized CSV formula injection cell detected for {marker!r}: {cell!r}"
            )

    # RFC-4180 cell with comma + embedded quotes must survive intact inside one cell.
    assert any('Game, "Super" Edition' in c for c in data_cells), (
        f"RFC-4180 escaped display name missing from CSV cells: {data_cells!r}"
    )
