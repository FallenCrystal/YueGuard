"""Tier 1 — F14: Backend M3 Management Console (`/admin`) & Single-Binary Ops."""

from __future__ import annotations

import re
import uuid
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING

import pytest

from harness.api_client import (
    GuardianContext,
    PairedDeviceContext,
    YueGuardAPIClient,
)
from harness.processes import ServerProcess
from harness.ui_helpers import (
    assert_navigation_bar_layout,
    assert_no_horizontal_overflow,
)
from tier1._helpers import (
    click_nav_destination,
    extract_event_type,
    get_main_region,
    login_surface,
    make_usage_session_event,
    msg_mentions_device,
    poll_until,
    wait_device_presence,
    wait_layout_settle,
    wait_ws_predicate,
)

if TYPE_CHECKING:
    from conftest import AuditedPage

_ALL_EIGHT_FSM_STATES = (
    "UNPAIRED",
    "ACTIVE",
    "STANDBY",
    "DISCONNECT_GRACE",
    "INTERRUPTED_KILLED",
    "OFFLINE_TIMEOUT",
    "PERMISSION_REVOKED",
    "PAUSED",
)

_REQUIRED_ADMIN_METRICS_KEYS = (
    "active_ws_devices",
    "active_ws_guardians",
    "active_ws_admins",
    "total_telemetry_batches",
    "total_events_ingested",
    "total_events_deduplicated",
    "standby_transitions",
    "kill_detections",
    "avg_kill_detection_ms",
    "policy_304_hits",
)

_NAV_DASHBOARD_RE = re.compile(r"dashboard|overview|home|概览|仪表盘|总览", re.I)
_NAV_FLEET_RE = re.compile(r"fleet|device|presence|设备|终端|状态|机群", re.I)
_NAV_AUDIT_RE = re.compile(
    r"audit|alert|\blog(?:s)?\b(?!\s*(?:out|in)\b)|event|stream|审计|告警|日志|事件",
    re.I,
)
_NAV_MODULES_RE = re.compile(r"module|extension|plugin|模块|扩展|插件", re.I)
_NAV_HEALTH_RE = re.compile(
    r"health|metric|low.?power|ops|健康|指标|低功耗|监控|运维", re.I
)


def _has_registered_module(modules: list[object], target_id: str) -> bool:
    for item in modules:
        if item == target_id:
            return True
        if isinstance(item, dict) and item.get("id") == target_id:
            return True
    return False


def test_f14_healthz_and_api_v1_health_return_ok_db_and_modules(
    api_client: YueGuardAPIClient,
) -> None:
    """Both `GET /healthz` and `GET /api/v1/health` report healthy DB, version, uptime, and `app_usage`."""
    for resp in (api_client.healthz(), api_client.health()):
        data = resp.assert_status(200).json()
        assert data["status"] == "ok"
        assert data["db"] == "ok"
        assert isinstance(data.get("version"), str) and data["version"]
        assert isinstance(data.get("uptime_sec"), int) and data["uptime_sec"] >= 0
        modules = data.get("registered_modules")
        assert isinstance(modules, list)
        assert _has_registered_module(modules, "app_usage")


def test_f14_admin_overview_fleet_audit_and_metrics_endpoints(
    admin_guardian: GuardianContext,
    guardian_factory: Callable[..., GuardianContext],
    pair_device_factory: Callable[..., PairedDeviceContext],
) -> None:
    """Admin overview, global fleet inspector, audit log, and low-power metrics expose cross-group live state."""
    guardian_b = guardian_factory(display_name="Family B Owner", group_name="Family Beta")
    dev_a = pair_device_factory(admin_guardian, device_name="AdminOps-Device-A")
    dev_b = pair_device_factory(guardian_b, device_name="AdminOps-Device-B")

    with dev_a.ws_device() as ws_a:
        ws_a.send_hello()
        ws_a.recv_type("hello_ack", timeout=5.0)
        wait_device_presence(admin_guardian.client, dev_a.device_id, "ACTIVE")

        # Ingest a telemetry batch and replay it to exercise both ingested & deduplicated counters.
        batch_id = str(uuid.uuid4())
        ev = make_usage_session_event(
            package_id="com.example.metrics",
            display_name="Metrics App",
            category="productivity",
            started_at=datetime.now(timezone.utc) - timedelta(seconds=60),
            duration_ms=60_000,
        )
        dev_a.client.post_telemetry(
            dev_a.device_id, [ev], batch_id=batch_id
        ).assert_status(200)
        dev_a.client.post_telemetry(
            dev_a.device_id, [ev], batch_id=batch_id
        ).assert_status(200)

        # Trigger conditional ETag 304 hit for low-power metrics counter.
        p1 = dev_a.client.get_policy(dev_a.device_id).assert_status(200)
        assert p1.etag is not None
        dev_a.client.get_policy(
            dev_a.device_id, if_none_match=p1.etag
        ).assert_status(304)

        # Generate a real frozen-contract critical alert on dev_a then restore ACTIVE.
        ws_a.send_state_transition(
            "PERMISSION_REVOKED",
            state_seq=1,
            reason="admin_ops_probe",
            missing_permissions=["overlay"],
        )
        wait_device_presence(admin_guardian.client, dev_a.device_id, "PERMISSION_REVOKED")
        ws_a.send_state_transition(
            "ACTIVE",
            state_seq=2,
            reason="permissions_restored",
            missing_permissions=[],
        )
        wait_device_presence(admin_guardian.client, dev_a.device_id, "ACTIVE")

        overview = admin_guardian.client.admin_overview().assert_status(200).json()
        assert overview["total_devices"] >= 2
        by_state = overview["by_state"]
        for state in _ALL_EIGHT_FSM_STATES:
            assert state in by_state, f"Missing FSM state {state!r} in admin overview"
        assert by_state["ACTIVE"] >= 1
        assert overview["unacknowledged_alerts"] >= 1
        assert overview["registered_modules"] >= 1
        assert isinstance(overview["uptime_sec"], int) and overview["uptime_sec"] >= 0

        fleet = admin_guardian.client.admin_fleet().assert_status(200).json()["devices"]
        fleet_by_id = {(d.get("id") or d.get("device_id")): d for d in fleet}
        assert dev_a.device_id in fleet_by_id
        assert dev_b.device_id in fleet_by_id
        item_a = fleet_by_id[dev_a.device_id]
        for field in (
            "active_conn_id",
            "standby_since",
            "last_seen_at",
            "policy_version",
            "capabilities",
            "presence_state",
            "interruption_count",
        ):
            assert field in item_a, f"Missing FleetDeviceInspectorItem field {field!r}"
        assert item_a["presence_state"] == "ACTIVE"

        audit_events = admin_guardian.client.admin_audit(
            device_id=dev_a.device_id, limit=50
        ).assert_status(200).json()["events"]
        assert len(audit_events) >= 1

        metrics = admin_guardian.client.admin_metrics().assert_status(200).json()
        for key in _REQUIRED_ADMIN_METRICS_KEYS:
            assert key in metrics, f"Missing admin metric {key!r}"
        assert metrics["active_ws_devices"] >= 1
        assert metrics["total_telemetry_batches"] >= 1
        assert metrics["total_events_ingested"] >= 1
        assert metrics["total_events_deduplicated"] >= 1
        assert metrics["policy_304_hits"] >= 1


def test_f14_admin_ws_broadcasts_global_events_across_groups(
    admin_guardian: GuardianContext,
    guardian_factory: Callable[..., GuardianContext],
    pair_device_factory: Callable[..., PairedDeviceContext],
) -> None:
    """`WS /api/v1/ws/admin?token=` receives live global broadcasts from multiple Guard Groups."""
    guardian_b = guardian_factory(display_name="Group B Owner", group_name="Family Beta")
    dev_a = pair_device_factory(admin_guardian, device_name="GlobalWS-GroupA")
    dev_b = pair_device_factory(guardian_b, device_name="GlobalWS-GroupB")

    with admin_guardian.ws_admin(auth_mode="query") as admin_ws:
        ws_start = len(admin_ws.history)

        with dev_a.ws_device() as ws_a, dev_b.ws_device() as ws_b:
            ws_a.send_hello()
            ws_a.recv_type("hello_ack", timeout=5.0)
            ws_b.send_hello()
            ws_b.recv_type("hello_ack", timeout=5.0)

            ev_a = wait_ws_predicate(
                admin_ws,
                lambda m: (
                    extract_event_type(m) != "snapshot"
                    and msg_mentions_device(m, dev_a.device_id)
                ),
                timeout=5.0,
                start_index=ws_start,
            )
            ev_b = wait_ws_predicate(
                admin_ws,
                lambda m: (
                    extract_event_type(m) != "snapshot"
                    and msg_mentions_device(m, dev_b.device_id)
                ),
                timeout=5.0,
                start_index=ws_start,
            )
            assert ev_a is not None and extract_event_type(ev_a) != "snapshot"
            assert ev_b is not None and extract_event_type(ev_b) != "snapshot"
            assert ev_a is not ev_b


def test_f14_admin_revoke_device_unpairs_and_closes_ws_4003(
    admin_guardian: GuardianContext,
    guardian_factory: Callable[..., GuardianContext],
    pair_device_factory: Callable[..., PairedDeviceContext],
) -> None:
    """Admin can revoke any group's device, setting `UNPAIRED`, closing live WS `4003`, and invalidating token."""
    guardian_b = guardian_factory(display_name="Group B Owner", group_name="Family Beta")
    dev_b = pair_device_factory(guardian_b, device_name="RevokeTarget-B")

    with dev_b.ws_device() as ws_b:
        ws_b.send_hello()
        ws_b.recv_type("hello_ack", timeout=5.0)
        wait_device_presence(guardian_b.client, dev_b.device_id, "ACTIVE")

        revoked = admin_guardian.client.admin_revoke_device(
            dev_b.device_id
        ).assert_status(200).json()
        assert revoked["presence_state"] == "UNPAIRED"

        close_code, _ = ws_b.wait_for_close(timeout=5.0)
        assert close_code == 4003

    dev_b.client.get_device(dev_b.device_id).assert_error(401)


@pytest.mark.ui
def test_f14_admin_console_playwright_login_and_five_core_views(
    running_server: ServerProcess,
    admin_guardian: GuardianContext,
    pair_device_factory: Callable[..., PairedDeviceContext],
    audited_page: AuditedPage,
) -> None:
    """Embedded M3 Admin Console (`/admin`) renders drawer navigation and all 5 operator views cleanly."""
    page, audit = audited_page
    page.set_viewport_size({"width": 1280, "height": 800})

    dev = pair_device_factory(admin_guardian, device_name="AdminFleet-Device-Alpha")
    with dev.ws_device() as dws:
        dws.send_hello()
        dws.recv_type("hello_ack", timeout=5.0)
        wait_device_presence(admin_guardian.client, dev.device_id, "ACTIVE")

        dws.send_state_transition(
            "PERMISSION_REVOKED",
            state_seq=1,
            reason="admin_console_audit_probe",
            missing_permissions=["usage_stats"],
        )
        wait_device_presence(admin_guardian.client, dev.device_id, "PERMISSION_REVOKED")
        dws.send_state_transition(
            "ACTIVE",
            state_seq=2,
            reason="permissions_restored",
            missing_permissions=[],
        )
        wait_device_presence(admin_guardian.client, dev.device_id, "ACTIVE")

        # Confirm audit event is persisted, then transition cleanly to STANDBY and close WS
        # before Playwright navigation so YUEGUARD_HEARTBEAT_TIMEOUT_SEC=3 does not fire
        # an unintended OFFLINE_TIMEOUT mid-UI-walkthrough.
        poll_until(
            lambda: len(
                admin_guardian.client.admin_audit(device_id=dev.device_id, limit=20)
                .assert_status(200)
                .json()["events"]
            )
            >= 1,
            timeout=5.0,
            description="permission revocation audit event persisted on server",
        )
        dws.send_state_transition("STANDBY", state_seq=3, reason="screen_off")
        dws.recv_type("standby_ack", timeout=5.0)
        dws.close(code=4001, reason="STANDBY_QUIESCE")

    wait_device_presence(admin_guardian.client, dev.device_id, "STANDBY")

    login_surface(
        page,
        f"{running_server.base_url}/admin",
        admin_guardian.email,
        admin_guardian.password,
    )
    assert_navigation_bar_layout(page, "drawer")
    assert_no_horizontal_overflow(page)

    # 1. System Dashboard view
    click_nav_destination(page, _NAV_DASHBOARD_RE)
    main_dashboard = get_main_region(page)
    main_dashboard.get_by_text(
        re.compile(
            r"device|alert|module|standby|active|overview|dashboard|uptime|"
            r"设备|告警|模块|概览|在线|待机",
            re.I,
        )
    ).first.wait_for(state="visible")
    assert len(main_dashboard.inner_text().strip()) > 0
    assert_no_horizontal_overflow(page)

    # 2. Global Fleet & Presence Inspector view -> paired device visible
    click_nav_destination(page, _NAV_FLEET_RE)
    main_fleet = get_main_region(page)
    main_fleet.get_by_text("AdminFleet-Device-Alpha").first.wait_for(state="visible")
    assert_no_horizontal_overflow(page)

    # 3. Live Audit & Alert Stream view (event-specific tokens inside <main> only)
    click_nav_destination(page, _NAV_AUDIT_RE)
    main_audit = get_main_region(page)
    main_audit.get_by_text(
        re.compile(
            r"AdminFleet-Device-Alpha|permission|critical|usage_stats|权限",
            re.I,
        )
    ).first.wait_for(state="visible")
    assert_no_horizontal_overflow(page)

    # 4. Extension Module Registry view -> built-in app_usage visible
    click_nav_destination(page, _NAV_MODULES_RE)
    main_modules = get_main_region(page)
    main_modules.get_by_text("app_usage").first.wait_for(state="visible")
    assert_no_horizontal_overflow(page)

    # 5. Health & Low-Power Metrics view
    click_nav_destination(page, _NAV_HEALTH_RE)
    wait_layout_settle(page)
    main_health = get_main_region(page)
    main_health.get_by_text(
        re.compile(
            r"health|metric|low.?power|telemetry|304|standby|kill|ws|websocket|uptime|db|"
            r"健康|指标|低功耗|遥测|待机|连接",
            re.I,
        )
    ).first.wait_for(state="visible")
    assert len(main_health.inner_text().strip()) > 0
    assert_no_horizontal_overflow(page)

    audit.assert_clean()
