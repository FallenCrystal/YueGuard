"""Tier 3 pairwise E2E tests: Dynamic Extensions, Policy Sync, Real-Time Alerts & Admin API.

Covered feature pairs (4 tests):
- F03+F04: Runtime extension registration & config_schema × Versioned policy, ETag/304 & live WS push
- F03+F06: Extension event ingestion (agent & REST) × Guardian WS, SSE & Webhook alert fan-out
- F03+F14: Dynamic extension registry × Admin overview, healthz & global cross-tenant audit
- F06+F14: Permission revocation & real OS SIGKILL alerts × Admin WS, Fleet, Metrics & remote revoke (4003)
"""

from __future__ import annotations

import signal
import time
from collections.abc import Callable

from harness import (
    AgentProcess,
    GuardianContext,
    PairedDeviceContext,
    SSEEvent,
    ServerProcess,
    WSClosedError,
    WSHandshakeError,
    WebhookSpy,
)
from tier3._helpers import (
    event_matches,
    poll_until,
    spawn_paired_agent,
    wait_server_presence,
    wait_ws_event,
)


def test_t3_f03_f04_runtime_extension_schema_with_versioned_policy_etag_and_push(
    admin_guardian: GuardianContext,
    pair_device_factory: Callable[..., PairedDeviceContext],
) -> None:
    """F03+F04: Dynamic extension schema governs capability intersection, policy_version, ETag/304 & push."""
    admin_guardian.client.register_module(
        {
            "id": "study_timer",
            "name": "Study Timer",
            "version": "1.0.0",
            "description": "Pomodoro timer extension for guarded study sessions",
            "enabled": True,
            "capabilities": ["study_timer.v1"],
            "config_schema": {
                "type": "object",
                "required": ["interval_min"],
                "properties": {
                    "interval_min": {
                        "type": "integer",
                        "minimum": 5,
                        "maximum": 120,
                    },
                    "strict_mode": {"type": "boolean"},
                },
            },
            "event_types": ["interval_complete"],
        }
    ).assert_status(201)

    modules = admin_guardian.client.list_modules().assert_status(200).json()["modules"]
    app_usage_mod = next(m for m in modules if m["id"] == "app_usage")
    app_usage_caps = list(app_usage_mod.get("capabilities") or [])
    assert app_usage_caps, (
        "built-in app_usage module must advertise at least one capability"
    )

    dev = pair_device_factory(
        admin_guardian,
        device_name="Extension Policy Tablet",
        capabilities=[*app_usage_caps, "study_timer.v1"],
    )

    with dev.ws_device() as dws:
        dws.send_hello(
            connection_id="conn-ext-policy-1",
            capabilities=[*app_usage_caps, "study_timer.v1", "nonexistent.v9"],
        )
        ack = dws.recv_type("hello_ack", timeout=5.0)
        enabled_caps = set(ack.get("enabled_capabilities", []))
        assert set(app_usage_caps).issubset(enabled_caps), (
            f"Expected all built-in app_usage capabilities {app_usage_caps!r} "
            f"in enabled_capabilities={sorted(enabled_caps)!r}"
        )
        assert "study_timer.v1" in enabled_caps
        assert "nonexistent.v9" not in enabled_caps

        p0 = dev.client.get_policy(dev.device_id).assert_status(200)
        v0 = p0.json()["policy_version"]
        etag0 = p0.etag
        assert etag0, "GET /policy must include an ETag header"

        r304_initial = dev.client.get_policy(
            dev.device_id, if_none_match=etag0
        ).assert_status(304)
        assert r304_initial.body == b""

        # Schema-violating extension config is rejected with 400 and does NOT bump policy_version.
        admin_guardian.client.put_extension_config(
            dev.device_id, "study_timer", {"interval_min": "not-an-integer"}
        ).assert_error(400)
        r304_unchanged = dev.client.get_policy(
            dev.device_id, if_none_match=etag0
        ).assert_status(304)
        assert r304_unchanged.body == b""

        # Schema-valid config bumps policy_version, pushes policy_update over WS, and rotates ETag.
        cfg_res = (
            admin_guardian.client.put_extension_config(
                dev.device_id,
                "study_timer",
                {"interval_min": 25, "strict_mode": True},
            )
            .assert_status(200)
            .json()
        )
        assert cfg_res["policy_version"] == v0 + 1
        assert cfg_res["config"]["interval_min"] == 25
        assert cfg_res["config"]["strict_mode"] is True

        upd = dws.recv_type("policy_update", timeout=5.0)
        bundle = upd["policy_bundle"]
        assert bundle["policy_version"] == v0 + 1
        assert bundle["extension_configs"]["study_timer"]["interval_min"] == 25
        assert bundle["extension_configs"]["study_timer"]["strict_mode"] is True
        dws.send_policy_ack(v0 + 1)

        p1 = dev.client.get_policy(dev.device_id, if_none_match=etag0).assert_status(200)
        etag1 = p1.etag
        assert etag1 and etag1 != etag0
        assert p1.json()["policy_version"] == v0 + 1
        assert (
            dev.client.get_policy(dev.device_id, if_none_match=etag1)
            .assert_status(304)
            .body
            == b""
        )

    # Disabling the module removes its capability from subsequent HELLO_ACK intersections.
    admin_guardian.client.patch_module("study_timer", enabled=False).assert_status(200)
    with dev.ws_device() as dws2:
        dws2.send_hello(
            connection_id="conn-ext-policy-2",
            capabilities=[*app_usage_caps, "study_timer.v1"],
        )
        ack2 = dws2.recv_type("hello_ack", timeout=5.0)
        enabled_caps2 = set(ack2.get("enabled_capabilities", []))
        assert "study_timer.v1" not in enabled_caps2
        assert set(app_usage_caps).issubset(enabled_caps2), (
            f"Expected built-in app_usage capabilities {app_usage_caps!r} to remain "
            f"enabled after disabling study_timer; got {sorted(enabled_caps2)!r}"
        )


def test_t3_f03_f06_extension_events_with_guardian_ws_sse_and_webhook_alerts(
    webhook_spy: WebhookSpy,
    server_factory: Callable[..., ServerProcess],
    guardian_factory: Callable[..., GuardianContext],
    agent_factory: Callable[..., AgentProcess],
) -> None:
    """F03+F06: Extension events from agent & REST fan out to Guardian WS, SSE, Webhook & ack sync."""
    srv = server_factory(webhook_url=webhook_spy.url)
    guardian = guardian_factory(
        display_name="Ext Alert Guardian",
        group_name="Posture Watch Family",
        server_url=srv.base_url,
    )

    guardian.client.register_module(
        {
            "id": "posture_guard",
            "name": "Posture Guard",
            "version": "1.0.0",
            "description": "Monitors sitting posture via device sensor extension",
            "enabled": True,
            "capabilities": ["posture_guard.v1"],
            "config_schema": {
                "type": "object",
                "properties": {"max_angle_deg": {"type": "integer"}},
            },
            "event_types": ["slouch_detected", "camera_covered"],
        }
    ).assert_status(201)

    agent, device_id = spawn_paired_agent(
        guardian,
        agent_factory,
        srv.base_url,
        device_name="Posture Guarded Agent",
    )

    with guardian.ws_guardian() as gws, guardian.sse_guardian() as gsse:
        gws.wait_for_snapshot(timeout=5.0)
        gsse.wait_for(lambda _e: True, timeout=5.0)
        since_ws = len(gws.history)
        since_sse = len(gsse.events)
        webhook_spy.clear()

        def _sse_matches_posture(evt: SSEEvent, *, keyword: str) -> bool:
            try:
                body = evt.json()
            except ValueError:
                return False
            if not isinstance(body, dict):
                return False
            ev_name = evt.event
            if ev_name == "message":
                ev_name = str(body.get("type") or body.get("event") or "")
            if ev_name not in ("alert.created", "extension.event"):
                return False
            return event_matches(
                body,
                device_id=device_id,
                module_id="posture_guard",
                keywords=(keyword,),
            )

        # 1) Agent-originated extension event over local control trigger.
        # Verify delivery of "slouch_detected" independently BEFORE emitting the
        # REST event so a broken agent /control/extension-event path cannot be masked.
        agent.control.extension_event(
            "posture_guard",
            "slouch_detected",
            payload={
                "angle_deg": 42,
                "severity": "warning",
                "title": "Slouch Detected",
            },
        ).assert_status(200, 201)
        agent.control.flush().assert_status(200)

        agent_ws_evt = wait_ws_event(
            gws,
            ("extension.event", "alert.created"),
            lambda m: event_matches(
                m,
                device_id=device_id,
                module_id="posture_guard",
                keywords=("slouch_detected",),
            ),
            since_idx=since_ws,
            timeout=5.0,
        )
        assert event_matches(
            agent_ws_evt,
            device_id=device_id,
            module_id="posture_guard",
            keywords=("slouch_detected",),
        )
        agent_sse_evt = gsse.wait_for(
            lambda e: _sse_matches_posture(e, keyword="slouch_detected"),
            timeout=5.0,
            start_index=since_sse,
        )
        assert device_id in agent_sse_evt.data
        assert event_matches(
            agent_sse_evt.json(),
            device_id=device_id,
            module_id="posture_guard",
            keywords=("slouch_detected",),
        )

        # 2) Critical extension event via REST extension events API.
        since_ws_rest = len(gws.history)
        since_sse_rest = len(gsse.events)
        ev_res = (
            guardian.client.post_extension_event(
                device_id,
                "posture_guard",
                "camera_covered",
                severity="critical",
                title="Posture Sensor Blocked",
                payload={"duration_sec": 30},
            )
            .assert_status(201)
            .json()
        )
        assert ev_res["alert_created"] is True

        # Fan-out verification across Guardian WS, Guardian SSE, and WebhookSpy.
        wait_ws_event(
            gws,
            "alert.created",
            lambda m: event_matches(
                m,
                device_id=device_id,
                module_id="posture_guard",
                keywords=("camera_covered",),
            ),
            since_idx=since_ws_rest,
            timeout=5.0,
        )
        sse_evt = gsse.wait_for(
            lambda e: _sse_matches_posture(e, keyword="camera_covered"),
            timeout=5.0,
            start_index=since_sse_rest,
        )
        assert device_id in sse_evt.data
        assert event_matches(
            sse_evt.json(),
            device_id=device_id,
            module_id="posture_guard",
            keywords=("camera_covered",),
        )

        wh_evt = webhook_spy.wait_for(
            lambda e: isinstance(e.json_body, dict)
            and event_matches(
                e.json_body,
                device_id=device_id,
                module_id="posture_guard",
            ),
            timeout=5.0,
        )
        assert wh_evt.json_body is not None

        # Verify persisted unacknowledged alert and real-time acknowledgement sync.
        inbox = (
            guardian.client.list_alerts(
                guardian.group_id,
                device_id=device_id,
                module_id="posture_guard",
                acknowledged=False,
            )
            .assert_status(200)
            .json()
        )
        assert len(inbox["alerts"]) >= 1
        alert_id = inbox["alerts"][0]["id"]
        unack_before = int(inbox["unacknowledged_count"])

        since_ack = len(gws.history)
        guardian.client.ack_alert(alert_id).assert_status(200)
        wait_ws_event(
            gws,
            "alert.acknowledged",
            lambda m: event_matches(m, keywords=(alert_id,)),
            since_idx=since_ack,
            timeout=5.0,
        )

        inbox_after = (
            guardian.client.list_alerts(
                guardian.group_id,
                device_id=device_id,
                module_id="posture_guard",
                acknowledged=False,
            )
            .assert_status(200)
            .json()
        )
        assert int(inbox_after["unacknowledged_count"]) < unack_before

    # Disabling the module rejects new extension events cleanly (no 2xx or 500).
    guardian.client.patch_module("posture_guard", enabled=False).assert_status(200)
    guardian.client.post_extension_event(
        device_id,
        "posture_guard",
        "camera_covered",
        severity="critical",
        title="Disabled Module Event",
    ).assert_error((400, 403, 409))


def test_t3_f03_f14_dynamic_module_registry_with_admin_overview_and_audit(
    guardian_factory: Callable[..., GuardianContext],
    pair_device_factory: Callable[..., PairedDeviceContext],
) -> None:
    """F03+F14: Dynamic modules & cross-tenant extension events surface in Admin Ops while RBAC blocks non-admins."""
    admin = guardian_factory(display_name="Primary Admin", group_name="Admin Ops")
    regular = guardian_factory(display_name="Regular Guardian", group_name="Family Two")
    assert admin.is_admin is True
    assert regular.is_admin is False

    hz0 = admin.client.healthz().assert_status(200).json()
    ov0 = admin.client.admin_overview().assert_status(200).json()
    assert "app_usage" in hz0["registered_modules"]

    admin.client.register_module(
        {
            "id": "eye_care",
            "name": "Eye Care Monitor",
            "version": "1.0.0",
            "description": "Ambient lux and blue-light exposure extension",
            "enabled": True,
            "capabilities": ["eye_care.v1"],
            "config_schema": {
                "type": "object",
                "properties": {"max_lux": {"type": "integer"}},
            },
            "event_types": ["blue_light_alert"],
        }
    ).assert_status(201)

    ov1 = admin.client.admin_overview().assert_status(200).json()
    hz1 = admin.client.healthz().assert_status(200).json()
    mod_count_0 = (
        len(ov0["registered_modules"])
        if isinstance(ov0["registered_modules"], list)
        else int(ov0["registered_modules"])
    )
    mod_count_1 = (
        len(ov1["registered_modules"])
        if isinstance(ov1["registered_modules"], list)
        else int(ov1["registered_modules"])
    )
    assert mod_count_1 == mod_count_0 + 1
    if isinstance(ov1["registered_modules"], list):
        assert "eye_care" in ov1["registered_modules"]
    assert "eye_care" in hz1["registered_modules"]

    mods = admin.client.list_modules().assert_status(200).json()["modules"]
    eye_mod = next(m for m in mods if m["id"] == "eye_care")
    assert eye_mod["enabled"] is True

    # Emit an extension event from a separate non-admin tenant's device.
    dev_b = pair_device_factory(
        regular,
        device_name="Tenant B EyeCare Tablet",
        capabilities=["app_usage.v1", "eye_care.v1"],
    )
    dev_b.client.post_extension_event(
        dev_b.device_id,
        "eye_care",
        "blue_light_alert",
        severity="warning",
        title="High Screen Lux",
        payload={"lux": 850},
    ).assert_status(201)

    # Admin global audit sees the cross-tenant extension event.
    audit_events = (
        admin.client.admin_audit(module_id="eye_care", device_id=dev_b.device_id)
        .assert_status(200)
        .json()["events"]
    )
    assert any(
        event_matches(e, device_id=dev_b.device_id, module_id="eye_care")
        for e in audit_events
    )

    # Disable extension via PATCH and verify registry state updates.
    admin.client.patch_module("eye_care", enabled=False).assert_status(200)
    mods_after = admin.client.list_modules().assert_status(200).json()["modules"]
    eye_after = next(m for m in mods_after if m["id"] == "eye_care")
    assert eye_after["enabled"] is False

    # Non-admin guardian and device tokens are strictly blocked from Admin APIs.
    regular.client.admin_overview().assert_error(403)
    regular.client.admin_audit(module_id="eye_care").assert_error(403)
    dev_b.client.admin_overview().assert_error(403)


def test_t3_f06_f14_kill_and_permission_alerts_with_admin_ws_audit_and_revoke(
    running_server: ServerProcess,
    guardian_factory: Callable[..., GuardianContext],
    pair_device_factory: Callable[..., PairedDeviceContext],
    agent_factory: Callable[..., AgentProcess],
) -> None:
    """F06+F14: Permission revocation, real OS SIGKILL & remote revoke (4003) integrate with Admin WS/API."""
    admin = guardian_factory(display_name="Ops Admin", group_name="Ops Group")
    fam_b = guardian_factory(display_name="Target Parent", group_name="Target Family")
    assert admin.is_admin is True
    assert fam_b.is_admin is False

    # Non-admin guardian must be rejected from WS /api/v1/ws/admin.
    non_admin_rejected = False
    try:
        with fam_b.ws_admin() as bad_aws:
            close_code, _ = bad_aws.wait_for_close(timeout=3.0)
            assert close_code in (4003, 4004)
            non_admin_rejected = True
    except WSHandshakeError as exc:
        assert exc.status_code in (401, 403)
        non_admin_rejected = True
    except WSClosedError as exc:
        assert exc.code in (4003, 4004)
        non_admin_rejected = True
    assert non_admin_rejected is True

    with admin.ws_admin() as aws:
        aws.wait_for_snapshot(timeout=5.0)

        agent, dev_id = spawn_paired_agent(
            fam_b,
            agent_factory,
            running_server.base_url,
            device_name="Admin Watch Target",
        )

        fleet = admin.client.admin_fleet().assert_status(200).json()["devices"]
        fleet_item = next(d for d in fleet if d["id"] == dev_id)
        assert fleet_item["presence_state"] == "ACTIVE"
        assert fleet_item.get("active_conn_id")

        # 1) Permission revocation -> Admin WS, Fleet & Audit.
        since_perm = len(aws.history)
        agent.control.set_permissions(
            usage_stats=True, overlay=True, accessibility=False
        ).assert_status(200)

        wait_ws_event(
            aws,
            ("device.presence_changed", "alert.created"),
            lambda m: event_matches(
                m, device_id=dev_id, presence_state="PERMISSION_REVOKED"
            )
            or event_matches(m, device_id=dev_id, keywords=("accessibility",)),
            since_idx=since_perm,
            timeout=5.0,
        )
        wait_server_presence(fam_b, dev_id, "PERMISSION_REVOKED", timeout=5.0)

        fleet_perm = admin.client.admin_fleet().assert_status(200).json()["devices"]
        assert next(d for d in fleet_perm if d["id"] == dev_id)["presence_state"] == (
            "PERMISSION_REVOKED"
        )
        audit_perm = (
            admin.client.admin_audit(device_id=dev_id)
            .assert_status(200)
            .json()["events"]
        )
        assert any(
            event_matches(e, device_id=dev_id, keywords=("permission",))
            or event_matches(e, device_id=dev_id, keywords=("accessibility",))
            for e in audit_perm
        )

        # Restore permission and verify recovery to ACTIVE.
        agent.control.set_permissions(
            usage_stats=True, overlay=True, accessibility=True
        ).assert_status(200)
        wait_server_presence(fam_b, dev_id, "ACTIVE", timeout=5.0)

        # 2) Real OS SIGKILL -> Admin WS (< 4s), Fleet, Overview & Metrics.
        m0 = admin.client.admin_metrics().assert_status(200).json()
        since_kill = len(aws.history)
        kill_t0 = time.monotonic()
        rc = agent.sigkill()
        assert rc == -signal.SIGKILL

        wait_ws_event(
            aws,
            ("device.presence_changed", "alert.created"),
            lambda m: event_matches(
                m, device_id=dev_id, presence_state="INTERRUPTED_KILLED"
            )
            or event_matches(m, device_id=dev_id, keywords=("killed",)),
            since_idx=since_kill,
            timeout=4.0,
        )
        assert (time.monotonic() - kill_t0) < 4.0

        def _fleet_killed() -> dict | None:
            devs = admin.client.admin_fleet().assert_status(200).json()["devices"]
            item = next((d for d in devs if d["id"] == dev_id), None)
            if item and item.get("presence_state") == "INTERRUPTED_KILLED":
                return item
            return None

        killed_item = poll_until(_fleet_killed, timeout=4.0, desc="admin fleet INTERRUPTED_KILLED")
        assert int(killed_item.get("interruption_count", 0)) >= 1

        ov_killed = admin.client.admin_overview().assert_status(200).json()
        assert int(ov_killed["by_state"].get("INTERRUPTED_KILLED", 0)) >= 1
        m1 = admin.client.admin_metrics().assert_status(200).json()
        assert int(m1["kill_detections"]) > int(m0["kill_detections"])

        # 3) Admin remote revoke immediately closes live device WS with 4003 and invalidates token.
        dev_rev = pair_device_factory(fam_b, device_name="Admin Revoke Target")
        with dev_rev.ws_device() as dws:
            dws.send_hello(connection_id="conn-admin-revoke")
            dws.recv_type("hello_ack", timeout=5.0)

            rev = (
                admin.client.admin_revoke_device(dev_rev.device_id)
                .assert_status(200)
                .json()
            )
            assert rev["presence_state"] == "UNPAIRED"

            close_code, _ = dws.wait_for_close(timeout=4.0)
            assert close_code == 4003, f"Expected 4003 DEVICE_UNPAIRED, got {close_code}"

        dev_rev.client.get_device(dev_rev.device_id).assert_error(401)
