"""Tier 1 — F03: Pluggable GuardModule Registry, Capabilities & Runtime Extensions."""

from __future__ import annotations

import uuid

from harness.api_client import GuardianContext, PairedDeviceContext


def test_f03_list_modules_contains_builtin_app_usage_for_guardian_and_device(
    admin_guardian: GuardianContext,
    paired_device: PairedDeviceContext,
) -> None:
    """Both Guardian and Device can list modules and observe built-in `app_usage` enabled."""
    for client in (admin_guardian.client, paired_device.client):
        data = client.list_modules().assert_status(200).json()
        modules = data["modules"]
        assert isinstance(modules, list) and len(modules) >= 1
        app_usage = next((m for m in modules if m.get("id") == "app_usage"), None)
        assert app_usage is not None, f"Built-in app_usage missing from {modules!r}"
        assert app_usage.get("enabled") is True
        assert isinstance(app_usage.get("version"), str) and app_usage["version"]


def test_f03_register_dynamic_extension_module_with_json_schema(
    admin_guardian: GuardianContext,
) -> None:
    """Admin/Owner registers a runtime extension module with JSON Schema `config_schema`."""
    descriptor = {
        "id": "focus_break",
        "name": "Focus Break Reminder",
        "version": "1.0.0",
        "description": "Reminds guarded user to take periodic screen breaks",
        "enabled": True,
        "capabilities": ["focus_break.v1"],
        "config_schema": {
            "type": "object",
            "properties": {
                "interval_min": {"type": "integer", "minimum": 5},
                "strict": {"type": "boolean"},
            },
            "required": ["interval_min"],
        },
        "event_types": ["break_triggered"],
    }

    created = admin_guardian.client.register_module(descriptor).assert_status(201).json()
    assert created["id"] == "focus_break"
    assert created["name"] == "Focus Break Reminder"
    assert created["version"] == "1.0.0"
    assert created["enabled"] is True
    assert "focus_break.v1" in created.get("capabilities", [])

    listing = admin_guardian.client.list_modules().assert_status(200).json()["modules"]
    ids = {m["id"] for m in listing}
    assert {"app_usage", "focus_break"}.issubset(ids)


def test_f03_patch_module_toggles_enabled_and_updates_config_schema(
    admin_guardian: GuardianContext,
) -> None:
    """`PATCH /api/v1/modules/{module_id}` toggles `enabled` and updates `config_schema`."""
    admin_guardian.client.register_module(
        {
            "id": "eye_care",
            "name": "Eye Care Coach",
            "version": "1.0.0",
            "description": "20-20-20 vision reminders",
            "enabled": True,
            "capabilities": ["eye_care.v1"],
            "config_schema": {
                "type": "object",
                "properties": {"remind_min": {"type": "integer"}},
            },
            "event_types": ["eye_rest_due"],
        }
    ).assert_status(201)

    disabled = admin_guardian.client.patch_module(
        "eye_care", enabled=False
    ).assert_status(200).json()
    assert disabled["id"] == "eye_care"
    assert disabled["enabled"] is False

    listed_disabled = next(
        m
        for m in admin_guardian.client.list_modules().assert_status(200).json()["modules"]
        if m["id"] == "eye_care"
    )
    assert listed_disabled["enabled"] is False

    new_schema = {
        "type": "object",
        "properties": {
            "remind_sec": {"type": "integer", "minimum": 60},
            "sound": {"type": "boolean"},
        },
        "required": ["remind_sec"],
    }
    reenabled = admin_guardian.client.patch_module(
        "eye_care",
        enabled=True,
        config_schema=new_schema,
    ).assert_status(200).json()
    assert reenabled["enabled"] is True
    assert reenabled["config_schema"]["properties"]["remind_sec"]["type"] == "integer"

    listed_final = next(
        m
        for m in admin_guardian.client.list_modules().assert_status(200).json()["modules"]
        if m["id"] == "eye_care"
    )
    assert listed_final["enabled"] is True
    assert "remind_sec" in listed_final["config_schema"]["properties"]


def test_f03_valid_extension_config_updates_policy_bundle_and_bumps_version(
    admin_guardian: GuardianContext,
    paired_device: PairedDeviceContext,
) -> None:
    """Schema-valid extension config persists into `PolicyBundle.extension_configs` and bumps `policy_version`."""
    admin_guardian.client.register_module(
        {
            "id": "focus_break",
            "name": "Focus Break Reminder",
            "version": "1.0.0",
            "description": "Periodic break alerts",
            "enabled": True,
            "capabilities": ["focus_break.v1"],
            "config_schema": {
                "type": "object",
                "properties": {
                    "interval_min": {"type": "integer", "minimum": 5},
                    "label": {"type": "string"},
                },
                "required": ["interval_min"],
            },
            "event_types": ["break_triggered"],
        }
    ).assert_status(201)

    baseline = admin_guardian.client.get_policy(
        paired_device.device_id
    ).assert_status(200).json()
    v0 = baseline["policy_version"]

    cfg = {"interval_min": 25, "label": "Pomodoro"}
    updated = admin_guardian.client.put_extension_config(
        paired_device.device_id, "focus_break", cfg
    ).assert_status(200).json()
    assert updated["policy_version"] > v0
    assert updated["config"] == cfg

    device_bundle = paired_device.client.get_policy(
        paired_device.device_id
    ).assert_status(200).json()
    assert device_bundle["policy_version"] == updated["policy_version"]
    assert device_bundle["extension_configs"]["focus_break"] == cfg


def test_f03_extension_event_ingested_and_creates_guardian_alert(
    admin_guardian: GuardianContext,
    paired_device: PairedDeviceContext,
) -> None:
    """Generic extension event ingestion returns `201` and surfaces alert in Guardian alert feed."""
    admin_guardian.client.register_module(
        {
            "id": "focus_break",
            "name": "Focus Break Reminder",
            "version": "1.0.0",
            "description": "Break reminders",
            "enabled": True,
            "capabilities": ["focus_break.v1"],
            "config_schema": {"type": "object", "properties": {}},
            "event_types": ["break_triggered"],
        }
    ).assert_status(201)

    event_id = str(uuid.uuid4())
    ingested = paired_device.client.post_extension_event(
        paired_device.device_id,
        "focus_break",
        "break_triggered",
        severity="warning",
        title="Focus break required",
        payload={"elapsed_min": 45},
        event_id=event_id,
    ).assert_status(201).json()
    assert ingested["event_id"] == event_id
    assert ingested["alert_created"] is True

    alerts_resp = admin_guardian.client.list_alerts(
        admin_guardian.group_id,
        module_id="focus_break",
        device_id=paired_device.device_id,
    ).assert_status(200).json()
    alerts = alerts_resp["alerts"]
    assert len(alerts) >= 1
    assert alerts_resp["unacknowledged_count"] >= 1
    assert any(
        a.get("module_id") == "focus_break"
        and a.get("device_id") == paired_device.device_id
        and a.get("severity") == "warning"
        for a in alerts
    )


def test_f03_ws_hello_negotiates_capability_intersection_for_enabled_modules(
    admin_guardian: GuardianContext,
    paired_device: PairedDeviceContext,
) -> None:
    """WS `hello`/`hello_ack` intersects device capabilities with currently enabled server modules."""
    admin_guardian.client.register_module(
        {
            "id": "focus_break",
            "name": "Focus Break",
            "version": "1.0.0",
            "description": "Enabled dynamic module",
            "enabled": True,
            "capabilities": ["focus_break.v1"],
            "config_schema": {"type": "object", "properties": {}},
            "event_types": ["break_triggered"],
        }
    ).assert_status(201)
    admin_guardian.client.register_module(
        {
            "id": "disabled_ext",
            "name": "Disabled Extension",
            "version": "1.0.0",
            "description": "Disabled dynamic module",
            "enabled": True,
            "capabilities": ["disabled_ext.v1"],
            "config_schema": {"type": "object", "properties": {}},
            "event_types": ["noop"],
        }
    ).assert_status(201)
    admin_guardian.client.patch_module("disabled_ext", enabled=False).assert_status(200)

    modules = admin_guardian.client.list_modules().assert_status(200).json()["modules"]
    app_usage_mod = next((m for m in modules if m.get("id") == "app_usage"), None)
    assert app_usage_mod is not None, (
        "Built-in app_usage module missing from GET /api/v1/modules"
    )
    app_usage_caps = list(app_usage_mod.get("capabilities") or [])
    assert len(app_usage_caps) >= 1, (
        f"Expected app_usage module to advertise >= 1 capability, got {app_usage_mod!r}"
    )

    with paired_device.ws_device() as ws:
        ws.send_hello(
            capabilities=[
                *app_usage_caps,
                "focus_break.v1",
                "disabled_ext.v1",
                "unknown_future.v9",
            ]
        )
        ack = ws.recv_type("hello_ack", timeout=5.0)

    enabled_caps = set(ack["enabled_capabilities"])
    for cap in app_usage_caps:
        assert cap in enabled_caps, (
            f"Expected advertised app_usage capability {cap!r} in enabled_capabilities {enabled_caps!r}"
        )
    assert "focus_break.v1" in enabled_caps
    assert "disabled_ext.v1" not in enabled_caps
    assert "unknown_future.v9" not in enabled_caps
