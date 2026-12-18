"""Tier 2 boundary, schema validation, and RBAC tests for F03:
Pluggable GuardModule Registry, Capability Negotiation & Runtime Extensions.
"""

from __future__ import annotations

from collections.abc import Callable

from harness.api_client import GuardianContext, PairedDeviceContext, YueGuardAPIClient
from tier2._helpers import JSON_HEADERS


def test_f03_invalid_and_duplicate_module_id_rejected(
    admin_guardian: GuardianContext,
) -> None:
    """Invalid module IDs return 400, duplicate IDs return 409, unknown PATCH returns 404."""
    base_descriptor = {
        "name": "Test Module",
        "version": "1.0.0",
        "description": "Validation probe",
        "enabled": True,
        "capabilities": ["probe.v1"],
        "config_schema": {"type": "object", "properties": {}},
        "event_types": ["probe_event"],
    }

    for bad_id in ("", "../escape", "has spaces", "UPPER-BAD!", "semi;colon"):
        desc = dict(base_descriptor, id=bad_id)
        admin_guardian.client.register_module(desc).assert_error(400)

    # Empty display name rejected.
    admin_guardian.client.register_module(
        dict(base_descriptor, id="valid_mod_noname", name="")
    ).assert_error(400)

    # Duplicate built-in module ID rejected with 409.
    admin_guardian.client.register_module(
        dict(base_descriptor, id="app_usage", name="Duplicate Builtin")
    ).assert_error(409)

    # Register dynamic module once (201), then duplicate ID -> 409.
    dup_desc = dict(
        base_descriptor,
        id="dup_ext_mod",
        name="Dynamic Extension",
        capabilities=["dup_ext_mod.v1"],
    )
    admin_guardian.client.register_module(dup_desc).assert_status(201)
    admin_guardian.client.register_module(dup_desc).assert_error(409)

    # Patching nonexistent module returns 404.
    admin_guardian.client.patch_module(
        "nonexistent_mod_404", enabled=False
    ).assert_error(404)


def test_f03_schema_violating_extension_config_rejected_policy_version_unchanged(
    admin_guardian: GuardianContext,
    paired_device: PairedDeviceContext,
) -> None:
    """Schema-invalid extension configs return 400 without bumping device policy_version."""
    admin_guardian.client.register_module(
        {
            "id": "focus_guard",
            "name": "Focus Guard",
            "version": "1.0.0",
            "description": "Interval focus timer",
            "enabled": True,
            "capabilities": ["focus_guard.v1"],
            "config_schema": {
                "type": "object",
                "required": ["interval_min", "strict_mode"],
                "properties": {
                    "interval_min": {
                        "type": "integer",
                        "minimum": 5,
                        "maximum": 120,
                    },
                    "strict_mode": {"type": "boolean"},
                },
                "additionalProperties": False,
            },
            "event_types": ["focus_triggered"],
        }
    ).assert_status(201)

    v0 = (
        admin_guardian.client.get_policy(paired_device.device_id)
        .assert_status(200)
        .json()["policy_version"]
    )

    invalid_configs = [
        {"interval_min": 25},  # missing required strict_mode
        {"interval_min": "twenty-five", "strict_mode": True},  # wrong type
        {"interval_min": 2, "strict_mode": True},  # below minimum (5)
        {"interval_min": 200, "strict_mode": True},  # above maximum (120)
        {"interval_min": 30, "strict_mode": "yes"},  # wrong boolean type
    ]
    for bad_cfg in invalid_configs:
        admin_guardian.client.put_extension_config(
            paired_device.device_id, "focus_guard", bad_cfg
        ).assert_error(400)

    # Unknown module config -> 404.
    admin_guardian.client.put_extension_config(
        paired_device.device_id, "unknown_mod_xyz", {"a": 1}
    ).assert_error(404)

    # Policy version must remain completely unchanged after all rejected writes.
    v_after_reject = (
        admin_guardian.client.get_policy(paired_device.device_id)
        .assert_status(200)
        .json()["policy_version"]
    )
    assert v_after_reject == v0

    # Positive control: schema-compliant config succeeds and increments policy_version.
    ok_resp = (
        admin_guardian.client.put_extension_config(
            paired_device.device_id,
            "focus_guard",
            {"interval_min": 25, "strict_mode": True},
        )
        .assert_status(200)
        .json()
    )
    assert ok_resp["policy_version"] == v0 + 1


def test_f03_event_on_disabled_or_unknown_module_rejected(
    admin_guardian: GuardianContext,
    paired_device: PairedDeviceContext,
) -> None:
    """Events targeting unknown (404) or disabled modules are rejected with zero leaked alerts."""
    paired_device.client.post_extension_event(
        paired_device.device_id,
        "unknown_mod_404",
        "ping",
        severity="warning",
        title="Ghost event",
    ).assert_error(404)

    admin_guardian.client.register_module(
        {
            "id": "eye_rest",
            "name": "Eye Rest Reminder",
            "version": "1.0.0",
            "description": "Periodic eye break alerts",
            "enabled": True,
            "capabilities": ["eye_rest.v1"],
            "config_schema": {"type": "object", "properties": {}},
            "event_types": ["break_triggered"],
        }
    ).assert_status(201)

    # Sanity check: enabled module accepts events.
    paired_device.client.post_extension_event(
        paired_device.device_id,
        "eye_rest",
        "break_triggered",
        severity="info",
        title="Break started",
    ).assert_status(201)

    # Disable module via PATCH.
    patched = (
        admin_guardian.client.patch_module("eye_rest", enabled=False)
        .assert_status(200)
        .json()
    )
    assert patched["enabled"] is False

    before_cnt = len(
        admin_guardian.client.list_alerts(
            admin_guardian.group_id, module_id="eye_rest"
        )
        .assert_status(200)
        .json()["alerts"]
    )

    # Subsequent event on disabled module must be rejected and create no alert.
    paired_device.client.post_extension_event(
        paired_device.device_id,
        "eye_rest",
        "break_triggered",
        severity="critical",
        title="Must be rejected while disabled",
    ).assert_error((400, 403, 409))

    after_cnt = len(
        admin_guardian.client.list_alerts(
            admin_guardian.group_id, module_id="eye_rest"
        )
        .assert_status(200)
        .json()["alerts"]
    )
    assert after_cnt == before_cnt


def test_f03_unauthorized_roles_cannot_register_patch_or_configure_modules(
    admin_guardian: GuardianContext,
    guardian_factory: Callable[..., GuardianContext],
    paired_device: PairedDeviceContext,
    api_client: YueGuardAPIClient,
) -> None:
    """Enforces 401 for unauth and 403 for device_token, non-owner GUARDIAN, and cross-group callers."""
    admin_guardian.client.register_module(
        {
            "id": "rbac_mod",
            "name": "RBAC Guard Module",
            "version": "1.0.0",
            "description": "Access control test module",
            "enabled": True,
            "capabilities": ["rbac_mod.v1"],
            "config_schema": {"type": "object", "properties": {}},
            "event_types": ["rbac_event"],
        }
    ).assert_status(201)

    probe_mod = {
        "id": "unauth_probe_mod",
        "name": "Unauthorized Module",
        "version": "1.0.0",
        "enabled": True,
        "capabilities": ["unauth_probe_mod.v1"],
        "config_schema": {"type": "object", "properties": {}},
        "event_types": ["ev"],
    }

    # Unauthenticated -> 401.
    api_client.list_modules().assert_error(401)
    api_client.register_module(probe_mod).assert_error(401)
    api_client.patch_module("rbac_mod", enabled=False).assert_error(401)
    api_client.put_extension_config(
        paired_device.device_id, "rbac_mod", {}
    ).assert_error(401)

    # Device token -> 403 on mutations; allowed to read module list (200).
    paired_device.client.register_module(probe_mod).assert_error(403)
    paired_device.client.patch_module("rbac_mod", enabled=False).assert_error(403)
    paired_device.client.put_extension_config(
        paired_device.device_id, "rbac_mod", {}
    ).assert_error(403)
    paired_device.client.list_modules().assert_status(200)

    # Non-owner GUARDIAN member added to admin_guardian's group.
    member_g = guardian_factory(group_name="Member Origin Group")
    admin_guardian.client.add_group_member(
        admin_guardian.group_id, member_g.email, role="GUARDIAN"
    ).assert_status(201)
    member_login = (
        member_g.client.login(member_g.email, member_g.password)
        .assert_status(200)
        .json()
    )
    member_client = member_g.client.with_token(member_login["access_token"])
    me_data = member_client.me().assert_status(200).json()
    me_role = str(me_data.get("user", {}).get("role", "")).upper()
    assert me_role in ("GUARDIAN", "OWNER"), (
        f"Expected GUARDIAN or OWNER role from /auth/me, got {me_data!r}"
    )
    assert not me_data.get("user", {}).get("is_admin")

    # Non-OWNER member added to admin_guardian's group is unconditionally forbidden from adding members.
    member_client.add_group_member(
        admin_guardian.group_id, "blocked_invite@yueguard.test", role="GUARDIAN"
    ).assert_error(403)

    # When /auth/me reflects GUARDIAN role on the joined membership, module mutations are 403.
    if me_role == "GUARDIAN":
        member_client.register_module(probe_mod).assert_error(403)
        member_client.patch_module("rbac_mod", enabled=False).assert_error(403)

    # Cross-group outsider cannot configure or post extension events to foreign devices.
    outsider = guardian_factory(group_name="Outsider Group")
    assert outsider.is_admin is False
    outsider.client.put_extension_config(
        paired_device.device_id, "rbac_mod", {}
    ).assert_error(403)
    outsider.client.post_extension_event(
        paired_device.device_id, "rbac_mod", "rbac_event", title="Cross-tenant event"
    ).assert_error(403)


def test_f03_malformed_config_schema_and_malformed_json_rejected_400(
    admin_guardian: GuardianContext,
) -> None:
    """Malformed JSON Schemas and malformed JSON bodies are rejected with 400 on POST/PATCH."""
    for idx, bad_schema in enumerate(
        (
            "not-a-schema",
            [1, 2, 3],
            {"type": "bogus_type_xyz"},
            {"type": "object", "properties": "not-a-map"},
        )
    ):
        admin_guardian.client.request(
            "POST",
            "/api/v1/modules",
            json_body={
                "id": f"bad_schema_mod_{idx}",
                "name": f"Bad Schema {idx}",
                "version": "1.0.0",
                "enabled": True,
                "capabilities": [f"bad_schema_mod_{idx}.v1"],
                "config_schema": bad_schema,
                "event_types": ["ev"],
            },
        ).assert_error(400)

    # Malformed raw JSON body on POST /api/v1/modules.
    admin_guardian.client.request(
        "POST",
        "/api/v1/modules",
        raw_body=b'{"id":"bad_json',
        headers=JSON_HEADERS,
    ).assert_error(400)

    # Valid module followed by malformed PATCH config_schema payloads via raw request.
    admin_guardian.client.register_module(
        {
            "id": "patch_schema_target",
            "name": "Patch Target",
            "version": "1.0.0",
            "enabled": True,
            "capabilities": ["patch_schema_target.v1"],
            "config_schema": {"type": "object", "properties": {}},
            "event_types": ["ev"],
        }
    ).assert_status(201)

    for bad_patch_schema in ("not-an-object", [1, 2], {"type": "bogus_type"}):
        admin_guardian.client.request(
            "PATCH",
            "/api/v1/modules/patch_schema_target",
            json_body={"config_schema": bad_patch_schema},
        ).assert_error(400)

    # Target module stays registered and healthy.
    modules = admin_guardian.client.list_modules().assert_status(200).json()["modules"]
    assert any(m["id"] == "patch_schema_target" for m in modules)


def test_f03_ws_hello_capability_intersection_degrades_gracefully(
    admin_guardian: GuardianContext,
    paired_device: PairedDeviceContext,
) -> None:
    """WS hello capability negotiation keeps only enabled server capabilities and ignores unknown ones."""
    admin_guardian.client.register_module(
        {
            "id": "cap_on",
            "name": "Enabled Cap",
            "version": "1.0.0",
            "enabled": True,
            "capabilities": ["cap_on.v1"],
            "config_schema": {"type": "object", "properties": {}},
            "event_types": ["ev"],
        }
    ).assert_status(201)
    admin_guardian.client.register_module(
        {
            "id": "cap_off",
            "name": "Disabled Cap",
            "version": "1.0.0",
            "enabled": False,
            "capabilities": ["cap_off.v1"],
            "config_schema": {"type": "object", "properties": {}},
            "event_types": ["ev"],
        }
    ).assert_status(201)

    modules = admin_guardian.client.list_modules().assert_status(200).json()["modules"]
    app_usage_mod = next((m for m in modules if m["id"] == "app_usage"), None)
    assert app_usage_mod is not None, "Built-in app_usage module must be listed in GET /api/v1/modules"
    app_usage_caps = list(app_usage_mod.get("capabilities") or [])
    assert len(app_usage_caps) >= 1, f"Expected app_usage module capabilities, got {app_usage_mod!r}"

    with paired_device.ws_device() as ws:
        ws.send_hello(
            capabilities=[
                *app_usage_caps,
                "cap_on.v1",
                "cap_off.v1",
                "unknown_future.v99",
                "",
            ]
        )
        ack = ws.recv_type("hello_ack", timeout=5.0)
        enabled_caps = ack["enabled_capabilities"]
        for cap in app_usage_caps:
            assert cap in enabled_caps, f"Expected advertised app_usage capability {cap!r} in {enabled_caps!r}"
        assert "cap_on.v1" in enabled_caps
        assert "cap_off.v1" not in enabled_caps
        assert "unknown_future.v99" not in enabled_caps
        assert "" not in enabled_caps

        ws.send_ping(7)
        pong = ws.recv_type("pong", timeout=5.0)
        assert pong["seq"] == 7

    # Empty capability list boundary must succeed cleanly with empty intersection.
    with paired_device.ws_device() as ws_empty:
        ws_empty.send_hello(capabilities=[])
        ack_empty = ws_empty.recv_type("hello_ack", timeout=5.0)
        assert ack_empty["enabled_capabilities"] == []
