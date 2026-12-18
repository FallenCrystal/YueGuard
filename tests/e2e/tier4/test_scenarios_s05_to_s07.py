"""Tier 4 real-world E2E scenarios S5-S7.

- S5: Dual-surface M3 authentic theming (21 colors, 7 shapes, 15 typescales), Dark reload persistence,
      4 HCT seed presets, Compact/Medium/Expanded responsive navigation & zero horizontal overflow
- S6: Runtime dynamic extension registration -> schema-driven M3 form config -> policy sync ->
      agent event -> Guardian Alert Inbox & Admin Audit Stream
- S7: Offline airplane-mode local quota enforcement + 8-digit HMAC offline unlock + replay rejection +
      idempotent outbox reconciliation into usage analytics
"""

from __future__ import annotations

import re
from collections.abc import Callable

import pytest
from playwright.sync_api import BrowserContext

from harness import (
    AgentProcess,
    BrowserAuditCollector,
    CountingProxy,
    GuardianContext,
    PairedDeviceContext,
    ServerProcess,
    assert_light_dark_luminance_flip,
    assert_m3_surface_tokens,
    assert_navigation_bar_layout,
    assert_no_horizontal_overflow,
    assert_surface_container_hierarchy,
    read_m3_color_tokens,
)
from tier4._helpers import (
    NAV_ALERTS,
    NAV_AUDIT,
    NAV_MODULES,
    assert_navigation_bar_layout_any,
    assert_zero_offline_forwarded_traffic,
    configure_extension_schema_form_ui,
    cycle_all_four_seed_presets,
    enter_guarded_mode_ui,
    event_matches,
    login_surface_ui,
    navigate_to_section_and_settle,
    poll_until,
    spawn_paired_agent,
    switch_theme_mode,
    wait_agent_active,
    wait_agent_policy_version,
    wait_for_spa_ready,
    wait_for_visible_content_text,
    wait_ws_event,
)


@pytest.mark.ui
def test_s05_dual_surface_m3_tokens_dark_persistence_seeds_and_responsive_layouts(
    running_server: ServerProcess,
    admin_guardian: GuardianContext,
    paired_device: PairedDeviceContext,
    browser_context_factory: Callable[..., BrowserContext],
) -> None:
    """S5: Both Surface A (/ & /app) and Surface B (/admin) satisfy authentic M3 tokens, Dark persistence, 4 seeds & responsive breakpoints."""
    assert paired_device.device_id

    # --- Surface A: Unified Guardian + Guarded M3 App (/ & /app) ---
    app_ctx = browser_context_factory(viewport={"width": 1280, "height": 800})
    app_page = app_ctx.new_page()
    with BrowserAuditCollector(app_page) as app_audit:
        app_page.goto(f"{running_server.base_url}/", wait_until="domcontentloaded")
        wait_for_spa_ready(app_page)
        assert_m3_surface_tokens(app_page)

        login_surface_ui(
            app_page,
            running_server.base_url,
            surface="app",
            email=admin_guardian.email,
            password=admin_guardian.password,
            entry_path="/",
        )
        app_page.goto(f"{running_server.base_url}/app", wait_until="domcontentloaded")
        wait_for_spa_ready(app_page)
        assert_m3_surface_tokens(app_page)

        # Light -> Dark + reload persistence + tonal surface container hierarchy.
        app_light = switch_theme_mode(app_page, "light")
        assert_surface_container_hierarchy(app_light, mode="light", page=app_page)

        switch_theme_mode(app_page, "dark")
        app_page.reload(wait_until="domcontentloaded")
        wait_for_spa_ready(app_page)

        app_dark = read_m3_color_tokens(app_page)
        assert_light_dark_luminance_flip(
            app_light["--md-sys-color-surface"],
            app_dark["--md-sys-color-surface"],
            page=app_page,
        )
        assert_surface_container_hierarchy(app_dark, mode="dark", page=app_page)

        # Cycle all 4 HCT seed presets and confirm 4 distinct canonical primary colors.
        app_seeds = cycle_all_four_seed_presets(app_page)
        assert len(set(app_seeds.values())) == 4

        # Responsive M3 breakpoints with zero horizontal overflow.
        app_page.set_viewport_size({"width": 390, "height": 844})
        poll_until(
            lambda: assert_navigation_bar_layout(app_page, "bottom_bar"),
            timeout=2.0,
            desc="Surface A Compact 390x844 M3NavigationBar layout",
        )
        assert_no_horizontal_overflow(app_page)

        app_page.set_viewport_size({"width": 768, "height": 1024})
        poll_until(
            lambda: assert_navigation_bar_layout(app_page, "rail"),
            timeout=2.0,
            desc="Surface A Medium 768x1024 M3NavigationRail layout",
        )
        assert_no_horizontal_overflow(app_page)

        app_page.set_viewport_size({"width": 1280, "height": 800})
        poll_until(
            lambda: assert_navigation_bar_layout_any(app_page, ("rail", "drawer")),
            timeout=2.0,
            desc="Surface A Expanded 1280x800 M3NavigationRail/Drawer layout",
        )
        assert_no_horizontal_overflow(app_page)

        # Exercise Guarded Mode on Surface A at Compact mobile viewport (390x844)
        # per TEST_INFRA.md §4 S5 ("Unified App (/ & /app, Guardian & Guarded modes)").
        guarded_pair_code = (
            admin_guardian.client.create_pairing_token(
                admin_guardian.group_id, ttl_sec=600, label="s5-guarded-ui"
            )
            .assert_status(201)
            .json()["code"]
        )
        app_page.set_viewport_size({"width": 390, "height": 844})
        enter_guarded_mode_ui(app_page, pairing_code=guarded_pair_code)
        assert_m3_surface_tokens(app_page)
        assert_no_horizontal_overflow(app_page)

        app_audit.assert_clean()

    # --- Surface B: Backend M3 Management Console (/admin) ---
    admin_ctx = browser_context_factory(viewport={"width": 1280, "height": 800})
    admin_page = admin_ctx.new_page()
    with BrowserAuditCollector(admin_page) as admin_audit:
        login_surface_ui(
            admin_page,
            running_server.base_url,
            surface="admin",
            email=admin_guardian.email,
            password=admin_guardian.password,
            entry_path="/admin",
        )
        assert_m3_surface_tokens(admin_page)

        # Light -> Dark + reload persistence + tonal hierarchy on /admin.
        admin_light = switch_theme_mode(admin_page, "light")
        assert_surface_container_hierarchy(admin_light, mode="light", page=admin_page)

        switch_theme_mode(admin_page, "dark")
        admin_page.reload(wait_until="domcontentloaded")
        wait_for_spa_ready(admin_page)

        admin_dark = read_m3_color_tokens(admin_page)
        assert_light_dark_luminance_flip(
            admin_light["--md-sys-color-surface"],
            admin_dark["--md-sys-color-surface"],
            page=admin_page,
        )
        assert_surface_container_hierarchy(admin_dark, mode="dark", page=admin_page)

        # All 4 HCT seed presets on /admin.
        admin_seeds = cycle_all_four_seed_presets(admin_page)
        assert len(set(admin_seeds.values())) == 4

        # Desktop M3NavigationDrawer + zero horizontal overflow across all 3 breakpoints.
        admin_page.set_viewport_size({"width": 1280, "height": 800})
        poll_until(
            lambda: assert_navigation_bar_layout(admin_page, "drawer"),
            timeout=2.0,
            desc="Surface B Expanded 1280x800 M3NavigationDrawer layout",
        )
        assert_no_horizontal_overflow(admin_page)

        admin_page.set_viewport_size({"width": 768, "height": 1024})
        poll_until(
            lambda: assert_no_horizontal_overflow(admin_page),
            timeout=2.0,
            desc="Surface B Medium 768x1024 zero horizontal overflow",
        )

        admin_page.set_viewport_size({"width": 390, "height": 844})
        poll_until(
            lambda: assert_no_horizontal_overflow(admin_page),
            timeout=2.0,
            desc="Surface B Compact 390x844 zero horizontal overflow",
        )

        admin_audit.assert_clean()


@pytest.mark.ui
def test_s06_dynamic_extension_schema_form_sync_event_to_guardian_and_admin(
    running_server: ServerProcess,
    admin_guardian: GuardianContext,
    agent_factory: Callable[..., AgentProcess],
    browser_context_factory: Callable[..., BrowserContext],
) -> None:
    """S6: Dynamic focus_break extension -> /admin registry -> /app schema M3 form -> sync -> event -> both UIs."""
    agent, device_id = spawn_paired_agent(
        admin_guardian,
        agent_factory,
        running_server.base_url,
        device_name="S6-Ext-Device",
    )
    v0 = int(agent.control.status().assert_status(200).json()["policy_version"])

    # 1) Register brand-new runtime extension module with JSON Schema (zero backend recompile).
    admin_guardian.client.register_module(
        {
            "id": "focus_break",
            "name": "Focus Break Reminder",
            "version": "1.0.0",
            "description": "Periodic eye-rest reminder extension",
            "enabled": True,
            "capabilities": ["focus_break.v1"],
            "config_schema": {
                "type": "object",
                "required": ["interval_minutes", "reminder_message"],
                "properties": {
                    "interval_minutes": {
                        "type": "integer",
                        "title": "Break Interval Minutes",
                        "minimum": 5,
                        "maximum": 120,
                        "default": 25,
                    },
                    "reminder_message": {
                        "type": "string",
                        "title": "Reminder Message",
                        "default": "Rest your eyes",
                    },
                    "strict_overlay": {
                        "type": "boolean",
                        "title": "Strict Overlay",
                        "default": False,
                    },
                },
            },
            "event_types": ["break_triggered"],
        }
    ).assert_status(201)

    admin_ctx = browser_context_factory(viewport={"width": 1280, "height": 800})
    app_ctx = browser_context_factory(viewport={"width": 1280, "height": 800})
    admin_page = admin_ctx.new_page()
    app_page = app_ctx.new_page()

    with (
        BrowserAuditCollector(admin_page) as admin_audit,
        BrowserAuditCollector(app_page) as app_audit,
    ):
        # 2) Verify dynamic extension renders in /admin Module Registry Console.
        login_surface_ui(
            admin_page,
            running_server.base_url,
            surface="admin",
            email=admin_guardian.email,
            password=admin_guardian.password,
            entry_path="/admin",
        )
        assert_m3_surface_tokens(admin_page)
        modules_view = navigate_to_section_and_settle(
            admin_page, NAV_MODULES, timeout_ms=10000
        )
        assert NAV_MODULES.search(modules_view["heading"])
        module_match = wait_for_visible_content_text(
            admin_page,
            re.compile(r"Focus Break Reminder|focus_break", re.I),
            timeout_ms=10000,
        )
        assert module_match["tag"] not in ("option", "optgroup", "select")

        # 3) Configure focus_break on S6-Ext-Device via schema-driven M3 form in /app.
        login_surface_ui(
            app_page,
            running_server.base_url,
            surface="app",
            email=admin_guardian.email,
            password=admin_guardian.password,
            entry_path="/app",
        )
        assert_m3_surface_tokens(app_page)
        configure_extension_schema_form_ui(
            app_page,
            device_name="S6-Ext-Device",
            device_id=device_id,
            module_id="focus_break",
            module_name_re=re.compile(r"Focus Break Reminder|focus_break", re.I),
            interval_val=30,
            message_val="月宝休息眼睛20秒",
        )

        # 4) Verify REST policy_version incremented, extension_configs saved, and agent synced live.
        policy = (
            admin_guardian.client.get_policy(device_id).assert_status(200).json()
        )
        new_ver = int(policy["policy_version"])
        assert new_ver > v0
        fb_cfg = policy["extension_configs"]["focus_break"]
        assert int(fb_cfg["interval_minutes"]) == 30
        assert fb_cfg["reminder_message"] == "月宝休息眼睛20秒"

        wait_agent_policy_version(agent, new_ver, timeout=6.0)

        # 5) Agent emits focus_break extension event -> Guardian WS, REST Alerts, Admin Audit & both UIs.
        with admin_guardian.ws_guardian() as gws:
            gws.wait_for_snapshot(timeout=5.0)
            since_ws = len(gws.history)

            agent.control.extension_event(
                "focus_break",
                "break_triggered",
                payload={
                    "elapsed_minutes": 30,
                    "severity": "warning",
                    "title": "Focus Break Triggered",
                    "message": "月宝休息眼睛20秒",
                },
            ).assert_status(200, 201)
            agent.control.flush().assert_status(200)

            wait_ws_event(
                gws,
                ("extension.event", "alert.created"),
                lambda m: event_matches(
                    m,
                    device_id=device_id,
                    module_id="focus_break",
                    keywords=("break_triggered",),
                ),
                since_idx=since_ws,
                timeout=6.0,
            )

        poll_until(
            lambda: any(
                event_matches(a, device_id=device_id, module_id="focus_break")
                for a in admin_guardian.client.list_alerts(
                    admin_guardian.group_id, module_id="focus_break"
                )
                .assert_status(200)
                .json()["alerts"]
            ),
            timeout=6.0,
            desc="focus_break alert persisted in Guardian inbox",
        )
        poll_until(
            lambda: any(
                event_matches(e, device_id=device_id, module_id="focus_break")
                for e in admin_guardian.client.admin_audit(
                    module_id="focus_break", device_id=device_id
                )
                .assert_status(200)
                .json()["events"]
            ),
            timeout=6.0,
            desc="focus_break event persisted in Admin audit log",
        )

        # 6) Verify live visibility in Guardian Alerts Inbox (/app) AND Admin Audit Stream (/admin).
        event_text_re = re.compile(
            r"focus_break|break_triggered|Focus Break|月宝休息眼睛", re.I
        )
        emitted_event_re = re.compile(
            r"break_triggered|Focus Break Triggered|月宝休息眼睛", re.I
        )
        app_alerts_view = navigate_to_section_and_settle(
            app_page, NAV_ALERTS, timeout_ms=10000
        )
        assert NAV_ALERTS.search(app_alerts_view["heading"])
        app_event_match = wait_for_visible_content_text(
            app_page, emitted_event_re, timeout_ms=10000
        )
        assert app_event_match["tag"] not in ("option", "optgroup", "select")
        assert event_text_re.search(app_event_match["text"])

        admin_audit_view = navigate_to_section_and_settle(
            admin_page, NAV_AUDIT, timeout_ms=10000
        )
        assert NAV_AUDIT.search(admin_audit_view["heading"])
        admin_event_match = wait_for_visible_content_text(
            admin_page, emitted_event_re, timeout_ms=10000
        )
        assert admin_event_match["tag"] not in ("option", "optgroup", "select")
        assert event_text_re.search(admin_event_match["text"])

        app_audit.assert_clean()
        admin_audit.assert_clean()


def test_s07_offline_airplane_mode_quota_hmac_unlock_replay_reject_and_reconcile(
    server_factory: Callable[..., ServerProcess],
    counting_proxy_factory: Callable[..., CountingProxy],
    guardian_factory: Callable[..., GuardianContext],
    agent_factory: Callable[..., AgentProcess],
) -> None:
    """S7: Airplane-mode local WARN->HARD_BLOCK, 8-digit HMAC unlock, replay rejection & idempotent reconciliation."""
    srv = server_factory(
        env_overrides={
            "YUEGUARD_BATCH_FLUSH_INTERVAL_SEC": "1",
            "YUEGUARD_HEARTBEAT_INTERVAL_SEC": "2",
            "YUEGUARD_HEARTBEAT_TIMEOUT_SEC": "10",
            "YUEGUARD_GRACE_WINDOW_SEC": "5",
        }
    )
    proxy = counting_proxy_factory(srv.host, srv.port)
    guardian = guardian_factory(
        display_name="Offline Guardian",
        group_name="Airplane Mode Family",
        server_url=srv.base_url,
    )
    agent, device_id = spawn_paired_agent(
        guardian,
        agent_factory,
        proxy.base_url,
        device_name="Airplane-Tablet-S7",
    )

    rule = (
        guardian.client.create_policy_rule(
            device_id,
            "app_usage",
            "daily_quota",
            {
                "package_id": "com.game.offlinecraft",
                "daily_limit_sec": 180,
                "weekday_limit_sec": 180,
                "weekend_limit_sec": 180,
                "warn_thresholds_sec": [60],
                "action": "HARD_BLOCK",
            },
        )
        .assert_status(201)
        .json()
    )
    wait_agent_policy_version(agent, int(rule["policy_version"]), timeout=6.0)

    # Guardian generates 8-digit offline HMAC unlock code via public REST API.
    unlock_code = str(
        guardian.client.generate_offline_unlock_code(device_id, duration_bucket_min=15)
        .assert_status(200)
        .json()["code"]
    )
    assert len(unlock_code) == 8 and unlock_code.isascii() and unlock_code.isdigit()

    # Enter airplane mode: synchronously cut network through proxy.
    proxy.cut_network()
    proxy.reset()
    assert proxy.is_network_cut is True
    assert proxy.snapshot().active_connections == 0

    # 100% offline local quota enforcement: ALLOW -> WARN -> HARD_BLOCK.
    sw0 = (
        agent.control.app_switch(
            "com.game.offlinecraft", display_name="Offline Craft", category="games"
        )
        .assert_status(200)
        .json()
    )
    assert sw0["decision"] == "ALLOW"

    t_warn = agent.control.tick(120).assert_status(200).json()
    assert t_warn["decision"] == "WARN"
    assert 120 <= int(t_warn["used_today_sec"]) <= 125
    assert 55 <= int(t_warn["remaining_sec"]) <= 60

    t_block = agent.control.tick(60).assert_status(200).json()
    assert t_block["decision"] == "HARD_BLOCK"
    assert int(t_block["used_today_sec"]) >= 180
    assert int(t_block["remaining_sec"]) == 0

    # Tampered 8-digit code is rejected locally while app stays HARD_BLOCK.
    bad_code = unlock_code[:-1] + str((int(unlock_code[-1]) + 1) % 10)
    agent.control.offline_unlock(bad_code, "com.game.offlinecraft").assert_error(
        (400, 401, 403)
    )
    assert (
        agent.control.app_switch("com.game.offlinecraft", category="games")
        .assert_status(200)
        .json()["decision"]
        == "HARD_BLOCK"
    )

    # Valid 8-digit HMAC code unlocks 100% offline (code FIRST, package_id SECOND).
    agent.control.offline_unlock(unlock_code, "com.game.offlinecraft").assert_status(200)

    # Verify single-use replay rejection immediately while well inside the 300s HMAC slot.
    agent.control.offline_unlock(unlock_code, "com.game.offlinecraft").assert_error(
        (400, 401, 403, 409)
    )

    assert (
        agent.control.app_switch(
            "com.game.offlinecraft", display_name="Offline Craft", category="games"
        )
        .assert_status(200)
        .json()["decision"]
        == "ALLOW"
    )
    agent.control.tick(120).assert_status(200)  # Total offline duration = 300s (300_000 ms).

    # Finalize session into durable outbox.
    agent.control.app_switch(
        "com.android.launcher3", display_name="Launcher", category="system"
    ).assert_status(200)

    assert int(agent.control.status().assert_status(200).json()["outbox_len"]) >= 1
    assert_zero_offline_forwarded_traffic(
        proxy.snapshot(), label="S7 airplane-mode offline enforcement & HMAC unlock"
    )

    # Restore network and verify idempotent outbox reconciliation without double-counting.
    proxy.restore_network()
    wait_agent_active(agent, timeout=10.0)
    if int(agent.control.status().assert_status(200).json().get("outbox_len", 0)) > 0:
        agent.control.flush().assert_status(200)
    poll_until(
        lambda: int(agent.control.status().assert_status(200).json().get("outbox_len", 0))
        == 0,
        timeout=6.0,
        desc="S7 outbox drained after network restore",
    )

    def _reconciled_duration() -> int | None:
        summary = (
            guardian.client.get_usage_summary(device_id, period="daily")
            .assert_status(200)
            .json()
        )
        for app in summary.get("by_app", []):
            if app.get("package_id") == "com.game.offlinecraft":
                dur = int(app.get("duration_ms", 0))
                if dur >= 300_000:
                    return dur
        return None

    first_duration = poll_until(
        _reconciled_duration,
        timeout=8.0,
        desc="reconciled offline craft usage >= 300000ms",
    )
    assert first_duration >= 300_000

    # Second flush must remain strictly idempotent (zero double-counting).
    agent.control.flush().assert_status(200)
    second_summary = (
        guardian.client.get_usage_summary(device_id, period="daily")
        .assert_status(200)
        .json()
    )
    second_duration = next(
        int(a["duration_ms"])
        for a in second_summary["by_app"]
        if a.get("package_id") == "com.game.offlinecraft"
    )
    assert second_duration == first_duration
