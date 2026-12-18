"""Tier 1 — F13: Shared Authentic Material Design 3 System (`@yueguard/m3`) Across Frontend & Backend."""

from __future__ import annotations

from collections.abc import Callable
from typing import TYPE_CHECKING

import pytest
from playwright.sync_api import BrowserContext

from harness.api_client import GuardianContext
from harness.processes import ServerProcess
from harness.ui_helpers import (
    M3_SEED_PRESETS,
    REQUIRED_M3_COLOR_TOKENS,
    REQUIRED_M3_SHAPE_TOKENS,
    REQUIRED_M3_TYPESCALE_TOKENS,
    BrowserAuditCollector,
    assert_light_dark_luminance_flip,
    assert_m3_surface_tokens,
    assert_navigation_bar_layout,
    assert_no_horizontal_overflow,
    assert_surface_container_hierarchy,
    read_m3_color_tokens,
    resolve_css_color_on_page,
)
from tier1._helpers import (
    current_surface_mode,
    locate_four_seed_preset_controls,
    login_surface,
    poll_until,
    toggle_theme_mode,
    wait_layout_settle,
)

if TYPE_CHECKING:
    from conftest import AuditedPage


@pytest.mark.ui
def test_f13_surface_a_computes_all_m3_color_shape_typescale_tokens(
    running_server: ServerProcess,
    admin_guardian: GuardianContext,
    audited_page: AuditedPage,
) -> None:
    """Surface A (`/app`) computes all 21 color, 7 shape, and 15 typescale M3 tokens and surface hierarchy."""
    page, audit = audited_page
    page.set_viewport_size({"width": 1280, "height": 800})

    login_surface(
        page,
        f"{running_server.base_url}/app",
        admin_guardian.email,
        admin_guardian.password,
        select_guardian_role=True,
    )

    tokens = assert_m3_surface_tokens(page)
    assert len(tokens["colors"]) == len(REQUIRED_M3_COLOR_TOKENS)
    assert len(tokens["shapes"]) == len(REQUIRED_M3_SHAPE_TOKENS)
    assert len(tokens["typescales"]) == len(REQUIRED_M3_TYPESCALE_TOKENS)

    mode, _, _ = current_surface_mode(page)
    assert_surface_container_hierarchy(tokens["colors"], mode=mode, page=page)
    audit.assert_clean()


@pytest.mark.ui
def test_f13_surface_b_admin_computes_all_m3_color_shape_typescale_tokens(
    running_server: ServerProcess,
    admin_guardian: GuardianContext,
    audited_page: AuditedPage,
) -> None:
    """Surface B (`/admin`) computes all 21 color, 7 shape, and 15 typescale M3 tokens and surface hierarchy."""
    page, audit = audited_page
    page.set_viewport_size({"width": 1280, "height": 800})

    login_surface(
        page,
        f"{running_server.base_url}/admin",
        admin_guardian.email,
        admin_guardian.password,
    )

    tokens = assert_m3_surface_tokens(page)
    assert len(tokens["colors"]) == len(REQUIRED_M3_COLOR_TOKENS)
    assert len(tokens["shapes"]) == len(REQUIRED_M3_SHAPE_TOKENS)
    assert len(tokens["typescales"]) == len(REQUIRED_M3_TYPESCALE_TOKENS)

    mode, _, _ = current_surface_mode(page)
    assert_surface_container_hierarchy(tokens["colors"], mode=mode, page=page)
    audit.assert_clean()


@pytest.mark.ui
def test_f13_light_dark_toggle_flips_luminance_and_persists_reload_both_surfaces(
    running_server: ServerProcess,
    admin_guardian: GuardianContext,
    browser_context_factory: Callable[..., BrowserContext],
) -> None:
    """Light <-> Dark toggle flips surface luminance, preserves container hierarchy, and persists reload on `/app` & `/admin`."""
    surfaces = (
        (f"{running_server.base_url}/app", True),
        (f"{running_server.base_url}/admin", False),
    )

    for url, select_guardian in surfaces:
        ctx = browser_context_factory(viewport={"width": 1280, "height": 800})
        page = ctx.new_page()
        audit = BrowserAuditCollector(page)
        try:
            login_surface(
                page,
                url,
                admin_guardian.email,
                admin_guardian.password,
                select_guardian_role=select_guardian,
            )
            mode_before, surface_before, _ = current_surface_mode(page)
            colors_before = read_m3_color_tokens(page)
            assert_surface_container_hierarchy(colors_before, mode=mode_before, page=page)

            surface_after = toggle_theme_mode(page, current_mode=mode_before)
            mode_after = "dark" if mode_before == "light" else "light"

            if mode_before == "light":
                assert_light_dark_luminance_flip(surface_before, surface_after, page=page)
            else:
                assert_light_dark_luminance_flip(surface_after, surface_before, page=page)

            colors_after = read_m3_color_tokens(page)
            assert_surface_container_hierarchy(colors_after, mode=mode_after, page=page)

            page.reload(wait_until="domcontentloaded")
            poll_until(
                lambda: (
                    bool(read_m3_color_tokens(page).get("--md-sys-color-surface"))
                    and bool(
                        page.evaluate(
                            "() => document.readyState !== 'loading' && "
                            "(document.body ? document.body.innerText.trim().length > 0 : false)"
                        )
                    )
                ),
                timeout=5.0,
                description=f"--md-sys-color-surface computed after reload on {url}",
            )
            wait_layout_settle(page)
            reloaded_mode, reloaded_surface, _ = current_surface_mode(page)
            assert reloaded_mode == mode_after, (
                f"Theme did not persist across reload on {url}: expected {mode_after}, got {reloaded_mode}"
            )
            if mode_before == "light":
                assert_light_dark_luminance_flip(surface_before, reloaded_surface, page=page)
            else:
                assert_light_dark_luminance_flip(reloaded_surface, surface_before, page=page)

            reloaded_colors = read_m3_color_tokens(page)
            assert_surface_container_hierarchy(reloaded_colors, mode=reloaded_mode, page=page)
            audit.assert_clean()
        finally:
            audit.detach()
            page.close()


@pytest.mark.ui
def test_f13_four_hct_seed_presets_mutate_primary_color_distinctly(
    running_server: ServerProcess,
    admin_guardian: GuardianContext,
    audited_page: AuditedPage,
) -> None:
    """Selecting all 4 HCT seed presets produces 4 distinct valid resolved RGB `--md-sys-color-primary` colors."""
    page, audit = audited_page
    page.set_viewport_size({"width": 1280, "height": 800})

    login_surface(
        page,
        f"{running_server.base_url}/app",
        admin_guardian.email,
        admin_guardian.password,
        select_guardian_role=True,
    )

    controls = locate_four_seed_preset_controls(page)
    assert len(controls) == len(M3_SEED_PRESETS), (
        f"Expected {len(M3_SEED_PRESETS)} HCT seed preset controls on Surface A, found {len(controls)}"
    )

    observed_primaries: list[str] = []
    for ctrl in controls:
        ctrl.click()
        wait_layout_settle(page)
        colors = read_m3_color_tokens(page)
        resolved_primary = resolve_css_color_on_page(
            page, colors["--md-sys-color-primary"]
        )
        observed_primaries.append(resolved_primary)

    assert len(set(observed_primaries)) == len(M3_SEED_PRESETS), (
        f"Expected 4 distinct HCT-computed primary colors across seed presets, got {observed_primaries!r}"
    )
    assert_m3_surface_tokens(page)
    audit.assert_clean()


@pytest.mark.ui
def test_f13_responsive_navigation_breakpoints_and_zero_overflow(
    running_server: ServerProcess,
    admin_guardian: GuardianContext,
    browser_context_factory: Callable[..., BrowserContext],
) -> None:
    """Responsive M3 navigation adapts cleanly across Compact/Medium/Expanded viewports with zero horizontal overflow."""
    # Surface A: Compact (bottom_bar), Medium (rail), Expanded (rail or drawer)
    ctx_a = browser_context_factory(viewport={"width": 1280, "height": 800})
    page_a = ctx_a.new_page()
    audit_a = BrowserAuditCollector(page_a)
    try:
        login_surface(
            page_a,
            f"{running_server.base_url}/app",
            admin_guardian.email,
            admin_guardian.password,
            select_guardian_role=True,
        )

        page_a.set_viewport_size({"width": 390, "height": 844})
        wait_layout_settle(page_a)
        assert_navigation_bar_layout(page_a, "bottom_bar")
        assert_no_horizontal_overflow(page_a)

        page_a.set_viewport_size({"width": 768, "height": 1024})
        wait_layout_settle(page_a)
        assert_navigation_bar_layout(page_a, "rail")
        assert_no_horizontal_overflow(page_a)

        page_a.set_viewport_size({"width": 1280, "height": 800})
        wait_layout_settle(page_a)
        try:
            nav_expanded = assert_navigation_bar_layout(page_a, "rail")
        except AssertionError:
            nav_expanded = assert_navigation_bar_layout(page_a, "drawer")
        assert nav_expanded["width"] >= 48
        assert_no_horizontal_overflow(page_a)
        audit_a.assert_clean()
    finally:
        audit_a.detach()
        page_a.close()

    # Surface B (/admin): Expanded desktop M3NavigationDrawer with zero overflow
    ctx_b = browser_context_factory(viewport={"width": 1280, "height": 800})
    page_b = ctx_b.new_page()
    audit_b = BrowserAuditCollector(page_b)
    try:
        login_surface(
            page_b,
            f"{running_server.base_url}/admin",
            admin_guardian.email,
            admin_guardian.password,
        )
        wait_layout_settle(page_b)
        assert_navigation_bar_layout(page_b, "drawer")
        assert_no_horizontal_overflow(page_b)
        audit_b.assert_clean()
    finally:
        audit_b.detach()
        page_b.close()
