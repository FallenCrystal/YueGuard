"""Tier 2 M3 responsive layout, offline asset, dark-mode contrast, and recovery tests for F13:
Shared Authentic Material Design 3 System (@yueguard/m3) Across Frontend & Backend.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from contextlib import contextmanager
from typing import TYPE_CHECKING
from urllib.parse import urlparse

import pytest
from playwright.sync_api import BrowserContext, Page

from harness.api_client import GuardianContext
from harness.processes import ServerProcess
from harness.ui_helpers import (
    BrowserAuditCollector,
    assert_light_dark_luminance_flip,
    assert_m3_surface_tokens,
    assert_navigation_bar_layout,
    assert_no_horizontal_overflow,
    assert_surface_container_hierarchy,
    relative_luminance,
    resolve_css_color_on_page,
    wcag_contrast_ratio,
)
from tier2._helpers import (
    ensure_theme_mode,
    find_clickable_nav_destinations,
    login_via_m3_ui,
    wait_for_m3_surface_ready,
)

if TYPE_CHECKING:
    from conftest import AuditedPage

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


@contextmanager
def _fresh_audited_page(
    browser_context_factory: Callable[..., BrowserContext],
):
    ctx = browser_context_factory()
    page = ctx.new_page()
    audit = BrowserAuditCollector(page)
    try:
        yield page, audit
    finally:
        audit.detach()
        try:
            page.close()
        except Exception:
            pass
        try:
            ctx.close()
        except Exception:
            pass


@pytest.mark.ui
def test_f13_zero_horizontal_overflow_across_breakpoints_both_surfaces(
    running_server: ServerProcess,
    admin_guardian: GuardianContext,
    browser_context_factory: Callable[..., BrowserContext],
) -> None:
    """Both /app and /admin render with zero horizontal overflow at Compact, Medium, and Expanded widths."""
    breakpoints = ((390, 844), (768, 1024), (1280, 800))

    for surface_path in ("/app", "/admin"):
        with _fresh_audited_page(browser_context_factory) as (page, audit):
            # Unauthenticated landing / login screen across all 3 breakpoints.
            resp = page.goto(
                f"{running_server.base_url}{surface_path}", wait_until="load"
            )
            assert resp is not None and resp.status == 200
            wait_for_m3_surface_ready(page)
            for width, height in breakpoints:
                page.set_viewport_size({"width": width, "height": height})
                page.wait_for_timeout(100)
                assert_no_horizontal_overflow(page, tolerance_px=0)

            # Authenticate and verify authenticated views + responsive M3 navigation layout.
            page.set_viewport_size({"width": 1280, "height": 800})
            login_via_m3_ui(
                page,
                running_server.base_url,
                surface_path,
                admin_guardian.email,
                admin_guardian.password,
            )

            for width, height in breakpoints:
                page.set_viewport_size({"width": width, "height": height})
                page.wait_for_timeout(150)
                assert_no_horizontal_overflow(page, tolerance_px=0)

                if surface_path == "/app":
                    expected_nav = "bottom_bar" if width < 600 else "rail"
                    assert_navigation_bar_layout(page, expected_nav)
                elif width >= 1200:
                    assert_navigation_bar_layout(page, "drawer")

            audit.assert_clean()


@pytest.mark.ui
def test_f13_zero_external_cdn_requests_and_offline_safe_assets(
    running_server: ServerProcess,
    admin_guardian: GuardianContext,
    browser_context_factory: Callable[..., BrowserContext],
) -> None:
    """Zero external CDN font/icon/script/CSS requests or failed static assets on /, /app, and /admin."""

    def _assert_no_external_dom_tags(page: Page) -> None:
        urls: list[str] = page.evaluate(
            """() => {
                const found = [];
                for (const el of document.querySelectorAll('link[href], script[src]')) {
                    const raw = el.getAttribute('href') || el.getAttribute('src') || '';
                    if (raw) found.push(raw);
                }
                return found;
            }"""
        )
        for raw_url in urls:
            if raw_url.startswith(("http://", "https://", "//")):
                parsed = urlparse(raw_url if "://" in raw_url else f"http:{raw_url}")
                assert (parsed.hostname or "").lower() in _LOOPBACK_HOSTS, (
                    f"External non-loopback asset tag detected: {raw_url!r}"
                )

    for surface_path in ("/", "/app", "/admin"):
        with _fresh_audited_page(browser_context_factory) as (page, audit):
            if surface_path == "/":
                resp = page.goto(f"{running_server.base_url}/", wait_until="load")
                assert resp is not None and resp.status == 200
                wait_for_m3_surface_ready(page)
            else:
                login_via_m3_ui(
                    page,
                    running_server.base_url,
                    surface_path,
                    admin_guardian.email,
                    admin_guardian.password,
                )
                dests = find_clickable_nav_destinations(page)
                assert len(dests) > 0, (
                    f"Expected visible clickable navigation destinations on {surface_path}"
                )
                for idx in range(min(len(dests), 5)):
                    items = find_clickable_nav_destinations(page)
                    if idx >= len(items):
                        break
                    items[idx].click()
                    wait_for_m3_surface_ready(page)
                    page.wait_for_timeout(150)

            _assert_no_external_dom_tags(page)
            assert audit.external_requests == [], (
                f"External requests on {surface_path}: {audit.external_requests!r}"
            )
            assert audit.external_failed_requests == [], (
                f"External failed requests on {surface_path}: {audit.external_failed_requests!r}"
            )
            static_failures = [
                f
                for f in audit.failed_requests
                if f.get("resource_type") in ("stylesheet", "script", "font", "image")
            ]
            assert static_failures == [], (
                f"Failed static asset requests on {surface_path}: {static_failures!r}"
            )
            audit.assert_clean()


@pytest.mark.ui
def test_f13_zero_errors_across_spa_routes_and_m3_tokens_present(
    running_server: ServerProcess,
    admin_guardian: GuardianContext,
    browser_context_factory: Callable[..., BrowserContext],
) -> None:
    """Public `/` and authenticated `/app/*` and `/admin/*` SPA routes load 200 with full M3 tokens and 0 errors."""
    # Phase 1: Public landing `/` unauthenticated, then authenticate on Surface A `/app`.
    with _fresh_audited_page(browser_context_factory) as (page, audit):
        resp_root = page.goto(f"{running_server.base_url}/", wait_until="load")
        assert resp_root is not None and resp_root.status == 200, (
            f"Expected 200 on public route '/', got {resp_root.status if resp_root else None}"
        )
        wait_for_m3_surface_ready(page)
        assert_m3_surface_tokens(page)
        assert len(page.evaluate("() => (document.body.innerText || '').trim()")) > 0
        audit.assert_clean()

        login_via_m3_ui(
            page,
            running_server.base_url,
            "/app",
            admin_guardian.email,
            admin_guardian.password,
        )
        for route in ("/app", "/app/devices", "/app/alerts"):
            resp = page.goto(f"{running_server.base_url}{route}", wait_until="load")
            assert resp is not None and resp.status == 200, (
                f"Expected 200 on SPA route {route}, got {resp.status if resp else None}"
            )
            wait_for_m3_surface_ready(page)
            assert_m3_surface_tokens(page)
            body_text = page.evaluate("() => (document.body.innerText || '').trim()")
            assert len(body_text) > 0, f"Empty rendered body text on SPA route {route}"
        audit.assert_clean()

    # Phase 2: Fresh BrowserContext authenticated on Surface B `/admin`.
    with _fresh_audited_page(browser_context_factory) as (admin_page, admin_audit):
        login_via_m3_ui(
            admin_page,
            running_server.base_url,
            "/admin",
            admin_guardian.email,
            admin_guardian.password,
        )
        for route in ("/admin", "/admin/fleet", "/admin/audit", "/admin/modules"):
            resp = admin_page.goto(
                f"{running_server.base_url}{route}", wait_until="load"
            )
            assert resp is not None and resp.status == 200, (
                f"Expected 200 on SPA route {route}, got {resp.status if resp else None}"
            )
            wait_for_m3_surface_ready(admin_page)
            assert_m3_surface_tokens(admin_page)
            body_text = admin_page.evaluate(
                "() => (document.body.innerText || '').trim()"
            )
            assert len(body_text) > 0, f"Empty rendered body text on SPA route {route}"
        admin_audit.assert_clean()


@pytest.mark.ui
def test_f13_dark_mode_surface_container_hierarchy_and_wcag_contrast(
    running_server: ServerProcess,
    admin_guardian: GuardianContext,
    browser_context_factory: Callable[..., BrowserContext],
) -> None:
    """Dark mode passes tonal surface hierarchy, Light/Dark luminance flip, WCAG contrast, and reload."""
    for surface_path in ("/app", "/admin"):
        with _fresh_audited_page(browser_context_factory) as (page, audit):
            login_via_m3_ui(
                page,
                running_server.base_url,
                surface_path,
                admin_guardian.email,
                admin_guardian.password,
            )

            ensure_theme_mode(page, "light")
            light_colors = assert_m3_surface_tokens(page)["colors"]
            assert_surface_container_hierarchy(light_colors, mode="light", page=page)

            ensure_theme_mode(page, "dark")
            dark_colors = assert_m3_surface_tokens(page)["colors"]
            assert_light_dark_luminance_flip(
                light_colors["--md-sys-color-surface"],
                dark_colors["--md-sys-color-surface"],
                page=page,
            )
            assert_surface_container_hierarchy(dark_colors, mode="dark", page=page)

            # Verify WCAG contrast on core Dark-mode M3 semantic color pairs.
            contrast_checks = (
                ("--md-sys-color-on-primary", "--md-sys-color-primary", 3.0),
                (
                    "--md-sys-color-on-primary-container",
                    "--md-sys-color-primary-container",
                    4.5,
                ),
                ("--md-sys-color-on-error", "--md-sys-color-error", 3.0),
                (
                    "--md-sys-color-on-error-container",
                    "--md-sys-color-error-container",
                    4.5,
                ),
            )
            for fg_tok, bg_tok, min_ratio in contrast_checks:
                fg_css = resolve_css_color_on_page(page, dark_colors[fg_tok])
                bg_css = resolve_css_color_on_page(page, dark_colors[bg_tok])
                ratio = wcag_contrast_ratio(fg_css, bg_css)
                assert ratio >= min_ratio, (
                    f"{surface_path} Dark WCAG contrast failed for {fg_tok} on {bg_tok}: "
                    f"{ratio:.2f} < {min_ratio}"
                )

            # Reload and verify Dark theme persists cleanly.
            page.reload(wait_until="load")
            wait_for_m3_surface_ready(page)
            reloaded_colors = assert_m3_surface_tokens(page)["colors"]
            reloaded_surface = resolve_css_color_on_page(
                page, reloaded_colors["--md-sys-color-surface"]
            )
            assert relative_luminance(reloaded_surface) < 0.25, (
                f"{surface_path} Dark theme did not persist across reload "
                f"(surface={reloaded_surface!r})"
            )
            assert_surface_container_hierarchy(reloaded_colors, mode="dark", page=page)
            audit.assert_clean()


@pytest.mark.ui
def test_f13_corrupted_localstorage_theme_and_seed_recovery(
    running_server: ServerProcess,
    admin_guardian: GuardianContext,
    browser_context_factory: Callable[..., BrowserContext],
) -> None:
    """Corrupted localStorage theme/seed entries recover gracefully to valid M3 tokens with 0 errors."""
    theme_key_re = re.compile(r"theme|mode|color|seed|scheme|m3|dark|pref", re.I)
    auth_key_re = re.compile(
        r"(?:access|refresh|id)?_?token|jwt|auth_state|auth_session", re.I
    )
    corrupt_values = ("{corrupt_json", "#NOTHEX", "invalid-mode-999", "NaN")

    for surface_path in ("/app", "/admin"):
        with _fresh_audited_page(browser_context_factory) as (page, audit):
            login_via_m3_ui(
                page,
                running_server.base_url,
                surface_path,
                admin_guardian.email,
                admin_guardian.password,
            )

            # Guarantee a real Light -> Dark transition before diffing localStorage.
            ensure_theme_mode(page, "light")
            before_storage: dict[str, str] = page.evaluate(
                "() => Object.fromEntries(Object.entries(localStorage))"
            )
            ensure_theme_mode(page, "dark")
            after_storage: dict[str, str] = page.evaluate(
                "() => Object.fromEntries(Object.entries(localStorage))"
            )

            # Identify all mutated or theme/seed-named keys without clobbering auth tokens.
            target_keys: list[str] = []
            for key, val in after_storage.items():
                if auth_key_re.search(key) and not theme_key_re.search(key):
                    continue
                if (
                    key not in before_storage
                    or before_storage.get(key) != val
                    or theme_key_re.search(key)
                ):
                    target_keys.append(key)

            assert len(target_keys) > 0, (
                f"Expected Light->Dark toggle on {surface_path} to persist at least one "
                f"localStorage theme/preference key (before={list(before_storage)!r}, "
                f"after={list(after_storage)!r})"
            )

            for idx, key in enumerate(target_keys):
                bad_val = corrupt_values[idx % len(corrupt_values)]
                page.evaluate(
                    "([k, v]) => localStorage.setItem(k, v)",
                    [key, bad_val],
                )

            audit.reset()
            page.reload(wait_until="load")
            wait_for_m3_surface_ready(page)

            audit.assert_clean()
            tokens = assert_m3_surface_tokens(page)
            resolved_surface = resolve_css_color_on_page(
                page, tokens["colors"]["--md-sys-color-surface"]
            )
            active_mode = "dark" if relative_luminance(resolved_surface) < 0.25 else "light"
            assert_surface_container_hierarchy(
                tokens["colors"], mode=active_mode, page=page
            )
            assert_no_horizontal_overflow(page, tolerance_px=0)


@pytest.mark.ui
def test_f13_exact_599px_vs_600px_navigation_breakpoint_boundary(
    running_server: ServerProcess,
    admin_guardian: GuardianContext,
    audited_page: AuditedPage,
) -> None:
    """Surface A transitions cleanly from M3NavigationBar (<=599px) to M3NavigationRail (>=600px)."""
    page, audit = audited_page
    login_via_m3_ui(
        page,
        running_server.base_url,
        "/app",
        admin_guardian.email,
        admin_guardian.password,
    )

    for width, height, expected_layout in (
        (360, 640, "bottom_bar"),
        (599, 844, "bottom_bar"),
        (600, 844, "rail"),
    ):
        page.set_viewport_size({"width": width, "height": height})
        page.wait_for_timeout(150)
        assert_navigation_bar_layout(page, expected_layout)
        assert_no_horizontal_overflow(page, tolerance_px=0)

    audit.assert_clean()
