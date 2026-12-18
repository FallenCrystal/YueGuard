"""Self-tests for Playwright Chromium M3 token, color, responsive layout, and audit helpers."""

from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Iterator

import pytest

from conftest import AuditedPage
from harness.ui_helpers import (
    M3_SEED_PRESETS,
    REQUIRED_M3_COLOR_TOKENS,
    REQUIRED_M3_SHAPE_TOKENS,
    REQUIRED_M3_TYPESCALE_LEVELS,
    REQUIRED_M3_TYPESCALE_TOKENS,
    assert_light_dark_luminance_flip,
    assert_m3_surface_tokens,
    assert_navigation_bar_layout,
    assert_no_horizontal_overflow,
    assert_surface_container_hierarchy,
    find_navigation_landmark,
    parse_css_color,
    read_m3_color_tokens,
    relative_luminance,
    resolve_css_color_on_page,
    wcag_contrast_ratio,
)

_M3_FIXTURE_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>YueGuard M3 Self-Test Fixture</title>
<style>
  :root {
    --md-sys-shape-corner-none: 0px;
    --md-sys-shape-corner-extra-small: 4px;
    --md-sys-shape-corner-small: 8px;
    --md-sys-shape-corner-medium: 12px;
    --md-sys-shape-corner-large: 16px;
    --md-sys-shape-corner-extra-large: 28px;
    --md-sys-shape-corner-full: 9999px;

    /* Mix of shorthand and -size M3 typescale tokens to prove non-brittle resolution */
    --md-sys-typescale-display-large: 400 57px/64px sans-serif;
    --md-sys-typescale-display-medium: 400 45px/52px sans-serif;
    --md-sys-typescale-display-small: 400 36px/44px sans-serif;
    --md-sys-typescale-headline-large-size: 32px;
    --md-sys-typescale-headline-medium-size: 28px;
    --md-sys-typescale-headline-small-size: 24px;
    --md-sys-typescale-title-large-font-size: 22px;
    --md-sys-typescale-title-medium-font-size: 16px;
    --md-sys-typescale-title-small-font-size: 14px;
    --md-sys-typescale-body-large-font: 400 16px/24px sans-serif;
    --md-sys-typescale-body-medium-font: 400 14px/20px sans-serif;
    --md-sys-typescale-body-small-font: 400 12px/16px sans-serif;
    --md-sys-typescale-label-large: 500 14px/20px sans-serif;
    --md-sys-typescale-label-medium: 500 12px/16px sans-serif;
    --md-sys-typescale-label-small: 500 11px/16px sans-serif;
  }

  [data-theme="light"] {
    --md-sys-color-primary: #4355B9;
    --md-sys-color-on-primary: #FFFFFF;
    --md-sys-color-primary-container: #DEE0FF;
    --md-sys-color-on-primary-container: #00105C;
    --md-sys-color-secondary: #5B5D72;
    --md-sys-color-secondary-container: #E0E1F9;
    --md-sys-color-tertiary: #77536D;
    --md-sys-color-error: #BA1A1A;
    --md-sys-color-on-error: #FFFFFF;
    --md-sys-color-error-container: #FFDAD6;
    --md-sys-color-on-error-container: #410002;
    --md-sys-color-surface: #FBF8FF;
    --md-sys-color-surface-container-lowest: #FFFFFF;
    --md-sys-color-surface-container-low: #F4F2FA;
    --md-sys-color-surface-container: #EEEDF4;
    --md-sys-color-surface-container-high: #E8E7EF;
    --md-sys-color-surface-container-highest: #E3E1E9;
    --md-sys-color-on-surface: #1B1B21;
    --md-sys-color-on-surface-variant: #46464F;
    --md-sys-color-outline: #767680;
    --md-sys-color-outline-variant: #C6C5D0;
  }

  [data-theme="dark"] {
    --md-sys-color-primary: #BAC3FF;
    --md-sys-color-on-primary: #0B208A;
    --md-sys-color-primary-container: #293CA0;
    --md-sys-color-on-primary-container: #DEE0FF;
    --md-sys-color-secondary: #C3C5DD;
    --md-sys-color-secondary-container: #434659;
    --md-sys-color-tertiary: #E6B9D7;
    --md-sys-color-error: #FFB4AB;
    --md-sys-color-on-error: #690005;
    --md-sys-color-error-container: #93000A;
    --md-sys-color-on-error-container: #FFDAD6;
    --md-sys-color-surface: #121318;
    --md-sys-color-surface-container-lowest: #0D0E13;
    --md-sys-color-surface-container-low: #1B1B21;
    --md-sys-color-surface-container: #1F1F25;
    --md-sys-color-surface-container-high: #292A2F;
    --md-sys-color-surface-container-highest: #34343A;
    --md-sys-color-on-surface: #E4E1E9;
    --md-sys-color-on-surface-variant: #C6C5D0;
    --md-sys-color-outline: #90909A;
    --md-sys-color-outline-variant: #46464F;
  }

  * { box-sizing: border-box; }
  html, body { margin: 0; padding: 0; width: 100%; height: 100%; font-family: sans-serif; }
  #app {
    min-height: 100vh;
    background: var(--md-sys-color-surface);
    color: var(--md-sys-color-on-surface);
    display: flex;
  }
  nav[aria-label="Primary navigation"] {
    background: var(--md-sys-color-surface-container);
  }
  /* Compact < 600px: bottom navigation bar */
  @media (max-width: 599px) {
    nav[aria-label="Primary navigation"] {
      position: fixed;
      left: 0;
      right: 0;
      bottom: 0;
      width: 100%;
      height: 72px;
      display: flex;
      justify-content: space-around;
      align-items: center;
    }
    main { width: 100%; padding: 16px 16px 88px 16px; }
  }
  /* Medium 600px..1023px: navigation rail */
  @media (min-width: 600px) and (max-width: 1023px) {
    nav[aria-label="Primary navigation"] {
      position: fixed;
      left: 0;
      top: 0;
      width: 80px;
      height: 100vh;
      display: flex;
      flex-direction: column;
      align-items: center;
      padding-top: 16px;
    }
    main { margin-left: 80px; width: calc(100% - 80px); padding: 24px; }
  }
  /* Expanded >= 1024px: navigation drawer */
  @media (min-width: 1024px) {
    nav[aria-label="Primary navigation"] {
      position: fixed;
      left: 0;
      top: 0;
      width: 280px;
      height: 100vh;
      display: flex;
      flex-direction: column;
      padding: 24px 16px;
    }
    main { margin-left: 280px; width: calc(100% - 280px); padding: 24px; }
  }
</style>
</head>
<body>
  <div id="app" data-theme="light">
    <nav aria-label="Primary navigation">
      <a href="#home">Home</a>
      <a href="#devices">Devices</a>
    </nav>
    <main>
      <h1>YueGuard M3 Fixture</h1>
      <button id="toggle-theme" type="button">Toggle Theme</button>
      <div id="seed-buttons">
        <button data-seed="#4355B9" type="button">Indigo</button>
        <button data-seed="#3B6939" type="button">Green</button>
        <button data-seed="#006874" type="button">Teal</button>
        <button data-seed="#8B5000" type="button">Amber</button>
      </div>
    </main>
  </div>
  <script>
    const app = document.getElementById("app");
    const savedTheme = localStorage.getItem("yg_theme") || "light";
    app.setAttribute("data-theme", savedTheme);
    const savedSeed = localStorage.getItem("yg_seed");
    if (savedSeed) {
      app.style.setProperty("--md-sys-color-primary", savedSeed);
    }
    document.getElementById("toggle-theme").addEventListener("click", () => {
      const next = app.getAttribute("data-theme") === "light" ? "dark" : "light";
      app.setAttribute("data-theme", next);
      localStorage.setItem("yg_theme", next);
    });
    for (const btn of document.querySelectorAll("[data-seed]")) {
      btn.addEventListener("click", () => {
        const seed = btn.getAttribute("data-seed");
        app.style.setProperty("--md-sys-color-primary", seed);
        localStorage.setItem("yg_seed", seed);
      });
    }
  </script>
</body>
</html>
"""

_MISSING_TOKEN_HTML = """<!doctype html>
<html>
<head><style>:root { --md-sys-color-primary: #4355B9; }</style></head>
<body><main>Incomplete Tokens</main></body>
</html>
"""

_AUDIT_TRIGGER_HTML = """<!doctype html>
<html>
<head><title>Audit Trigger</title></head>
<body>
  <button id="btn-console" onclick="console.error('synthetic-console-boom')">Console Err</button>
  <button id="btn-pageerr" onclick="setTimeout(() => { throw new TypeError('synthetic-pageerror-boom'); }, 0)">Page Err</button>
  <button id="btn-500" onclick="fetch('/trigger-500')">HTTP 500</button>
  <button id="btn-ext" onclick="fetch('http://nonexistent.invalid:1/font.woff2').catch(() => {})">Ext Req</button>
</body>
</html>
"""


_ROOT_SHADOWED_DARK_HTML = """<!doctype html>
<html lang="en" data-theme="light">
<head>
<meta charset="utf-8" />
<style>
  :root {
    --md-sys-color-primary: #4355B9;
    --md-sys-color-on-primary: #FFFFFF;
    --md-sys-color-primary-container: #DEE0FF;
    --md-sys-color-on-primary-container: #00105C;
    --md-sys-color-secondary: #5B5D72;
    --md-sys-color-secondary-container: #E0E1F9;
    --md-sys-color-tertiary: #77536D;
    --md-sys-color-error: #BA1A1A;
    --md-sys-color-on-error: #FFFFFF;
    --md-sys-color-error-container: #FFDAD6;
    --md-sys-color-on-error-container: #410002;
    --md-sys-color-surface: #FFFFFF;
    --md-sys-color-surface-container-lowest: #FFFFFF;
    --md-sys-color-surface-container-low: #F4F2FA;
    --md-sys-color-surface-container: #EEEDF4;
    --md-sys-color-surface-container-high: #E8E7EF;
    --md-sys-color-surface-container-highest: #E3E1E9;
    --md-sys-color-on-surface: #1B1B21;
    --md-sys-color-on-surface-variant: #46464F;
    --md-sys-color-outline: #767680;
    --md-sys-color-outline-variant: #C6C5D0;
  }
  #theme-shell[data-theme="dark"] {
    --md-sys-color-primary: #BAC3FF;
    --md-sys-color-on-primary: #0B208A;
    --md-sys-color-primary-container: #293CA0;
    --md-sys-color-on-primary-container: #DEE0FF;
    --md-sys-color-secondary: #C3C5DD;
    --md-sys-color-secondary-container: #434659;
    --md-sys-color-tertiary: #E6B9D7;
    --md-sys-color-error: #FFB4AB;
    --md-sys-color-on-error: #690005;
    --md-sys-color-error-container: #93000A;
    --md-sys-color-on-error-container: #FFDAD6;
    --md-sys-color-surface: #121318;
    --md-sys-color-surface-container-lowest: #0D0E13;
    --md-sys-color-surface-container-low: #1B1B21;
    --md-sys-color-surface-container: #1F1F25;
    --md-sys-color-surface-container-high: #292A2F;
    --md-sys-color-surface-container-highest: #34343A;
    --md-sys-color-on-surface: #E4E1E9;
    --md-sys-color-on-surface-variant: #C6C5D0;
    --md-sys-color-outline: #90909A;
    --md-sys-color-outline-variant: #46464F;
  }
</style>
</head>
<body>
  <div id="theme-shell" data-theme="dark">
    <main>Dark wrapper overriding :root Light defaults</main>
  </div>
</body>
</html>
"""


@pytest.fixture(scope="module")
def ui_fixture_server() -> Iterator[str]:
    class _H(BaseHTTPRequestHandler):
        def log_message(self, *args: object) -> None:
            return

        def do_GET(self) -> None:
            if self.path == "/m3":
                body = _M3_FIXTURE_HTML.encode("utf-8")
                status, ctype = 200, "text/html; charset=utf-8"
            elif self.path == "/root-shadowed":
                body = _ROOT_SHADOWED_DARK_HTML.encode("utf-8")
                status, ctype = 200, "text/html; charset=utf-8"
            elif self.path == "/incomplete":
                body = _MISSING_TOKEN_HTML.encode("utf-8")
                status, ctype = 200, "text/html; charset=utf-8"
            elif self.path == "/audit":
                body = _AUDIT_TRIGGER_HTML.encode("utf-8")
                status, ctype = 200, "text/html; charset=utf-8"
            elif self.path == "/trigger-500":
                body = b'{"error":{"code":"INTERNAL_ERROR","message":"boom"}}'
                status, ctype = 500, "application/json"
            else:
                body = b"not found"
                status, ctype = 404, "text/plain"

            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _H)
    httpd.block_on_close = False
    port = httpd.server_address[1]
    t = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    t.start()
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        httpd.shutdown()
        httpd.server_close()
        t.join(timeout=2.0)


@pytest.mark.ui
def test_chromium_m3_tokens_root_theme_container_and_missing_failure(
    audited_page: AuditedPage, ui_fixture_server: str
) -> None:
    """Verify real Chromium reads all 21 colors, 7 shapes, 15 typescales across :root + theme container and fails on missing tokens."""
    page, audit = audited_page
    page.goto(f"{ui_fixture_server}/m3", wait_until="networkidle")

    tokens = assert_m3_surface_tokens(page)
    assert len(tokens["colors"]) == 21
    assert len(tokens["shapes"]) == 7
    assert len(tokens["typescales"]) == 15
    audit.assert_clean()

    # Negative verification: page missing required M3 tokens fails loudly.
    page.goto(f"{ui_fixture_server}/incomplete", wait_until="networkidle")
    with pytest.raises(AssertionError, match="Missing .* required M3 color token"):
        assert_m3_surface_tokens(page)


@pytest.mark.ui
def test_css_color_parser_browser_resolution_wcag_luminance_light_dark_and_seeds(
    audited_page: AuditedPage, ui_fixture_server: str
) -> None:
    """Verify CSS color parser, oklch/color-mix browser resolution, WCAG luminance/contrast, Light<->Dark reload persistence, and 4 seed presets."""
    # Pure-Python CSS color parsing across all formats.
    assert parse_css_color("#fff") == (1.0, 1.0, 1.0, 1.0)
    assert parse_css_color("#0008") == pytest.approx((0.0, 0.0, 0.0, 0x88 / 255.0))
    assert parse_css_color("#4355B9") == pytest.approx((67 / 255, 85 / 255, 185 / 255, 1.0))
    assert parse_css_color("#4355B980") == pytest.approx((67 / 255, 85 / 255, 185 / 255, 128 / 255))
    assert parse_css_color("rgb(67, 85, 185)") == pytest.approx((67 / 255, 85 / 255, 185 / 255, 1.0))
    assert parse_css_color("rgba(67, 85, 185, 0.5)") == pytest.approx((67 / 255, 85 / 255, 185 / 255, 0.5))
    assert parse_css_color("rgb(67 85 185 / 50%)") == pytest.approx((67 / 255, 85 / 255, 185 / 255, 0.5))
    assert parse_css_color("color(srgb 0.25 0.5 0.75 / 0.8)") == pytest.approx((0.25, 0.5, 0.75, 0.8))
    with pytest.raises(ValueError):
        parse_css_color("not-a-color")

    assert relative_luminance("#000000") == pytest.approx(0.0)
    assert relative_luminance("#ffffff") == pytest.approx(1.0)
    assert wcag_contrast_ratio("#000000", "#ffffff") == pytest.approx(21.0)

    page, audit = audited_page
    page.goto(f"{ui_fixture_server}/m3", wait_until="networkidle")

    # Browser resolution of modern CSS Color 4 formats (`oklch`, `color-mix`, `hsl`).
    oklch_rgb = resolve_css_color_on_page(page, "oklch(0.5 0.15 260)")
    assert oklch_rgb.startswith("rgb(")
    assert 0.0 < relative_luminance(oklch_rgb) < 1.0
    mix_rgb = resolve_css_color_on_page(page, "color-mix(in srgb, #4355B9 50%, white)")
    assert mix_rgb.startswith("rgb(")
    with pytest.raises(ValueError):
        resolve_css_color_on_page(page, "definitely-not-a-color")

    # Light mode surface container hierarchy & luminance.
    light_colors = read_m3_color_tokens(page)
    assert_surface_container_hierarchy(light_colors, mode="light", page=page)

    # Toggle to Dark mode and reload -> verify persistence + luminance flip + dark hierarchy.
    page.get_by_role("button", name="Toggle Theme").click()
    page.reload(wait_until="networkidle")
    dark_colors = read_m3_color_tokens(page)
    assert_surface_container_hierarchy(dark_colors, mode="dark", page=page)
    l_light, l_dark = assert_light_dark_luminance_flip(
        light_colors["--md-sys-color-surface"],
        dark_colors["--md-sys-color-surface"],
    )
    assert l_light > l_dark

    # Verify all 4 HCT seed presets mutate --md-sys-color-primary cleanly.
    observed_primaries: set[str] = set()
    for seed in M3_SEED_PRESETS:
        page.locator(f'[data-seed="{seed}"]').click()
        cur_primary = read_m3_color_tokens(page)["--md-sys-color-primary"]
        observed_primaries.add(cur_primary.upper())
    assert observed_primaries == {s.upper() for s in M3_SEED_PRESETS}
    audit.assert_clean()


@pytest.mark.ui
def test_responsive_navigation_layouts_and_horizontal_overflow_detection(
    audited_page: AuditedPage, ui_fixture_server: str
) -> None:
    """Verify ARIA navigation geometry across 390x844 (bottom_bar), 768x1024 (rail), 1280x800 (drawer) + overflow detection."""
    page, audit = audited_page
    page.goto(f"{ui_fixture_server}/m3", wait_until="networkidle")

    assert find_navigation_landmark(page).count() == 1

    # Compact 390x844 -> bottom_bar + zero overflow
    page.set_viewport_size({"width": 390, "height": 844})
    assert_navigation_bar_layout(page, "bottom_bar")
    assert_no_horizontal_overflow(page)

    # Medium 768x1024 -> rail + zero overflow
    page.set_viewport_size({"width": 768, "height": 1024})
    assert_navigation_bar_layout(page, "rail")
    assert_no_horizontal_overflow(page)

    # Expanded 1280x800 -> drawer + zero overflow
    page.set_viewport_size({"width": 1280, "height": 800})
    assert_navigation_bar_layout(page, "drawer")
    assert_no_horizontal_overflow(page)
    audit.assert_clean()

    # Negative check: injecting a 2000px-wide element MUST fail assert_no_horizontal_overflow!
    page.evaluate(
        """() => {
            const div = document.createElement("div");
            div.style.width = "2000px";
            div.style.height = "10px";
            document.body.appendChild(div);
        }"""
    )
    with pytest.raises(AssertionError, match="Horizontal overflow detected"):
        assert_no_horizontal_overflow(page)


@pytest.mark.ui
def test_browser_audit_collector_clean_and_error_detection(
    audited_page: AuditedPage, ui_fixture_server: str
) -> None:
    """Verify BrowserAuditCollector catches console.error, pageerror, HTTP 500, and external request failures."""
    page, audit = audited_page
    page.goto(f"{ui_fixture_server}/audit", wait_until="networkidle")
    audit.assert_clean()

    # 1. console.error
    page.locator("#btn-console").click()
    page.wait_for_timeout(100)
    assert any("synthetic-console-boom" in m for m in audit.console_errors)
    with pytest.raises(AssertionError, match="console_errors"):
        audit.assert_clean()
    audit.reset()

    # 2. pageerror
    page.locator("#btn-pageerr").click()
    page.wait_for_timeout(150)
    assert any("synthetic-pageerror-boom" in e for e in audit.page_errors)
    with pytest.raises(AssertionError, match="page_errors"):
        audit.assert_clean()
    audit.reset()

    # 3. HTTP 500
    page.locator("#btn-500").click()
    page.wait_for_timeout(150)
    assert any(e["status"] == 500 for e in audit.server_errors)
    with pytest.raises(AssertionError, match="server_errors"):
        audit.assert_clean()
    audit.reset()

    # 4. External non-localhost request failure
    page.locator("#btn-ext").click()
    page.wait_for_timeout(250)
    assert any("nonexistent.invalid" in r["url"] for r in audit.external_requests)
    assert any(
        "nonexistent.invalid" in r["url"] and isinstance(r["failure"], (str, type(None)))
        for r in audit.external_failed_requests
    )
    with pytest.raises(AssertionError, match="external_requests"):
        audit.assert_clean()


@pytest.mark.ui
def test_m3_contract_constants_and_audited_page_fixture(
    audited_page: AuditedPage,
) -> None:
    """Verify frozen M3 contract token counts/values and AuditedPage attribute + tuple-unpacking API."""
    assert len(REQUIRED_M3_COLOR_TOKENS) == 21
    assert len(REQUIRED_M3_SHAPE_TOKENS) == 7
    assert len(REQUIRED_M3_TYPESCALE_LEVELS) == 15
    assert len(REQUIRED_M3_TYPESCALE_TOKENS) == 15
    assert M3_SEED_PRESETS == ("#4355B9", "#3B6939", "#006874", "#8B5000")

    unpacked_page, unpacked_audit = audited_page
    assert unpacked_page is audited_page.page
    assert unpacked_audit is audited_page.audit
    assert audited_page.context is not None
    unpacked_audit.assert_clean()


@pytest.mark.ui
def test_root_shadowed_theme_container_nan_inf_undefined_var_and_oklch_flip(
    audited_page: AuditedPage, ui_fixture_server: str
) -> None:
    """Regressions (Reviewer 2 #1, Challenger 2 B4/B5, Reviewer 2 polish #1): theme container overrides :root, NaN/Inf rejected, undefined var() rejected, oklch luminance flip."""
    # 1. parse_css_color MUST reject NaN and Inf across all color syntaxes.
    for bad_color in (
        "rgb(nan, 0, 0)",
        "rgb(inf, 0, 0)",
        "rgb(-inf, 0, 0)",
        "rgb(10 20 30 / nan)",
        "rgb(nan%, 0%, 0%)",
        "color(srgb nan 0.4 0.8)",
        "color(srgb inf 0.4 0.8)",
        "color(srgb 0.2 0.4 0.8 / -inf)",
    ):
        with pytest.raises(ValueError):
            parse_css_color(bad_color)

    # 2. Active descendant [data-theme='dark'] MUST override :root Light tokens!
    page, audit = audited_page
    page.goto(f"{ui_fixture_server}/root-shadowed", wait_until="networkidle")
    dark_tokens = read_m3_color_tokens(page)
    assert dark_tokens["--md-sys-color-surface"].lower() == "#121318"
    assert dark_tokens["--md-sys-color-primary"].lower() == "#bac3ff"
    assert_surface_container_hierarchy(dark_tokens, mode="dark", page=page)

    # 3. resolve_css_color_on_page MUST reject undefined var(--missing) and resolve valid theme vars!
    with pytest.raises(ValueError):
        resolve_css_color_on_page(page, "var(--definitely-undefined-token)")
    with pytest.raises(ValueError):
        resolve_css_color_on_page(
            page, "color-mix(in srgb, var(--definitely-undefined-token) 50%, white)"
        )
    assert resolve_css_color_on_page(page, "var(--md-sys-color-primary)") == "rgb(186, 195, 255)"
    assert (
        resolve_css_color_on_page(page, "var(--definitely-undefined-token, #112233)")
        == "rgb(17, 34, 51)"
    )

    # 4. assert_light_dark_luminance_flip accepts page= for modern CSS Color 4 formats.
    l_light, l_dark = assert_light_dark_luminance_flip(
        "oklch(0.97 0.01 260)", "oklch(0.18 0.02 260)", page=page
    )
    assert l_light > 0.5 and l_dark < 0.25
    audit.assert_clean()

