"""Opaque-box Playwright Material Design 3 token, color, layout, and audit helpers."""

from __future__ import annotations

import math
import re
import urllib.parse
from collections.abc import Mapping, Sequence
from typing import Any, Literal

from playwright.sync_api import ConsoleMessage, Error as PlaywrightError, Locator, Page, Request, Response

# Exact 21 required `--md-sys-color-*` tokens from PROJECT.md §5.
REQUIRED_M3_COLOR_TOKENS: tuple[str, ...] = (
    "--md-sys-color-primary",
    "--md-sys-color-on-primary",
    "--md-sys-color-primary-container",
    "--md-sys-color-on-primary-container",
    "--md-sys-color-secondary",
    "--md-sys-color-secondary-container",
    "--md-sys-color-tertiary",
    "--md-sys-color-error",
    "--md-sys-color-on-error",
    "--md-sys-color-error-container",
    "--md-sys-color-on-error-container",
    "--md-sys-color-surface",
    "--md-sys-color-surface-container-lowest",
    "--md-sys-color-surface-container-low",
    "--md-sys-color-surface-container",
    "--md-sys-color-surface-container-high",
    "--md-sys-color-surface-container-highest",
    "--md-sys-color-on-surface",
    "--md-sys-color-on-surface-variant",
    "--md-sys-color-outline",
    "--md-sys-color-outline-variant",
)

# Exact 7 required `--md-sys-shape-corner-*` tokens from PROJECT.md §5.
REQUIRED_M3_SHAPE_TOKENS: tuple[str, ...] = (
    "--md-sys-shape-corner-none",
    "--md-sys-shape-corner-extra-small",
    "--md-sys-shape-corner-small",
    "--md-sys-shape-corner-medium",
    "--md-sys-shape-corner-large",
    "--md-sys-shape-corner-extra-large",
    "--md-sys-shape-corner-full",
)

# Exact 15 Material Design 3 typescale levels from PROJECT.md §5.
REQUIRED_M3_TYPESCALE_LEVELS: tuple[str, ...] = (
    "display-large",
    "display-medium",
    "display-small",
    "headline-large",
    "headline-medium",
    "headline-small",
    "title-large",
    "title-medium",
    "title-small",
    "body-large",
    "body-medium",
    "body-small",
    "label-large",
    "label-medium",
    "label-small",
)

REQUIRED_M3_TYPESCALE_TOKENS: tuple[str, ...] = tuple(
    f"--md-sys-typescale-{lvl}" for lvl in REQUIRED_M3_TYPESCALE_LEVELS
)

# Exact 4 HCT seed color presets from PROJECT.md §5.
M3_SEED_PRESETS: tuple[str, ...] = (
    "#4355B9",
    "#3B6939",
    "#006874",
    "#8B5000",
)

_SURFACE_CONTAINER_LEVELS: tuple[str, ...] = (
    "--md-sys-color-surface-container-lowest",
    "--md-sys-color-surface-container-low",
    "--md-sys-color-surface-container",
    "--md-sys-color-surface-container-high",
    "--md-sys-color-surface-container-highest",
)

_LOCAL_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})

_HEX_RE = re.compile(r"^#([0-9a-fA-F]{3}|[0-9a-fA-F]{4}|[0-9a-fA-F]{6}|[0-9a-fA-F]{8})$")
_RGB_FUNC_RE = re.compile(r"^rgba?\(\s*(.+?)\s*\)$", re.IGNORECASE)
_COLOR_SRGB_RE = re.compile(r"^color\(\s*srgb\s+(.+?)\s*\)$", re.IGNORECASE)


def _clamp01(v: float) -> float:
    if not math.isfinite(v):
        raise ValueError(f"Non-finite CSS color channel value: {v!r}")
    return max(0.0, min(1.0, v))


def _parse_rgb_channel(tok: str) -> float:
    tok = tok.strip()
    if tok.endswith("%"):
        val = float(tok[:-1])
        if not math.isfinite(val):
            raise ValueError(f"Non-finite CSS color percentage: {tok!r}")
        return _clamp01(val / 100.0)
    val = float(tok)
    if not math.isfinite(val):
        raise ValueError(f"Non-finite CSS color channel: {tok!r}")
    return _clamp01(val / 255.0)


def _parse_unit_channel(tok: str) -> float:
    tok = tok.strip()
    if tok.endswith("%"):
        val = float(tok[:-1])
        if not math.isfinite(val):
            raise ValueError(f"Non-finite CSS color percentage: {tok!r}")
        return _clamp01(val / 100.0)
    val = float(tok)
    if not math.isfinite(val):
        raise ValueError(f"Non-finite CSS color channel: {tok!r}")
    return _clamp01(val)


def parse_css_color(value: str) -> tuple[float, float, float, float]:
    """Parse CSS color string into normalized sRGB `(r, g, b, a)` in `[0.0, 1.0]`.

    Supports `#rgb`, `#rgba`, `#rrggbb`, `#rrggbbaa`, legacy comma `rgb()`/`rgba()`,
    CSS Color 4 space/slash `rgb(r g b / a)`/`rgba(r g b / a)`, and `color(srgb r g b / a)`.
    """
    raw = value.strip()
    if not raw:
        raise ValueError(f"Unparseable empty CSS color: {value!r}")

    m_hex = _HEX_RE.match(raw)
    if m_hex:
        h = m_hex.group(1)
        if len(h) == 3:
            r = int(h[0] * 2, 16) / 255.0
            g = int(h[1] * 2, 16) / 255.0
            b = int(h[2] * 2, 16) / 255.0
            return (r, g, b, 1.0)
        if len(h) == 4:
            r = int(h[0] * 2, 16) / 255.0
            g = int(h[1] * 2, 16) / 255.0
            b = int(h[2] * 2, 16) / 255.0
            a = int(h[3] * 2, 16) / 255.0
            return (r, g, b, a)
        if len(h) == 6:
            r = int(h[0:2], 16) / 255.0
            g = int(h[2:4], 16) / 255.0
            b = int(h[4:6], 16) / 255.0
            return (r, g, b, 1.0)
        r = int(h[0:2], 16) / 255.0
        g = int(h[2:4], 16) / 255.0
        b = int(h[4:6], 16) / 255.0
        a = int(h[6:8], 16) / 255.0
        return (r, g, b, a)

    m_rgb = _RGB_FUNC_RE.match(raw)
    if m_rgb:
        inner = m_rgb.group(1)
        try:
            if "," in inner:
                parts = [p.strip() for p in inner.split(",")]
                if len(parts) not in (3, 4):
                    raise ValueError(f"Invalid rgb/rgba color: {value!r}")
                r = _parse_rgb_channel(parts[0])
                g = _parse_rgb_channel(parts[1])
                b = _parse_rgb_channel(parts[2])
                a = _parse_unit_channel(parts[3]) if len(parts) == 4 else 1.0
                return (r, g, b, a)
            if "/" in inner:
                rgb_part, alpha_part = inner.split("/", 1)
                rgb_tokens = rgb_part.split()
                if len(rgb_tokens) != 3:
                    raise ValueError(f"Invalid CSS Color 4 rgb syntax: {value!r}")
                return (
                    _parse_rgb_channel(rgb_tokens[0]),
                    _parse_rgb_channel(rgb_tokens[1]),
                    _parse_rgb_channel(rgb_tokens[2]),
                    _parse_unit_channel(alpha_part),
                )
            rgb_tokens = inner.split()
            if len(rgb_tokens) == 3:
                return (
                    _parse_rgb_channel(rgb_tokens[0]),
                    _parse_rgb_channel(rgb_tokens[1]),
                    _parse_rgb_channel(rgb_tokens[2]),
                    1.0,
                )
        except ValueError as exc:
            raise ValueError(f"Unparseable CSS color: {value!r}") from exc

    m_srgb = _COLOR_SRGB_RE.match(raw)
    if m_srgb:
        inner = m_srgb.group(1)
        try:
            if "/" in inner:
                rgb_part, alpha_part = inner.split("/", 1)
                tokens = rgb_part.split()
                if len(tokens) != 3:
                    raise ValueError(f"Invalid color(srgb ...) syntax: {value!r}")
                return (
                    _parse_unit_channel(tokens[0]),
                    _parse_unit_channel(tokens[1]),
                    _parse_unit_channel(tokens[2]),
                    _parse_unit_channel(alpha_part),
                )
            tokens = inner.split()
            if len(tokens) == 3:
                return (
                    _parse_unit_channel(tokens[0]),
                    _parse_unit_channel(tokens[1]),
                    _parse_unit_channel(tokens[2]),
                    1.0,
                )
        except ValueError as exc:
            raise ValueError(f"Unparseable CSS color: {value!r}") from exc

    raise ValueError(f"Unsupported or invalid CSS color format: {value!r}")


def resolve_css_color_on_page(page: Page, css_expr: str) -> str:
    """Resolve any browser-supported CSS color (`oklch`, `color-mix`, `hsl`, `var(...)`) to `rgb(...)`/`rgba(...)`."""
    rgba = page.evaluate(
        """(expr) => {
            const domDepth = (el) => {
                let d = 0;
                let cur = el;
                while (cur && cur.parentElement) {
                    d++;
                    cur = cur.parentElement;
                }
                return d;
            };

            const findHost = () => {
                const themeEls = [];
                for (const sel of ["[data-theme]", "[data-color-scheme]", "[data-m3-theme]"]) {
                    for (const el of document.querySelectorAll(sel)) {
                        if (el !== document.documentElement) {
                            themeEls.push(el);
                        }
                    }
                }
                if (themeEls.length > 0) {
                    themeEls.sort((a, b) => domDepth(b) - domDepth(a));
                    return themeEls[0];
                }
                for (const sel of ["main", "#root > *", "#root"]) {
                    const el = document.querySelector(sel);
                    if (el) return el;
                }
                return document.body || document.documentElement;
            };

            const makeSentinel = (parentColor) => {
                const wrap = document.createElement("span");
                wrap.style.position = "fixed";
                wrap.style.visibility = "hidden";
                wrap.style.pointerEvents = "none";
                wrap.style.color = parentColor;
                const probe = document.createElement("span");
                probe.style.color = "";
                probe.style.color = expr;
                wrap.appendChild(probe);
                return { wrap, probe };
            };

            const s1 = makeSentinel("rgb(1, 2, 3)");
            if (!s1.probe.style.color) {
                return null;
            }
            const s2 = makeSentinel("rgb(254, 253, 252)");
            const host = findHost();
            if (!host) {
                return null;
            }
            host.appendChild(s1.wrap);
            host.appendChild(s2.wrap);
            let computed = null;
            try {
                const c1 = getComputedStyle(s1.probe).color;
                const c2 = getComputedStyle(s2.probe).color;
                // If computed color depends on the sentinel parent color, the expression
                // fell back to inherited color (e.g. undefined `var(--missing)`).
                if (!c1 || !c2 || c1 !== c2) {
                    return null;
                }
                computed = c1;
            } finally {
                s1.wrap.remove();
                s2.wrap.remove();
            }

            const canvas = document.createElement("canvas");
            canvas.width = 1;
            canvas.height = 1;
            const ctx = canvas.getContext("2d");
            if (!ctx) {
                return null;
            }
            ctx.clearRect(0, 0, 1, 1);
            ctx.fillStyle = computed;
            ctx.fillRect(0, 0, 1, 1);
            const d = ctx.getImageData(0, 0, 1, 1).data;
            return [d[0], d[1], d[2], d[3]];
        }""",
        css_expr,
    )
    if not rgba or len(rgba) != 4:
        raise ValueError(f"Browser could not resolve CSS color expression: {css_expr!r}")
    r, g, b, a = int(rgba[0]), int(rgba[1]), int(rgba[2]), int(rgba[3])
    if a == 255:
        return f"rgb({r}, {g}, {b})"
    return f"rgba({r}, {g}, {b}, {a / 255.0:.4f})"


def relative_luminance(color: str) -> float:
    """Compute exact WCAG 2.1 relative luminance in `[0.0, 1.0]`."""
    r, g, b, _ = parse_css_color(color)

    def _lin(c: float) -> float:
        return c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4

    return 0.2126 * _lin(r) + 0.7152 * _lin(g) + 0.0722 * _lin(b)


def wcag_contrast_ratio(color_a: str, color_b: str) -> float:
    """Compute WCAG 2.1 contrast ratio between two CSS colors (`1.0` to `21.0`)."""
    l1 = relative_luminance(color_a)
    l2 = relative_luminance(color_b)
    lighter = max(l1, l2)
    darker = min(l1, l2)
    return (lighter + 0.05) / (darker + 0.05)


def assert_light_dark_luminance_flip(
    light_surface: str,
    dark_surface: str,
    *,
    min_delta: float = 0.35,
    page: Page | None = None,
) -> tuple[float, float]:
    """Assert authentic Light vs Dark surface luminance flip."""
    norm_light = _normalize_color_str(light_surface, page=page)
    norm_dark = _normalize_color_str(dark_surface, page=page)
    l_light = relative_luminance(norm_light)
    l_dark = relative_luminance(norm_dark)
    assert l_light > 0.5, (
        f"Expected Light mode surface luminance > 0.5, got {l_light:.4f} ({light_surface!r})"
    )
    assert l_dark < 0.25, (
        f"Expected Dark mode surface luminance < 0.25, got {l_dark:.4f} ({dark_surface!r})"
    )
    assert (l_light - l_dark) >= min_delta, (
        f"Expected Light-Dark luminance delta >= {min_delta:.2f}, got "
        f"{l_light - l_dark:.4f} (light={l_light:.4f}, dark={l_dark:.4f})"
    )
    return (l_light, l_dark)


def _normalize_color_str(val: str, page: Page | None = None) -> str:
    try:
        parse_css_color(val)
        return val
    except ValueError:
        if page is not None:
            return resolve_css_color_on_page(page, val)
        raise


def assert_surface_container_hierarchy(
    color_tokens: Mapping[str, str],
    *,
    mode: Literal["light", "dark"],
    page: Page | None = None,
) -> list[float]:
    """Validate M3 tonal surface-container luminance hierarchy and `on-surface` contrast."""
    if mode not in ("light", "dark"):
        raise ValueError(f"Expected mode 'light' or 'dark', got {mode!r}")

    resolved: list[str] = []
    luminances: list[float] = []
    normalized_rgb: set[tuple[int, int, int]] = set()

    for token in _SURFACE_CONTAINER_LEVELS:
        assert token in color_tokens and color_tokens[token].strip(), (
            f"Missing surface container token {token!r}"
        )
        c_str = _normalize_color_str(color_tokens[token], page=page)
        resolved.append(c_str)
        r, g, b, _ = parse_css_color(c_str)
        normalized_rgb.add((round(r * 255), round(g * 255), round(b * 255)))
        luminances.append(relative_luminance(c_str))

    assert len(normalized_rgb) >= 3, (
        f"Expected >= 3 distinct surface-container colors in {mode} mode, "
        f"got {len(normalized_rgb)}: {resolved!r}"
    )

    tol = 1e-4
    if mode == "light":
        for i in range(len(luminances) - 1):
            assert luminances[i] + tol >= luminances[i + 1], (
                f"Light mode surface-container luminance should be non-increasing "
                f"from lowest to highest, got {luminances} ({resolved!r})"
            )
        assert luminances[0] > luminances[-1] + tol, (
            f"Light mode surface-container-lowest ({luminances[0]:.4f}) must be lighter "
            f"than surface-container-highest ({luminances[-1]:.4f})"
        )
    else:
        for i in range(len(luminances) - 1):
            assert luminances[i] <= luminances[i + 1] + tol, (
                f"Dark mode surface-container luminance should be non-decreasing "
                f"from lowest to highest, got {luminances} ({resolved!r})"
            )
        assert luminances[-1] > luminances[0] + tol, (
            f"Dark mode surface-container-highest ({luminances[-1]:.4f}) must be lighter "
            f"than surface-container-lowest ({luminances[0]:.4f})"
        )

    if "--md-sys-color-on-surface" in color_tokens and "--md-sys-color-surface" in color_tokens:
        on_s = _normalize_color_str(color_tokens["--md-sys-color-on-surface"], page=page)
        surf = _normalize_color_str(color_tokens["--md-sys-color-surface"], page=page)
        contrast = wcag_contrast_ratio(on_s, surf)
        assert contrast >= 4.5, (
            f"Expected WCAG contrast >= 4.5 between on-surface ({on_s!r}) and "
            f"surface ({surf!r}) in {mode} mode, got {contrast:.2f}"
        )

    return luminances


_TOKEN_DISCOVERY_JS = """({ rootSelector, colorTokens, shapeTokens, typescaleLevels }) => {
    const countColors = (el) => {
        if (!el) return -1;
        const cs = getComputedStyle(el);
        let n = 0;
        for (const t of colorTokens) {
            if (cs.getPropertyValue(t).trim()) n++;
        }
        return n;
    };

    const domDepth = (el) => {
        let d = 0;
        let cur = el;
        while (cur && cur.parentElement) {
            d++;
            cur = cur.parentElement;
        }
        return d;
    };

    let target = null;
    if (rootSelector) {
        target = document.querySelector(rootSelector);
    } else {
        // Prefer active descendant theme containers BEFORE `:root` (`documentElement`).
        // Because CSS custom properties inherit from `:root`, reading a theme container
        // returns `:root` tokens when only `:root` sets them AND returns overridden
        // Dark/Seed values when a wrapper overrides `:root`.
        const seen = new Set();
        const candidates = [];
        const addEl = (el) => {
            if (el && !seen.has(el)) {
                seen.add(el);
                candidates.push(el);
            }
        };

        const themeEls = [];
        for (const sel of ["[data-theme]", "[data-color-scheme]", "[data-m3-theme]"]) {
            for (const el of document.querySelectorAll(sel)) {
                if (el !== document.documentElement) {
                    themeEls.push(el);
                }
            }
        }
        themeEls.sort((a, b) => domDepth(b) - domDepth(a));
        for (const el of themeEls) {
            addEl(el);
        }

        for (const sel of ["main", "#root > *", "#root", "body"]) {
            for (const el of document.querySelectorAll(sel)) {
                addEl(el);
            }
        }
        addEl(document.documentElement);

        let bestCount = -1;
        for (const el of candidates) {
            const c = countColors(el);
            if (c > bestCount) {
                bestCount = c;
                target = el;
            }
            if (c === colorTokens.length) {
                break;
            }
        }
    }

    if (!target) {
        return { colors: {}, shapes: {}, typescales: {} };
    }

    const cs = getComputedStyle(target);
    const rootCs = getComputedStyle(document.documentElement);
    const readProp = (name) => cs.getPropertyValue(name).trim() || rootCs.getPropertyValue(name).trim();

    const colors = {};
    for (const t of colorTokens) {
        const v = readProp(t);
        if (v) colors[t] = v;
    }

    const shapes = {};
    for (const t of shapeTokens) {
        const v = readProp(t);
        if (v) shapes[t] = v;
    }

    const typescales = {};
    for (const lvl of typescaleLevels) {
        const base = `--md-sys-typescale-${lvl}`;
        const v =
            readProp(base) ||
            readProp(`${base}-size`) ||
            readProp(`${base}-font-size`) ||
            readProp(`${base}-font`);
        if (v) typescales[base] = v;
    }

    return { colors, shapes, typescales };
}"""


def _read_all_m3_tokens(
    page: Page, *, root_selector: str | None = None
) -> dict[str, dict[str, str]]:
    return page.evaluate(
        _TOKEN_DISCOVERY_JS,
        {
            "rootSelector": root_selector,
            "colorTokens": list(REQUIRED_M3_COLOR_TOKENS),
            "shapeTokens": list(REQUIRED_M3_SHAPE_TOKENS),
            "typescaleLevels": list(REQUIRED_M3_TYPESCALE_LEVELS),
        },
    )


def read_m3_color_tokens(
    page: Page, *, root_selector: str | None = None
) -> dict[str, str]:
    return _read_all_m3_tokens(page, root_selector=root_selector)["colors"]


def read_m3_shape_tokens(
    page: Page, *, root_selector: str | None = None
) -> dict[str, str]:
    return _read_all_m3_tokens(page, root_selector=root_selector)["shapes"]


def read_m3_typescale_tokens(
    page: Page, *, root_selector: str | None = None
) -> dict[str, str]:
    return _read_all_m3_tokens(page, root_selector=root_selector)["typescales"]


def assert_m3_surface_tokens(
    page: Page, *, root_selector: str | None = None
) -> dict[str, dict[str, str]]:
    """Assert all 21 M3 color, 7 shape, and 15 typescale tokens exist and colors are valid."""
    tokens = _read_all_m3_tokens(page, root_selector=root_selector)
    colors = tokens["colors"]
    shapes = tokens["shapes"]
    typescales = tokens["typescales"]

    missing_colors = [t for t in REQUIRED_M3_COLOR_TOKENS if not colors.get(t)]
    assert not missing_colors, (
        f"Missing {len(missing_colors)} required M3 color token(s): {missing_colors}"
    )

    invalid_colors: list[tuple[str, str]] = []
    for name in REQUIRED_M3_COLOR_TOKENS:
        val = colors[name]
        try:
            _normalize_color_str(val, page=page)
        except ValueError:
            invalid_colors.append((name, val))
    assert not invalid_colors, (
        f"Invalid CSS color value(s) in M3 color tokens: {invalid_colors}"
    )

    missing_shapes = [t for t in REQUIRED_M3_SHAPE_TOKENS if not shapes.get(t)]
    assert not missing_shapes, (
        f"Missing {len(missing_shapes)} required M3 shape token(s): {missing_shapes}"
    )

    missing_typescales = [t for t in REQUIRED_M3_TYPESCALE_TOKENS if not typescales.get(t)]
    assert not missing_typescales, (
        f"Missing {len(missing_typescales)} required M3 typescale token(s): {missing_typescales}"
    )

    return tokens


def assert_no_horizontal_overflow(
    page: Page, *, tolerance_px: int = 0
) -> dict[str, int]:
    """Assert zero horizontal overflow (`scrollWidth <= innerWidth + tolerance_px`)."""
    metrics: dict[str, int] = page.evaluate(
        """() => ({
            scrollWidth: Math.ceil(document.documentElement.scrollWidth),
            clientWidth: Math.ceil(document.documentElement.clientWidth),
            innerWidth: Math.ceil(window.innerWidth),
            bodyScrollWidth: document.body ? Math.ceil(document.body.scrollWidth) : 0,
        })"""
    )
    assert metrics["scrollWidth"] <= metrics["innerWidth"] + tolerance_px, (
        f"Horizontal overflow detected: scrollWidth={metrics['scrollWidth']}px > "
        f"innerWidth={metrics['innerWidth']}px + tolerance={tolerance_px}px "
        f"(metrics={metrics})"
    )
    return metrics


class BrowserAuditCollector:
    """Captures Playwright page errors, console errors, HTTP 5xx, and external/failed requests."""

    def __init__(self, page: Page) -> None:
        self._page = page
        self._attached = False
        self.page_errors: list[str] = []
        self.console_errors: list[str] = []
        self.server_errors: list[dict[str, Any]] = []
        self.external_requests: list[dict[str, Any]] = []
        self.failed_requests: list[dict[str, Any]] = []
        self.external_failed_requests: list[dict[str, Any]] = []
        self.attach()

    def attach(self) -> "BrowserAuditCollector":
        if self._attached:
            return self
        self._page.on("pageerror", self._on_pageerror)
        self._page.on("console", self._on_console)
        self._page.on("response", self._on_response)
        self._page.on("request", self._on_request)
        self._page.on("requestfailed", self._on_requestfailed)
        self._attached = True
        return self

    def detach(self) -> None:
        if not self._attached:
            return
        self._attached = False
        for event_name, handler in (
            ("pageerror", self._on_pageerror),
            ("console", self._on_console),
            ("response", self._on_response),
            ("request", self._on_request),
            ("requestfailed", self._on_requestfailed),
        ):
            try:
                self._page.remove_listener(event_name, handler)
            except Exception:
                pass

    def reset(self) -> None:
        self.page_errors.clear()
        self.console_errors.clear()
        self.server_errors.clear()
        self.external_requests.clear()
        self.failed_requests.clear()
        self.external_failed_requests.clear()

    @staticmethod
    def _is_external_url(url: str) -> bool:
        parts = urllib.parse.urlsplit(url)
        if parts.scheme not in ("http", "https"):
            return False
        return (parts.hostname or "").lower() not in _LOCAL_HOSTS

    def _on_pageerror(self, err: PlaywrightError) -> None:
        name = getattr(err, "name", None)
        msg = getattr(err, "message", None)
        if name and msg:
            self.page_errors.append(f"{name}: {msg}")
        else:
            self.page_errors.append(str(err))

    def _on_console(self, msg: ConsoleMessage) -> None:
        if msg.type == "error":
            self.console_errors.append(msg.text)

    def _on_response(self, resp: Response) -> None:
        if resp.status >= 500:
            self.server_errors.append(
                {
                    "url": resp.url,
                    "status": resp.status,
                    "status_text": resp.status_text,
                    "resource_type": resp.request.resource_type,
                }
            )

    def _on_request(self, req: Request) -> None:
        if self._is_external_url(req.url):
            self.external_requests.append(
                {
                    "url": req.url,
                    "method": req.method,
                    "resource_type": req.resource_type,
                }
            )

    def _on_requestfailed(self, req: Request) -> None:
        failure: str | None = req.failure
        entry = {
            "url": req.url,
            "method": req.method,
            "resource_type": req.resource_type,
            "failure": failure,
        }
        self.failed_requests.append(entry)
        if self._is_external_url(req.url):
            self.external_failed_requests.append(entry)

    def assert_clean(
        self,
        *,
        allow_external: bool = False,
        ignore_console_patterns: Sequence[str] = (),
    ) -> None:
        filtered_console = [
            msg
            for msg in self.console_errors
            if not any(re.search(pat, msg) for pat in ignore_console_patterns)
        ]
        problems: list[str] = []
        if self.page_errors:
            problems.append(f"page_errors={self.page_errors!r}")
        if filtered_console:
            problems.append(f"console_errors={filtered_console!r}")
        if self.server_errors:
            problems.append(f"server_errors={self.server_errors!r}")
        if not allow_external and self.external_requests:
            problems.append(f"external_requests={self.external_requests!r}")
        if not allow_external and self.external_failed_requests:
            problems.append(
                f"external_failed_requests={self.external_failed_requests!r}"
            )
        assert not problems, "BrowserAuditCollector detected errors: " + "; ".join(problems)

    def __enter__(self) -> "BrowserAuditCollector":
        return self.attach()

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.detach()


def find_navigation_landmark(page: Page) -> Locator:
    """Return opaque-box ARIA `navigation` landmark locator."""
    return page.get_by_role("navigation")


def get_visible_navigation_geometry(page: Page) -> list[dict[str, Any]]:
    """Return bounding boxes and viewport dimensions for all visible ARIA navigation landmarks."""
    return page.evaluate(
        """() => {
            const vw = window.innerWidth;
            const vh = window.innerHeight;
            const els = Array.from(document.querySelectorAll('nav, [role="navigation"]'));
            const result = [];
            for (const el of els) {
                const cs = getComputedStyle(el);
                if (cs.display === "none" || cs.visibility === "hidden" || parseFloat(cs.opacity) === 0) {
                    continue;
                }
                const rect = el.getBoundingClientRect();
                if (rect.width <= 0 || rect.height <= 0) {
                    continue;
                }
                result.push({
                    tag: el.tagName.toLowerCase(),
                    ariaLabel: el.getAttribute("aria-label") || "",
                    x: rect.x,
                    y: rect.y,
                    width: rect.width,
                    height: rect.height,
                    viewportWidth: vw,
                    viewportHeight: vh,
                });
            }
            return result;
        }"""
    )


def assert_navigation_bar_layout(
    page: Page, expected: Literal["bottom_bar", "rail", "drawer"]
) -> dict[str, Any]:
    """Assert visible ARIA navigation geometry matches M3 bottom_bar, rail, or drawer."""
    if expected not in ("bottom_bar", "rail", "drawer"):
        raise ValueError(f"Unsupported expected navigation layout: {expected!r}")

    geoms = get_visible_navigation_geometry(page)
    assert geoms, f"No visible <nav>/[role='navigation'] landmark found (expected {expected!r})"

    for g in geoms:
        x = g["x"]
        y = g["y"]
        w = g["width"]
        h = g["height"]
        vw = g["viewportWidth"]
        vh = g["viewportHeight"]

        if expected == "bottom_bar":
            if w >= 0.7 * vw and h <= 120 and (y + h >= vh - 16 or y >= vh * 0.75):
                return g
        elif expected == "rail":
            if x <= 24 and 48 <= w <= 160 and h >= 0.5 * vh:
                return g
        elif expected == "drawer":
            if x <= 24 and 180 <= w <= 420 and h >= 0.5 * vh:
                return g

    raise AssertionError(
        f"No visible navigation landmark matched M3 layout {expected!r}. "
        f"Observed navigation geometry: {geoms!r}"
    )
