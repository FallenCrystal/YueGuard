"""Shared opaque-box test helpers for YueGuard Tier 1 E2E tests.

Strictly opaque-box: interacts ONLY with frozen public REST, WebSocket, SSE,
Agent `/control/*`, Playwright ARIA/CSS-token, and `aapt2` interfaces.
"""

from __future__ import annotations

import json
import re
import time
import uuid
from collections.abc import Callable, Mapping, Sequence
from datetime import datetime, timedelta, timezone
from typing import Any, Literal, TypeVar

from playwright.sync_api import Locator, Page

from harness.api_client import GuardianWSClient, RawWSClient, YueGuardAPIClient
from harness.processes import AgentProcess
from harness.ui_helpers import (
    M3_SEED_PRESETS,
    assert_light_dark_luminance_flip,
    find_navigation_landmark,
    get_visible_navigation_geometry,
    parse_css_color,
    read_m3_color_tokens,
    relative_luminance,
    resolve_css_color_on_page,
)

T = TypeVar("T")

_EMAIL_RE = re.compile(r"email|邮箱|账号", re.I)
_EMAIL_PLACEHOLDER_RE = re.compile(r"email|邮箱|@", re.I)
_LOGIN_SUBMIT_RE = re.compile(
    r"\b(?:sign\s*in|log\s*in|login|submit)\b|登录|进入", re.I
)
_LOGIN_TAB_RE = re.compile(r"\b(?:sign\s*in|log\s*in|login)\b|登录", re.I)
_REGISTER_FIELD_RE = re.compile(
    r"\b(?:display\s*name|confirm\s*password|group\s*name)\b|显示名称|昵称|确认密码|家庭组名",
    re.I,
)
_REGISTER_HEADING_RE = re.compile(
    r"\b(?:create\s*account|sign\s*up|register)\b|创建账号|注册", re.I
)
_GUARDIAN_ROLE_RE = re.compile(
    r"guardian|parent|controller|管控端|守护端|监护|家长", re.I
)
_SETTINGS_NAV_RE = re.compile(r"setting|appearance|theme|preference|设置|外观|主题", re.I)
_DARK_MODE_RE = re.compile(
    r"\b(?:dark(?:\s*(?:mode|theme))?|night\s*(?:mode|theme))\b|深色|暗黑|暗色|夜间",
    re.I,
)
_LIGHT_MODE_RE = re.compile(
    r"\b(?:light(?:\s*(?:mode|theme))?|day\s*(?:mode|theme))\b|浅色|亮色|日间",
    re.I,
)
_THEME_TOGGLE_RE = re.compile(
    r"\b(?:theme(?:\s*mode)?|dark\s*mode|light\s*mode|color\s*mode|appearance)\b|"
    r"切换主题|主题模式|主题|明暗|深浅|深色模式|浅色模式|夜间模式|暗色模式",
    re.I,
)
_SEED_EXCLUDE_RE = re.compile(
    r"主题色|配色|seed|palette|swatch|preset|color\s*scheme|theme\s*color|accent|"
    r"靛蓝|森林绿|蓝绿|琥珀|indigo|forest|teal|amber",
    re.I,
)

_SEED_NAME_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("#4355B9", re.compile(r"4355b9|indigo|\bblue\b|靛蓝|靛青|(?<!海)蓝色", re.I)),
    ("#3B6939", re.compile(r"3b6939|forest|\bgreen\b|森林绿|翠绿|(?<!蓝)绿色", re.I)),
    ("#006874", re.compile(r"006874|teal|cyan|蓝绿|青色|海蓝", re.I)),
    ("#8B5000", re.compile(r"8b5000|amber|orange|warm|琥珀|暖橙|橙色", re.I)),
)


def poll_until(
    predicate: Callable[[], T],
    *,
    timeout: float = 5.0,
    interval: float = 0.05,
    description: str = "condition",
) -> T:
    """Poll `predicate()` until it returns a truthy value or fail with AssertionError."""
    deadline = time.monotonic() + timeout
    last_value: Any = None
    last_exc: Exception | None = None
    while True:
        try:
            result = predicate()
            last_value = result
            last_exc = None
            if result:
                return result
        except Exception as exc:  # noqa: BLE001
            last_exc = exc
        if time.monotonic() >= deadline:
            detail = (
                f"last_exception={last_exc!r}"
                if last_exc is not None
                else f"last_value={last_value!r}"
            )
            raise AssertionError(
                f"Timed out after {timeout:.2f}s waiting for {description} ({detail})"
            )
        time.sleep(interval)


def wait_agent_ready(
    agent: AgentProcess,
    *,
    timeout: float = 10.0,
    require_ws: bool = True,
    min_policy_version: int | None = None,
) -> dict[str, Any]:
    """Wait until `yueguard-agent` is paired, optionally WS-connected, and synced."""
    assert agent.control is not None, "AgentProcess.control is not initialized"

    def _check() -> dict[str, Any] | None:
        resp = agent.control.status()
        if resp.status != 200:
            return None
        data = resp.json()
        if not data.get("paired") or not data.get("device_id"):
            return None
        if require_ws and not data.get("ws_connected"):
            return None
        if min_policy_version is not None:
            if int(data.get("policy_version", -1)) < min_policy_version:
                return None
        return data

    return poll_until(
        _check,
        timeout=timeout,
        interval=0.05,
        description=(
            f"agent ready (require_ws={require_ws}, "
            f"min_policy_version={min_policy_version})"
        ),
    )


def wait_agent_policy_version(
    agent: AgentProcess,
    min_version: int,
    *,
    timeout: float = 6.0,
) -> dict[str, Any]:
    """Wait until `yueguard-agent` reports `policy_version >= min_version`."""
    assert agent.control is not None, "AgentProcess.control is not initialized"

    def _check() -> dict[str, Any] | None:
        resp = agent.control.status()
        if resp.status != 200:
            return None
        data = resp.json()
        if int(data.get("policy_version", -1)) >= min_version:
            return data
        return None

    return poll_until(
        _check,
        timeout=timeout,
        interval=0.05,
        description=f"agent policy_version >= {min_version}",
    )


def wait_agent_outbox_empty(
    agent: AgentProcess,
    *,
    timeout: float = 6.0,
) -> dict[str, Any]:
    """Wait until `yueguard-agent` drains its buffered telemetry outbox."""
    assert agent.control is not None, "AgentProcess.control is not initialized"

    def _check() -> dict[str, Any] | None:
        resp = agent.control.status()
        if resp.status != 200:
            return None
        data = resp.json()
        if data.get("outbox_len") == 0:
            return data
        return None

    return poll_until(
        _check,
        timeout=timeout,
        interval=0.05,
        description="agent outbox_len == 0",
    )


def wait_device_presence(
    client: YueGuardAPIClient,
    device_id: str,
    expected_states: str | Sequence[str],
    *,
    timeout: float = 6.0,
) -> dict[str, Any]:
    """Poll `GET /api/v1/devices/{id}` until `presence_state` is in `expected_states`."""
    targets = (
        {expected_states}
        if isinstance(expected_states, str)
        else set(expected_states)
    )

    def _check() -> dict[str, Any] | None:
        resp = client.get_device(device_id)
        if resp.status != 200:
            return None
        data = resp.json()
        if data.get("presence_state") in targets:
            return data
        return None

    return poll_until(
        _check,
        timeout=timeout,
        interval=0.05,
        description=f"device {device_id} presence_state in {sorted(targets)}",
    )


def extract_field(obj: Mapping[str, Any], *keys: str) -> Any:
    """Search top-level and common nested envelope containers for any of `keys`."""
    containers: list[Mapping[str, Any]] = [obj]
    for nested_key in ("payload", "data", "alert", "unlock_request", "device", "grant"):
        nested = obj.get(nested_key)
        if isinstance(nested, Mapping):
            containers.append(nested)
            for deeper_key in ("alert", "device", "unlock_request", "grant"):
                deeper = nested.get(deeper_key)
                if isinstance(deeper, Mapping):
                    containers.append(deeper)
    for container in containers:
        for key in keys:
            if key in container and container[key] is not None:
                return container[key]
    return None


def extract_event_type(msg: Mapping[str, Any]) -> str:
    """Extract normalized WS/SSE event name."""
    return str(msg.get("type") or msg.get("event") or "")


def extract_alert_type(alert: Mapping[str, Any]) -> str:
    """Extract alert type string from an AlertEnvelope or WS/SSE alert broadcast."""
    val = extract_field(alert, "alert_type", "event_type", "code", "kind")
    if val is not None:
        return str(val)
    for nested_key in ("alert", "payload", "data"):
        nested = alert.get(nested_key)
        if isinstance(nested, Mapping):
            nested_type = nested.get("type")
            if nested_type and nested_type not in ("alert.created", "alert.acknowledged"):
                return str(nested_type)
            deeper_alert = nested.get("alert")
            if isinstance(deeper_alert, Mapping) and deeper_alert.get("type"):
                return str(deeper_alert["type"])
    top_type = alert.get("type")
    if top_type and top_type not in ("alert.created", "alert.acknowledged"):
        return str(top_type)
    return ""


def msg_mentions_device(msg: Mapping[str, Any], device_id: str) -> bool:
    """Return True if a WS/SSE/Webhook message belongs to `device_id`."""
    direct = extract_field(msg, "device_id")
    if direct == device_id:
        return True
    dev = msg.get("device")
    if isinstance(dev, Mapping) and dev.get("id") == device_id:
        return True
    return device_id in json.dumps(msg, sort_keys=True)


def wait_ws_event(
    ws: GuardianWSClient,
    event_type: str,
    predicate: Callable[[dict[str, Any]], bool] | None = None,
    *,
    timeout: float = 5.0,
    start_index: int = 0,
) -> dict[str, Any]:
    """History-aware WS event wait preventing multi-event ordering races.

    Checks already-received `ws.history[start_index:]` first before blocking on
    `ws.wait_for_event(...)`, avoiding timeouts when two broadcast events arrive
    back-to-back in reverse order.
    """

    def _matches(msg: dict[str, Any]) -> bool:
        if msg.get("type") != event_type and msg.get("event") != event_type:
            return False
        return True if predicate is None else bool(predicate(msg))

    for msg in list(ws.history[start_index:]):
        if _matches(msg):
            return msg
    return ws.wait_for_event(event_type, predicate=predicate, timeout=timeout)


def wait_ws_predicate(
    ws: RawWSClient,
    predicate: Callable[[dict[str, Any]], bool],
    *,
    timeout: float = 5.0,
    start_index: int = 0,
) -> dict[str, Any]:
    """History-aware generic WS predicate wait (useful for AdminWSClient)."""
    for msg in list(ws.history[start_index:]):
        if predicate(msg):
            return msg
    return ws.recv_until(predicate, timeout=timeout)


def is_valid_iso8601(value: Any) -> bool:
    """Return True if `value` is a valid ISO-8601 / RFC 3339 timestamp string."""
    if not isinstance(value, str) or not value.strip():
        return False
    try:
        datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
        return True
    except ValueError:
        return False


def iso_utc(dt: datetime) -> str:
    """Format a datetime in UTC RFC 3339 `Z` notation."""
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def make_usage_session_event(
    *,
    package_id: str,
    display_name: str,
    category: str,
    started_at: datetime,
    duration_ms: int,
    termination_reason: str = "app_switched",
    event_id: str | None = None,
) -> dict[str, Any]:
    """Build a canonical opaque-box `app_usage` session TelemetryEnvelope."""
    eid = event_id or str(uuid.uuid4())
    ended_at = started_at + timedelta(milliseconds=duration_ms)
    return {
        "event_id": eid,
        "module_id": "app_usage",
        "event_type": "usage_session_recorded",
        "occurred_at": iso_utc(ended_at),
        "device_wall_time": iso_utc(ended_at),
        "payload": {
            "package_id": package_id,
            "display_name": display_name,
            "category": category,
            "started_at": iso_utc(started_at),
            "ended_at": iso_utc(ended_at),
            "duration_ms": duration_ms,
            "termination_reason": termination_reason,
        },
    }


def wait_layout_settle(page: Page) -> None:
    """Wait two animation frames for CSS media queries & resize observers to settle."""
    page.evaluate(
        "() => new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)))"
    )


def first_visible_locator(candidates: Sequence[Locator]) -> Locator | None:
    """Return the first visible element across `candidates` in STRICT sequential priority order.

    Unlike Playwright's `loc_a.or_(loc_b).first` (which chooses earliest DOM order across
    all branches), this inspects each candidate in the exact order given.
    """
    for loc in candidates:
        count = loc.count()
        for idx in range(count):
            item = loc.nth(idx)
            if item.is_visible():
                return item
    return None


def wait_first_visible_locator(
    candidates: Sequence[Locator],
    *,
    timeout_ms: float = 5000.0,
    poll_interval: float = 0.05,
) -> Locator:
    """Poll `first_visible_locator(candidates)` until a visible locator appears."""
    deadline = time.monotonic() + (timeout_ms / 1000.0)
    while True:
        found = first_visible_locator(candidates)
        if found is not None:
            return found
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"Timed out after {timeout_ms:.0f}ms waiting for any of "
                f"{len(candidates)} prioritized candidate locator(s) to become visible"
            )
        time.sleep(poll_interval)


def get_main_region(page: Page) -> Locator:
    """Return `<main>` / `[role=main]` landmark when present, else `<body>`."""
    main = page.get_by_role("main")
    if main.count() > 0:
        visible_main = first_visible_locator([main])
        if visible_main is not None:
            return visible_main
        return main.first
    return page.locator("body")


def _locator_accessible_text(item: Locator) -> str:
    """Return concatenated accessible attributes, associated labels, and visible text for a locator."""
    try:
        return str(
            item.evaluate(
                """(el) => {
                    const parts = [
                        el.getAttribute('aria-label') || '',
                        el.getAttribute('title') || '',
                        el.innerText || el.textContent || '',
                    ];
                    if (el.labels && el.labels.length) {
                        for (const lbl of el.labels) {
                            parts.push(lbl.innerText || lbl.textContent || '');
                        }
                    }
                    const labelledBy = (el.getAttribute('aria-labelledby') || '').trim();
                    if (labelledBy) {
                        const root = el.getRootNode ? el.getRootNode() : document;
                        for (const id of labelledBy.split(/\\s+/)) {
                            const ref =
                                (root && root.getElementById ? root.getElementById(id) : null) ||
                                document.getElementById(id);
                            if (ref) {
                                parts.push(ref.getAttribute('aria-label') || '');
                                parts.push(ref.innerText || ref.textContent || '');
                            }
                        }
                    }
                    return parts.join(' ');
                }""",
                timeout=500,
            )
        )
    except Exception:
        return ""


def _first_visible_candidate(
    candidates: Sequence[Locator], *, require_enabled: bool = False
) -> Locator | None:
    """Return the first visible (and optionally enabled) element in strict priority order."""
    for loc in candidates:
        count = loc.count()
        for idx in range(count):
            item = loc.nth(idx)
            if not item.is_visible():
                continue
            if require_enabled and not item.is_enabled():
                continue
            return item
    return None


def _is_submit_control(item: Locator) -> bool:
    """Return True if `item` is an HTML form submit button (including default `<button>` inside `<form>`)."""
    try:
        return bool(
            item.evaluate(
                """(el) => {
                    const tag = (el.tagName || '').toLowerCase();
                    const role = (el.getAttribute('role') || '').toLowerCase();
                    const explicitType = (el.getAttribute('type') || '').toLowerCase();
                    if (tag === 'input') {
                        return explicitType === 'submit' || (el.type || '').toLowerCase() === 'submit';
                    }
                    if (tag === 'button') {
                        if (explicitType === 'submit') {
                            return true;
                        }
                        if (role === 'tab' || explicitType === 'button' || explicitType === 'reset') {
                            return false;
                        }
                        return (el.type || '').toLowerCase() === 'submit' && Boolean(el.form || el.closest('form'));
                    }
                    return false;
                }"""
            )
        )
    except Exception:
        return False


def _first_visible_non_submit(candidates: Sequence[Locator]) -> Locator | None:
    """Return the first visible non-submit control across `candidates` in strict priority order."""
    for loc in candidates:
        count = loc.count()
        for idx in range(count):
            item = loc.nth(idx)
            if not item.is_visible():
                continue
            if _is_submit_control(item):
                continue
            return item
    return None


def _last_visible_non_tab(
    loc: Locator, *, require_enabled: bool = False
) -> Locator | None:
    """Return the last visible (and optionally enabled) element in `loc` whose role is not `tab`."""
    count = loc.count()
    for idx in range(count - 1, -1, -1):
        item = loc.nth(idx)
        if not item.is_visible():
            continue
        if require_enabled and not item.is_enabled():
            continue
        if (item.get_attribute("role") or "").lower() == "tab":
            continue
        return item
    return None


def _find_login_submit_once(
    page: Page, *, require_enabled: bool
) -> Locator | None:
    """Search for a login submit control across scoped form, any form, and page tiers."""
    # Priority 1: Scope FIRST to the <form> containing visible password/email inputs.
    forms = page.locator("form")
    for f_idx in range(forms.count()):
        form = forms.nth(f_idx)
        if not form.is_visible():
            continue
        has_visible_cred = (
            first_visible_locator(
                [
                    form.locator('input[type="password"]'),
                    form.locator('input[type="email"]'),
                ]
            )
            is not None
        )
        if not has_visible_cred:
            continue
        scoped_explicit = _first_visible_candidate(
            [
                form.locator('button[type="submit"]'),
                form.locator('input[type="submit"]'),
            ],
            require_enabled=require_enabled,
        )
        if scoped_explicit is not None:
            return scoped_explicit
        scoped_btn = _last_visible_non_tab(
            form.get_by_role("button", name=_LOGIN_SUBMIT_RE),
            require_enabled=require_enabled,
        )
        if scoped_btn is not None:
            return scoped_btn

    # Priority 2: Explicit submit controls in any visible <form>.
    explicit_submit = _first_visible_candidate(
        [
            page.locator('form button[type="submit"]'),
            page.locator('form input[type="submit"]'),
        ],
        require_enabled=require_enabled,
    )
    if explicit_submit is not None:
        return explicit_submit

    # Priority 3: Visible non-tab login button inside any <form>.
    form_btn = _last_visible_non_tab(
        page.locator("form").get_by_role("button", name=_LOGIN_SUBMIT_RE),
        require_enabled=require_enabled,
    )
    if form_btn is not None:
        return form_btn

    # Priority 4: Page-level non-tab login button (last avoids top segmented mode tabs).
    return _last_visible_non_tab(
        page.get_by_role("button", name=_LOGIN_SUBMIT_RE),
        require_enabled=require_enabled,
    )


def _pick_login_submit_button(page: Page, *, timeout_ms: float = 5000.0) -> Locator:
    """Pick the login submit button in strict priority order, preferring enabled buttons."""
    deadline = time.monotonic() + (timeout_ms / 1000.0)
    while True:
        enabled_btn = _find_login_submit_once(page, require_enabled=True)
        if enabled_btn is not None:
            return enabled_btn

        if time.monotonic() >= deadline:
            fallback_btn = _find_login_submit_once(page, require_enabled=False)
            if fallback_btn is not None:
                return fallback_btn
            raise AssertionError(
                f"Timed out after {timeout_ms:.0f}ms waiting for a visible login submit button"
            )
        time.sleep(0.05)


def login_surface(
    page: Page,
    url: str,
    email: str,
    password: str,
    *,
    select_guardian_role: bool = False,
) -> dict[str, Any]:
    """Sign in on Surface A (`/app`) or Surface B (`/admin`) using accessible selectors.

    Returns the JSON body from `POST /api/v1/auth/login` so callers can verify
    browser-held JWTs (e.g. F12 Guarded Mode JWT purge).
    """
    page.goto(url, wait_until="networkidle")
    wait_layout_settle(page)

    email_candidates = [
        page.locator('input[type="email"]'),
        page.get_by_label(_EMAIL_RE),
        page.get_by_placeholder(_EMAIL_PLACEHOLDER_RE),
    ]

    if select_guardian_role and first_visible_locator(email_candidates) is None:
        guardian_btn = first_visible_locator(
            [
                page.get_by_role("button", name=_GUARDIAN_ROLE_RE),
                page.get_by_role("link", name=_GUARDIAN_ROLE_RE),
                page.get_by_role("tab", name=_GUARDIAN_ROLE_RE),
            ]
        )
        if guardian_btn is not None:
            guardian_btn.click()
            wait_layout_settle(page)

    # Detect Register mode even when input[type="email"] IS visible (Register forms also
    # render an email field): switch to Sign In / Login tab if unselected or Register-specific
    # visible fields/headings are currently displayed. Never click a form submit control here.
    unselected_login_tab = _first_visible_non_submit(
        [
            page.get_by_role("tab", name=_LOGIN_TAB_RE, selected=False),
            page.locator('button[aria-pressed="false"]').filter(has_text=_LOGIN_TAB_RE),
        ]
    )
    if unselected_login_tab is not None:
        unselected_login_tab.click()
        wait_layout_settle(page)
    else:
        pw_loc = page.locator('input[type="password"]')
        visible_pw_count = sum(
            1 for i in range(pw_loc.count()) if pw_loc.nth(i).is_visible()
        )
        has_register_fields = (
            first_visible_locator(
                [
                    page.get_by_label(_REGISTER_FIELD_RE),
                    page.get_by_placeholder(_REGISTER_FIELD_RE),
                ]
            )
            is not None
            or visible_pw_count >= 2
            or (
                first_visible_locator(
                    [page.get_by_role("heading", name=_REGISTER_HEADING_RE)]
                )
                is not None
                and first_visible_locator(
                    [page.get_by_role("heading", name=_LOGIN_TAB_RE)]
                )
                is None
            )
        )
        if first_visible_locator(email_candidates) is None or has_register_fields:
            login_tab = _first_visible_non_submit(
                [
                    page.get_by_role("tab", name=_LOGIN_TAB_RE),
                    page.locator('button[aria-pressed="false"]').filter(
                        has_text=_LOGIN_TAB_RE
                    ),
                    page.locator('button[type="button"]').filter(
                        has_text=_LOGIN_TAB_RE
                    ),
                    page.get_by_role("link", name=_LOGIN_TAB_RE),
                    page.get_by_role("button", name=_LOGIN_TAB_RE),
                ]
            )
            if login_tab is not None:
                login_tab.click()
                wait_layout_settle(page)

    email_loc = wait_first_visible_locator(email_candidates)
    email_loc.fill(email)

    password_loc = wait_first_visible_locator(
        [
            page.locator('form input[type="password"]'),
            page.locator('input[type="password"]'),
        ]
    )
    password_loc.fill(password)

    submit_btn = _pick_login_submit_button(page)

    with page.expect_response(
        lambda r: "/api/v1/auth/login" in r.url and r.request.method == "POST"
    ) as resp_info:
        submit_btn.click()

    login_resp = resp_info.value
    assert login_resp.status == 200, (
        f"Expected POST /api/v1/auth/login -> 200 on {url}, got {login_resp.status}"
    )
    page.locator('input[type="password"]').first.wait_for(state="hidden")

    if select_guardian_role:
        # Unified Surface A may present a post-login full-page Role Chooser (e.g. `/mode-select`
        # with "Enter Guardian Mode" / "Enter Guarded Mode") before mounting `<nav>`.
        post_guardian_candidates = [
            page.get_by_role("button", name=_GUARDIAN_ROLE_RE),
            page.get_by_role("link", name=_GUARDIAN_ROLE_RE),
            page.get_by_role("tab", name=_GUARDIAN_ROLE_RE),
        ]

        def _nav_or_guardian_chooser() -> Literal["nav", "chooser"] | None:
            if len(get_visible_navigation_geometry(page)) > 0:
                return "nav"
            if _first_visible_non_submit(post_guardian_candidates) is not None:
                return "chooser"
            return None

        post_state = poll_until(
            _nav_or_guardian_chooser,
            timeout=10.0,
            description=f"visible navigation landmark or post-login Guardian role chooser on {url}",
        )
        if post_state == "chooser":
            post_guardian_btn = _first_visible_non_submit(post_guardian_candidates)
            if post_guardian_btn is not None:
                post_guardian_btn.click()
                wait_layout_settle(page)

    poll_until(
        lambda: len(get_visible_navigation_geometry(page)) > 0,
        timeout=15.0,
        description=f"visible navigation landmark after login on {url}",
    )
    wait_layout_settle(page)
    return login_resp.json()


def browser_storage_contains_any(page: Page, needles: Sequence[str]) -> list[str]:
    """Return any `localStorage`, `sessionStorage`, or `document.cookie` hits."""
    clean_needles = [n for n in needles if n]
    if not clean_needles:
        return []
    return page.evaluate(
        """(needles) => {
            const hits = [];
            const scan = (label, store) => {
                if (!store) return;
                for (let i = 0; i < store.length; i++) {
                    const k = store.key(i);
                    const v = store.getItem(k) || "";
                    for (const n of needles) {
                        if (n && (v.includes(n) || k.includes(n))) {
                            hits.push(`${label}:${k}`);
                        }
                    }
                }
            };
            scan("localStorage", window.localStorage);
            scan("sessionStorage", window.sessionStorage);
            const ck = document.cookie || "";
            for (const n of needles) {
                if (n && ck.includes(n)) hits.push("cookie");
            }
            return hits;
        }""",
        clean_needles,
    )


def click_nav_destination(page: Page, name_pattern: re.Pattern[str]) -> None:
    """Click a navigation destination inside `<nav>` / `[role=navigation]`."""
    nav = find_navigation_landmark(page)
    target = wait_first_visible_locator(
        [
            nav.get_by_role("link", name=name_pattern),
            nav.get_by_role("button", name=name_pattern),
            nav.get_by_role("tab", name=name_pattern),
            nav.get_by_role("menuitem", name=name_pattern),
        ]
    )
    target.click()
    wait_layout_settle(page)


def open_settings_if_available(page: Page) -> bool:
    """Navigate to Settings / Appearance destination if present in `<nav>`."""
    nav = find_navigation_landmark(page)
    for loc in (
        nav.get_by_role("link", name=_SETTINGS_NAV_RE),
        nav.get_by_role("button", name=_SETTINGS_NAV_RE),
        nav.get_by_role("tab", name=_SETTINGS_NAV_RE),
        nav.get_by_role("menuitem", name=_SETTINGS_NAV_RE),
    ):
        for idx in range(loc.count()):
            item = loc.nth(idx)
            if not item.is_visible():
                continue
            if _SEED_EXCLUDE_RE.search(_locator_accessible_text(item)):
                continue
            item.click()
            wait_layout_settle(page)
            return True
    return False


def current_surface_mode(page: Page) -> tuple[Literal["light", "dark"], str, float]:
    """Infer current Light/Dark theme mode from computed `--md-sys-color-surface`."""
    colors = read_m3_color_tokens(page)
    surface_raw = colors.get("--md-sys-color-surface", "")
    assert surface_raw, "--md-sys-color-surface is missing"
    resolved = resolve_css_color_on_page(page, surface_raw)
    lum = relative_luminance(resolved)
    mode: Literal["light", "dark"] = "light" if lum >= 0.5 else "dark"
    return mode, resolved, lum


def _dispose_handle(handle: Any) -> None:
    """Safely dispose a Playwright ElementHandle without aborting sibling cleanup."""
    try:
        handle.dispose()
    except Exception:
        pass


def _collect_theme_toggle_candidates(
    page: Page, target_mode: Literal["light", "dark"]
) -> list[Locator]:
    """Collect visible, enabled, non-seed, non-`<select>` Light/Dark toggle controls in priority order."""
    target_re = _DARK_MODE_RE if target_mode == "dark" else _LIGHT_MODE_RE
    opposite_re = _LIGHT_MODE_RE if target_mode == "dark" else _DARK_MODE_RE
    locator_groups = [
        page.get_by_role("button", name=target_re),
        page.get_by_role("radio", name=target_re),
        page.get_by_role("switch", name=target_re),
        page.get_by_role("checkbox", name=target_re),
        page.get_by_role("option", name=target_re),
        page.get_by_role("menuitem", name=target_re),
        page.get_by_role("switch", name=_THEME_TOGGLE_RE),
        page.get_by_role("checkbox", name=_THEME_TOGGLE_RE),
        page.get_by_role("button", name=_THEME_TOGGLE_RE),
        page.get_by_label(_THEME_TOGGLE_RE),
        page.get_by_role("switch", name=opposite_re),
        page.get_by_role("checkbox", name=opposite_re),
        page.get_by_role("button", name=opposite_re),
    ]
    results: list[Locator] = []
    seen_handles: list[Any] = []
    try:
        for loc in locator_groups:
            count = loc.count()
            for idx in range(count):
                item = loc.nth(idx)
                try:
                    if not item.is_visible() or not item.is_enabled(timeout=500):
                        continue
                except Exception:
                    continue
                if _SEED_EXCLUDE_RE.search(_locator_accessible_text(item)):
                    continue
                try:
                    handle = item.element_handle(timeout=1000)
                except Exception:
                    continue
                if handle is None:
                    continue
                keep = False
                try:
                    is_select = bool(
                        page.evaluate(
                            "(el) => (el.tagName || '').toLowerCase() === 'select'",
                            handle,
                        )
                    )
                    if is_select:
                        continue
                    is_dup = any(
                        page.evaluate("([a, b]) => a === b", [handle, prev])
                        for prev in seen_handles
                    )
                    if is_dup:
                        continue
                    seen_handles.append(handle)
                    keep = True
                    results.append(item)
                finally:
                    if not keep:
                        _dispose_handle(handle)
    finally:
        for handle in seen_handles:
            _dispose_handle(handle)
    return results


def _try_select_theme_option(
    page: Page,
    *,
    target_mode: Literal["light", "dark"],
    before_surface: str,
) -> str | None:
    """Switch Light/Dark via any visible native `<select>` offering both Light and Dark options."""
    target_re = _DARK_MODE_RE if target_mode == "dark" else _LIGHT_MODE_RE
    selects = page.locator("select")
    for s_idx in range(selects.count()):
        sel = selects.nth(s_idx)
        try:
            if not sel.is_visible() or not sel.is_enabled(timeout=500):
                continue
            options_meta: list[dict[str, Any]] = sel.evaluate(
                """(el) => Array.from(el.options).map((opt, idx) => ({
                    index: idx,
                    value: opt.value || '',
                    text: (opt.label || opt.textContent || '').trim(),
                    disabled: Boolean(opt.disabled),
                }))""",
                timeout=1000,
            )
        except Exception:
            continue
        has_light = any(
            not o["disabled"]
            and _LIGHT_MODE_RE.search(f"{o['text']} {o['value']}")
            and not _SEED_EXCLUDE_RE.search(f"{o['text']} {o['value']}")
            for o in options_meta
        )
        has_dark = any(
            not o["disabled"]
            and _DARK_MODE_RE.search(f"{o['text']} {o['value']}")
            and not _SEED_EXCLUDE_RE.search(f"{o['text']} {o['value']}")
            for o in options_meta
        )
        if not (has_light and has_dark):
            continue
        target_opt = next(
            (
                o
                for o in options_meta
                if not o["disabled"]
                and target_re.search(f"{o['text']} {o['value']}")
                and not _SEED_EXCLUDE_RE.search(f"{o['text']} {o['value']}")
            ),
            None,
        )
        if target_opt is None:
            continue
        try:
            if target_opt["value"]:
                sel.select_option(value=target_opt["value"], timeout=2000)
            else:
                sel.select_option(index=int(target_opt["index"]), timeout=2000)
        except Exception:
            continue
        wait_layout_settle(page)
        after_mode, after_surface, _ = current_surface_mode(page)
        if after_mode == target_mode and after_surface != before_surface:
            return after_surface
    return None


def _try_switch_theme_on_current_view(
    page: Page,
    *,
    target_mode: Literal["light", "dark"],
    before_surface: str,
) -> str | None:
    target_re = _DARK_MODE_RE if target_mode == "dark" else _LIGHT_MODE_RE
    opposite_re = _LIGHT_MODE_RE if target_mode == "dark" else _DARK_MODE_RE

    # Handle native <select> theme pickers deterministically before clicking buttons.
    selected_surface = _try_select_theme_option(
        page, target_mode=target_mode, before_surface=before_surface
    )
    if selected_surface is not None:
        return selected_surface

    candidates = _collect_theme_toggle_candidates(page, target_mode)
    tried_handles: list[Any] = []
    try:
        for control in candidates:
            try:
                if not control.is_visible() or not control.is_enabled(timeout=500):
                    continue
                # Capture the concrete DOM handle BEFORE click 1 so 3-state buttons whose
                # accessible label mutates (e.g. "Theme: System" -> "Light" -> "Dark") can
                # receive subsequent clicks on the exact same DOM node.
                handle = control.element_handle(timeout=1000)
            except Exception:
                continue
            if handle is None:
                continue
            keep = False
            try:
                already_tried = any(
                    page.evaluate("([a, b]) => a === b", [handle, prev])
                    for prev in tried_handles
                )
                if already_tried:
                    continue
                tried_handles.append(handle)
                keep = True
            finally:
                if not keep:
                    _dispose_handle(handle)

            try:
                handle.click(timeout=2000)
            except Exception:
                continue
            wait_layout_settle(page)
            after_mode, after_surface, _ = current_surface_mode(page)
            if after_mode == target_mode and after_surface != before_surface:
                return after_surface

            # Clicking a trigger may reveal a popover-hosted native <select> or menu/switch options.
            selected_surface = _try_select_theme_option(
                page, target_mode=target_mode, before_surface=before_surface
            )
            if selected_surface is not None:
                return selected_surface

            # Iterate EVERY visible enabled revealed match across menu/option/radio/switch/checkbox/button,
            # skipping seed controls (e.g. "Dark Indigo") and already-tried controls.
            revealed_groups = [
                page.get_by_role("menuitem", name=target_re),
                page.get_by_role("option", name=target_re),
                page.get_by_role("radio", name=target_re),
                page.get_by_role("switch", name=target_re),
                page.get_by_role("checkbox", name=target_re),
                page.get_by_role("button", name=target_re),
                page.get_by_role("switch", name=_THEME_TOGGLE_RE),
                page.get_by_role("checkbox", name=_THEME_TOGGLE_RE),
                page.get_by_role("switch", name=opposite_re),
                page.get_by_role("checkbox", name=opposite_re),
            ]
            for rev_loc in revealed_groups:
                for r_idx in range(rev_loc.count()):
                    rev_item = rev_loc.nth(r_idx)
                    try:
                        if not rev_item.is_visible() or not rev_item.is_enabled(timeout=500):
                            continue
                    except Exception:
                        continue
                    if _SEED_EXCLUDE_RE.search(_locator_accessible_text(rev_item)):
                        continue
                    try:
                        rev_handle = rev_item.element_handle(timeout=1000)
                    except Exception:
                        continue
                    if rev_handle is None:
                        continue
                    rev_keep = False
                    try:
                        rev_seen = any(
                            page.evaluate("([a, b]) => a === b", [rev_handle, prev])
                            for prev in tried_handles
                        )
                        if rev_seen:
                            continue
                        tried_handles.append(rev_handle)
                        rev_keep = True
                    finally:
                        if not rev_keep:
                            _dispose_handle(rev_handle)
                    try:
                        rev_handle.click(timeout=2000)
                    except Exception:
                        continue
                    wait_layout_settle(page)
                    after_mode, after_surface, _ = current_surface_mode(page)
                    if after_mode == target_mode and after_surface != before_surface:
                        return after_surface

            # 3-state controls (e.g. "Theme: System" -> "Light" -> "Dark") may require
            # clicking the exact same DOM handle a second time even after its label changed.
            try:
                can_reclick = (
                    bool(page.evaluate("(el) => Boolean(el.isConnected)", handle))
                    and handle.is_visible()
                    and handle.is_enabled()
                )
            except Exception:
                can_reclick = False
            if can_reclick:
                try:
                    handle.click(timeout=2000)
                except Exception:
                    continue
                wait_layout_settle(page)
                after_mode, after_surface, _ = current_surface_mode(page)
                if after_mode == target_mode and after_surface != before_surface:
                    return after_surface
    finally:
        for h in tried_handles:
            _dispose_handle(h)
    return None


def toggle_theme_mode(page: Page, *, current_mode: Literal["light", "dark"]) -> str:
    """Toggle Light <-> Dark via visible accessible theme control and return new surface."""
    target_mode: Literal["light", "dark"] = "dark" if current_mode == "light" else "light"
    before_surface = resolve_css_color_on_page(
        page, read_m3_color_tokens(page)["--md-sys-color-surface"]
    )

    switched = _try_switch_theme_on_current_view(
        page, target_mode=target_mode, before_surface=before_surface
    )
    if switched is None and open_settings_if_available(page):
        switched = _try_switch_theme_on_current_view(
            page, target_mode=target_mode, before_surface=before_surface
        )

    after_mode, after_surface, _ = current_surface_mode(page)
    assert switched is not None and after_mode == target_mode and after_surface != before_surface, (
        f"Theme toggle failed to switch from {current_mode} ({before_surface}) "
        f"to {target_mode} (still {after_mode}: {after_surface})"
    )
    if current_mode == "light":
        assert_light_dark_luminance_flip(before_surface, after_surface, page=page)
    else:
        assert_light_dark_luminance_flip(after_surface, before_surface, page=page)
    return switched


def _match_seed_controls_on_current_view(page: Page) -> list[Locator]:
    """Find 4 strictly distinct HCT seed preset controls without private CSS classes."""
    # Strategy 1 (FIRST): Labeled radiogroup or seed-swatch group holding 4 visible controls.
    # Runs BEFORE document-wide RGB scanning so unrelated M3FilledButtons/FABs using
    # `var(--md-sys-color-primary)` can never hijack a real seed preset control.
    seed_group_re = re.compile(r"seed|palette|color|accent|preset|主题色|主题颜色|配色", re.I)
    for group_role, item_roles, allow_more in (
        ("radiogroup", ("radio", "button", "option"), True),
        ("group", ("radio", "button", "option"), False),
    ):
        groups = page.get_by_role(group_role, name=seed_group_re)
        for g_idx in range(groups.count()):
            grp = groups.nth(g_idx)
            if not grp.is_visible():
                continue
            for item_role in item_roles:
                items = grp.get_by_role(item_role)
                visible_items = [
                    items.nth(i)
                    for i in range(items.count())
                    if items.nth(i).is_visible()
                ]
                item_texts = [_locator_accessible_text(it) for it in visible_items]
                has_light_mode = any(
                    _LIGHT_MODE_RE.search(t) and not _SEED_EXCLUDE_RE.search(t)
                    for t in item_texts
                )
                has_dark_mode = any(
                    _DARK_MODE_RE.search(t) and not _SEED_EXCLUDE_RE.search(t)
                    for t in item_texts
                )
                if has_light_mode and has_dark_mode:
                    continue
                if (allow_more and len(visible_items) >= len(M3_SEED_PRESETS)) or (
                    not allow_more and len(visible_items) == len(M3_SEED_PRESETS)
                ):
                    return visible_items[: len(M3_SEED_PRESETS)]

    # Strategy 2: Compact shared container (<= 8 visible interactive controls) matching all 4
    # frozen HCT seed colors, OR individual fallback strictly requiring explicit hex attributes
    # or radio/option semantics (never hijacking unrelated generic M3FilledButtons/FABs).
    preset_rgbs = [
        tuple(round(c * 255) for c in parse_css_color(hex_code)[:3])
        for hex_code in M3_SEED_PRESETS
    ]
    matched_indices: list[int] = page.evaluate(
        """(presetSpecs) => {
            const selector = 'button, [role="radio"], [role="option"], input[type="radio"]';
            const els = Array.from(document.querySelectorAll(selector));
            const parseRgb = (str) => {
                const m = (str || '').match(/rgba?\\((\\d+),\\s*(\\d+),\\s*(\\d+)(?:,\\s*([\\d.]+))?/i);
                if (!m) return null;
                if (m[4] !== undefined && Number(m[4]) === 0) return null;
                return [Number(m[1]), Number(m[2]), Number(m[3])];
            };
            const closeRgb = (a, b) => a && b &&
                Math.abs(a[0] - b[0]) <= 4 &&
                Math.abs(a[1] - b[1]) <= 4 &&
                Math.abs(a[2] - b[2]) <= 4;
            const seedKeywordRe = /主题色|配色|seed|palette|swatch|preset|color\\s*scheme|theme\\s*color|accent/i;
            const presetNameRes = [
                /4355b9|indigo|\\bblue\\b|靛蓝|靛青|(?<!海)蓝色/i,
                /3b6939|forest|\\bgreen\\b|森林绿|翠绿|(?<!蓝)绿色/i,
                /006874|teal|cyan|蓝绿|青色|海蓝/i,
                /8b5000|amber|orange|warm|琥珀|暖橙|橙色/i,
            ];
            const domDepth = (el) => {
                let d = 0;
                let cur = el;
                while (cur && cur.parentElement) {
                    d++;
                    cur = cur.parentElement;
                }
                return d;
            };

            const visibleInfos = [];
            els.forEach((el, rawIdx) => {
                const r = el.getBoundingClientRect();
                const cs = getComputedStyle(el);
                if (r.width <= 0 || r.height <= 0 || cs.visibility === 'hidden' || cs.display === 'none') {
                    return;
                }
                const textParts = [
                    el.getAttribute('aria-label') || '',
                    el.getAttribute('title') || '',
                    el.getAttribute('value') || '',
                    el.textContent || '',
                ];
                if (el.labels && el.labels.length) {
                    for (const lbl of el.labels) {
                        textParts.push(lbl.innerText || lbl.textContent || '');
                    }
                }
                const labelledBy = (el.getAttribute('aria-labelledby') || '').trim();
                if (labelledBy) {
                    const root = el.getRootNode ? el.getRootNode() : document;
                    for (const id of labelledBy.split(/\\s+/)) {
                        const ref =
                            (root && root.getElementById ? root.getElementById(id) : null) ||
                            document.getElementById(id);
                        if (ref) {
                            textParts.push(ref.getAttribute('aria-label') || '');
                            textParts.push(ref.innerText || ref.textContent || '');
                        }
                    }
                }
                const text = textParts.join(' ').trim();
                const textLower = text.toLowerCase();
                const isRadioOrOption = el.matches('[role="radio"], [role="option"], input[type="radio"]');
                const selfBg = parseRgb(cs.backgroundColor);
                const childBgs = [];
                const childFills = [];
                for (const child of el.querySelectorAll('*')) {
                    const childCs = getComputedStyle(child);
                    const cbg = parseRgb(childCs.backgroundColor);
                    if (cbg) childBgs.push(cbg);
                    const fill = parseRgb(childCs.fill);
                    if (fill) childFills.push(fill);
                }

                const matches = new Map();
                presetSpecs.forEach((entry, pIdx) => {
                    const hexLower = entry.hex.toLowerCase();
                    const hexMatch = textLower.includes(hexLower) || textLower.includes(hexLower.slice(1));
                    const childBgMatch = childBgs.some((c) => closeRgb(c, entry.rgb));
                    const childFillMatch = childFills.some((c) => closeRgb(c, entry.rgb));
                    const selfBgMatch = closeRgb(selfBg, entry.rgb);
                    if (hexMatch || childBgMatch || childFillMatch || selfBgMatch) {
                        matches.set(pIdx, { hexMatch, childBgMatch, childFillMatch, selfBgMatch });
                    }
                });

                visibleInfos.push({
                    el,
                    rawIdx,
                    rect: {
                        w: r.width,
                        h: r.height,
                        cx: r.x + r.width / 2,
                        cy: r.y + r.height / 2,
                    },
                    text,
                    isRadioOrOption,
                    matches,
                });
            });

            const solveAssignment = (pool, strictIndividual) => {
                const candidatesByPreset = presetSpecs.map((_, pIdx) => {
                    const list = [];
                    for (const info of pool) {
                        const m = info.matches.get(pIdx);
                        if (!m) continue;
                        if (strictIndividual && !m.hexMatch && !info.isRadioOrOption) {
                            continue;
                        }
                        let score = 0;
                        if (m.hexMatch) score += 100;
                        if (info.isRadioOrOption) score += 60;
                        if (m.childBgMatch) score += 45;
                        if (presetNameRes[pIdx] && presetNameRes[pIdx].test(info.text)) {
                            score += 40;
                        } else if (seedKeywordRe.test(info.text)) {
                            score += 20;
                        }
                        if (m.selfBgMatch) score += 10;
                        if (m.childFillMatch) score += 5;
                        list.push({ info, score });
                    }
                    return list;
                });
                if (candidatesByPreset.some((cands) => cands.length === 0)) {
                    return null;
                }

                // Use unambiguously matched presets to prefer same-geometry/sibling swatches
                // over any M3FilledButton/FAB inside the same compact container.
                const anchors = [];
                for (const cands of candidatesByPreset) {
                    if (cands.length === 1) {
                        anchors.push(cands[0].info);
                    }
                }
                if (anchors.length >= 2) {
                    const ws = anchors.map((a) => a.rect.w).sort((a, b) => a - b);
                    const hs = anchors.map((a) => a.rect.h).sort((a, b) => a - b);
                    const medW = ws[Math.floor(ws.length / 2)];
                    const medH = hs[Math.floor(hs.length / 2)];
                    const avgCx = anchors.reduce((s, a) => s + a.rect.cx, 0) / anchors.length;
                    const avgCy = anchors.reduce((s, a) => s + a.rect.cy, 0) / anchors.length;
                    const anchorParents = new Set(anchors.map((a) => a.el.parentElement));
                    for (const cands of candidatesByPreset) {
                        if (cands.length <= 1) continue;
                        for (const cand of cands) {
                            const sizeDiff = Math.abs(cand.info.rect.w - medW) + Math.abs(cand.info.rect.h - medH);
                            if (sizeDiff <= 8) cand.score += 30;
                            else if (sizeDiff >= 24) cand.score -= 25;
                            if (anchorParents.has(cand.info.el.parentElement)) cand.score += 20;
                            const dist = Math.hypot(cand.info.rect.cx - avgCx, cand.info.rect.cy - avgCy);
                            cand.score -= Math.min(20, dist / 50);
                        }
                    }
                }

                for (const cands of candidatesByPreset) {
                    cands.sort((a, b) => b.score - a.score || a.info.rawIdx - b.info.rawIdx);
                }

                let bestOrder = null;
                let bestScore = -Infinity;
                const used = new Set();
                const current = new Array(presetSpecs.length);
                const dfs = (pIdx, accScore) => {
                    if (pIdx === presetSpecs.length) {
                        if (accScore > bestScore) {
                            bestScore = accScore;
                            bestOrder = current.slice();
                        }
                        return;
                    }
                    const limit = Math.min(candidatesByPreset[pIdx].length, 8);
                    for (let i = 0; i < limit; i++) {
                        const cand = candidatesByPreset[pIdx][i];
                        if (used.has(cand.info.rawIdx)) continue;
                        used.add(cand.info.rawIdx);
                        current[pIdx] = cand.info.rawIdx;
                        dfs(pIdx + 1, accScore + cand.score);
                        used.delete(cand.info.rawIdx);
                    }
                };
                dfs(0, 0);
                return bestOrder ? { indices: bestOrder, score: bestScore } : null;
            };

            // Strategy 2A: Compact shared container (<= 8 visible interactive controls).
            const checkedContainers = new Set();
            let bestContainer = null;
            for (const info of visibleInfos) {
                if (info.matches.size === 0) continue;
                let anc = info.el.parentElement;
                while (anc && anc !== document.documentElement) {
                    if (checkedContainers.has(anc)) {
                        break;
                    }
                    checkedContainers.add(anc);
                    const pool = visibleInfos.filter((v) => anc.contains(v.el));
                    if (pool.length > 8) {
                        break;
                    }
                    if (pool.length >= presetSpecs.length) {
                        const pick = solveAssignment(pool, false);
                        if (pick) {
                            const rank = {
                                poolLen: pool.length,
                                depth: domDepth(anc),
                                score: pick.score,
                                indices: pick.indices,
                            };
                            if (
                                !bestContainer ||
                                rank.poolLen < bestContainer.poolLen ||
                                (rank.poolLen === bestContainer.poolLen && rank.depth > bestContainer.depth) ||
                                (rank.poolLen === bestContainer.poolLen && rank.depth === bestContainer.depth && rank.score > bestContainer.score)
                            ) {
                                bestContainer = rank;
                            }
                        }
                    }
                    anc = anc.parentElement;
                }
            }
            if (bestContainer) {
                return bestContainer.indices;
            }

            // Strategy 2B: Individual controls strictly with explicit hex OR radio/option semantics.
            const individual = solveAssignment(visibleInfos, true);
            if (individual) {
                return individual.indices;
            }
            return [];
        }""",
        [
            {"hex": hex_code, "rgb": list(rgb)}
            for hex_code, rgb in zip(M3_SEED_PRESETS, preset_rgbs, strict=True)
        ],
    )

    if len(matched_indices) == len(M3_SEED_PRESETS) and len(set(matched_indices)) == len(
        M3_SEED_PRESETS
    ):
        base = page.locator(
            'button, [role="radio"], [role="option"], input[type="radio"]'
        )
        total = base.count()
        if all(0 <= raw_idx < total for raw_idx in matched_indices):
            return [base.nth(raw_idx) for raw_idx in matched_indices]

    # Strategy 3: Bilingual color-name ARIA match enforcing 4 strictly distinct DOM elements.
    named_controls: list[Locator] = []
    picked_handles: list[Any] = []
    try:
        for _, pattern in _SEED_NAME_PATTERNS:
            picked_for_preset: Locator | None = None
            for loc in (
                page.get_by_role("button", name=pattern),
                page.get_by_role("radio", name=pattern),
                page.get_by_role("option", name=pattern),
            ):
                for idx in range(loc.count()):
                    item = loc.nth(idx)
                    try:
                        if not item.is_visible():
                            continue
                        handle = item.element_handle(timeout=1000)
                    except Exception:
                        continue
                    if handle is None:
                        continue
                    keep = False
                    try:
                        is_dup = any(
                            page.evaluate("([a, b]) => a === b", [handle, prev])
                            for prev in picked_handles
                        )
                        if is_dup:
                            continue
                        picked_handles.append(handle)
                        keep = True
                        picked_for_preset = item
                    finally:
                        if not keep:
                            _dispose_handle(handle)
                    break
                if picked_for_preset is not None:
                    break
            if picked_for_preset is not None:
                named_controls.append(picked_for_preset)
    finally:
        for handle in picked_handles:
            _dispose_handle(handle)

    if len(named_controls) == len(M3_SEED_PRESETS):
        return named_controls

    return []


def locate_four_seed_preset_controls(page: Page) -> list[Locator]:
    """Locate all 4 HCT seed preset controls on the current view or Settings view."""
    controls = _match_seed_controls_on_current_view(page)
    if len(controls) == len(M3_SEED_PRESETS):
        return controls
    if open_settings_if_available(page):
        controls = _match_seed_controls_on_current_view(page)
    return controls


def parse_aapt2_xmltree_elements(xmltree_text: str, element_tag: str) -> list[str]:
    """Extract indented element blocks (`E: <element_tag>`) from `aapt2 dump xmltree`.

    Prevents cross-element false matches by slicing each element up to the next
    sibling/ancestor line whose indentation is <= the element's own indentation.
    """
    lines = xmltree_text.splitlines()
    blocks: list[str] = []
    header_re = re.compile(rf"^(\s*)E:\s+{re.escape(element_tag)}(?:\s|\(|$)")

    def _indent_width(raw_line: str) -> int:
        expanded = raw_line.expandtabs(2)
        return len(expanded) - len(expanded.lstrip(" "))

    idx = 0
    while idx < len(lines):
        match = header_re.match(lines[idx])
        if not match:
            idx += 1
            continue
        base_indent = _indent_width(lines[idx])
        block_lines = [lines[idx]]
        j = idx + 1
        while j < len(lines):
            line = lines[j]
            if not line.strip():
                block_lines.append(line)
                j += 1
                continue
            indent = _indent_width(line)
            if indent <= base_indent:
                break
            block_lines.append(line)
            j += 1
        blocks.append("\n".join(block_lines))
        idx = j

    return blocks
