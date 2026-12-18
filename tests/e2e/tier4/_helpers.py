"""Self-contained opaque-box helper utilities for Tier 4 real-world scenarios (S1-S10).

Strictly consumes public harness contracts (`harness.*`) and standard Playwright
ARIA / semantic selectors. Completely independent of `tier3` (zero cross-tier imports).
"""

from __future__ import annotations

import http.client
import json
import re
import time
from collections.abc import Callable, Mapping, Sequence
from datetime import datetime, timezone
from typing import Any, Literal, TypeVar

from playwright.sync_api import Error as PlaywrightError
from playwright.sync_api import ElementHandle, Locator, Page

from harness import (
    M3_SEED_PRESETS,
    AgentProcess,
    GuardianContext,
    GuardianWSClient,
    ProxyStats,
    assert_navigation_bar_layout,
    find_navigation_landmark,
    get_visible_navigation_geometry,
    parse_css_color,
    read_m3_color_tokens,
    relative_luminance,
    resolve_css_color_on_page,
)

T = TypeVar("T")

STANDBY_FAST_SERVER_ENV: dict[str, str] = {
    "YUEGUARD_HEARTBEAT_INTERVAL_SEC": "1",
    "YUEGUARD_HEARTBEAT_TIMEOUT_SEC": "3",
    "YUEGUARD_GRACE_WINDOW_SEC": "1",
    "YUEGUARD_BATCH_FLUSH_INTERVAL_SEC": "1",
    "YUEGUARD_BATCH_MAX_EVENTS": "20",
    "YUEGUARD_STANDBY_DEBOUNCE_MS": "100",
    "YUEGUARD_STANDBY_FLUSH_TIMEOUT_MS": "500",
}

NAV_DASHBOARD = re.compile(r"dashboard|overview|home|概览|首页|仪表|总览", re.I)
NAV_DEVICES = re.compile(r"device|fleet|终端|设备|护航|受控|在线", re.I)
NAV_ALERTS = re.compile(r"alert|inbox|notification|告警|通知|警报|消息", re.I)
NAV_AUDIT = re.compile(r"audit|stream|log|event|审计|日志|告警流|事件", re.I)
NAV_MODULES = re.compile(r"module|extension|plugin|扩展|模块|插件", re.I)
NAV_SETTINGS = re.compile(r"setting|appearance|profile|设置|外观|偏好", re.I)
_NAV_ACTION_EXCLUDE_RE = re.compile(
    r"pair\s*device|add\s*device|配对设备|添加设备|new\s*device",
    re.I,
)

KILL_INDICATOR_RE = re.compile(
    r"INTERRUPTED_KILLED|killed|interrupted|terminated|中断|被杀|异常终止|离线告警",
    re.I,
)

_GUARDIAN_MODE_RE = re.compile(
    r"guardian|管控端|守护端|家长端|管理模式|切换.*管控|返回管控|退出被控|exit\s*guarded",
    re.I,
)
_GUARDED_MODE_RE = re.compile(
    r"guarded|被控端|被控模式|儿童端|切换.*被控|child\s*mode", re.I
)
_MODE_SWITCH_RE = re.compile(
    r"guarded|switch\s*mode|change\s*mode|switch\s*role|被控|切换模式|切换角色",
    re.I,
)
_THEME_WORD_RE = re.compile(
    r"\b(light|dark|theme)\b|浅色|深色|暗色|亮色|夜间|日间|暗黑|主题",
    re.I,
)
_GUARDED_EXIT_EXCLUDE_RE = re.compile(
    rf"(?:{_THEME_WORD_RE.pattern})|exit\s*guarded|leave\s*guarded|退出被控|离开被控",
    re.I,
)
_THEME_TOGGLE_EXCLUDE_RE = re.compile(
    r"\b(toggle|dark|light)\b|(?:toggle|switch).*theme|theme.*(?:toggle|switch)"
    r"|切换|主题切换|深色|浅色|暗色|亮色|夜间|日间|暗黑",
    re.I,
)
_THEME_PALETTE_EXCLUDE_RE = re.compile(
    r"palette|seed|swatch|配色|色彩|调色",
    re.I,
)
_NAV_THEME_TAB_RE = re.compile(r"\btheme\b|主题", re.I)
_PALETTE_BTN_RE = re.compile(
    r"palette|seed|color\s*scheme|theme\s*color|color\s*theme|配色|色彩|主题色",
    re.I,
)
_PALETTE_EXCLUDE_RE = re.compile(
    r"\b(dark|light|toggle)\b|switch.*theme|theme.*switch"
    r"|深色|浅色|暗色|亮色|夜间|日间|暗黑|切换主题|主题切换",
    re.I,
)
_HEADER_THEME_MENU_RE = re.compile(
    r"^(?:theme|主题|theme\s*(?:settings?|menu|options?)|主题设置)$",
    re.I,
)

_EVENT_WRAPPER_KEYS: tuple[str, ...] = (
    "data",
    "payload",
    "alert",
    "device",
    "unlock_request",
    "event",
    "grant",
)
_PREVIOUS_STATE_KEYS: frozenset[str] = frozenset(
    ("from_state", "old_state", "previous_state")
)
_TARGET_STATE_KEYS: tuple[str, ...] = (
    "to_state",
    "new_state",
    "state_entered",
    "presence_state",
    "state",
)

_SEED_NAME_REGEX: dict[str, re.Pattern[str]] = {
    "#4355B9": re.compile(r"4355b9|indigo|blue|violet|royal|靛|蓝", re.I),
    "#3B6939": re.compile(r"3b6939|green|forest|sage|emerald|jade|绿|森", re.I),
    "#006874": re.compile(r"006874|teal|cyan|ocean|aqua|青|碧", re.I),
    "#8B5000": re.compile(r"8b5000|amber|orange|gold|warm|ochre|brown|琥珀|橙|棕|暖", re.I),
}


def poll_until(
    predicate: Callable[[], T],
    *,
    timeout: float = 5.0,
    interval: float = 0.05,
    desc: str = "condition",
) -> T:
    """Poll `predicate()` until it returns a truthy value or raises on timeout."""
    deadline = time.monotonic() + timeout
    last_result: Any = None
    last_exc: Exception | None = None
    while True:
        try:
            result = predicate()
            if result:
                return result
            last_result = result
            last_exc = None
        except (
            AssertionError,
            OSError,
            TimeoutError,
            ValueError,
            PlaywrightError,
            http.client.HTTPException,
        ) as exc:
            last_exc = exc
        if time.monotonic() >= deadline:
            detail = (
                f"last_exc={last_exc!r}"
                if last_exc is not None
                else f"last_result={last_result!r}"
            )
            raise AssertionError(
                f"Timed out after {timeout:.2f}s waiting for {desc} ({detail})"
            )
        time.sleep(interval)


def _collect_scalar_strings(
    obj: Any, *, skip_keys: frozenset[str] = frozenset()
) -> list[str]:
    """Collect leaf string values from nested JSON-like structures, skipping `skip_keys`."""
    values: list[str] = []
    if isinstance(obj, str):
        values.append(obj)
    elif isinstance(obj, Mapping):
        for k, v in obj.items():
            if str(k) in skip_keys:
                continue
            values.extend(_collect_scalar_strings(v, skip_keys=skip_keys))
    elif isinstance(obj, Sequence) and not isinstance(obj, (bytes, bytearray)):
        for item in obj:
            values.extend(_collect_scalar_strings(item, skip_keys=skip_keys))
    return values


def _is_non_empty(val: Any) -> bool:
    """Return True when `val` is non-None and not an empty/whitespace-only string."""
    if val is None:
        return False
    if isinstance(val, str):
        return val.strip() != ""
    return True


def extract_event_fields(
    msg: Mapping[str, Any], *, max_depth: int = 3
) -> dict[str, Any]:
    """Recursively flatten nested wrapper mappings up to `max_depth` levels.

    Non-empty inner structured fields override outer envelope metadata while
    previous-state keys (`from_state`, `old_state`, `previous_state`) remain
    distinct from target-state keys.
    """
    flat: dict[str, Any] = {}

    def _merge(
        mapping: Mapping[str, Any], depth: int, wrapper_key: str | None
    ) -> None:
        for k, v in mapping.items():
            if isinstance(v, Mapping):
                if k not in flat:
                    flat[k] = v
                continue
            if _is_non_empty(v):
                flat[k] = v
            elif k not in flat:
                flat[k] = v
        if wrapper_key == "device":
            dev_id = mapping.get("id")
            if _is_non_empty(dev_id) and not _is_non_empty(flat.get("device_id")):
                flat["device_id"] = dev_id
        if depth >= max_depth:
            return
        for wk in _EVENT_WRAPPER_KEYS:
            nested = mapping.get(wk)
            if isinstance(nested, Mapping):
                _merge(nested, depth + 1, wk)

    _merge(msg, 0, None)
    return flat


def event_matches(
    msg: Mapping[str, Any],
    *,
    device_id: str | None = None,
    presence_state: str | None = None,
    module_id: str | None = None,
    severity: str | None = None,
    keywords: Sequence[str] = (),
) -> bool:
    """Match WS/SSE/Webhook JSON events strictly against structured contract fields."""
    flat = extract_event_fields(msg)
    all_strings: list[str] | None = None

    def _get_all_strings() -> list[str]:
        nonlocal all_strings
        if all_strings is None:
            all_strings = _collect_scalar_strings(msg)
        return all_strings

    if device_id is not None:
        dev_val = flat.get("device_id")
        if dev_val is not None and str(dev_val).strip() != "":
            if str(dev_val).strip() != device_id:
                return False
        else:
            if not any(s.strip() == device_id for s in _get_all_strings()):
                return False

    if presence_state is not None:
        target_state = ""
        for key in _TARGET_STATE_KEYS:
            candidate = flat.get(key)
            if candidate is not None and str(candidate).strip() != "":
                target_state = str(candidate).strip()
                break
        if target_state:
            if target_state.upper() != presence_state.upper():
                return False
        else:
            stripped_strings = _collect_scalar_strings(
                msg, skip_keys=_PREVIOUS_STATE_KEYS
            )
            if not any(
                s.strip().upper() == presence_state.upper() for s in stripped_strings
            ):
                return False

    if module_id is not None:
        mod_val = flat.get("module_id")
        if mod_val is not None and str(mod_val).strip() != "":
            if str(mod_val).strip() != module_id:
                return False
        else:
            if not any(s.strip() == module_id for s in _get_all_strings()):
                return False

    if severity is not None:
        sev_val = flat.get("severity")
        if sev_val is not None and str(sev_val).strip() != "":
            if str(sev_val).strip().lower() != severity.lower():
                return False
        else:
            if not any(
                s.strip().lower() == severity.lower() for s in _get_all_strings()
            ):
                return False

    if keywords:
        serialized_lower = json.dumps(msg, ensure_ascii=False).lower()
        for kw in keywords:
            if kw.lower() not in serialized_lower:
                return False

    return True


def wait_ws_event(
    ws: GuardianWSClient,
    event_type: str | Sequence[str],
    predicate: Callable[[dict[str, Any]], bool] | None = None,
    *,
    since_idx: int = 0,
    timeout: float = 5.0,
) -> dict[str, Any]:
    """History-aware WS event waiter scanning `ws.history[since_idx:]` before blocking."""
    expected_types = (
        (event_type,) if isinstance(event_type, str) else tuple(event_type)
    )

    def _matches(msg: dict[str, Any]) -> bool:
        mtype = msg.get("type") or msg.get("event")
        if mtype not in expected_types:
            return False
        return True if predicate is None else bool(predicate(msg))

    for recorded in list(ws.history[since_idx:]):
        if _matches(recorded):
            return recorded

    return ws.recv_until(_matches, timeout=timeout)


def wait_agent_active(
    agent: AgentProcess, *, timeout: float = 10.0
) -> dict[str, Any]:
    """Poll `agent.control.status()` until paired, WS-connected, and ACTIVE."""

    def _check() -> dict[str, Any] | None:
        data = agent.control.status().assert_status(200).json()
        if (
            data.get("paired") is True
            and data.get("ws_connected") is True
            and bool(data.get("device_id"))
            and data.get("presence_state") == "ACTIVE"
        ):
            return data
        return None

    return poll_until(_check, timeout=timeout, desc="agent ACTIVE and ws_connected")


def wait_server_presence(
    guardian: GuardianContext,
    device_id: str,
    expected_state: str,
    *,
    timeout: float = 8.0,
) -> dict[str, Any]:
    """Poll `GET /api/v1/devices/{id}` until server reports `expected_state`."""

    def _check() -> dict[str, Any] | None:
        data = guardian.client.get_device(device_id).assert_status(200).json()
        if data.get("presence_state") == expected_state:
            return data
        return None

    return poll_until(
        _check,
        timeout=timeout,
        desc=f"device {device_id} presence_state == {expected_state}",
    )


def wait_agent_policy_version(
    agent: AgentProcess, min_version: int, *, timeout: float = 6.0
) -> dict[str, Any]:
    """Poll `agent.control.status()` until `policy_version >= min_version`."""

    def _check() -> dict[str, Any] | None:
        data = agent.control.status().assert_status(200).json()
        if int(data.get("policy_version", 0)) >= min_version:
            return data
        return None

    return poll_until(
        _check,
        timeout=timeout,
        desc=f"agent policy_version >= {min_version}",
    )


def spawn_paired_agent(
    guardian: GuardianContext,
    agent_factory: Callable[..., AgentProcess],
    agent_server_url: str,
    *,
    device_name: str = "t4-agent",
    platform: str = "linux",
    ttl_sec: int = 300,
    extra_env: Mapping[str, Any] | None = None,
) -> tuple[AgentProcess, str]:
    """Mint pairing code, launch `yueguard-agent`, and wait until ACTIVE on both sides."""
    tok = (
        guardian.client.create_pairing_token(guardian.group_id, ttl_sec=ttl_sec)
        .assert_status(201)
        .json()
    )
    agent = agent_factory(
        agent_server_url,
        pair_code=tok["code"],
        device_name=device_name,
        platform=platform,
        extra_env=extra_env,
    )
    status = wait_agent_active(agent, timeout=10.0)
    device_id = str(status["device_id"])
    wait_server_presence(guardian, device_id, "ACTIVE", timeout=6.0)
    return agent, device_id


def assert_zero_proxy_traffic(stats: ProxyStats, *, label: str = "standby") -> None:
    """Assert strictly zero connections, requests, WS frames, and bytes."""
    assert stats.total_connections == 0, f"{label}: total_connections={stats.total_connections}"
    assert stats.active_connections == 0, f"{label}: active_connections={stats.active_connections}"
    assert stats.dropped_connections == 0, f"{label}: dropped_connections={stats.dropped_connections}"
    assert stats.http_requests == 0, f"{label}: http_requests={stats.http_requests}"
    assert stats.bytes_client_to_server == 0, (
        f"{label}: bytes_client_to_server={stats.bytes_client_to_server}"
    )
    assert stats.bytes_server_to_client == 0, (
        f"{label}: bytes_server_to_client={stats.bytes_server_to_client}"
    )
    assert stats.total_bytes == 0, f"{label}: total_bytes={stats.total_bytes}"
    assert stats.ws_frames_client_to_server == 0, (
        f"{label}: ws_frames_client_to_server={stats.ws_frames_client_to_server}"
    )
    assert stats.ws_frames_server_to_client == 0, (
        f"{label}: ws_frames_server_to_client={stats.ws_frames_server_to_client}"
    )


def assert_zero_offline_forwarded_traffic(
    stats: ProxyStats, *, label: str = "airplane mode"
) -> None:
    """Assert zero forwarded bytes/requests/WS frames while proxy network is cut."""
    assert stats.active_connections == 0, f"{label}: active_connections={stats.active_connections}"
    assert stats.http_requests == 0, f"{label}: http_requests={stats.http_requests}"
    assert stats.bytes_client_to_server == 0, (
        f"{label}: bytes_client_to_server={stats.bytes_client_to_server}"
    )
    assert stats.bytes_server_to_client == 0, (
        f"{label}: bytes_server_to_client={stats.bytes_server_to_client}"
    )
    assert stats.total_bytes == 0, f"{label}: total_bytes={stats.total_bytes}"
    assert stats.ws_frames_client_to_server == 0, (
        f"{label}: ws_frames_client_to_server={stats.ws_frames_client_to_server}"
    )
    assert stats.ws_frames_server_to_client == 0, (
        f"{label}: ws_frames_server_to_client={stats.ws_frames_server_to_client}"
    )


def compute_active_overnight_window() -> tuple[str, str]:
    """Return `(start_time, end_time)` with `start_time > end_time >= '01:00'` active now.

    Places a 1-hour inactive gap `[end_time, start_time)` maximally distant from
    both host local time and UTC so overnight wrap is deterministically active
    at any wall-clock minute regardless of local/UTC timezone offset.
    """
    loc = datetime.now()
    utc = datetime.now(timezone.utc)
    loc_min = loc.hour * 60 + loc.minute
    utc_min = utc.hour * 60 + utc.minute

    def _circ_dist(a: int, b: int) -> int:
        diff = abs(a - b) % 1440
        return min(diff, 1440 - diff)

    best_hour = 12
    best_score = -1
    for gap_hour in range(1, 23):
        mid = gap_hour * 60 + 30
        score = min(_circ_dist(loc_min, mid), _circ_dist(utc_min, mid))
        if score > best_score:
            best_score = score
            best_hour = gap_hour

    end_time = f"{best_hour:02d}:00"
    start_time = f"{best_hour + 1:02d}:00"
    assert start_time > end_time >= "01:00"
    return start_time, end_time


# ---------------------------------------------------------------------------
# Opaque-Box Playwright M3 UI Helpers (S3, S5, S6)
# ---------------------------------------------------------------------------


def wait_for_spa_ready(page: Page, *, timeout_ms: int = 15000) -> None:
    """Wait until React hydrated and M3 `--md-sys-color-primary` is computed."""
    page.wait_for_function(
        """() => {
            if (!document.body || document.body.innerText.trim().length === 0) {
                return false;
            }
            const candidates = [
                ...document.querySelectorAll('[data-theme], [data-color-scheme], [data-m3-theme]'),
                document.querySelector('main'),
                document.getElementById('root'),
                document.body,
                document.documentElement,
            ].filter(Boolean);
            for (const el of candidates) {
                const v = getComputedStyle(el).getPropertyValue('--md-sys-color-primary').trim();
                if (v.length > 0) return true;
            }
            return false;
        }""",
        timeout=timeout_ms,
    )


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
                }""",
                timeout=300,
            )
        )
    except Exception:
        return False


def _find_visible_locator(
    candidates: Sequence[Locator],
    *,
    timeout_ms: int = 2500,
    exclude_text: re.Pattern[str] | None = None,
    exclude_inside_nav: bool = False,
    exclude_submit: bool = False,
    require_inner_text: bool = False,
    require_enabled: bool = False,
    exclude_handle: ElementHandle | None = None,
) -> Locator | None:
    deadline = time.monotonic() + (timeout_ms / 1000.0)
    while True:
        for loc in candidates:
            try:
                count = loc.count()
                for idx in range(min(count, 8)):
                    nth = loc.nth(idx)
                    if not nth.is_visible():
                        continue
                    if require_enabled and not nth.is_enabled(timeout=300):
                        continue
                    if exclude_submit and _is_submit_control(nth):
                        continue
                    if require_inner_text:
                        inner_txt = str(
                            nth.evaluate(
                                "el => (el.innerText || '').trim()",
                                timeout=300,
                            )
                        )
                        if not inner_txt:
                            continue
                    if exclude_inside_nav:
                        in_nav = bool(
                            nth.evaluate(
                                'el => Boolean(el.closest(\'nav, [role="navigation"]\'))',
                                timeout=300,
                            )
                        )
                        if in_nav:
                            continue
                    if exclude_text is not None:
                        label_text = str(
                            nth.evaluate(
                                """el => [
                                    el.innerText || '',
                                    el.getAttribute('aria-label') || '',
                                    el.getAttribute('title') || '',
                                    el.getAttribute('placeholder') || '',
                                    ...((el.tagName === 'INPUT' || el.tagName === 'TEXTAREA' || el.tagName === 'SELECT')
                                        ? Array.from(el.labels || []).map(l => l.innerText || '')
                                        : []),
                                ].join(' ').trim()""",
                                timeout=300,
                            )
                        )
                        if exclude_text.search(label_text):
                            continue
                    if exclude_handle is not None:
                        cand_handle: ElementHandle | None = None
                        try:
                            cand_handle = nth.element_handle(timeout=300)
                            if cand_handle is None:
                                continue
                            try:
                                is_same = bool(
                                    nth.page.evaluate(
                                        "([a, b]) => a === b",
                                        [cand_handle, exclude_handle],
                                    )
                                )
                            except Exception:
                                is_same = False
                            if is_same:
                                continue
                        finally:
                            if cand_handle is not None:
                                try:
                                    cand_handle.dispose()
                                except Exception:
                                    pass
                    return nth
            except Exception:
                continue
        if time.monotonic() >= deadline:
            return None
        time.sleep(0.05)


def login_surface_ui(
    page: Page,
    base_url: str,
    *,
    surface: Literal["app", "admin"],
    email: str,
    password: str,
    entry_path: str | None = None,
    timeout_ms: int = 15000,
) -> dict[str, Any]:
    """Authenticate via accessible ARIA/HTML form controls and return parsed login JSON."""
    path = entry_path if entry_path is not None else ("/admin" if surface == "admin" else "/")
    page.goto(f"{base_url}{path}", wait_until="domcontentloaded")
    wait_for_spa_ready(page, timeout_ms=timeout_ms)

    pw_candidates = [
        page.locator('input[type="password"]'),
        page.get_by_label(re.compile(r"password|密码", re.I)),
    ]

    if surface == "app" and _find_visible_locator(pw_candidates, timeout_ms=1500) is None:
        chooser_btn = _find_visible_locator(
            [
                page.get_by_role("button", name=_GUARDIAN_MODE_RE),
                page.get_by_role("link", name=_GUARDIAN_MODE_RE),
                page.get_by_role("tab", name=_GUARDIAN_MODE_RE),
            ],
            timeout_ms=2000,
            exclude_text=_THEME_WORD_RE,
            exclude_submit=True,
        )
        if chooser_btn is not None:
            chooser_btn.click()

    login_tab = _find_visible_locator(
        [
            page.get_by_role("tab", name=re.compile(r"^(sign\s*in|log\s*in|登录)$", re.I)),
            page.get_by_role(
                "button",
                name=re.compile(r"^(sign\s*in|log\s*in|登录|已有账号.*登录)$", re.I),
            ),
        ],
        timeout_ms=600,
    )
    if login_tab is not None:
        reg_only = _find_visible_locator(
            [
                page.get_by_label(re.compile(r"display\s*name|group\s*name|昵称|家庭名称", re.I)),
                page.get_by_placeholder(re.compile(r"display\s*name|group\s*name|昵称|家庭", re.I)),
            ],
            timeout_ms=300,
        )
        if reg_only is not None:
            login_tab.click()

    email_input = _find_visible_locator(
        [
            page.locator('input[type="email"]'),
            page.get_by_label(re.compile(r"email|邮箱|账号", re.I)),
            page.get_by_placeholder(re.compile(r"email|邮箱|@", re.I)),
            page.get_by_role("textbox", name=re.compile(r"email|邮箱|账号", re.I)),
        ],
        timeout_ms=timeout_ms,
    )
    assert email_input is not None, f"Could not locate email input on {surface} login view"

    pw_input = _find_visible_locator(pw_candidates, timeout_ms=timeout_ms)
    assert pw_input is not None, f"Could not locate password input on {surface} login view"

    email_input.fill(email)
    pw_input.fill(password)

    login_btn_re = re.compile(r"sign\s*in|log\s*in|登录|进入|submit", re.I)
    pw_form = pw_input.locator("xpath=ancestor::form[1]")
    submit_btn = _find_visible_locator(
        [
            pw_form.locator('button[type="submit"]'),
            pw_form.locator('button:not([type="button"]):not([type="reset"])').filter(
                has_text=login_btn_re
            ),
            pw_form.locator('button:not([type="button"]):not([type="reset"])'),
            pw_form.locator('input[type="submit"]'),
            pw_form.get_by_role("button", name=login_btn_re),
            page.locator('form button[type="submit"]'),
            page.get_by_role("button", name=login_btn_re),
        ],
        timeout_ms=timeout_ms,
    )
    assert submit_btn is not None, f"Could not locate submit button on {surface} login view"

    with page.expect_response(
        lambda r: "/api/v1/auth/login" in r.url and r.request.method == "POST",
        timeout=timeout_ms,
    ) as resp_info:
        submit_btn.click()
    assert resp_info.value.status == 200, (
        f"Login POST failed on {surface} with HTTP {resp_info.value.status}"
    )
    login_data: dict[str, Any] = resp_info.value.json()

    page.locator('input[type="password"]').first.wait_for(
        state="hidden", timeout=timeout_ms
    )

    if surface == "app":
        post_guardian_candidates = [
            page.get_by_role("button", name=_GUARDIAN_MODE_RE),
            page.get_by_role("link", name=_GUARDIAN_MODE_RE),
            page.get_by_role("tab", name=_GUARDIAN_MODE_RE),
        ]

        def _post_login_state() -> Literal["nav", "chooser"] | None:
            if len(get_visible_navigation_geometry(page)) > 0:
                return "nav"
            if (
                _find_visible_locator(
                    post_guardian_candidates,
                    timeout_ms=50,
                    exclude_text=_THEME_WORD_RE,
                    exclude_submit=True,
                )
                is not None
            ):
                return "chooser"
            return None

        post_state = poll_until(
            _post_login_state,
            timeout=timeout_ms / 1000.0,
            desc="post-login nav landmark or Guardian role chooser",
        )
        if post_state == "chooser":
            post_chooser = _find_visible_locator(
                post_guardian_candidates,
                timeout_ms=2000,
                exclude_text=_THEME_WORD_RE,
                exclude_submit=True,
            )
            assert post_chooser is not None, (
                "Post-login Guardian role chooser disappeared unexpectedly"
            )
            post_chooser.click()

    poll_until(
        lambda: len(get_visible_navigation_geometry(page)) > 0,
        timeout=timeout_ms / 1000.0,
        desc=f"authenticated {surface} navigation landmark",
    )
    return login_data


def navigate_to_section(
    page: Page,
    label_regex: re.Pattern[str],
    *,
    timeout_ms: int = 8000,
    exclude_text: re.Pattern[str] | None = None,
    fallback_exclude_text: re.Pattern[str] | None = None,
) -> bool:
    """Click a visible navigation item matching `label_regex` inside `<nav>` or page."""
    nav = find_navigation_landmark(page)
    nav_exclude = (
        re.compile(
            rf"(?:{exclude_text.pattern})|(?:{_NAV_ACTION_EXCLUDE_RE.pattern})",
            re.I,
        )
        if exclude_text is not None
        else _NAV_ACTION_EXCLUDE_RE
    )
    nav_target = _find_visible_locator(
        [
            nav.get_by_role("link", name=label_regex),
            nav.get_by_role("button", name=label_regex),
            nav.get_by_role("tab", name=label_regex),
            nav.get_by_role("menuitem", name=label_regex),
        ],
        timeout_ms=min(timeout_ms, 2000),
        exclude_text=nav_exclude,
        require_inner_text=True,
    )
    if nav_target is not None:
        nav_target.click()
        return True

    base_fallback_exclude = (
        fallback_exclude_text if fallback_exclude_text is not None else exclude_text
    )
    eff_fallback_exclude = (
        re.compile(
            rf"(?:{base_fallback_exclude.pattern})|(?:{_NAV_ACTION_EXCLUDE_RE.pattern})",
            re.I,
        )
        if base_fallback_exclude is not None
        else _NAV_ACTION_EXCLUDE_RE
    )
    fallback = _find_visible_locator(
        [
            page.get_by_role("link", name=label_regex),
            page.get_by_role("button", name=label_regex),
            page.get_by_role("tab", name=label_regex),
            page.get_by_role("menuitem", name=label_regex),
        ],
        timeout_ms=min(timeout_ms, 2000),
        exclude_text=eff_fallback_exclude,
    )
    if fallback is not None:
        fallback.click()
        return True
    return False


def navigate_to_section_and_settle(
    page: Page,
    label_regex: re.Pattern[str],
    *,
    heading_re: re.Pattern[str] | None = None,
    timeout_ms: int = 10000,
    exclude_text: re.Pattern[str] | None = None,
    fallback_exclude_text: re.Pattern[str] | None = None,
) -> dict[str, str]:
    """Click a navigation item and wait for the destination view to genuinely mount.

    Strictly opaque-box: verifies transition via WAI-ARIA navigation active state
    (`aria-current="page"` / `aria-selected="true"`), URL transition when leaving
    another view, and a visible destination heading (`h1`/`h2`/`h3`/`[role="heading"]`)
    inside `<main>` (falling back to visible page headings when `<main>` is absent).
    """
    target_heading_re = heading_re if heading_re is not None else label_regex
    nav_flags = "i" if (label_regex.flags & re.IGNORECASE) else ""
    heading_flags = "i" if (target_heading_re.flags & re.IGNORECASE) else ""
    prev_url = page.url

    def _inspect_section_state() -> dict[str, Any]:
        return page.evaluate(
            r"""([navSrc, navFlags, headSrc, headFlags, priorUrl]) => {
                const navRe = new RegExp(navSrc, navFlags);
                const headRe = new RegExp(headSrc, headFlags);
                const isVisible = (el) => {
                    if (!el || el.hasAttribute('hidden')) return false;
                    const cs = getComputedStyle(el);
                    if (
                        cs.display === 'none' ||
                        cs.visibility === 'hidden' ||
                        cs.visibility === 'collapse' ||
                        parseFloat(cs.opacity || '1') === 0
                    ) {
                        return false;
                    }
                    const r = el.getBoundingClientRect();
                    return r.width > 0 && r.height > 0;
                };

                let navActiveMatched = false;
                const activeNavEls = document.querySelectorAll(
                    'nav [aria-current="page"], nav [aria-selected="true"], ' +
                    '[role="navigation"] [aria-current="page"], [role="navigation"] [aria-selected="true"]'
                );
                for (const el of activeNavEls) {
                    if (!isVisible(el)) continue;
                    const txt = [
                        el.innerText || '',
                        el.getAttribute('aria-label') || '',
                        el.getAttribute('title') || '',
                    ].join(' ').trim();
                    if (navRe.test(txt)) {
                        navActiveMatched = true;
                        break;
                    }
                }

                const findHeading = (root) => {
                    if (!root) return '';
                    const headings = root.querySelectorAll('h1, h2, h3, [role="heading"]');
                    for (const h of headings) {
                        if (!isVisible(h)) continue;
                        if (h.closest('nav, [role="navigation"]')) continue;
                        const txt = (h.innerText || '').trim();
                        if (txt && headRe.test(txt)) {
                            return txt;
                        }
                    }
                    return '';
                };

                const mainEl = document.querySelector('main');
                const mainHeading = findHeading(mainEl);
                const pageHeading = mainHeading || findHeading(document.body);
                const curUrl = window.location.href;
                return {
                    url: curUrl,
                    prev_url: priorUrl,
                    url_changed: curUrl !== priorUrl,
                    nav_active: navActiveMatched,
                    main_heading: mainHeading,
                    page_heading: pageHeading,
                    has_main: Boolean(mainEl),
                };
            }""",
            [
                label_regex.pattern,
                nav_flags,
                target_heading_re.pattern,
                heading_flags,
                prev_url,
            ],
        )

    pre_state = _inspect_section_state()
    was_already_active = bool(pre_state.get("nav_active"))

    navigated = navigate_to_section(
        page,
        label_regex,
        timeout_ms=timeout_ms,
        exclude_text=exclude_text,
        fallback_exclude_text=fallback_exclude_text,
    )
    assert navigated, (
        f"Failed to click navigation item matching {label_regex.pattern!r} "
        f"(current url={page.url!r})"
    )

    def _settled() -> dict[str, str] | None:
        st = _inspect_section_state()
        main_heading = str(st.get("main_heading") or "")
        page_heading = str(st.get("page_heading") or "")
        nav_active = bool(st.get("nav_active"))
        url_changed = bool(st.get("url_changed"))
        has_main = bool(st.get("has_main"))

        if was_already_active:
            heading = main_heading if has_main else page_heading
            if heading:
                return {
                    "url": str(st["url"]),
                    "prev_url": prev_url,
                    "heading": heading,
                    "nav_active": "true" if nav_active else "false",
                }
            return None

        if not (nav_active or url_changed):
            return None
        if main_heading:
            return {
                "url": str(st["url"]),
                "prev_url": prev_url,
                "heading": main_heading,
                "nav_active": "true" if nav_active else "false",
            }
        if (not has_main or (nav_active and url_changed)) and page_heading:
            return {
                "url": str(st["url"]),
                "prev_url": prev_url,
                "heading": page_heading,
                "nav_active": "true" if nav_active else "false",
            }
        return None

    return poll_until(
        _settled,
        timeout=timeout_ms / 1000.0,
        interval=0.05,
        desc=f"navigation settlement to section {label_regex.pattern!r}",
    )


def wait_for_visible_content_text(
    page: Page,
    pattern: re.Pattern[str],
    *,
    timeout_ms: int = 10000,
    prefer_main: bool = True,
) -> dict[str, str]:
    """Wait for a genuinely visible rendered content DOM node matching `pattern`.

    Strictly opaque-box: scopes to `<main>` when present (`prefer_main=True`),
    explicitly excludes non-rendered/form-option elements (`option`, `optgroup`,
    `select`, `script`, `style`, `noscript`, `template`, `svg`, `path`) and
    `<nav>` / `<select>` subtrees, and verifies computed CSS visibility plus
    non-zero bounding-box geometry on a leaf-most visible matching node.
    """
    flags = "i" if (pattern.flags & re.IGNORECASE) else ""

    def _find_match() -> dict[str, str] | None:
        return page.evaluate(
            r"""([patternSrc, patternFlags, useMain]) => {
                const re = new RegExp(patternSrc, patternFlags);
                const excludedTags = new Set([
                    'option', 'optgroup', 'select', 'script',
                    'style', 'noscript', 'template', 'svg', 'path',
                ]);
                const isVisible = (el) => {
                    if (!el || el.nodeType !== 1) return false;
                    const tag = (el.tagName || '').toLowerCase();
                    if (excludedTags.has(tag)) return false;
                    if (el.hasAttribute('hidden') || el.getAttribute('aria-hidden') === 'true') {
                        return false;
                    }
                    const cs = getComputedStyle(el);
                    if (
                        cs.display === 'none' ||
                        cs.visibility === 'hidden' ||
                        cs.visibility === 'collapse' ||
                        parseFloat(cs.opacity || '1') === 0
                    ) {
                        return false;
                    }
                    const r = el.getBoundingClientRect();
                    if (!(r.width > 0 && r.height > 0)) return false;
                    let anc = el.parentElement;
                    while (anc && anc !== document.documentElement) {
                        if (anc.hasAttribute('hidden') || anc.getAttribute('aria-hidden') === 'true') {
                            return false;
                        }
                        const acs = getComputedStyle(anc);
                        if (
                            acs.display === 'none' ||
                            acs.visibility === 'hidden' ||
                            acs.visibility === 'collapse' ||
                            parseFloat(acs.opacity || '1') === 0
                        ) {
                            return false;
                        }
                        anc = anc.parentElement;
                    }
                    return true;
                };

                const visibleTextExcludingSelect = (node) => {
                    const parts = [];
                    const walker = document.createTreeWalker(
                        node,
                        NodeFilter.SHOW_TEXT,
                        null,
                    );
                    let cur = walker.nextNode();
                    while (cur) {
                        const parent = cur.parentElement;
                        if (
                            parent &&
                            !parent.closest('select, option, optgroup, nav, [role="navigation"], script, style, noscript, template, svg') &&
                            isVisible(parent)
                        ) {
                            const piece = (cur.nodeValue || '').trim();
                            if (piece) parts.push(piece);
                        }
                        cur = walker.nextNode();
                    }
                    return parts.join(' ').trim();
                };

                const root = (useMain && document.querySelector('main')) || document.body;
                if (!root) return null;
                const els = Array.from(root.querySelectorAll('*'));
                for (const el of els) {
                    if (el.closest('select, option, optgroup, nav, [role="navigation"]')) continue;
                    if (el.querySelector('select')) continue;
                    if (!isVisible(el)) continue;
                    const txt = visibleTextExcludingSelect(el);
                    if (!txt || !re.test(txt)) continue;
                    const childMatches = Array.from(el.children).some((c) => {
                        if (c.closest('select, option, optgroup, nav, [role="navigation"]')) return false;
                        if (c.querySelector('select')) return false;
                        if (!isVisible(c)) return false;
                        const ct = visibleTextExcludingSelect(c);
                        return ct.length > 0 && re.test(ct);
                    });
                    if (!childMatches) {
                        return {
                            tag: (el.tagName || '').toLowerCase(),
                            text: txt.slice(0, 300),
                            url: window.location.href,
                        };
                    }
                }
                return null;
            }""",
            [pattern.pattern, flags, prefer_main],
        )

    return poll_until(
        _find_match,
        timeout=timeout_ms / 1000.0,
        interval=0.05,
        desc=f"visible non-option content text matching {pattern.pattern!r}",
    )


def _surface_luminance(page: Page) -> tuple[dict[str, str], float]:
    tokens = read_m3_color_tokens(page)
    resolved = resolve_css_color_on_page(page, tokens["--md-sys-color-surface"])
    return tokens, relative_luminance(resolved)


def switch_theme_mode(
    page: Page,
    target: Literal["light", "dark"],
    *,
    timeout_ms: int = 8000,
) -> dict[str, str]:
    """Switch theme to `target` ('light' or 'dark') and wait for surface luminance flip."""
    tokens, lum = _surface_luminance(page)
    if (target == "light" and lum > 0.5) or (target == "dark" and lum < 0.25):
        return tokens

    target_re = (
        re.compile(r"\bdark\b|深色|暗色|夜间|暗黑", re.I)
        if target == "dark"
        else re.compile(r"\blight\b|浅色|亮色|日间", re.I)
    )
    generic_re = re.compile(
        r"theme|dark|light|color\s*scheme|appearance|主题|深色|浅色|暗色|亮色|夜间|日间|暗黑|明暗|切换主题",
        re.I,
    )
    nav_explicit_toggle_re = re.compile(
        r"(?:toggle|switch).*theme|theme.*(?:toggle|switch|mode)"
        r"|dark|light|明暗|切换主题|主题切换|深色|浅色|暗色|亮色|夜间|日间|暗黑",
        re.I,
    )

    def _is_at_target() -> bool:
        _, cur_lum = _surface_luminance(page)
        return (target == "dark" and cur_lum < 0.25) or (
            target == "light" and cur_lum > 0.5
        )

    def _settled_at_target(wait_ms: int = 250) -> bool:
        deadline = time.monotonic() + (wait_ms / 1000.0)
        while True:
            if _is_at_target():
                return True
            if time.monotonic() >= deadline:
                return False
            time.sleep(0.05)

    def _get_label(loc: Locator) -> str:
        try:
            return str(
                loc.evaluate(
                    """el => [
                        el.innerText || '',
                        el.getAttribute('aria-label') || '',
                        el.getAttribute('title') || '',
                    ].join(' ').trim()""",
                    timeout=300,
                )
            )
        except Exception:
            return ""

    def _find_explicit(*, wait_ms: int = 1000) -> Locator | None:
        return _find_visible_locator(
            [
                page.get_by_role("menuitem", name=target_re),
                page.get_by_role("menuitemradio", name=target_re),
                page.get_by_role("radio", name=target_re),
                page.get_by_role("button", name=target_re),
                page.get_by_role("tab", name=target_re),
                page.get_by_role("switch", name=target_re),
            ],
            timeout_ms=wait_ms,
        )

    def _try_click(
        *, skip_generic_text: str | None = None
    ) -> tuple[bool, str | None]:
        explicit = _find_explicit(wait_ms=1000)
        if explicit is not None:
            explicit.click()
            return True, None
        generic_exclude = _THEME_PALETTE_EXCLUDE_RE
        if skip_generic_text:
            generic_exclude = re.compile(
                f"(?:{_THEME_PALETTE_EXCLUDE_RE.pattern})"
                f"|(?:^\\s*{re.escape(skip_generic_text)}\\s*$)",
                re.I,
            )
        # Exclude <nav> / [role="navigation"] items and palette/seed controls so a
        # nav tab or seed picker is not mistaken for a direct Light/Dark toggle.
        generic = _find_visible_locator(
            [
                page.get_by_role("switch", name=generic_re),
                page.get_by_role("button", name=generic_re),
                page.get_by_role("checkbox", name=generic_re),
            ],
            timeout_ms=1000,
            exclude_text=generic_exclude,
            exclude_inside_nav=True,
        )
        if generic is not None:
            lbl = _get_label(generic)
            generic.click()
            # Handle popover/menu theme triggers without double-clicking async toggles.
            if not _settled_at_target(wait_ms=250):
                popover_choice = _find_explicit(wait_ms=600)
                if popover_choice is not None:
                    popover_choice.click()
            return True, lbl or None
        return False, None

    # Step 1: Try direct explicit or non-<nav> generic toggle on the current view.
    clicked, clicked_generic_label = _try_click()

    # Step 2: If luminance has not reached target, navigate to Settings and retry
    # (skipping any generic header control that already failed to flip in Step 1).
    # Regardless of whether Settings existed, if still not at target, also check a
    # strict `<nav>` "Theme" / "主题" button or tab (excluding toggle controls).
    if not (clicked and _settled_at_target(wait_ms=250)):
        navigated = navigate_to_section(
            page,
            NAV_SETTINGS,
            exclude_text=_THEME_TOGGLE_EXCLUDE_RE,
            fallback_exclude_text=_THEME_WORD_RE,
        )
        if (navigated or clicked_generic_label) and not _settled_at_target(wait_ms=250):
            step2_clicked, _ = _try_click(skip_generic_text=clicked_generic_label)
            clicked = clicked or step2_clicked
        if not _settled_at_target(wait_ms=250):
            nav = find_navigation_landmark(page)
            nav_theme_tab = _find_visible_locator(
                [
                    nav.get_by_role("link", name=_NAV_THEME_TAB_RE),
                    nav.get_by_role("button", name=_NAV_THEME_TAB_RE),
                    nav.get_by_role("tab", name=_NAV_THEME_TAB_RE),
                    nav.get_by_role("menuitem", name=_NAV_THEME_TAB_RE),
                ],
                timeout_ms=1000,
                exclude_text=_THEME_TOGGLE_EXCLUDE_RE,
                require_inner_text=True,
            )
            if nav_theme_tab is not None:
                nav_theme_tab.click()
                if _settled_at_target(wait_ms=250):
                    clicked = True
                else:
                    step2b_clicked, _ = _try_click(
                        skip_generic_text=clicked_generic_label
                    )
                    clicked = clicked or step2b_clicked

    # Step 3: If STILL not at target, check for an explicit toggle inside `<nav>`
    # (e.g., M3NavigationDrawer footer "Toggle theme"), clicking it at most once.
    if not _settled_at_target(wait_ms=250):
        nav = find_navigation_landmark(page)
        nav_toggle = _find_visible_locator(
            [
                nav.get_by_role("switch", name=nav_explicit_toggle_re),
                nav.get_by_role("button", name=nav_explicit_toggle_re),
                nav.get_by_role("checkbox", name=nav_explicit_toggle_re),
            ],
            timeout_ms=1000,
            exclude_text=_THEME_PALETTE_EXCLUDE_RE,
        )
        if nav_toggle is not None:
            nav_toggle.click()
            clicked = True
            if not _settled_at_target(wait_ms=250):
                popover_choice = _find_explicit(wait_ms=600)
                if popover_choice is not None:
                    popover_choice.click()

    assert clicked or _is_at_target(), (
        f"Could not locate accessible theme control for {target!r}"
    )

    def _reached_target() -> dict[str, str] | None:
        cur_tokens, cur_lum = _surface_luminance(page)
        if (target == "dark" and cur_lum < 0.25) or (
            target == "light" and cur_lum > 0.5
        ):
            return cur_tokens
        return None

    return poll_until(
        _reached_target,
        timeout=timeout_ms / 1000.0,
        desc=f"M3 surface luminance flip to {target}",
    )


def _has_guardian_nav_destination(
    page: Page, *, include_dashboard: bool = True
) -> bool:
    """Return True when a Guardian-mode navigation destination is visible inside `<nav>`."""
    if not get_visible_navigation_geometry(page):
        return False
    nav = find_navigation_landmark(page)
    parts = [f"(?:{NAV_DEVICES.pattern})", f"(?:{NAV_ALERTS.pattern})"]
    if include_dashboard:
        parts.append(f"(?:{NAV_DASHBOARD.pattern})")
    dest_re = re.compile("|".join(parts), re.I)
    return (
        _find_visible_locator(
            [
                nav.get_by_role("link", name=dest_re),
                nav.get_by_role("button", name=dest_re),
                nav.get_by_role("tab", name=dest_re),
                nav.get_by_role("menuitem", name=dest_re),
            ],
            timeout_ms=50,
            exclude_text=_NAV_ACTION_EXCLUDE_RE,
            require_inner_text=True,
        )
        is not None
    )


def _is_role_chooser_visible(page: Page) -> bool:
    """Return True when a non-`/guarded` role-chooser view shows both Guardian and Guarded choices."""
    if re.search(r"/guarded(?:/|$|\?|#)", page.url, re.I):
        return False
    has_guardian_choice = (
        _find_visible_locator(
            [
                page.get_by_role("button", name=_GUARDIAN_MODE_RE),
                page.get_by_role("link", name=_GUARDIAN_MODE_RE),
                page.get_by_role("tab", name=_GUARDIAN_MODE_RE),
            ],
            timeout_ms=50,
            exclude_text=_THEME_WORD_RE,
            exclude_submit=True,
        )
        is not None
    )
    if not has_guardian_choice:
        return False
    has_guarded_choice = (
        _find_visible_locator(
            [
                page.get_by_role("button", name=_GUARDED_MODE_RE),
                page.get_by_role("link", name=_GUARDED_MODE_RE),
                page.get_by_role("tab", name=_GUARDED_MODE_RE),
            ],
            timeout_ms=50,
            exclude_text=_GUARDED_EXIT_EXCLUDE_RE,
            exclude_submit=True,
        )
        is not None
    )
    return has_guarded_choice


def _is_handle_visible(handle: ElementHandle | None) -> bool:
    """Return True iff the pinned DOM ElementHandle is connected and visibly rendered."""
    if handle is None:
        return False
    try:
        return bool(
            handle.evaluate(
                """el => {
                    if (!el || !el.isConnected) return false;
                    const r = el.getBoundingClientRect();
                    if (r.width <= 0 || r.height <= 0) return false;
                    for (let cur = el; cur && cur.nodeType === 1; cur = cur.parentElement) {
                        const cs = getComputedStyle(cur);
                        if (
                            cs.display === 'none' ||
                            cs.visibility === 'hidden' ||
                            parseFloat(cs.opacity || '1') === 0
                        ) {
                            return false;
                        }
                    }
                    return true;
                }"""
            )
        )
    except Exception:
        return False


def enter_guarded_mode_ui(
    page: Page, *, pairing_code: str | None = None, timeout_ms: int = 12000
) -> None:
    """Switch unified Surface A app from Guardian Mode into Guarded Mode."""
    trigger_candidates = [
        page.get_by_role("button", name=_GUARDED_MODE_RE),
        page.get_by_role("link", name=_GUARDED_MODE_RE),
        page.get_by_role("tab", name=_GUARDED_MODE_RE),
        page.get_by_role("menuitem", name=_GUARDED_MODE_RE),
        page.get_by_role("button", name=_MODE_SWITCH_RE),
    ]
    trigger = _find_visible_locator(
        trigger_candidates,
        timeout_ms=1500,
        exclude_text=_THEME_WORD_RE,
    )
    if trigger is None:
        navigate_to_section(
            page,
            NAV_SETTINGS,
            exclude_text=_THEME_TOGGLE_EXCLUDE_RE,
            fallback_exclude_text=_THEME_WORD_RE,
        )
        trigger = _find_visible_locator(
            trigger_candidates,
            timeout_ms=3000,
            exclude_text=_THEME_WORD_RE,
        )
    assert trigger is not None, "Could not locate accessible Guarded Mode switcher"

    guarded_status_re = re.compile(
        r"guarded\s*mode|shield\s*active|protection\s*active|monitoring\s*active"
        r"|offline\s*unlock|request\s*(extra\s*)?unlock|被控模式|被控端|守护中|受控状态|离线解锁",
        re.I,
    )
    guarded_active_only_re = re.compile(
        r"offline\s*unlock|request\s*(extra\s*)?unlock|shield\s*active"
        r"|protection\s*active|monitoring\s*active|离线解锁|守护中",
        re.I,
    )
    switch_to_guarded_re = re.compile(
        r"(?:switch(?:ing)?|enter(?:ing)?|confirm(?:ing)?)\s*(?:to\s*)?guarded"
        r"|切换.*被控|进入被控|确认.*被控",
        re.I,
    )

    def _has_guarded_heading() -> bool:
        return (
            _find_visible_locator(
                [
                    page.get_by_role("heading", name=guarded_status_re),
                    page.get_by_role("status", name=guarded_status_re),
                    page.locator('[role="status"], h1, h2, h3').filter(
                        has_text=guarded_status_re
                    ),
                ],
                timeout_ms=50,
                exclude_text=switch_to_guarded_re,
            )
            is not None
        )

    def _has_guarded_active_status() -> bool:
        return (
            _find_visible_locator(
                [
                    page.get_by_role("heading", name=guarded_active_only_re),
                    page.get_by_role("status", name=guarded_active_only_re),
                    page.locator('[role="status"], h1, h2, h3').filter(
                        has_text=guarded_active_only_re
                    ),
                    page.get_by_placeholder(guarded_active_only_re),
                    page.get_by_label(guarded_active_only_re),
                ],
                timeout_ms=50,
            )
            is not None
        )

    def _has_alerts_nav_destination() -> bool:
        if not get_visible_navigation_geometry(page):
            return False
        nav = find_navigation_landmark(page)
        return (
            _find_visible_locator(
                [
                    nav.get_by_role("link", name=NAV_ALERTS),
                    nav.get_by_role("button", name=NAV_ALERTS),
                    nav.get_by_role("tab", name=NAV_ALERTS),
                    nav.get_by_role("menuitem", name=NAV_ALERTS),
                ],
                timeout_ms=50,
            )
            is not None
        )

    def _has_guardian_return_control() -> bool:
        return (
            _find_visible_locator(
                [
                    page.get_by_role("button", name=_GUARDIAN_MODE_RE),
                    page.get_by_role("link", name=_GUARDIAN_MODE_RE),
                    page.get_by_role("tab", name=_GUARDIAN_MODE_RE),
                    page.get_by_role("menuitem", name=_GUARDIAN_MODE_RE),
                ],
                timeout_ms=50,
                exclude_text=_THEME_WORD_RE,
            )
            is not None
        )

    def _is_locator_visible(loc: Locator | None) -> bool:
        if loc is None:
            return False
        try:
            return loc.is_visible()
        except Exception:
            return False

    had_guardian_only_nav_before = _has_guardian_nav_destination(
        page, include_dashboard=False
    )
    had_alerts_nav_before = _has_alerts_nav_destination()
    had_guardian_return_before = _has_guardian_return_control()
    had_guarded_url_before = bool(re.search(r"/guarded(?:/|$|\?|#)", page.url, re.I))
    had_guarded_heading_before = _has_guarded_heading()
    had_guarded_active_status_before = _has_guarded_active_status()

    trigger_handle: ElementHandle | None = None
    confirm_dialog_handle: ElementHandle | None = None
    pair_input_handle: ElementHandle | None = None
    try:
        try:
            trigger_handle = trigger.element_handle(timeout=1000)
        except Exception:
            trigger_handle = None
        trigger.click()

        def _trigger_still_visible() -> bool:
            if trigger_handle is not None:
                return _is_handle_visible(trigger_handle)
            return _is_locator_visible(trigger)

        dialog_loc = page.get_by_role("dialog")
        alertdialog_loc = page.get_by_role("alertdialog")
        pair_label_re = re.compile(r"pair|code|配对码|绑定码", re.I)
        pair_placeholder_re = re.compile(r"YUE-|pair|code|配对码|绑定码", re.I)
        pair_generic_input = (
            'input:not([type="hidden"]):not([type="checkbox"])'
            ':not([type="radio"]):not([type="password"])'
        )
        pair_explicit_re = re.compile(
            r"pair|bind(?:ing)?\s*code|YUE-|配对码|绑定码", re.I
        )
        pair_unlock_exclude_re = re.compile(
            r"unlock|offline|hmac|\bpin\b|8[-\s]*digit|解锁|离线|保护码|8位",
            re.I,
        )
        pair_code_non_unlock_re = re.compile(
            r"^(?!.*(?:unlock|offline|hmac|\bpin\b|8[-\s]*digit|解锁|离线|保护码|8位)).*(?:pair|code|配对码|绑定码)",
            re.I,
        )
        pair_input_candidates = [
            dialog_loc.get_by_label(pair_label_re),
            alertdialog_loc.get_by_label(pair_label_re),
            dialog_loc.get_by_placeholder(pair_placeholder_re),
            alertdialog_loc.get_by_placeholder(pair_placeholder_re),
            dialog_loc.locator(pair_generic_input),
            alertdialog_loc.locator(pair_generic_input),
            page.get_by_label(pair_explicit_re),
            page.get_by_placeholder(pair_explicit_re),
            page.get_by_role("textbox", name=pair_explicit_re),
            page.get_by_label(pair_code_non_unlock_re),
            page.get_by_placeholder(pair_code_non_unlock_re),
            page.get_by_role("textbox", name=pair_code_non_unlock_re),
        ]

        # Check FIRST whether a pairing input is already visible (e.g., directly inside
        # an opened dialog/alertdialog) so we never submit an empty pairing code prematurely.
        pair_input = _find_visible_locator(
            pair_input_candidates,
            timeout_ms=800,
            exclude_text=pair_unlock_exclude_re,
        )

        if pair_input is None:
            confirm_dialog_btn_re = re.compile(
                r"guarded|被控|confirm|确认|确定|enter|进入|switch|切换", re.I
            )
            confirm_exclude_re = re.compile(
                rf"(?:{_THEME_WORD_RE.pattern})|guardian|管控", re.I
            )
            on_role_chooser = _is_role_chooser_visible(page)
            already_in_guarded_mode = (not on_role_chooser) and (
                (
                    not had_guarded_url_before
                    and bool(re.search(r"/guarded(?:/|$|\?|#)", page.url, re.I))
                )
                or (
                    not had_guardian_return_before
                    and _has_guardian_return_control()
                )
                or (
                    had_guardian_only_nav_before
                    and not _has_guardian_nav_destination(
                        page, include_dashboard=False
                    )
                )
                or (
                    had_alerts_nav_before
                    and not _has_alerts_nav_destination()
                )
                or (
                    not had_guarded_active_status_before
                    and _has_guarded_active_status()
                )
                or (
                    not had_guarded_heading_before
                    and _has_guarded_heading()
                    and not _trigger_still_visible()
                )
            )
            confirm_candidates: list[Locator] = [
                dialog_loc.get_by_role("button", name=confirm_dialog_btn_re),
                alertdialog_loc.get_by_role("button", name=confirm_dialog_btn_re),
            ]
            if not already_in_guarded_mode:
                confirm_candidates.extend(
                    [
                        page.get_by_role(
                            "button",
                            name=re.compile(r"confirm|确认切换|确认|确定", re.I),
                        ),
                        page.get_by_role(
                            "button",
                            name=re.compile(
                                r"(?:enter|resume|switch\s*to)\s*guarded|进入被控|恢复被控",
                                re.I,
                            ),
                        ),
                    ]
                )
            confirm = _find_visible_locator(
                confirm_candidates,
                timeout_ms=300 if already_in_guarded_mode else 1200,
                exclude_text=confirm_exclude_re,
                require_enabled=True,
                exclude_handle=trigger_handle,
            )
            if confirm is not None:
                try:
                    confirm_dialog_handle = confirm.locator(
                        'xpath=ancestor-or-self::*[@role="dialog" or @role="alertdialog" or self::dialog][1]'
                    ).element_handle(timeout=500)
                except Exception:
                    confirm_dialog_handle = None
                if confirm_dialog_handle is None:
                    try:
                        confirm_dialog_handle = confirm.element_handle(timeout=500)
                    except Exception:
                        confirm_dialog_handle = None
                confirm.click()

        paired_via_api = False
        if pairing_code is not None:
            if pair_input is None:
                pair_input = _find_visible_locator(
                    pair_input_candidates,
                    timeout_ms=1800,
                    exclude_text=pair_unlock_exclude_re,
                )
            if pair_input is not None:
                pair_input.fill(pairing_code)
                pair_form = pair_input.locator("xpath=ancestor::form[1]")
                pair_submit_re = re.compile(
                    r"pair|bind|connect|confirm|submit|配对|绑定|提交|确定|确认",
                    re.I,
                )
                pair_btn = _find_visible_locator(
                    [
                        pair_form.locator('button[type="submit"]'),
                        pair_form.locator(
                            'button:not([type="button"]):not([type="reset"])'
                        ).filter(has_text=pair_submit_re),
                        pair_form.locator('button:not([type="button"]):not([type="reset"])'),
                        dialog_loc.locator('button[type="submit"]'),
                        dialog_loc.get_by_role("button", name=pair_submit_re),
                        alertdialog_loc.locator('button[type="submit"]'),
                        alertdialog_loc.get_by_role("button", name=pair_submit_re),
                        page.locator('form button[type="submit"]'),
                        page.get_by_role(
                            "button",
                            name=re.compile(
                                r"pair|bind|connect|配对|绑定|提交|确定|确认", re.I
                            ),
                        ),
                    ],
                    timeout_ms=3000,
                    exclude_text=_THEME_WORD_RE,
                )
                assert pair_btn is not None, "Pairing input appeared without submit button"
                try:
                    pair_input_handle = pair_input.element_handle(timeout=2000)
                except Exception:
                    pair_input_handle = None
                with page.expect_response(
                    lambda r: "/api/v1/devices/pair" in r.url and r.request.method == "POST",
                    timeout=timeout_ms,
                ) as pair_resp:
                    pair_btn.click()
                assert pair_resp.value.status == 201, (
                    f"Guarded UI pairing failed with HTTP {pair_resp.value.status}"
                )
                paired_via_api = True
                # Wait for the pinned pairing input DOM node to detach/hide so async
                # post-201 JWT purge and Guarded Mode rendering settle without re-binding
                # to Guarded Mode's F11 "Offline Unlock Code" input.
                if pair_input_handle is not None:
                    poll_until(
                        lambda: not _is_handle_visible(pair_input_handle),
                        timeout=timeout_ms / 1000.0,
                        desc="pairing input dismissed",
                    )
                else:
                    pair_input.wait_for(state="hidden", timeout=timeout_ms)

        wait_for_spa_ready(page, timeout_ms=timeout_ms)

        def _pair_input_still_visible() -> bool:
            if pair_input_handle is not None:
                return _is_handle_visible(pair_input_handle)
            return _is_locator_visible(pair_input)

        def _guarded_mode_confirmed() -> bool:
            if _is_role_chooser_visible(page):
                return False
            if paired_via_api and _pair_input_still_visible():
                return False
            if _is_handle_visible(confirm_dialog_handle):
                return False
            if not had_guarded_url_before and re.search(
                r"/guarded(?:/|$|\?|#)", page.url, re.I
            ):
                return True
            if not had_guardian_return_before and _has_guardian_return_control():
                return True
            if had_guardian_only_nav_before and not _has_guardian_nav_destination(
                page, include_dashboard=False
            ):
                return True
            if had_alerts_nav_before and not _has_alerts_nav_destination():
                return True
            if not had_guarded_active_status_before and _has_guarded_active_status():
                return True
            if paired_via_api and not _trigger_still_visible():
                return True
            if _has_guarded_heading() and (
                (not had_guarded_heading_before)
                or (
                    (not _trigger_still_visible())
                    and (
                        (not had_guardian_only_nav_before)
                        or (
                            not _has_guardian_nav_destination(
                                page, include_dashboard=False
                            )
                        )
                    )
                )
            ):
                return True
            return False

        poll_until(
            _guarded_mode_confirmed,
            timeout=min(timeout_ms / 1000.0, 5.0),
            desc="Guarded Mode UI entry confirmation",
        )
    finally:
        for _handle in (pair_input_handle, confirm_dialog_handle, trigger_handle):
            if _handle is not None:
                try:
                    _handle.dispose()
                except Exception:
                    pass


def _click_seed_swatch_by_computed_rgb(
    page: Page, seed_hex: str, *, click: bool = True
) -> bool:
    """Opaque-box fallback: find/click a visible swatch matching `seed_hex` via Canvas 2D color resolution.

    Handles CSS Color 4 (`oklch(...)`, `color(srgb ...)`, space-separated `rgb(...)`),
    prioritizes explicit hex-attribute swatches regardless of display label, skips
    unrelated CTA buttons and Light-mode M3 FABs (e.g., "Add Device"), and allows
    radio/option controls carrying a distinct colored child dot.
    """
    r_f, g_f, b_f, _ = parse_css_color(seed_hex)
    target_rgb = [round(r_f * 255), round(g_f * 255), round(b_f * 255)]
    seed_name_src = _SEED_NAME_REGEX[seed_hex].pattern
    matched: bool = page.evaluate(
        """([tr, tg, tb, rawHex, seedPattern, shouldClick]) => {
            const hexLower = rawHex.toLowerCase();
            const seedRe = new RegExp(seedPattern, 'i');
            const swatchLabelRe = /seed|color|theme|palette|swatch|preset|配色|主题|色彩|色/i;
            const themeModeLabelRe = /\\b(?:light|dark|system|auto|mode|toggle|night|day)\\b|浅色|深色|暗色|亮色|夜间|日间|暗黑|明暗|模式|切换主题|主题切换|明暗切换/i;
            const isSwatchLabel = (s) => Boolean(s) && swatchLabelRe.test(s) && !themeModeLabelRe.test(s);
            const symbolOnlyRe = /^[\\s✓✔✕×•●○◆◇★☆]*$/;
            const controls = Array.from(document.querySelectorAll(
                'button, [role="radio"], [role="option"], [role="menuitem"], input[type="radio"]'
            ));

            const canvas = document.createElement('canvas');
            canvas.width = 1;
            canvas.height = 1;
            const ctx = canvas.getContext('2d', { willReadFrequently: true });

            const resolveRgb = (cssVal) => {
                if (!cssVal || cssVal === 'none' || cssVal === 'transparent' || cssVal === 'rgba(0, 0, 0, 0)') {
                    return null;
                }
                ctx.clearRect(0, 0, 1, 1);
                ctx.fillStyle = '#010203';
                ctx.fillStyle = cssVal;
                const first = ctx.fillStyle;
                ctx.fillStyle = '#fdfcfb';
                ctx.fillStyle = cssVal;
                const second = ctx.fillStyle;
                if (first !== second) return null;
                ctx.clearRect(0, 0, 1, 1);
                ctx.fillStyle = cssVal;
                ctx.fillRect(0, 0, 1, 1);
                const d = ctx.getImageData(0, 0, 1, 1).data;
                if (d[3] < 20) return null;
                return [d[0], d[1], d[2]];
            };

            const isClose = (rgb) => rgb && (
                Math.abs(rgb[0] - tr) + Math.abs(rgb[1] - tg) + Math.abs(rgb[2] - tb) <= 15
            );

            const getChromaticBucket = (rgb) => {
                if (!rgb) return null;
                const spread = Math.max(rgb[0], rgb[1], rgb[2]) - Math.min(rgb[0], rgb[1], rgb[2]);
                if (spread < 20) return null;
                return `${Math.round(rgb[0] / 24)}:${Math.round(rgb[1] / 24)}:${Math.round(rgb[2] / 24)}`;
            };

            const extractItemChromaticBucket = (item) => {
                const ics = getComputedStyle(item);
                for (const cssVal of [ics.backgroundColor, ics.fill]) {
                    const b = getChromaticBucket(resolveRgb(cssVal));
                    if (b) return b;
                }
                for (const child of item.querySelectorAll('span, div, svg, circle, rect, path')) {
                    const ccs = getComputedStyle(child);
                    const childVals = [
                        ccs.backgroundColor,
                        ccs.fill,
                        ...(ccs.borderStyle !== 'none' ? [ccs.borderColor] : []),
                        ccs.color,
                    ];
                    for (const cssVal of childVals) {
                        const b = getChromaticBucket(resolveRgb(cssVal));
                        if (b) return b;
                    }
                }
                return null;
            };

            const isSwatchRadioGroup = (el) => {
                const grp = el.closest('[role="radiogroup"], [role="listbox"]') || el.parentElement;
                if (!grp) return false;
                const isVisItem = (item) => {
                    const ir = item.getBoundingClientRect();
                    const ics = getComputedStyle(item);
                    return ir.width > 0 && ir.height > 0 && ics.display !== 'none' && ics.visibility !== 'hidden';
                };
                let items = Array.from(
                    grp.querySelectorAll('[role="radio"], [role="option"], input[type="radio"]')
                ).filter(isVisItem);
                if (items.length < 3 && grp.matches('[role="radiogroup"], [role="listbox"]')) {
                    items = Array.from(grp.querySelectorAll('button')).filter(isVisItem);
                }
                if (items.length < 3) {
                    return false;
                }
                const buckets = new Set();
                for (const item of items) {
                    const b = extractItemChromaticBucket(item);
                    if (b) {
                        buckets.add(b);
                    }
                }
                return buckets.size >= 3;
            };

            // Rank explicit hex-attribute swatches first, then chromatic swatch radio/option
            // controls, then compact icon-only swatches, then generic fallback candidates.
            const scored = [];
            for (const el of controls) {
                const rect = el.getBoundingClientRect();
                const cs = getComputedStyle(el);
                if (rect.width <= 0 || rect.height <= 0 || cs.display === 'none' || cs.visibility === 'hidden') {
                    continue;
                }

                // 1) Check explicit semantic hex attributes BEFORE visibleText filtering so
                // custom-named swatches (e.g., <button role="radio" value="#4355B9">Default</button>)
                // match at priority 0 without bypassing CTA/FAB filtering via inline `style`.
                const attrs = [
                    el.getAttribute('value') || '',
                    el.getAttribute('data-seed') || '',
                    el.getAttribute('data-color') || '',
                    el.getAttribute('data-value') || '',
                    el.getAttribute('aria-label') || '',
                    el.getAttribute('title') || '',
                ].join(' ').toLowerCase();
                if (attrs.includes(hexLower)) {
                    scored.push({ el, priority: 0 });
                    continue;
                }

                const role = (el.getAttribute('role') || '').toLowerCase();
                const isRadioOrOpt =
                    role === 'radio' ||
                    role === 'option' ||
                    Boolean(el.closest('[role="radiogroup"]')) ||
                    (el.tagName.toLowerCase() === 'input' && el.type === 'radio');
                const visibleText = (el.innerText || '').trim();
                const isIconOnly = visibleText.length === 0 || symbolOnlyRe.test(visibleText);
                const labelAttr = (
                    (el.getAttribute('aria-label') || '') + ' ' + (el.getAttribute('title') || '')
                ).trim();

                // 2) For non-radio/option icon-only buttons, reject unrelated labeled actions
                // (e.g., Light-mode 56x56 M3 FABs like <button aria-label="Add Device">) while
                // keeping unlabeled swatches, color/seed/theme-labeled swatches, and icon-only
                // role="radio"/role="option" swatches with custom aria-labels.
                if (isIconOnly) {
                    if (themeModeLabelRe.test(labelAttr) && !seedRe.test(labelAttr)) {
                        continue;
                    }
                    if (!isRadioOrOpt && labelAttr.length > 0 && !seedRe.test(labelAttr) && !isSwatchLabel(labelAttr)) {
                        continue;
                    }
                } else if (!seedRe.test(visibleText)) {
                    // 3) Custom-named non-seed text (e.g., "Default", "Nature", "Lagoon", "默认"):
                    // ONLY accept radio/option controls — either child-dot swatches (priority 1)
                    // or own-filled swatches belonging to a multi-color swatch radio group (priority 2),
                    // excluding primary CTAs and primary-colored segmented buttons (Daily | Weekly).
                    if (!isRadioOrOpt) {
                        continue;
                    }
                    const ownFilled =
                        isClose(resolveRgb(cs.backgroundColor)) ||
                        isClose(resolveRgb(cs.fill));
                    if (ownFilled) {
                        if (isSwatchRadioGroup(el)) {
                            scored.push({ el, priority: 2 });
                        }
                        continue;
                    }
                    let childMatched = false;
                    for (const child of el.querySelectorAll('span, div, svg, circle, rect, path')) {
                        const ncs = getComputedStyle(child);
                        if (
                            isClose(resolveRgb(ncs.backgroundColor)) ||
                            isClose(resolveRgb(ncs.fill)) ||
                            isClose(resolveRgb(ncs.borderColor))
                        ) {
                            childMatched = true;
                            break;
                        }
                    }
                    if (childMatched && isSwatchRadioGroup(el)) {
                        scored.push({ el, priority: 1 });
                    }
                    continue;
                }

                const probeNodes = [el, ...el.querySelectorAll('span, div, svg, circle, rect, path')];
                let colorMatched = false;
                for (const node of probeNodes) {
                    const ncs = getComputedStyle(node);
                    if (
                        isClose(resolveRgb(ncs.backgroundColor)) ||
                        isClose(resolveRgb(ncs.fill)) ||
                        isClose(resolveRgb(ncs.borderColor))
                    ) {
                        colorMatched = true;
                        break;
                    }
                }
                if (colorMatched) {
                    const isCompactSwatch = rect.width <= 84 && rect.height <= 84;
                    let priority;
                    if (isRadioOrOpt) {
                        if (
                            !isIconOnly ||
                            seedRe.test(labelAttr) ||
                            isSwatchLabel(labelAttr) ||
                            isSwatchRadioGroup(el)
                        ) {
                            priority = 1;
                        } else {
                            priority = 3;
                        }
                    } else {
                        priority = isCompactSwatch ? 2 : 3;
                    }
                    scored.push({ el, priority });
                }
            }

            scored.sort((a, b) => a.priority - b.priority);
            if (scored.length > 0) {
                if (shouldClick) {
                    scored[0].el.click();
                }
                return true;
            }
            return false;
        }""",
        [target_rgb[0], target_rgb[1], target_rgb[2], seed_hex, seed_name_src, click],
    )
    return matched


def cycle_all_four_seed_presets(
    page: Page, *, timeout_ms: int = 8000
) -> dict[str, str]:
    """Select all 4 `M3_SEED_PRESETS` and assert 4 distinct canonical primary colors."""

    def _find_seed_control(seed_hex: str, *, wait_ms: int = 600) -> Locator | None:
        pat = _SEED_NAME_REGEX[seed_hex]
        return _find_visible_locator(
            [
                page.get_by_role("radio", name=pat),
                page.get_by_role("button", name=pat),
                page.get_by_role("option", name=pat),
                page.get_by_role("menuitem", name=pat),
                page.locator(f'button[title*="{seed_hex}" i]'),
                page.locator(f'button[aria-label*="{seed_hex}" i]'),
                page.locator(f'input[type="radio"][value="{seed_hex}" i]'),
            ],
            timeout_ms=wait_ms,
        )

    def _is_seed_visible(seed_hex: str, *, wait_ms: int = 250) -> bool:
        if _find_seed_control(seed_hex, wait_ms=wait_ms) is not None:
            return True
        return _click_seed_swatch_by_computed_rgb(page, seed_hex, click=False)

    def _are_seeds_visible(*, wait_ms: int = 250) -> bool:
        return _is_seed_visible(M3_SEED_PRESETS[0], wait_ms=wait_ms) and _is_seed_visible(
            M3_SEED_PRESETS[1], wait_ms=min(wait_ms, 500)
        )

    def _select_seed(seed_hex: str) -> bool:
        loc = _find_seed_control(seed_hex, wait_ms=600)
        if loc is not None:
            loc.click()
            return True
        return _click_seed_swatch_by_computed_rgb(page, seed_hex, click=True)

    def _open_palette_popover() -> bool:
        palette_btn = _find_visible_locator(
            [
                page.get_by_role("button", name=_PALETTE_BTN_RE),
            ],
            timeout_ms=1000,
            exclude_text=_PALETTE_EXCLUDE_RE,
        )
        if palette_btn is not None:
            palette_btn.click()
            return True
        return False

    def _open_header_theme_menu() -> bool:
        theme_btn = _find_visible_locator(
            [
                page.get_by_role("button", name=_HEADER_THEME_MENU_RE),
            ],
            timeout_ms=1000,
            exclude_text=_PALETTE_EXCLUDE_RE,
            exclude_inside_nav=True,
        )
        if theme_btn is not None:
            theme_btn.click()
            return True
        return False

    def _open_nav_theme_tab() -> bool:
        nav = find_navigation_landmark(page)
        nav_theme_tab = _find_visible_locator(
            [
                nav.get_by_role("link", name=_NAV_THEME_TAB_RE),
                nav.get_by_role("tab", name=_NAV_THEME_TAB_RE),
                nav.get_by_role("menuitem", name=_NAV_THEME_TAB_RE),
                nav.get_by_role("button", name=_NAV_THEME_TAB_RE),
            ],
            timeout_ms=1000,
            exclude_text=_THEME_TOGGLE_EXCLUDE_RE,
            require_inner_text=True,
        )
        if nav_theme_tab is not None:
            nav_theme_tab.click()
            return True
        return False

    # Try opening an explicit color-palette popover FIRST (excluding dark/light/toggle)
    # before navigating to Settings, so `/admin` (which has no Settings nav link) opens
    # its top-bar palette without touching a "Toggle Theme" control.
    used_nav_theme_tab = False
    used_settings_menu = False
    if not _are_seeds_visible():
        _open_palette_popover()
        if not _are_seeds_visible():
            navigated_settings = navigate_to_section(
                page,
                NAV_SETTINGS,
                exclude_text=_THEME_TOGGLE_EXCLUDE_RE,
                fallback_exclude_text=_THEME_WORD_RE,
            )
            if navigated_settings and _are_seeds_visible():
                used_settings_menu = True
            else:
                if not _are_seeds_visible():
                    _open_palette_popover()
                if not _are_seeds_visible():
                    if _open_nav_theme_tab():
                        used_nav_theme_tab = True
                        if not _are_seeds_visible(wait_ms=1500):
                            _open_palette_popover()
                if not _are_seeds_visible():
                    used_nav_theme_tab = False
                    _open_header_theme_menu()

    observed: dict[str, str] = {}
    prev_primary: str | None = None
    for seed_hex in M3_SEED_PRESETS:
        if not _select_seed(seed_hex):
            if not _open_palette_popover():
                if used_nav_theme_tab:
                    _open_nav_theme_tab()
                elif used_settings_menu:
                    if not navigate_to_section(
                        page,
                        NAV_SETTINGS,
                        exclude_text=_THEME_WORD_RE,
                        fallback_exclude_text=_THEME_WORD_RE,
                    ):
                        _open_header_theme_menu()
                else:
                    _open_header_theme_menu()
            assert _select_seed(seed_hex), (
                f"Could not locate accessible HCT seed preset control for {seed_hex}"
            )

        def _read_primary(expected_change_from: str | None = prev_primary) -> str:
            tokens = read_m3_color_tokens(page)
            resolved = resolve_css_color_on_page(page, tokens["--md-sys-color-primary"])
            if expected_change_from is not None and resolved == expected_change_from:
                return ""
            return resolved

        if prev_primary is not None:
            primary_rgb = poll_until(
                _read_primary,
                timeout=timeout_ms / 1000.0,
                desc=f"--md-sys-color-primary change for seed {seed_hex}",
            )
        else:
            page.wait_for_timeout(100)
            tokens = read_m3_color_tokens(page)
            primary_rgb = resolve_css_color_on_page(
                page, tokens["--md-sys-color-primary"]
            )

        observed[seed_hex] = primary_rgb
        prev_primary = primary_rgb

    assert len(set(observed.values())) == len(M3_SEED_PRESETS), (
        f"Expected {len(M3_SEED_PRESETS)} distinct computed --md-sys-color-primary colors "
        f"across M3_SEED_PRESETS, got: {observed!r}"
    )
    return observed


def assert_navigation_bar_layout_any(
    page: Page, expected_layouts: Sequence[Literal["bottom_bar", "rail", "drawer"]]
) -> dict[str, Any]:
    """Assert visible navigation landmark matches at least one expected M3 layout."""
    errors: list[str] = []
    for layout in expected_layouts:
        try:
            return assert_navigation_bar_layout(page, layout)
        except AssertionError as exc:
            errors.append(f"{layout}: {exc}")
    raise AssertionError(
        f"Navigation landmark did not match any of {expected_layouts!r}: "
        + " | ".join(errors)
    )


def capture_live_dom_baseline(
    page: Page,
    pattern: re.Pattern[str],
    *,
    device_name: str | None = None,
) -> dict[str, Any]:
    """Count visible leaf DOM matches of `pattern` and check `device_name`'s row/card container."""
    flags = "i" if (pattern.flags & re.IGNORECASE) else ""
    result: dict[str, Any] = page.evaluate(
        r"""([patternSrc, patternFlags, devName]) => {
            const re = new RegExp(patternSrc, patternFlags);
            const isVisible = (el) => {
                if (!el) return false;
                const cs = getComputedStyle(el);
                if (
                    cs.display === 'none' ||
                    cs.visibility === 'hidden' ||
                    parseFloat(cs.opacity || '1') === 0
                ) {
                    return false;
                }
                const r = el.getBoundingClientRect();
                return r.width > 0 && r.height > 0;
            };

            let matchCount = 0;
            const allEls = Array.from(document.querySelectorAll('body *'));
            for (const el of allEls) {
                if (!isVisible(el)) continue;
                const txt = (el.innerText || el.textContent || '').trim();
                if (!txt || !re.test(txt)) continue;
                const childMatches = Array.from(el.children).some((c) => {
                    if (!isVisible(c)) return false;
                    const ct = (c.innerText || c.textContent || '').trim();
                    return ct.length > 0 && re.test(ct);
                });
                if (!childMatches) {
                    matchCount += 1;
                }
            }

            let deviceContainerFound = false;
            let deviceContainerMatched = false;
            if (devName) {
                const presenceRe = /(?:\b(?:ACTIVE|STANDBY|DISCONNECT_GRACE|INTERRUPTED_KILLED|OFFLINE_TIMEOUT|PERMISSION_REVOKED|PAUSED|UNPAIRED|ONLINE|OFFLINE|KILLED|INTERRUPTED|CONNECTED|PROTECTED|MONITORING|HEALTHY)\b|在线|待机|活跃|离线|中断|被杀|暂停|正常|守护中|运行中|已连接)/i;
                const kpiColonRe = /(?:\b(?:active|standby|interrupted_killed|interrupted|killed|offline_timeout|offline|disconnect_grace|permission_revoked|paused|terminated|online|total|devices?)\b(?:\s*\/\s*[\w\u4e00-\u9fff]+)?(?:\s+(?:devices?|alerts?))?\s*[:：]\s*\d+(?:\.\d+)?(?![0-9.:a-zA-Z%秒分时天])(?!\s*(?:mins?|minutes?|secs?|seconds?|hrs?|hours?|days?|ms|秒|分钟|分|小时|时|天|(?:[smhd]|%)(?![a-zA-Z])))|(?:在线|待机|中断|被杀|离线告警|离线|暂停|异常终止|设备|总数)(?:设备|告警)?\s*[:：]\s*\d+(?:\.\d+)?(?![0-9.:a-zA-Z%秒分时天])(?!\s*(?:mins?|minutes?|secs?|seconds?|hrs?|hours?|days?|ms|秒|分钟|分|小时|时|天|(?:[smhd]|%)(?![a-zA-Z]))))/i;
                const kpiStackedRe = /^(?:(?:(?:active|standby|interrupted_killed|interrupted|killed|offline_timeout|offline|disconnect_grace|permission_revoked|paused|terminated|online|total|devices?)(?:\s*\/\s*[\w\u4e00-\u9fff]+)?(?:\s+(?:devices?|alerts?))?|(?:在线|待机|中断|被杀|离线告警|离线|暂停|异常终止|设备|总数)(?:设备|告警)?)\s+\d+|\d+\s+(?:(?:active|standby|interrupted_killed|interrupted|killed|offline_timeout|offline|disconnect_grace|permission_revoked|paused|terminated|online|total|devices?)(?:\s*\/\s*[\w\u4e00-\u9fff]+)?(?:\s+(?:devices?|alerts?))?|(?:在线|待机|中断|被杀|离线告警|离线|暂停|异常终止|设备|总数)(?:设备|告警)?))$/i;
                const durationRe = /(?:\b(?:active|online|standby|paused)(?:\s+(?:for|today|time|duration))?\s*[:：]?\s*\d+(?:\.\d+)?(?:\s*(?:(?:mins?|minutes?|secs?|seconds?|hrs?|hours?|days?|ms|[smhd])(?![a-zA-Z])|%)|:\d{2}(?::\d{2})?)|(?:在线|活跃|待机|暂停)(?:时长|时间)?\s*[:：]?\s*\d+(?:\.\d+)?\s*(?:秒|分钟|分|小时|时|天|%))/gi;
                const hasPresenceOutsideName = (txt) => presenceRe.test(txt.split(devName).join(' ').replace(durationRe, ' '));
                const isKpiSubtree = (node) => {
                    const st = (node.innerText || '').trim();
                    if (!st) return false;
                    if (kpiColonRe.test(st)) return true;
                    if (kpiStackedRe.test(st.replace(/\s+/g, ' '))) return true;
                    for (const child of node.querySelectorAll('div, span, p, li, section, article')) {
                        if (!isVisible(child)) continue;
                        const ct = (child.innerText || '').trim().replace(/\s+/g, ' ');
                        if (ct && (kpiColonRe.test(ct) || kpiStackedRe.test(ct))) {
                            return true;
                        }
                    }
                    return false;
                };
                const statusLabelRe = /^(?:(?:status|state|presence|health|alert|reason|policy|version|platform|os|uptime|interruptions?|heartbeat|sync(?:ed)?|updated?|last\s*(?:seen|exit|heartbeat|updated|sync|active))(?:$|[\s:：·/].*)|(?:状态|当前状态|在线状态|告警|原因|策略|版本|平台|上次|最后|心跳|更新时间|中断次数|运行时长).*|v?\d+\.\d+(?:\.\d+)*|(?:linux|android|web|windows|macos|ios)(?:\s*[·|/,\-]\s*v?\d+\.\d+(?:\.\d+)*)?|[\s•●○◆◇▪■▲▼✓✔✕×⚠⚡·|\-—–]+|\d+\s*(?:s|sec|secs|m|min|mins|h|hr|hrs|d|day|days|秒|分|分钟|小时|天)\s*(?:ago|前)?|\d{1,2}:\d{2}(?::\d{2})?|just\s*now|刚刚)$/i;
                const isStatusPiece = (s) => statusLabelRe.test(s) || presenceRe.test(s) || re.test(s);
                const hasHeading = (node) => Boolean(
                    node && (
                        node.matches('h1, h2, h3, h4, h5, h6') ||
                        node.querySelector('h1, h2, h3, h4, h5, h6')
                    )
                );
                const looksLikeSiblingCard = (sib, prevNode) => {
                    if (!re.test((sib.innerText || '').trim())) return false;
                    if (hasHeading(sib)) return true;
                    if (hasHeading(prevNode)) return false;
                    const pieces = [];
                    const childBlocks = Array.from(sib.querySelectorAll('*')).filter((c) => {
                        if (!isVisible(c)) return false;
                        if (c.tagName.toLowerCase() === 'button' || c.closest('button')) return false;
                        const hasVisChild = Array.from(c.children).some((gc) => isVisible(gc));
                        return !hasVisChild && (c.innerText || '').trim().length > 0;
                    });
                    if (childBlocks.length >= 2) {
                        for (const c of childBlocks) {
                            pieces.push((c.innerText || '').trim());
                        }
                    } else {
                        const lines = (sib.innerText || '').split(/\n+/).map((s) => s.trim()).filter(Boolean);
                        pieces.push(...lines);
                    }
                    if (pieces.length < 2) return false;
                    return pieces.some((p) => !isStatusPiece(p));
                };

                const nameEls = allEls.filter((el) => {
                    if (!isVisible(el)) return false;
                    const txt = (el.innerText || el.textContent || '').trim();
                    if (!txt.includes(devName)) return false;
                    return !Array.from(el.children).some((c) => {
                        if (!isVisible(c)) return false;
                        return (c.innerText || c.textContent || '').includes(devName);
                    });
                });
                for (const el of nameEls) {
                    let container = el.closest('tr, [role="row"], li, [role="listitem"], article');
                    if (!container) {
                        const elText = (el.innerText || '').trim();
                        if (elText.length > devName.length && hasPresenceOutsideName(elText)) {
                            container = el;
                        }
                    }
                    if (!container) {
                        let prevNode = el;
                        let cur = el.parentElement;
                        let steps = 0;
                        while (cur && cur !== document.body && cur !== document.documentElement && steps < 6) {
                            steps += 1;
                            const tag = cur.tagName.toLowerCase();
                            if (['main', 'table', 'tbody', 'nav', 'header', 'footer', 'body'].includes(tag)) {
                                break;
                            }
                            if (cur.querySelector('nav, table, main, [role="navigation"], [role="toolbar"], [role="tablist"]')) {
                                break;
                            }
                            if (cur.querySelectorAll('h1, h2, h3, h4, h5, h6').length > 1) {
                                break;
                            }
                            const hasFilterChipMatch = Array.from(
                                cur.querySelectorAll('button, [role="tab"], [role="option"]')
                            ).some((btn) => !btn.contains(el) && isVisible(btn) && re.test((btn.innerText || '').trim()));
                            if (hasFilterChipMatch) {
                                break;
                            }
                            const siblings = Array.from(cur.children).filter(
                                (child) => child !== prevNode && isVisible(child)
                            );
                            if (siblings.some((sib) => isKpiSubtree(sib))) {
                                break;
                            }
                            if (siblings.some((sib) => looksLikeSiblingCard(sib, prevNode))) {
                                break;
                            }
                            const rect = cur.getBoundingClientRect();
                            const curText = (cur.innerText || '').trim();
                            if (rect.height > 420 || curText.length > 600) {
                                break;
                            }
                            if (curText.length > devName.length) {
                                container = cur;
                                if (hasPresenceOutsideName(curText)) {
                                    break;
                                }
                            }
                            prevNode = cur;
                            cur = cur.parentElement;
                        }
                    }
                    if (container && isVisible(container)) {
                        deviceContainerFound = true;
                        if (re.test(container.innerText || '')) {
                            deviceContainerMatched = true;
                            break;
                        }
                    }
                }
            }

            return {
                matchCount,
                deviceContainerFound,
                deviceContainerMatched,
            };
        }""",
        [pattern.pattern, flags, device_name],
    )
    return result


def assert_live_dom_contains_without_reload(
    page: Page,
    pattern: re.Pattern[str],
    *,
    sentinel_key: str,
    sentinel_val: str,
    timeout_ms: int,
    device_name: str | None = None,
    before_count: int = 0,
) -> None:
    """Wait for live DOM kill indicator above pre-kill baseline and prove zero page reload."""

    def _live_update_visible() -> bool:
        cur = capture_live_dom_baseline(page, pattern, device_name=device_name)
        if device_name is not None and cur["deviceContainerMatched"]:
            return True
        return int(cur["matchCount"]) > before_count

    poll_until(
        _live_update_visible,
        timeout=timeout_ms / 1000.0,
        interval=0.05,
        desc=(
            f"live DOM update matching {pattern.pattern!r} "
            f"(device={device_name!r}, before_count={before_count})"
        ),
    )
    observed = page.evaluate("(k) => window[k]", sentinel_key)
    assert observed == sentinel_val, (
        f"Page reloaded during live update check (window[{sentinel_key!r}]={observed!r}, "
        f"expected {sentinel_val!r})"
    )


def configure_extension_schema_form_ui(
    page: Page,
    *,
    device_name: str,
    device_id: str,
    module_id: str,
    module_name_re: re.Pattern[str],
    interval_val: int,
    message_val: str,
    timeout_ms: int = 15000,
) -> None:
    """Configure a dynamic extension's JSON-schema-driven M3 form via accessible UI controls."""
    navigate_to_section(page, NAV_DEVICES)

    device_target = _find_visible_locator(
        [
            page.get_by_role("button", name=re.compile(re.escape(device_name), re.I)),
            page.get_by_role("link", name=re.compile(re.escape(device_name), re.I)),
            page.get_by_text(device_name),
        ],
        timeout_ms=6000,
    )
    assert device_target is not None, f"Could not find device {device_name!r} in Guardian UI"

    # If the matched device node is static text (e.g. an <h3> inside a device card/row),
    # locate the card's accessible detail/manage action button via an opaque-box ancestor walk;
    # otherwise click `device_target` directly.
    action_js_handle = None
    try:
        try:
            action_js_handle = device_target.evaluate_handle(
                r"""el => {
                    if (el.closest('button, a, [role="button"], [role="link"]')) {
                        return null;
                    }
                    const isVisible = (node) => {
                        if (!node) return false;
                        const cs = getComputedStyle(node);
                        if (
                            cs.display === 'none' ||
                            cs.visibility === 'hidden' ||
                            parseFloat(cs.opacity || '1') === 0
                        ) {
                            return false;
                        }
                        const r = node.getBoundingClientRect();
                        return r.width > 0 && r.height > 0;
                    };
                    const actionRe = /\b(?:manage|details?|configure|open|inspect|view)\b|管理|详情|配置|查看/i;
                    const findActionIn = (container) => {
                        if (!container) return null;
                        const controls = container.querySelectorAll('button, a, [role="button"], [role="link"]');
                        for (const ctrl of controls) {
                            if (!isVisible(ctrl)) continue;
                            const txt = [
                                ctrl.innerText || '',
                                ctrl.getAttribute('aria-label') || '',
                                ctrl.getAttribute('title') || '',
                            ].join(' ').trim();
                            if (actionRe.test(txt)) {
                                return ctrl;
                            }
                        }
                        return null;
                    };
                    const semantic = el.closest('tr, [role="row"], li, [role="listitem"], article');
                    if (semantic) {
                        const hit = findActionIn(semantic);
                        if (hit) return hit;
                    }
                    let cur = el.parentElement;
                    let steps = 0;
                    while (cur && cur !== document.body && cur !== document.documentElement && steps < 6) {
                        steps += 1;
                        const tag = cur.tagName.toLowerCase();
                        if (['main', 'table', 'tbody', 'nav', 'header', 'footer', 'body'].includes(tag)) {
                            break;
                        }
                        if (cur.querySelector('nav, table, main, [role="navigation"], [role="toolbar"], [role="tablist"]')) {
                            break;
                        }
                        if (cur.querySelectorAll('h1, h2, h3, h4, h5, h6').length > 1) {
                            break;
                        }
                        const hit = findActionIn(cur);
                        if (hit) return hit;
                        cur = cur.parentElement;
                    }
                    return null;
                }"""
            )
            action_el = action_js_handle.as_element()
        except Exception:
            action_el = None
        if action_el is not None:
            action_el.click()
        else:
            device_target.click()
    finally:
        if action_js_handle is not None:
            try:
                action_js_handle.dispose()
            except Exception:
                pass

    ext_tab = _find_visible_locator(
        [
            page.get_by_role(
                "tab", name=re.compile(r"extension|module|plugin|扩展|模块|插件", re.I)
            ),
            page.get_by_role(
                "button", name=re.compile(r"extension|module|plugin|扩展|模块|插件", re.I)
            ),
            page.get_by_role(
                "tab", name=re.compile(r"policy|rule|策略|规则", re.I)
            ),
        ],
        timeout_ms=6000,
        exclude_inside_nav=True,
    )
    if ext_tab is not None:
        ext_tab.click()

    specific_interval_candidates = [
        page.get_by_role(
            "spinbutton",
            name=re.compile(r"break\s*interval|interval_minutes|间隔", re.I),
        ),
        page.get_by_label(re.compile(r"break\s*interval|interval_minutes|间隔", re.I)),
        page.locator('input[name="interval_minutes"]'),
    ]

    # Check if the extension's specific schema input is already visible BEFORE clicking
    # `mod_trigger` so an already-expanded accordion is never accidentally toggled closed.
    interval_input = _find_visible_locator(specific_interval_candidates, timeout_ms=800)
    if interval_input is None:
        mod_trigger = _find_visible_locator(
            [
                page.get_by_role("button", name=module_name_re),
                page.get_by_role("tab", name=module_name_re),
                page.get_by_text(module_name_re),
            ],
            timeout_ms=6000,
        )
        assert mod_trigger is not None, (
            f"Could not locate dynamic extension {module_id!r} in device UI"
        )
        mod_trigger.click()
        interval_input = _find_visible_locator(
            [
                *specific_interval_candidates,
                page.locator('input[type="number"]'),
            ],
            timeout_ms=6000,
        )
    assert interval_input is not None, (
        "Schema-driven form did not render an accessible input for interval_minutes"
    )
    interval_input.fill(str(interval_val))

    message_input = _find_visible_locator(
        [
            page.get_by_label(re.compile(r"reminder\s*message|reminder_message|提醒|消息", re.I)),
            page.get_by_role(
                "textbox",
                name=re.compile(r"reminder\s*message|reminder_message|提醒|消息", re.I),
            ),
            page.locator('input[name="reminder_message"]'),
            page.locator('textarea[name="reminder_message"]'),
        ],
        timeout_ms=6000,
    )
    assert message_input is not None, (
        "Schema-driven form did not render an accessible input for reminder_message"
    )
    message_input.fill(message_val)

    save_re = re.compile(r"save|apply|update|submit|保存|应用|更新|提交", re.I)
    msg_form = message_input.locator("xpath=ancestor::form[1]")
    int_form = interval_input.locator("xpath=ancestor::form[1]")
    save_btn = _find_visible_locator(
        [
            msg_form.locator('button[type="submit"]'),
            msg_form.locator('button:not([type="button"]):not([type="reset"])').filter(
                has_text=save_re
            ),
            msg_form.locator('button:not([type="button"]):not([type="reset"])'),
            msg_form.get_by_role("button", name=save_re),
            int_form.locator('button[type="submit"]'),
            int_form.locator('button:not([type="button"]):not([type="reset"])').filter(
                has_text=save_re
            ),
            int_form.locator('button:not([type="button"]):not([type="reset"])'),
            int_form.get_by_role("button", name=save_re),
            page.locator('form button[type="submit"]'),
            page.get_by_role("button", name=save_re),
        ],
        timeout_ms=6000,
    )
    assert save_btn is not None, "Schema-driven extension form has no Save/Apply button"

    expected_path = f"/api/v1/devices/{device_id}/extensions/{module_id}/config"
    with page.expect_response(
        lambda r: expected_path in r.url and r.request.method == "PUT",
        timeout=timeout_ms,
    ) as resp_info:
        save_btn.click()
    assert resp_info.value.status == 200, (
        f"Saving extension config via M3 form failed with HTTP {resp_info.value.status}"
    )
