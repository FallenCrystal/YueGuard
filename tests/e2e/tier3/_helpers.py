"""Self-contained opaque-box helper utilities for Tier 3 pairwise E2E tests.

Strictly consumes public harness contracts (`harness.*`) and standard Playwright
ARIA / semantic selectors. Never imports product internals or touches Tier 4.
"""

from __future__ import annotations

import http.client
import json
import re
import time
import uuid
from collections.abc import Callable, Mapping, Sequence
from datetime import datetime, timedelta, timezone
from typing import Any, Literal, TypeVar

from playwright.sync_api import Error as PlaywrightError
from playwright.sync_api import ElementHandle, Locator, Page

from harness import (
    AgentProcess,
    GuardianContext,
    GuardianWSClient,
    ProxyStats,
    assert_navigation_bar_layout,
    find_navigation_landmark,
    get_visible_navigation_geometry,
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
NAV_SETTINGS = re.compile(r"setting|appearance|profile|设置|外观|偏好", re.I)
_NAV_ACTION_EXCLUDE_RE = re.compile(
    r"pair\s*device|add\s*device|配对设备|添加设备|new\s*device",
    re.I,
)

_GUARDIAN_MODE_RE = re.compile(
    r"guardian|管控端|守护端|家长端|管理模式|切换.*管控|返回管控|退出被控|exit\s*guarded",
    re.I,
)
_EXPLICIT_GUARDIAN_RETURN_RE = re.compile(
    r"(?:switch|return|back|enter|go)\s*(?:to\s*)?(?:guardian|parent)|exit\s*guarded"
    r"|切换.*管控|返回管控|退出被控|进入管控|回到管控",
    re.I,
)
_GUARDED_MODE_RE = re.compile(
    r"guarded|被控端|被控模式|儿童端|切换.*被控|child\s*mode", re.I
)
_MODE_SWITCH_RE = re.compile(
    r"guarded|switch\s*mode|change\s*mode|switch\s*role|被控|切换模式|切换角色",
    re.I,
)
_RETURN_MODE_SWITCH_RE = re.compile(
    r"switch\s*mode|change\s*mode|switch\s*role|切换模式|切换角色|退出被控|返回管控",
    re.I,
)
_EXIT_FALLBACK_RE = re.compile(
    r"exit|退出|unlock\s*(guardian|mode)|解锁(管控|模式)",
    re.I,
)
_EXIT_FALLBACK_EXCLUDE_RE = re.compile(
    r"offline|extra|time|hmac|app|light|dark|theme|离线|加时|延时|应用|浅色|深色|暗色|亮色|夜间|日间|暗黑|主题",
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
_NAV_THEME_TAB_RE = re.compile(r"^(theme|主题)$", re.I)
_SWITCH_TO_GUARDED_EXCLUDE_RE = re.compile(
    r"switch\s*to\s*guarded|enter\s*guarded|to\s*guarded|切换.*被控|进入.*被控"
    rf"|(?:{_THEME_WORD_RE.pattern})",
    re.I,
)
_GUARDED_HEADING_RE = re.compile(
    r"guarded\s*mode|被控模式|受控模式",
    re.I,
)
_PIN_ALERT_ERROR_RE = re.compile(
    r"(?:invalid|incorrect|wrong|mismatch|denied|pin\s*locked|locked\s*out"
    r"|locked\s*for\s*\d+|too\s*many\s*(?:failed\s*)?attempts"
    r"|verification\s*failed|auth(?:entication)?\s*failed|\bfailed\b"
    r"|密码错误|保护码错误|验证失败|认证失败|错误|无效|失败|不匹配"
    r"|多次.*锁定|已锁定.*(?:\d+|秒|分))",
    re.I,
)
_PIN_INLINE_ERROR_RE = re.compile(
    r"(?:^\s*(?:(?:is|was)\s+)?(?:invalid|incorrect|wrong|mismatch|denied|failed"
    r"|错误|无效|失败|不匹配)[.!！。]?\s*$"
    r"|invalid\s*(?:protection\s*)?(?:pin|passcode|password|code)"
    r"|wrong\s*(?:protection\s*)?(?:pin|passcode|password|code)"
    r"|incorrect\s*(?:protection\s*)?(?:pin|passcode|password|code)"
    r"|pin\s*(?:is\s*)?(?:invalid|incorrect|wrong|locked|error|mismatch)"
    r"|locked\s*out|locked\s*for\s*\d+"
    r"|verification\s*failed|auth(?:entication)?\s*failed"
    r"|too\s*many\s*(?:failed\s*)?attempts"
    r"|密码错误|保护码错误|验证失败|认证失败|保护码无效|密码无效"
    r"|尝试次数过多|多次.*锁定|保护码已锁定|密码已锁定|已锁定.*(?:秒|分|重试))",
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
    """History-aware WS event waiter that scans `ws.history[since_idx:]` first.

    Avoids missing co-emitted events (e.g., `device.presence_changed` + `alert.created`)
    that were already drained into `ws.history` by an earlier wait call.
    """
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
    device_name: str = "t3-agent",
    platform: str = "linux",
    ttl_sec: int = 300,
    extra_env: Mapping[str, Any] | None = None,
) -> tuple[AgentProcess, str]:
    """Create a pairing code, launch `yueguard-agent`, and wait until ACTIVE."""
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


def build_usage_session_event(
    package_id: str,
    display_name: str,
    category: str,
    started_at: datetime,
    duration_ms: int,
    *,
    event_id: str | None = None,
    termination_reason: str = "app_switched",
) -> dict[str, Any]:
    """Build a contract-compliant `TelemetryEnvelope` for `app_usage` session data."""
    ended_at = started_at + timedelta(milliseconds=duration_ms)
    started_iso = started_at.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    ended_iso = ended_at.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    return {
        "event_id": event_id or str(uuid.uuid4()),
        "module_id": "app_usage",
        "event_type": "usage_session_recorded",
        "occurred_at": ended_iso,
        "payload": {
            "package_id": package_id,
            "display_name": display_name,
            "category": category,
            "started_at": started_iso,
            "ended_at": ended_iso,
            "duration_ms": duration_ms,
            "termination_reason": termination_reason,
        },
    }


# ---------------------------------------------------------------------------
# Opaque-Box Playwright UI Helpers (Tier 3 `F12+F13`)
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
    """Sign in via accessible ARIA/HTML form controls and return parsed login JSON."""
    path = entry_path if entry_path is not None else ("/admin" if surface == "admin" else "/app")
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
    assert email_input is not None, f"Could not locate email input on {surface} login screen"

    pw_input = _find_visible_locator(pw_candidates, timeout_ms=timeout_ms)
    assert pw_input is not None, f"Could not locate password input on {surface} login screen"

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
    assert submit_btn is not None, f"Could not locate submit button on {surface} login screen"

    with page.expect_response(
        lambda r: "/api/v1/auth/login" in r.url and r.request.method == "POST",
        timeout=timeout_ms,
    ) as resp_info:
        submit_btn.click()
    assert resp_info.value.status == 200, (
        f"Login POST failed with status {resp_info.value.status}"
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
    """Navigate to an app section via visible navigation landmarks or controls."""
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
    """Switch the page theme to `target` ('light' or 'dark') and verify luminance."""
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
        f"Could not locate accessible theme toggle for {target!r}"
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


def return_to_guardian_mode_with_pin_ui(
    page: Page, pin: str, *, timeout_ms: int = 12000
) -> None:
    """Exit Guarded Mode back to Guardian Mode via the PIN-protected gate and verify exit."""
    explicit_triggers = [
        page.get_by_role("button", name=_GUARDIAN_MODE_RE),
        page.get_by_role("link", name=_GUARDIAN_MODE_RE),
        page.get_by_role("tab", name=_GUARDIAN_MODE_RE),
        page.get_by_role("menuitem", name=_GUARDIAN_MODE_RE),
        page.get_by_role("button", name=_RETURN_MODE_SWITCH_RE),
        page.get_by_role("link", name=_RETURN_MODE_SWITCH_RE),
        page.get_by_role("tab", name=_RETURN_MODE_SWITCH_RE),
        page.get_by_role("menuitem", name=_RETURN_MODE_SWITCH_RE),
    ]
    # Step 1: Search explicit Guardian / mode-switch triggers on the current view.
    exit_trigger = _find_visible_locator(
        explicit_triggers,
        timeout_ms=2000,
        exclude_text=_THEME_WORD_RE,
    )
    # Step 2: If absent, navigate to Settings and re-search explicit triggers.
    if exit_trigger is None:
        if navigate_to_section(
            page,
            NAV_SETTINGS,
            exclude_text=_THEME_TOGGLE_EXCLUDE_RE,
            fallback_exclude_text=_THEME_WORD_RE,
        ):
            exit_trigger = _find_visible_locator(
                explicit_triggers,
                timeout_ms=2500,
                exclude_text=_THEME_WORD_RE,
            )
    # Step 3: Narrowed fallback excluding F11 app-unlock ("Offline Unlock", "Request Unlock", etc.).
    if exit_trigger is None:
        exit_trigger = _find_visible_locator(
            [
                page.get_by_role("button", name=_EXIT_FALLBACK_RE),
                page.get_by_role("link", name=_EXIT_FALLBACK_RE),
                page.get_by_role("tab", name=_EXIT_FALLBACK_RE),
                page.get_by_role("menuitem", name=_EXIT_FALLBACK_RE),
            ],
            timeout_ms=2000,
            exclude_text=_EXIT_FALLBACK_EXCLUDE_RE,
        )
    assert exit_trigger is not None, "Could not locate Guardian return / mode-switch button"

    def _has_guarded_heading_raw() -> bool:
        return (
            _find_visible_locator(
                [
                    page.get_by_role("heading", name=_GUARDED_HEADING_RE),
                    page.locator("h1, h2, h3, h4, h5, h6").filter(
                        has_text=_GUARDED_HEADING_RE
                    ),
                ],
                timeout_ms=50,
                exclude_text=_SWITCH_TO_GUARDED_EXCLUDE_RE,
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

    def _has_role_chooser_controls() -> bool:
        return _is_role_chooser_visible(page)

    had_guardian_only_nav_before = _has_guardian_nav_destination(
        page, include_dashboard=False
    )
    had_guarded_heading_before = _has_guarded_heading_raw()
    had_alerts_nav_before = _has_alerts_nav_destination()
    had_role_chooser_before = _has_role_chooser_controls()
    exit_trigger_handle: ElementHandle | None = None
    try:
        try:
            exit_trigger_handle = exit_trigger.element_handle(timeout=1000)
        except Exception:
            exit_trigger_handle = None
        exit_trigger.click()

        pin_dialog = page.get_by_role("dialog")
        pin_alertdialog = page.get_by_role("alertdialog")
        pin_input = _find_visible_locator(
            [
                pin_dialog.locator('input[type="password"]'),
                pin_alertdialog.locator('input[type="password"]'),
                pin_dialog.locator('input[inputmode="numeric"]'),
                pin_alertdialog.locator('input[inputmode="numeric"]'),
                pin_dialog.get_by_role("textbox"),
                pin_alertdialog.get_by_role("textbox"),
                page.get_by_label(re.compile(r"pin|保护码|密码", re.I)),
                page.get_by_placeholder(re.compile(r"pin|保护码|密码", re.I)),
                page.locator('input[type="password"]'),
            ],
            timeout_ms=4000,
        )
        assert pin_input is not None, (
            "Switching from Guarded Mode to Guardian Mode did not display a PIN gate input"
        )
        pin_input.fill(pin)

        pin_form = pin_input.locator("xpath=ancestor::form[1]")
        confirm_re = re.compile(
            r"verify|unlock|confirm|submit|switch|验证|解锁|确认|确定|切换", re.I
        )
        confirm_pin = _find_visible_locator(
            [
                pin_form.locator('button[type="submit"]'),
                pin_form.locator('button:not([type="button"]):not([type="reset"])').filter(
                    has_text=confirm_re
                ),
                pin_form.locator('button:not([type="button"]):not([type="reset"])'),
                pin_dialog.locator('button[type="submit"]'),
                pin_dialog.get_by_role("button", name=confirm_re),
                pin_alertdialog.locator('button[type="submit"]'),
                pin_alertdialog.get_by_role("button", name=confirm_re),
                page.locator('form button[type="submit"]'),
                page.get_by_role("button", name=confirm_re),
            ],
            timeout_ms=4000,
            require_enabled=True,
            exclude_handle=exit_trigger_handle,
        )
        assert confirm_pin is not None, "PIN gate dialog has no visible submit/confirm button"

        def _collect_visible_alert_texts() -> list[str]:
            try:
                items: list[str] = page.evaluate(
                    """() => {
                        const isVis = (el) => {
                            if (!el) return false;
                            const cs = getComputedStyle(el);
                            if (cs.display === 'none' || cs.visibility === 'hidden' || parseFloat(cs.opacity || '1') === 0) {
                                return false;
                            }
                            const r = el.getBoundingClientRect();
                            return r.width > 0 && r.height > 0;
                        };
                        const out = [];
                        for (const el of document.querySelectorAll('[role="alert"]')) {
                            if (!isVis(el)) continue;
                            const txt = (el.innerText || el.textContent || '').replace(/\\s+/g, ' ').trim();
                            if (txt) out.push(txt);
                        }
                        return out;
                    }"""
                )
                return items
            except Exception:
                return []

        def _collect_visible_pin_container_texts(
            *, include_zero_opacity: bool = False
        ) -> list[str]:
            texts: list[str] = []
            extract_js = """(root, includeZeroOpacity) => {
                if (!root) return [];
                const hasZeroOpacityChain = (el) => {
                    for (let cur = el; cur && cur.nodeType === 1; cur = cur.parentElement) {
                        if (parseFloat(getComputedStyle(cur).opacity || '1') === 0) {
                            return true;
                        }
                    }
                    return false;
                };
                const rootFadingIn = Boolean(includeZeroOpacity && hasZeroOpacityChain(root));
                const isRootVis = (el) => {
                    for (let cur = el; cur && cur.nodeType === 1; cur = cur.parentElement) {
                        const cs = getComputedStyle(cur);
                        if (cs.display === 'none' || cs.visibility === 'hidden') {
                            return false;
                        }
                        if (!rootFadingIn && parseFloat(cs.opacity || '1') === 0) {
                            return false;
                        }
                    }
                    const r = el.getBoundingClientRect();
                    return r.width > 0 && r.height > 0;
                };
                if (!isRootVis(root)) return [];
                const isDescVis = (el) => {
                    if (!el) return false;
                    for (let cur = el; cur && cur.nodeType === 1 && cur !== root; cur = cur.parentElement) {
                        const cs = getComputedStyle(cur);
                        if (cs.display === 'none' || cs.visibility === 'hidden') {
                            return false;
                        }
                        if (parseFloat(cs.opacity || '1') === 0) {
                            return false;
                        }
                    }
                    const ecs = getComputedStyle(el);
                    if (ecs.display === 'contents') return true;
                    const r = el.getBoundingClientRect();
                    return r.width > 0 && r.height > 0;
                };
                const skipTags = new Set(['h1', 'h2', 'h3', 'h4', 'h5', 'h6', 'button', 'input', 'textarea', 'select', 'label', 'a', 'nav', 'script', 'style']);
                const controlOrHeadingSel = 'form, input, button, textarea, select, h1, h2, h3, h4, h5, h6';
                const blockSel = 'div, p, section, article, ul, ol, li, table, tr, form, header, footer, nav';
                const collectVisibleText = (node) => {
                    let acc = '';
                    for (const child of node.childNodes) {
                        if (child.nodeType === Node.TEXT_NODE) {
                            acc += child.textContent || '';
                        } else if (child.nodeType === Node.ELEMENT_NODE) {
                            const ctag = child.tagName.toLowerCase();
                            if (skipTags.has(ctag)) continue;
                            if (!isDescVis(child)) continue;
                            acc += collectVisibleText(child);
                        }
                    }
                    return acc;
                };
                const out = [];
                for (const el of root.querySelectorAll('*')) {
                    const tag = el.tagName.toLowerCase();
                    if (skipTags.has(tag)) continue;
                    if (!isDescVis(el)) continue;
                    if (el.closest('button, a, nav, h1, h2, h3, h4, h5, h6, label')) continue;
                    if (el.querySelector(controlOrHeadingSel)) continue;
                    let directTxt = '';
                    const hasDirectText = Array.from(el.childNodes).some(
                        (n) => n.nodeType === Node.TEXT_NODE && (n.textContent || '').trim().length > 0
                    );
                    if (hasDirectText) {
                        directTxt = Array.from(el.childNodes)
                            .filter((n) => n.nodeType === Node.TEXT_NODE)
                            .map((n) => n.textContent || '')
                            .join(' ')
                            .replace(/\\s+/g, ' ')
                            .trim();
                        if (directTxt) out.push(directTxt);
                    }
                    if (el.children.length > 0 && !el.querySelector(blockSel)) {
                        const leafTxt = collectVisibleText(el).replace(/\\s+/g, ' ').trim();
                        if (leafTxt && leafTxt !== directTxt) {
                            out.push(leafTxt);
                        }
                    }
                }
                return out;
            }"""
            try:
                dialog_texts: list[str] = page.evaluate(
                    f"""(includeZeroOpacity) => {{
                        const extract = {extract_js};
                        const collected = [];
                        for (const dlg of document.querySelectorAll('[role="dialog"], [role="alertdialog"], dialog[open]')) {{
                            collected.push(...extract(dlg, includeZeroOpacity));
                        }}
                        return collected;
                    }}""",
                    include_zero_opacity,
                )
                texts.extend(dialog_texts)
            except Exception:
                pass
            try:
                if pin_form.count() > 0 and pin_form.first.is_visible():
                    form_texts: list[str] = pin_form.first.evaluate(
                        extract_js, include_zero_opacity, timeout=300
                    )
                    texts.extend(form_texts)
            except Exception:
                pass
            return texts

        pre_submit_alerts: set[str] = set(_collect_visible_alert_texts())
        pre_submit_dialog_texts: set[str] = set(
            _collect_visible_pin_container_texts(include_zero_opacity=True)
        )
        pre_sorted_dialog_texts: list[str] = sorted(
            pre_submit_dialog_texts, key=len, reverse=True
        )
        confirm_pin.click()

        class _PinRejectedError(Exception):
            pass

        def _pin_exit_completed() -> bool:
            # 1) Inspect newly-appeared `[role="alert"]` toasts/banners so generic
            # rejection messages fail fast without colliding with pre-existing copy.
            for txt in _collect_visible_alert_texts():
                if txt not in pre_submit_alerts and _PIN_ALERT_ERROR_RE.search(txt):
                    raise _PinRejectedError(
                        f"Guardian PIN verification rejected (alert): {txt!r}"
                    )

            # 2) Inspect newly-appeared non-heading/non-button text scoped strictly to
            # `[role="dialog"]`, `dialog[open]`, and `pin_form` using ONLY strict PIN
            # inline error patterns (never unanchored bare-word alert regexes).
            for txt in _collect_visible_pin_container_texts():
                if txt in pre_submit_dialog_texts:
                    continue
                delta_txt = txt
                for prev in pre_sorted_dialog_texts:
                    if prev and prev in delta_txt:
                        delta_txt = delta_txt.replace(prev, " ")
                delta_txt = " ".join(delta_txt.split())
                if delta_txt and _PIN_INLINE_ERROR_RE.search(delta_txt):
                    raise _PinRejectedError(
                        f"Guardian PIN verification rejected: {txt!r}"
                    )

            for dlg_loc in (pin_dialog, pin_alertdialog):
                for idx in range(min(dlg_loc.count(), 4)):
                    if dlg_loc.nth(idx).is_visible():
                        return False

            has_login_email = (
                _find_visible_locator(
                    [
                        page.locator('input[type="email"]'),
                        page.get_by_label(re.compile(r"email|邮箱|账号", re.I)),
                    ],
                    timeout_ms=50,
                )
                is not None
            )
            if not has_login_email:
                try:
                    if pin_input.is_visible():
                        return False
                except Exception:
                    pass

            # Confirm an actual Guardian-mode destination (Devices/Alerts/Dashboard) inside
            # `<nav>` rather than accepting Guarded Mode's own navigation bar (even if it
            # includes "Home", "This Device", or "受控状态" alongside a Guardian return button).
            exit_trigger_still_visible = (
                _is_handle_visible(exit_trigger_handle)
                if exit_trigger_handle is not None
                else False
            )
            has_explicit_guardian_return = (
                _find_visible_locator(
                    [
                        page.get_by_role("button", name=_EXPLICIT_GUARDIAN_RETURN_RE),
                        page.get_by_role("link", name=_EXPLICIT_GUARDIAN_RETURN_RE),
                        page.get_by_role("tab", name=_EXPLICIT_GUARDIAN_RETURN_RE),
                        page.get_by_role("menuitem", name=_EXPLICIT_GUARDIAN_RETURN_RE),
                    ],
                    timeout_ms=50,
                    exclude_text=_THEME_WORD_RE,
                )
                is not None
            )
            has_switch_to_guarded_btn = (
                _find_visible_locator(
                    [
                        page.get_by_role("button", name=_GUARDED_MODE_RE),
                        page.get_by_role("link", name=_GUARDED_MODE_RE),
                        page.get_by_role("tab", name=_GUARDED_MODE_RE),
                        page.get_by_role("menuitem", name=_GUARDED_MODE_RE),
                    ],
                    timeout_ms=50,
                    exclude_text=_THEME_WORD_RE,
                )
                is not None
            )
            has_guarded_heading_raw = _has_guarded_heading_raw()
            has_guarded_heading = (
                not has_switch_to_guarded_btn and has_guarded_heading_raw
            )
            has_alerts_nav = _has_alerts_nav_destination()
            has_return_mode_switch = (
                _find_visible_locator(
                    [
                        page.get_by_role("button", name=_RETURN_MODE_SWITCH_RE),
                        page.get_by_role("link", name=_RETURN_MODE_SWITCH_RE),
                        page.get_by_role("tab", name=_RETURN_MODE_SWITCH_RE),
                        page.get_by_role("menuitem", name=_RETURN_MODE_SWITCH_RE),
                    ],
                    timeout_ms=50,
                    exclude_text=_SWITCH_TO_GUARDED_EXCLUDE_RE,
                )
                is not None
            )
            has_guardian_only_nav = (
                _has_guardian_nav_destination(page, include_dashboard=False)
                and not has_explicit_guardian_return
                and not has_guarded_heading
                and (
                    (not exit_trigger_still_visible)
                    or (not had_guardian_only_nav_before)
                    or (had_guarded_heading_before and not has_guarded_heading_raw)
                    or ((not had_alerts_nav_before) and has_alerts_nav)
                )
            )
            still_shows_guardian_return = (
                exit_trigger_still_visible
                or has_explicit_guardian_return
                or has_return_mode_switch
                or has_guarded_heading
            )
            has_guardian_nav = has_guardian_only_nav or (
                _has_guardian_nav_destination(page, include_dashboard=True)
                and not still_shows_guardian_return
            )
            has_role_chooser = (
                not (
                    exit_trigger_still_visible
                    and (
                        had_role_chooser_before
                        or has_guarded_heading
                        or has_explicit_guardian_return
                    )
                )
                and _has_role_chooser_controls()
            )
            return has_login_email or has_guardian_nav or has_role_chooser

        try:
            poll_until(
                _pin_exit_completed,
                timeout=timeout_ms / 1000.0,
                desc="PIN gate dismissed and Guarded Mode exited to Guardian view/login/chooser",
            )
        except _PinRejectedError as exc:
            raise AssertionError(str(exc)) from None
    finally:
        if exit_trigger_handle is not None:
            try:
                exit_trigger_handle.dispose()
            except Exception:
                pass
    wait_for_spa_ready(page, timeout_ms=timeout_ms)
