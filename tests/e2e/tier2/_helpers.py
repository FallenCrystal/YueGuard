"""Shared opaque-box helpers for Tier 2 boundary and negative E2E tests.

Strictly opaque-box: interacts exclusively through public REST, WebSocket, SSE,
agent `/control/*`, transparent counting proxy, and accessible ARIA/M3 DOM APIs.
Contains ZERO `test_*` functions.
"""

from __future__ import annotations

import re
import time
import uuid
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from typing import Any, Literal, TypeVar

from playwright.sync_api import Locator, Page

from harness.api_client import (
    GuardianContext,
    RawWSClient,
    WSClosedError,
    WSHandshakeError,
)
from harness.counting_proxy import CountingProxy, ProxyStats
from harness.crypto_helpers import OFFLINE_UNLOCK_SLOT_SECONDS
from harness.processes import AgentProcess
from harness.ui_helpers import (
    find_navigation_landmark,
    get_visible_navigation_geometry,
    read_m3_color_tokens,
    relative_luminance,
    resolve_css_color_on_page,
)

T = TypeVar("T")

JSON_HEADERS: dict[str, str] = {
    "Content-Type": "application/json; charset=utf-8",
}


def poll_until(
    producer: Callable[[], T],
    predicate: Callable[[T], bool],
    *,
    timeout: float = 5.0,
    interval: float = 0.05,
    desc: str = "condition",
) -> T:
    """Poll `producer()` until `predicate(value)` is truthy or `timeout` elapses."""
    deadline = time.monotonic() + timeout
    last_val: Any = None
    last_exc: Exception | None = None
    while True:
        try:
            last_val = producer()
            last_exc = None
            if predicate(last_val):
                return last_val
        except Exception as exc:  # pragma: no cover - surfaced on timeout
            last_exc = exc
        if time.monotonic() >= deadline:
            if last_exc is not None:
                raise AssertionError(
                    f"Timed out after {timeout:.2f}s waiting for {desc}; "
                    f"last exception: {last_exc!r}"
                ) from last_exc
            raise AssertionError(
                f"Timed out after {timeout:.2f}s waiting for {desc}; "
                f"last value: {last_val!r}"
            )
        time.sleep(interval)


def iso_utc_offset(delta_sec: float = 0.0) -> str:
    """Return a sub-second RFC3339 UTC timestamp offset by `delta_sec` seconds from now."""
    dt = datetime.now(timezone.utc) + timedelta(seconds=delta_sec)
    return dt.isoformat().replace("+00:00", "Z")


def make_session_event(
    package_id: str,
    duration_ms: int,
    *,
    event_id: str | None = None,
    display_name: str = "",
    category: str = "games",
    termination_reason: str = "app_switched",
    ended_offset_sec: float = 0.0,
) -> dict[str, Any]:
    """Build a standard `app_usage` telemetry session envelope."""
    end_dt = datetime.now(timezone.utc) + timedelta(seconds=ended_offset_sec)
    start_dt = end_dt - timedelta(milliseconds=max(duration_ms, 0))
    return {
        "event_id": event_id if event_id is not None else str(uuid.uuid4()),
        "module_id": "app_usage",
        "event_type": "usage_session_recorded",
        "occurred_at": end_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "payload": {
            "package_id": package_id,
            "display_name": display_name or package_id,
            "category": category,
            "started_at": start_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "ended_at": end_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "duration_ms": duration_ms,
            "termination_reason": termination_reason,
        },
    }


def wait_device_presence(
    guardian: GuardianContext,
    device_id: str,
    expected_states: str | tuple[str, ...],
    *,
    timeout: float = 5.0,
) -> dict[str, Any]:
    """Poll `GET /api/v1/devices/{id}` until `presence_state` matches."""
    targets = (expected_states,) if isinstance(expected_states, str) else expected_states
    return poll_until(
        lambda: guardian.client.get_device(device_id).assert_status(200).json(),
        lambda d: d.get("presence_state") in targets,
        timeout=timeout,
        desc=f"device {device_id} presence_state in {targets!r}",
    )


def wait_agent_active(agent: AgentProcess, *, timeout: float = 8.0) -> dict[str, Any]:
    """Poll `agent.control.status()` until paired, WS-connected, and ACTIVE_ONLINE."""
    return poll_until(
        lambda: agent.control.status().assert_status(200).json(),
        lambda st: (
            st.get("paired") is True
            and st.get("ws_connected") is True
            and st.get("presence_state") == "ACTIVE"
            and st.get("network_gate_state") == "ACTIVE_ONLINE"
            and bool(st.get("device_id"))
        ),
        timeout=timeout,
        desc="agent paired, ws_connected, ACTIVE, and ACTIVE_ONLINE",
    )


def wait_agent_policy_version(
    agent: AgentProcess,
    min_version: int,
    *,
    timeout: float = 5.0,
) -> dict[str, Any]:
    """Poll `agent.control.status()` until local `policy_version >= min_version`."""
    return poll_until(
        lambda: agent.control.status().assert_status(200).json(),
        lambda st: st.get("paired") is True and int(st.get("policy_version", 0)) >= min_version,
        timeout=timeout,
        desc=f"agent policy_version >= {min_version}",
    )


def spawn_paired_agent(
    guardian: GuardianContext,
    server_url: str,
    agent_factory: Callable[..., AgentProcess],
    *,
    device_name: str = "e2e-agent",
    platform: str = "linux",
    extra_env: dict[str, Any] | None = None,
    timeout: float = 8.0,
) -> tuple[AgentProcess, str]:
    """Create a pairing token, start `yueguard-agent`, and wait until ACTIVE."""
    tok = guardian.client.create_pairing_token(
        guardian.group_id, ttl_sec=600
    ).assert_status(201).json()
    agent = agent_factory(
        server_url,
        pair_code=tok["code"],
        device_name=device_name,
        platform=platform,
        extra_env=extra_env,
    )
    status = wait_agent_active(agent, timeout=timeout)
    return agent, str(status["device_id"])


def enter_standby_and_quiesce(
    agent: AgentProcess,
    proxy: CountingProxy,
    *,
    expect_ack: bool = True,
    quiesce_timeout: float = 3.0,
) -> dict[str, Any]:
    """Enter STANDBY_SILENT, wait until all proxy TCP sockets close, then reset proxy."""
    data = agent.control.standby_enter().assert_status(200).json()
    assert data["network_gate_state"] == "STANDBY_SILENT", (
        f"Expected STANDBY_SILENT after standby_enter, got {data!r}"
    )
    if expect_ack:
        assert data.get("standby_ack_received") is True, (
            f"Expected standby_ack_received=True, got {data!r}"
        )
    proxy.wait_for(lambda s: s.active_connections == 0, timeout=quiesce_timeout)
    proxy.reset()
    return data


def assert_proxy_zero(proxy: CountingProxy) -> ProxyStats:
    """Assert strictly zero connections, requests, bytes, and WS frames on `proxy`."""
    snap = proxy.snapshot()
    assert snap.total_connections == 0, f"Expected 0 connections, got {snap}"
    assert snap.active_connections == 0, f"Expected 0 active connections, got {snap}"
    assert snap.http_requests == 0, f"Expected 0 HTTP requests, got {snap}"
    assert snap.total_bytes == 0, f"Expected 0 total bytes, got {snap}"
    assert snap.bytes_client_to_server == 0, f"Expected 0 c2s bytes, got {snap}"
    assert snap.bytes_server_to_client == 0, f"Expected 0 s2c bytes, got {snap}"
    assert snap.ws_frames_client_to_server == 0, f"Expected 0 c2s WS frames, got {snap}"
    assert snap.ws_frames_server_to_client == 0, f"Expected 0 s2c WS frames, got {snap}"
    assert snap.request_log == (), f"Expected empty request_log, got {snap.request_log!r}"
    return snap


def assert_ws_auth_rejected(
    ws_factory: Callable[[], RawWSClient],
    *,
    allowed_http: tuple[int, ...] = (401,),
    allow_close_4004: bool = True,
    send_hello_on_connect: bool = False,
    timeout: float = 3.0,
) -> None:
    """Assert a WebSocket connection fails auth via HTTP status OR close code 4004."""
    ws: RawWSClient | None = None
    try:
        ws = ws_factory()
    except WSHandshakeError as exc:
        assert exc.status_code in allowed_http, (
            f"Expected WS handshake status in {allowed_http}, got {exc.status_code}: {exc.text!r}"
        )
        return

    assert allow_close_4004, (
        f"Expected WS handshake rejection in {allowed_http}, but upgrade succeeded"
    )
    def _assert_no_hello_ack(client: RawWSClient) -> None:
        buffered = client.recv_all_buffered()
        assert not any(m.get("type") == "hello_ack" for m in buffered), (
            f"Unauthenticated WS must never receive hello_ack (buffered): {buffered!r}"
        )
        assert not any(m.get("type") == "hello_ack" for m in client.history), (
            f"Unauthenticated WS must never receive hello_ack (history): {client.history!r}"
        )
        assert not any(
            "hello_ack"
            in (
                raw.decode("utf-8", errors="ignore")
                if isinstance(raw, (bytes, bytearray))
                else str(raw)
            )
            for raw in client.raw_history
        ), (
            f"Unauthenticated WS must never receive hello_ack (raw_history): "
            f"{client.raw_history!r}"
        )

    try:
        if send_hello_on_connect:
            try:
                ws.send_json(
                    {
                        "type": "hello",
                        "connection_id": f"unauth-{uuid.uuid4().hex[:8]}",
                        "capabilities": ["app_usage.v1"],
                        "policy_version": 0,
                        "timezone_offset_min": 0,
                        "device_wall_time": iso_utc_offset(0),
                        "monotonic_uptime_ms": 1000,
                        "permissions": {
                            "usage_stats": True,
                            "overlay": True,
                            "accessibility": True,
                        },
                    }
                )
            except Exception:
                pass
        code, reason = ws.wait_for_close(timeout=timeout)
        assert code == 4004, (
            f"Expected WS close code 4004 (AUTH_INVALID), got code={code!r}, reason={reason!r}"
        )
        _assert_no_hello_ack(ws)
    except WSClosedError as exc:
        assert exc.code == 4004, (
            f"Expected WSClosedError(4004), got code={exc.code!r}, reason={exc.reason!r}"
        )
        _assert_no_hello_ack(ws)
    finally:
        ws.close()


def wait_for_slot_safety_margin(
    min_remaining_sec: int = 15,
    *,
    min_into_slot_sec: int = 2,
) -> None:
    """Sleep briefly if wall clock is too close to a 300-second offline HMAC slot edge."""
    pos = int(time.time()) % OFFLINE_UNLOCK_SLOT_SECONDS
    rem = OFFLINE_UNLOCK_SLOT_SECONDS - pos
    if rem < min_remaining_sec:
        time.sleep(rem + min_into_slot_sec + 0.5)
    elif pos < min_into_slot_sec:
        time.sleep((min_into_slot_sec - pos) + 0.5)


def surface_luminance(page: Page) -> tuple[str, float]:
    """Return `(resolved_surface_color, relative_luminance)` for current M3 surface."""
    colors = read_m3_color_tokens(page)
    raw_surface = colors["--md-sys-color-surface"]
    resolved = resolve_css_color_on_page(page, raw_surface)
    return resolved, relative_luminance(resolved)


_THEME_AVOID_PAT = re.compile(
    r"guarded|guardian|被控|管控|切换模式|角色|log\s*out|sign\s*out|退出|登出|unpair|解绑|delete|删除|revoke",
    re.I,
)
_THEME_GENERIC_PAT = re.compile(
    r"(?:深色|浅色|暗色|夜间|日间|主题|外观)模式|dark|light|theme|appearance|深色|浅色|暗色|主题|外观",
    re.I,
)
_NAV_AVOID_PAT = re.compile(
    r"log\s*out|sign\s*out|退出|登出|unpair|解绑|delete|删除|revoke|guarded|被控端|被控模式|switch\s*mode|切换模式|角色|pair\s*device|add\s*device|配对设备|添加设备|new\s*device",
    re.I,
)


def _is_element_visibly_rendered(el: Locator) -> bool:
    try:
        if not el.is_visible():
            return False
        return bool(
            el.evaluate(
                """(node) => {
                    const rect = node.getBoundingClientRect();
                    if (rect.width <= 0 || rect.height <= 0) {
                        return false;
                    }
                    let cur = node;
                    while (cur && cur.nodeType === 1) {
                        const cs = getComputedStyle(cur);
                        if (
                            cs.display === "none"
                            || cs.visibility === "hidden"
                            || parseFloat(cs.opacity) === 0
                        ) {
                            return false;
                        }
                        cur = cur.parentElement;
                    }
                    return true;
                }"""
            )
        )
    except Exception:
        return False


def _element_accessible_text(el: Locator) -> str:
    parts = (
        (el.get_attribute("aria-label") or "").strip(),
        (el.get_attribute("title") or "").strip(),
        (el.inner_text() or "").strip(),
    )
    return " ".join(p for p in parts if p)


def _first_visible(locator: Locator) -> Locator | None:
    count = locator.count()
    for idx in range(count):
        candidate = locator.nth(idx)
        if _is_element_visibly_rendered(candidate):
            return candidate
    return None


def wait_for_m3_surface_ready(page: Page, *, timeout: float = 10.0) -> None:
    """Wait deterministically for M3 surface tokens and rendered body text (SSE-safe)."""
    poll_until(
        lambda: (
            bool(read_m3_color_tokens(page).get("--md-sys-color-surface"))
            and len(
                (
                    page.evaluate(
                        "() => (document.body && document.body.innerText) || ''"
                    )
                    or ""
                ).strip()
            )
            > 0
        ),
        lambda ok: ok,
        timeout=timeout,
        interval=0.05,
        desc="rendered M3 surface tokens and body text",
    )


def _find_email_input(page: Page) -> Locator | None:
    return _first_visible(
        page.get_by_label(re.compile(r"email|邮箱|账号", re.I))
    ) or _first_visible(page.locator('input[type="email"], input[name="email"]'))


def _is_submit_control(item: Locator) -> bool:
    """Return True if `item` is an HTML form submit control (excluding role chooser actions)."""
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


def _first_visible_non_submit(locator: Locator) -> Locator | None:
    count = locator.count()
    for idx in range(count):
        candidate = locator.nth(idx)
        if _is_element_visibly_rendered(candidate) and not _is_submit_control(candidate):
            return candidate
    return None


def _find_guardian_role_choice(page: Page) -> Locator | None:
    pat = re.compile(r"guardian|管控端|家长|监护", re.I)
    return (
        _first_visible_non_submit(page.get_by_role("button", name=pat))
        or _first_visible_non_submit(page.get_by_role("link", name=pat))
        or _first_visible_non_submit(page.get_by_role("tab", name=pat))
    )


def login_via_m3_ui(
    page: Page,
    base_url: str,
    path: str,
    email: str,
    password: str,
) -> None:
    """Authenticate on Surface A (`/app`) or Surface B (`/admin`) using ARIA/semantic roles."""
    resp = page.goto(f"{base_url}{path}", wait_until="load")
    assert resp is not None and resp.status == 200, (
        f"Expected 200 loading {path}, got {resp.status if resp else None}"
    )

    poll_until(
        lambda: (
            bool(read_m3_color_tokens(page).get("--md-sys-color-surface"))
            and (
                _find_email_input(page) is not None
                or _find_guardian_role_choice(page) is not None
                or len(get_visible_navigation_geometry(page)) > 0
            )
        ),
        lambda ok: ok,
        timeout=10.0,
        interval=0.05,
        desc=f"initial M3 shell or login form at {path}",
    )

    email_input = _find_email_input(page)

    # On Unified App `/app`, an initial role chooser may precede Guardian login.
    if email_input is None:
        guardian_choice = _find_guardian_role_choice(page)
        if guardian_choice is not None:
            guardian_choice.click()
            poll_until(
                lambda: (
                    _find_email_input(page) is not None
                    or len(get_visible_navigation_geometry(page)) > 0
                ),
                lambda ok: ok,
                timeout=8.0,
                interval=0.05,
                desc=f"Guardian login form or nav shell after role selection at {path}",
            )
            email_input = _find_email_input(page)

    if email_input is None:
        # Already authenticated with visible navigation landmark.
        assert len(get_visible_navigation_geometry(page)) > 0, (
            f"Neither login email input nor visible navigation landmark found at {path}"
        )
        wait_for_m3_surface_ready(page)
        return

    password_input = _first_visible(
        page.get_by_label(re.compile(r"password|密码", re.I))
    ) or _first_visible(page.locator('input[type="password"], input[name="password"]'))
    assert password_input is not None, f"Password input not found at {path}"

    submit_btn = _first_visible(page.locator('button[type="submit"]')) or _first_visible(
        page.get_by_role("button", name=re.compile(r"sign in|log in|login|登录", re.I))
    )
    assert submit_btn is not None, f"Login submit button not found at {path}"

    email_input.fill(email)
    password_input.fill(password)
    submit_btn.click()

    # Wait until the login form unmounts (password input hidden) before inspecting post-login shell.
    poll_until(
        lambda: _first_visible(page.locator('input[type="password"]')) is None,
        lambda ok: ok,
        timeout=10.0,
        interval=0.05,
        desc=f"login form hidden after submit at {path}",
    )

    # Unified Surface A may present a post-login full-page Role Chooser (e.g. `/mode-select`
    # with "Enter Guardian Mode" / "Enter Guarded Mode") before mounting `<nav>`.
    def _post_login_state() -> Literal["nav", "chooser"] | None:
        if len(get_visible_navigation_geometry(page)) > 0:
            return "nav"
        if _find_guardian_role_choice(page) is not None:
            return "chooser"
        return None

    post_state = poll_until(
        _post_login_state,
        lambda st: st is not None,
        timeout=10.0,
        interval=0.05,
        desc=f"authenticated nav shell or post-login Guardian role chooser at {path}",
    )
    if post_state == "chooser":
        post_guardian_btn = _find_guardian_role_choice(page)
        assert post_guardian_btn is not None, (
            f"Post-login Guardian role chooser disappeared unexpectedly at {path}"
        )
        post_guardian_btn.click()

    poll_until(
        lambda: (
            len(get_visible_navigation_geometry(page)) > 0
            and _first_visible(page.locator('input[type="password"]')) is None
            and bool(read_m3_color_tokens(page).get("--md-sys-color-surface"))
        ),
        lambda ok: ok,
        timeout=10.0,
        interval=0.1,
        desc=f"authenticated M3 shell at {path}",
    )
    wait_for_m3_surface_ready(page)
    page.wait_for_timeout(150)


def _is_target_luminance(lum: float, target_mode: Literal["light", "dark"]) -> bool:
    return (target_mode == "dark" and lum < 0.25) or (
        target_mode == "light" and lum > 0.5
    )


def _click_accessible_theme_control(
    page: Page,
    target_mode: Literal["light", "dark"],
    *,
    pattern: re.Pattern[str],
) -> bool:
    """Iterate all visible non-destructive theme controls matching `pattern` until luminance flips."""
    for role in ("switch", "radio", "button", "checkbox", "menuitem", "tab"):
        loc = page.get_by_role(role, name=pattern)
        total = loc.count()
        for idx in range(total):
            candidate = loc.nth(idx)
            try:
                if not _is_element_visibly_rendered(candidate):
                    continue
                label = _element_accessible_text(candidate)
                if _THEME_AVOID_PAT.search(label):
                    continue
                candidate.click()
                page.wait_for_timeout(150)
                _, lum = surface_luminance(page)
                if _is_target_luminance(lum, target_mode):
                    return True
            except Exception:
                continue
    return False


def ensure_theme_mode(
    page: Page,
    target_mode: Literal["light", "dark"],
) -> tuple[str, float]:
    """Switch the active M3 surface to `light` or `dark` using accessible controls."""
    resolved, lum = surface_luminance(page)
    if _is_target_luminance(lum, target_mode):
        return resolved, lum

    specific_pat = (
        re.compile(r"\bdark\b|深色|暗色|夜间", re.I)
        if target_mode == "dark"
        else re.compile(r"\blight\b|浅色|亮色|日间", re.I)
    )

    # 1. Try explicit target-mode controls on the current view first.
    if _click_accessible_theme_control(page, target_mode, pattern=specific_pat):
        return surface_luminance(page)

    # 2. Navigate to Settings / Appearance and try explicit target-mode controls first.
    initial_url = page.url
    settings_pat = re.compile(r"setting|prefer|appearance|theme|设置|偏好|外观|主题", re.I)
    seed_pat = re.compile(r"seed|preset|种子|预设", re.I)
    navigated_settings = False
    nav_root = find_navigation_landmark(page)
    search_scopes: list[Locator | Page] = (
        [nav_root, page] if nav_root.count() > 0 else [page]
    )
    for scope in search_scopes:
        if navigated_settings:
            break
        for role in ("link", "tab", "button"):
            if navigated_settings:
                break
            loc = scope.get_by_role(role, name=settings_pat)
            for idx in range(loc.count()):
                nav_item = loc.nth(idx)
                try:
                    if not _is_element_visibly_rendered(nav_item):
                        continue
                    label = _element_accessible_text(nav_item)
                    if _THEME_AVOID_PAT.search(label) or seed_pat.search(label):
                        continue
                    nav_item.click()
                    navigated_settings = True
                    page.wait_for_timeout(150)
                    wait_for_m3_surface_ready(page, timeout=5.0)
                    _, lum = surface_luminance(page)
                    if _is_target_luminance(lum, target_mode):
                        return surface_luminance(page)
                    if _click_accessible_theme_control(
                        page, target_mode, pattern=specific_pat
                    ):
                        return surface_luminance(page)
                    break
                except Exception:
                    continue

    # 3. Fall back to generic theme toggles on the active view (Settings or current view).
    if _click_accessible_theme_control(page, target_mode, pattern=_THEME_GENERIC_PAT):
        return surface_luminance(page)

    # 4. If Settings navigation changed URL without flipping, retry generic toggles on initial view.
    if navigated_settings and page.url != initial_url:
        page.goto(initial_url, wait_until="load")
        wait_for_m3_surface_ready(page, timeout=5.0)
        if _click_accessible_theme_control(
            page, target_mode, pattern=_THEME_GENERIC_PAT
        ):
            return surface_luminance(page)

    resolved, lum = surface_luminance(page)
    raise AssertionError(
        f"Unable to switch M3 surface to {target_mode!r} via accessible UI controls "
        f"(current surface={resolved!r}, luminance={lum:.4f})"
    )


def find_clickable_nav_destinations(page: Page) -> list[Locator]:
    """Return visible non-destructive links/tabs/buttons inside the primary visible nav landmark."""
    nav = find_navigation_landmark(page)
    nav_count = nav.count()
    if nav_count == 0:
        return []

    best_items: list[Locator] = []
    for nav_idx in range(nav_count):
        landmark = nav.nth(nav_idx)
        if not _is_element_visibly_rendered(landmark):
            continue
        landmark_items: list[Locator] = []
        candidates = landmark.locator('a, button, [role="tab"], [role="link"]')
        total = candidates.count()
        for idx in range(total):
            el = candidates.nth(idx)
            try:
                if not _is_element_visibly_rendered(el):
                    continue
                if not (el.inner_text() or "").strip():
                    # Skip icon-only action FABs (e.g. M3NavigationRail top FAB) without visible route text.
                    continue
                label = _element_accessible_text(el)
                if _NAV_AVOID_PAT.search(label):
                    continue
                landmark_items.append(el)
            except Exception:
                continue
        if len(landmark_items) > len(best_items):
            best_items = landmark_items
    return best_items
