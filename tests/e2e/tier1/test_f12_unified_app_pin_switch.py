"""Tier 1 — F12: Unified Guardian + Guarded Single App & PIN-Protected Mode Switch."""

from __future__ import annotations

import re
import urllib.parse
from collections.abc import Callable
from typing import TYPE_CHECKING

import pytest

from harness.api_client import GuardianContext, PairedDeviceContext
from harness.counting_proxy import CountingProxy
from harness.processes import AgentProcess, ServerProcess
from harness.ui_helpers import find_navigation_landmark
from tier1._helpers import (
    browser_storage_contains_any,
    first_visible_locator,
    is_valid_iso8601,
    login_surface,
    open_settings_if_available,
    poll_until,
    wait_agent_policy_version,
    wait_agent_ready,
    wait_first_visible_locator,
    wait_layout_settle,
)

if TYPE_CHECKING:
    from playwright.sync_api import Locator, Page

    from conftest import AuditedPage

_GUARDIAN_ROLE_RE = re.compile(
    r"guardian|parent|controller|管控端|守护端|监护|家长", re.I
)
_GUARDED_ROLE_RE = re.compile(
    r"guarded|child|protected|device\s*mode|被控端|被守护|设备端|孩子", re.I
)
_EXIT_VERB_RE = re.compile(
    r"\b(?:exit|leave|quit|stop|disable|return|back)\b|退出|离开|关闭|返回",
    re.I,
)
_GUARDED_PATH_SEGMENTS: tuple[str, ...] = ("/guarded", "/child", "/protected")
_ENTER_GUARDED_SWITCH_RE = re.compile(
    r"switch\s*(?:mode|role)|change\s*(?:mode|role)|mode\s*switch|role\s*switch|"
    r"切换模式|切换角色|模式切换",
    re.I,
)
_EXIT_GUARDED_SWITCH_RE = re.compile(
    r"switch\s*(?:mode|role)|change\s*(?:mode|role)|mode\s*switch|role\s*switch|"
    r"guardian\s*mode|exit\s*guarded|return\s*to\s*guardian|"
    r"切换模式|切换角色|模式切换|退出被控|返回管控|切换到管控",
    re.I,
)
_PAIR_CODE_LABEL_RE = re.compile(r"pair|code|配对码|绑定码|验证码", re.I)
_PAIR_SUBMIT_RE = re.compile(
    r"pair|bind|connect|join|confirm|submit|配对|绑定|连接|确认", re.I
)
_PIN_INPUT_RE = re.compile(r"pin|passcode|保护密码|保护码|密码", re.I)
_PIN_CONFIRM_RE = re.compile(
    r"confirm|verify|submit|\bok\b|continue|done|确认|验证|确定|提交|继续", re.I
)


def _accessible_control_text(item: Locator) -> str:
    """Return concatenated accessible attributes, associated labels, and visible text for a control."""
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


def _is_active_aria_control(item: Locator) -> bool:
    """Return True if an interactive control is currently selected, pressed, checked, current, or disabled."""
    try:
        return bool(
            item.evaluate(
                """(el) => {
                    const attr = (name) => (el.getAttribute(name) || '').trim().toLowerCase();
                    if (Boolean(el.disabled) || attr('aria-disabled') === 'true') return true;
                    if (attr('aria-pressed') === 'true') return true;
                    if (attr('aria-selected') === 'true') return true;
                    if (attr('aria-checked') === 'true') return true;
                    const cur = attr('aria-current');
                    if (cur === 'page' || cur === 'true' || cur === 'step') return true;
                    if (el.tagName && el.tagName.toLowerCase() === 'input' && el.checked) {
                        return true;
                    }
                    return false;
                }""",
                timeout=500,
            )
        )
    except Exception:
        return False


def _find_explicit_guarded_entry_control(page: Page) -> Locator | None:
    """Return the first visible, enabled interactive Guarded-role ENTRY control.

    Rejects disabled controls (`disabled` / `aria-disabled="true"`), exit/return
    buttons (e.g. 'Exit Guarded Mode', '退出被控端'), and currently active/selected
    controls (e.g. segmented `aria-pressed="true"`).
    """
    for loc in (
        page.get_by_role("button", name=_GUARDED_ROLE_RE),
        page.get_by_role("link", name=_GUARDED_ROLE_RE),
        page.get_by_role("tab", name=_GUARDED_ROLE_RE),
        page.get_by_role("radio", name=_GUARDED_ROLE_RE),
        page.get_by_role("menuitem", name=_GUARDED_ROLE_RE),
    ):
        for idx in range(loc.count()):
            item = loc.nth(idx)
            try:
                if not item.is_visible() or not item.is_enabled(timeout=500):
                    continue
            except Exception:
                continue
            if _EXIT_VERB_RE.search(_accessible_control_text(item)):
                continue
            if _is_active_aria_control(item):
                continue
            return item
    return None


def _has_explicit_guarded_entry_control(page: Page) -> bool:
    """Return True iff an interactive Guarded-role entry control is visible."""
    return _find_explicit_guarded_entry_control(page) is not None


def _has_inapp_guarded_control(page: Page) -> bool:
    """Return True iff an interactive Guarded-mode or neutral role-switch control is visible."""
    if _has_explicit_guarded_entry_control(page):
        return True
    return (
        first_visible_locator(
            [
                page.get_by_role("button", name=_ENTER_GUARDED_SWITCH_RE),
                page.get_by_role("link", name=_ENTER_GUARDED_SWITCH_RE),
                page.get_by_role("tab", name=_ENTER_GUARDED_SWITCH_RE),
                page.get_by_role("radio", name=_ENTER_GUARDED_SWITCH_RE),
                page.get_by_role("menuitem", name=_ENTER_GUARDED_SWITCH_RE),
            ]
        )
        is not None
    )


def _last_visible_dialog(page: Page) -> Locator | None:
    """Return the last visible, active, non-zero-sized dialog (`dialog`, `alertdialog`, or `<dialog open>`)."""
    dialogs = page.locator('[role="dialog"], [role="alertdialog"], dialog[open]')
    for idx in range(dialogs.count() - 1, -1, -1):
        item = dialogs.nth(idx)
        try:
            if not item.is_visible():
                continue
            is_hidden_or_inert = bool(
                item.evaluate(
                    """(el) => {
                        if (el.getAttribute('aria-hidden') === 'true' || el.hasAttribute('inert') || el.inert) {
                            return true;
                        }
                        if (el.closest('[aria-hidden="true"], [inert]')) {
                            return true;
                        }
                        const opacity = parseFloat(getComputedStyle(el).opacity);
                        return Number.isFinite(opacity) && opacity === 0;
                    }""",
                    timeout=250,
                )
            )
            if is_hidden_or_inert:
                continue
            box = item.bounding_box(timeout=250)
        except Exception:
            continue
        if box is not None and box["width"] > 0 and box["height"] > 0:
            return item
    return None


def test_f12_set_protection_pin_and_verify_online(
    admin_guardian: GuardianContext,
    paired_device: PairedDeviceContext,
) -> None:
    """Setting Guardian Protection PIN updates group state, bumps policy version, and verifies online."""
    group_before = admin_guardian.client.get_group(
        admin_guardian.group_id
    ).assert_status(200).json()
    assert group_before["has_protection_pin"] is False

    v0 = admin_guardian.client.get_policy(
        paired_device.device_id
    ).assert_status(200).json()["policy_version"]

    set_resp = admin_guardian.client.set_protection_pin(
        admin_guardian.group_id, "246810"
    ).assert_status(200).json()
    assert set_resp["has_protection_pin"] is True
    assert is_valid_iso8601(set_resp.get("pin_updated_at"))

    group_after = admin_guardian.client.get_group(
        admin_guardian.group_id
    ).assert_status(200).json()
    assert group_after["has_protection_pin"] is True

    me_after = admin_guardian.client.me().assert_status(200).json()
    assert me_after["group"]["has_protection_pin"] is True

    v1 = paired_device.client.get_policy(
        paired_device.device_id
    ).assert_status(200).json()["policy_version"]
    assert v1 > v0

    guardian_verify = admin_guardian.client.verify_pin(
        paired_device.device_id, "246810"
    ).assert_status(200).json()
    assert guardian_verify["valid"] is True

    device_verify = paired_device.client.verify_pin(
        paired_device.device_id, "246810"
    ).assert_status(200).json()
    assert device_verify["valid"] is True


def test_f12_device_self_unpair_with_valid_pin_closes_ws_4003(
    admin_guardian: GuardianContext,
    paired_device: PairedDeviceContext,
) -> None:
    """Guarded device self-unpair with valid Guardian PIN revokes token and closes live WS with `4003`."""
    admin_guardian.client.set_protection_pin(
        admin_guardian.group_id, "135790"
    ).assert_status(200)

    with paired_device.ws_device() as ws:
        ws.send_hello()
        ws.recv_type("hello_ack", timeout=5.0)

        unpaired = paired_device.client.unpair_device(
            paired_device.device_id, pin="135790"
        ).assert_status(200).json()
        assert unpaired["presence_state"] == "UNPAIRED"

        close_code, _ = ws.wait_for_close(timeout=5.0)
        assert close_code == 4003

    paired_device.client.get_device(paired_device.device_id).assert_error(401)


def test_f12_agent_offline_argon2id_pin_verification_zero_network(
    counting_proxy: CountingProxy,
    admin_guardian: GuardianContext,
    agent_factory: Callable[..., AgentProcess],
) -> None:
    """`yueguard-agent` verifies Guardian Protection PIN 100% offline via synced Argon2id hash."""
    tok = admin_guardian.client.create_pairing_token(
        admin_guardian.group_id, ttl_sec=600
    ).assert_status(201).json()
    agent = agent_factory(
        counting_proxy.base_url,
        pair_code=tok["code"],
        device_name="OfflinePIN-Agent",
    )
    status0 = wait_agent_ready(agent, timeout=10.0)
    v0 = int(status0.get("policy_version", 0))

    admin_guardian.client.set_protection_pin(
        admin_guardian.group_id, "864209"
    ).assert_status(200)
    wait_agent_policy_version(agent, v0 + 1, timeout=6.0)

    counting_proxy.cut_network()
    snap = counting_proxy.snapshot()

    verified = agent.control.verify_pin("864209").assert_status(200).json()
    assert verified["valid"] is True

    # Active-mode airplane invariant: 0 HTTP requests, 0 bytes, 0 WS frames, 0 active sockets.
    delta = counting_proxy.delta_since(snap)
    assert delta.http_requests == 0
    assert delta.total_bytes == 0
    assert delta.ws_frames_client_to_server == 0
    assert delta.ws_frames_server_to_client == 0
    assert delta.active_connections == 0


@pytest.mark.ui
def test_f12_unified_app_renders_both_roles_and_guardian_view(
    running_server: ServerProcess,
    admin_guardian: GuardianContext,
    pair_device_factory: Callable[..., PairedDeviceContext],
    audited_page: AuditedPage,
) -> None:
    """Single Surface A M3 app at `/` & `/app` exposes both Guardian & Guarded roles and lists group devices."""
    page, audit = audited_page
    page.set_viewport_size({"width": 1280, "height": 800})
    pair_device_factory(admin_guardian, device_name="UnifiedApp-Study-Tablet")

    page.goto(f"{running_server.base_url}/", wait_until="networkidle")
    wait_layout_settle(page)
    root_text = page.locator("body").inner_text()
    assert len(root_text.strip()) > 0

    has_prelogin_roles = (
        first_visible_locator(
            [
                page.get_by_role("button", name=_GUARDIAN_ROLE_RE),
                page.get_by_role("link", name=_GUARDIAN_ROLE_RE),
                page.get_by_role("tab", name=_GUARDIAN_ROLE_RE),
                page.get_by_role("radio", name=_GUARDIAN_ROLE_RE),
            ]
        )
        is not None
        and _has_explicit_guarded_entry_control(page)
    )

    login_surface(
        page,
        f"{running_server.base_url}/app",
        admin_guardian.email,
        admin_guardian.password,
        select_guardian_role=True,
    )

    # Confirm both roles are exposed via interactive role/mode controls (never bare body text
    # and never matching a pre-existing "Guardian Mode" label).
    has_inapp_guarded = _has_inapp_guarded_control(page)
    if not (has_prelogin_roles or has_inapp_guarded):
        open_settings_if_available(page)
        has_inapp_guarded = _has_inapp_guarded_control(page)
        # Return to primary devices/dashboard view if needed.
        nav = find_navigation_landmark(page)
        home_re = re.compile(r"device|fleet|home|overview|设备|首页|概览", re.I)
        home_dest = first_visible_locator(
            [
                nav.get_by_role("link", name=home_re),
                nav.get_by_role("button", name=home_re),
                nav.get_by_role("tab", name=home_re),
            ]
        )
        if home_dest is not None:
            home_dest.click()
            wait_layout_settle(page)

    assert has_prelogin_roles or has_inapp_guarded, (
        "Unified app must expose interactive Guardian and Guarded mode controls"
    )

    page.get_by_text("UnifiedApp-Study-Tablet").first.wait_for(state="visible")
    audit.assert_clean()


@pytest.mark.ui
def test_f12_guarded_entry_purges_jwt_and_pin_gates_switch_back(
    running_server: ServerProcess,
    admin_guardian: GuardianContext,
    audited_page: AuditedPage,
) -> None:
    """Entering Guarded Mode purges Guardian JWT from browser storage; switching back requires Protection PIN."""
    page, audit = audited_page
    page.set_viewport_size({"width": 1280, "height": 800})

    admin_guardian.client.set_protection_pin(
        admin_guardian.group_id, "246810"
    ).assert_status(200)
    pair_tok = admin_guardian.client.create_pairing_token(
        admin_guardian.group_id, ttl_sec=600
    ).assert_status(201).json()

    login_data = login_surface(
        page,
        f"{running_server.base_url}/app",
        admin_guardian.email,
        admin_guardian.password,
        select_guardian_role=True,
    )
    browser_access_jwt = str(login_data.get("access_token") or "")
    browser_refresh_jwt = str(login_data.get("refresh_token") or "")
    assert browser_access_jwt, "Expected access_token from browser login response"

    # Trigger switch from Guardian Mode -> Guarded Mode in strict priority order:
    # explicit Guarded-role entry controls BEFORE neutral mode-switch buttons.
    enter_switch_candidates = [
        page.get_by_role("button", name=_ENTER_GUARDED_SWITCH_RE),
        page.get_by_role("menuitem", name=_ENTER_GUARDED_SWITCH_RE),
        page.get_by_role("link", name=_ENTER_GUARDED_SWITCH_RE),
        page.get_by_role("tab", name=_ENTER_GUARDED_SWITCH_RE),
    ]
    guarded_trigger = _find_explicit_guarded_entry_control(
        page
    ) or first_visible_locator(enter_switch_candidates)
    if guarded_trigger is None:
        open_settings_if_available(page)
        guarded_trigger = poll_until(
            lambda: _find_explicit_guarded_entry_control(page)
            or first_visible_locator(enter_switch_candidates),
            timeout=5.0,
            description="Guarded Mode entry trigger to become visible",
        )
    guarded_trigger.click()
    wait_layout_settle(page)

    # If clicking a generic mode-switch menu opened a role choice or confirmation dialog
    # (either modal dialog or full-page role chooser such as `/mode-select`), pick Guarded.
    confirm_dialog = _last_visible_dialog(page)
    if confirm_dialog is not None:
        confirm_guarded = first_visible_locator(
            [
                confirm_dialog.get_by_role("button", name=_GUARDED_ROLE_RE),
                confirm_dialog.get_by_role(
                    "button",
                    name=re.compile(r"guarded|confirm|continue|被控|确认|继续", re.I),
                ),
            ]
        )
        if confirm_guarded is not None:
            confirm_guarded.click()
            wait_layout_settle(page)
    elif (
        first_visible_locator(
            [
                page.get_by_label(_PAIR_CODE_LABEL_RE),
                page.get_by_placeholder(_PAIR_CODE_LABEL_RE),
            ]
        )
        is None
    ):
        page_guarded = _find_explicit_guarded_entry_control(page)
        if page_guarded is not None:
            page_guarded.click()
            wait_layout_settle(page)

    # If Guarded Mode prompts for a pairing code, submit the fresh code cleanly.
    pair_input = first_visible_locator(
        [
            page.get_by_label(_PAIR_CODE_LABEL_RE),
            page.get_by_placeholder(_PAIR_CODE_LABEL_RE),
        ]
    )
    if pair_input is not None:
        pair_input.fill(pair_tok["code"])
        pair_btn = wait_first_visible_locator(
            [
                page.locator('form button[type="submit"]'),
                page.locator('form input[type="submit"]'),
                page.locator("form").get_by_role("button", name=_PAIR_SUBMIT_RE),
                page.get_by_role("button", name=_PAIR_SUBMIT_RE),
            ]
        )
        with page.expect_response(
            lambda r: "/api/v1/devices/pair" in r.url and r.request.method == "POST"
        ) as pair_resp:
            pair_btn.click()
        assert pair_resp.value.status == 201
        wait_layout_settle(page)

    guarded_url_path = urllib.parse.urlsplit(page.url).path

    # Strict security invariant: Guardian JWTs MUST be purged from all browser storage.
    leaked_storage = browser_storage_contains_any(
        page,
        [browser_access_jwt, browser_refresh_jwt, admin_guardian.access_token],
    )
    assert leaked_storage == [], (
        f"Guardian JWT leaked into browser storage after entering Guarded Mode: {leaked_storage!r}"
    )

    # Attempt to switch back to Guardian Mode -> MUST prompt for Protection PIN.
    switch_back_candidates = [
        page.get_by_role("button", name=_EXIT_GUARDED_SWITCH_RE),
        page.get_by_role("button", name=_GUARDIAN_ROLE_RE),
        page.get_by_role("link", name=_EXIT_GUARDED_SWITCH_RE),
        page.get_by_role("link", name=_GUARDIAN_ROLE_RE),
    ]
    switch_back = first_visible_locator(switch_back_candidates)
    if switch_back is None:
        open_settings_if_available(page)
        switch_back = wait_first_visible_locator(switch_back_candidates)
    switch_back.click()
    wait_layout_settle(page)

    # Scope PIN input & submit STRICTLY inside the last visible non-zero dialog
    # (`role="dialog"`, `role="alertdialog"`, or `<dialog open>`) so portaled modals
    # never collide with background <main> controls or trailing 0x0 ghost dialogs.
    dialog = _last_visible_dialog(page)
    if dialog is not None:
        pin_input = wait_first_visible_locator(
            [
                dialog.locator('input[type="password"]'),
                dialog.locator('input[inputmode="numeric"]'),
                dialog.locator('input[type="number"]'),
                dialog.get_by_label(_PIN_INPUT_RE),
                dialog.get_by_placeholder(_PIN_INPUT_RE),
                dialog.locator(
                    'input:not([type="hidden"]):not([type="checkbox"]):not([type="radio"])'
                ),
            ]
        )
        pin_input.fill("246810")

        pin_submit = wait_first_visible_locator(
            [
                dialog.locator('button[type="submit"]'),
                dialog.locator('input[type="submit"]'),
                dialog.get_by_role("button", name=_PIN_CONFIRM_RE),
            ]
        )
    else:
        pin_input = wait_first_visible_locator(
            [
                page.locator('form input[type="password"]'),
                page.locator('form input[inputmode="numeric"]'),
                page.locator('form input[type="number"]'),
                page.get_by_label(_PIN_INPUT_RE),
                page.get_by_placeholder(_PIN_INPUT_RE),
                page.locator('input[type="password"]'),
                page.locator('input[inputmode="numeric"]'),
            ]
        )
        pin_input.fill("246810")

        pin_submit = wait_first_visible_locator(
            [
                page.locator('form button[type="submit"]'),
                page.locator('form input[type="submit"]'),
                page.locator("form").get_by_role("button", name=_PIN_CONFIRM_RE),
                page.get_by_role("button", name=_PIN_CONFIRM_RE),
            ]
        )

    pin_submit.click()
    pin_input.wait_for(state="hidden")
    wait_layout_settle(page)

    # 1. PIN dialog must be closed (supports dialog, alertdialog, <dialog open>, ignoring 0x0 ghosts).
    if _last_visible_dialog(page) is not None:
        poll_until(
            lambda: _last_visible_dialog(page) is None,
            timeout=5.0,
            description="Protection PIN dialog to close after valid PIN verification",
        )
    assert _last_visible_dialog(page) is None, (
        "Expected Protection PIN dialog to close after valid PIN verification"
    )

    # 2. Verify a genuine positive exit transition out of Guarded Mode:
    #    (a) Auth login email field is visible (re-auth after JWT purge), OR
    #    (b) URL is NOT in a Guarded path segment AND a non-exit, non-active Guarded entry control is visible, OR
    #    (c) URL path left Guarded Mode for login/role/guardian AND Guardian heading/devices content is visible.
    def _has_exited_guarded_mode() -> bool:
        if first_visible_locator([page.locator('input[type="email"]')]) is not None:
            return True
        parsed_url = urllib.parse.urlsplit(page.url)
        current_path = parsed_url.path
        route_lower = f"{current_path}/{parsed_url.fragment}".lower()
        in_guarded_path = any(seg in route_lower for seg in _GUARDED_PATH_SEGMENTS)
        if not in_guarded_path and _has_explicit_guarded_entry_control(page):
            return True
        url_left_guarded = (
            current_path != guarded_url_path
            and not in_guarded_path
            and bool(
                re.search(
                    r"^/(?:app/?|login|auth|role|guardian|devices)?(?:/|$)",
                    current_path,
                    re.I,
                )
            )
        )
        if url_left_guarded:
            guardian_heading = first_visible_locator(
                [
                    page.get_by_role("heading", name=_GUARDIAN_ROLE_RE),
                    page.get_by_role(
                        "heading",
                        name=re.compile(
                            r"device|fleet|dashboard|guardian|设备|概览|管控", re.I
                        ),
                    ),
                ]
            )
            if guardian_heading is not None:
                return True
        return False

    poll_until(
        _has_exited_guarded_mode,
        timeout=5.0,
        description="valid Protection PIN to exit Guarded Mode cleanly",
    )
    audit.assert_clean()
