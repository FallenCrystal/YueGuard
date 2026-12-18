"""Tier 1 — F11: Extra-Time Unlock Workflow & Offline 8-Digit HMAC Unlock Codes."""

from __future__ import annotations

import time
from collections.abc import Callable
from datetime import datetime, timedelta, timezone

from harness.api_client import GuardianContext, PairedDeviceContext
from harness.counting_proxy import CountingProxy
from harness.crypto_helpers import (
    SUPPORTED_UNLOCK_BUCKETS,
    compute_slot,
    match_offline_unlock_code,
    verify_offline_unlock_code,
)
from harness.processes import AgentProcess, ServerProcess
from tier1._helpers import (
    is_valid_iso8601,
    msg_mentions_device,
    poll_until,
    wait_agent_policy_version,
    wait_agent_ready,
    wait_ws_event,
)


def _setup_blocked_agent(
    guardian: GuardianContext,
    agent_factory: Callable[..., AgentProcess],
    server_url: str,
    *,
    device_name: str,
    package_id: str,
) -> tuple[AgentProcess, str]:
    tok = guardian.client.create_pairing_token(
        guardian.group_id, ttl_sec=600
    ).assert_status(201).json()
    agent = agent_factory(server_url, pair_code=tok["code"], device_name=device_name)
    status = wait_agent_ready(agent, timeout=10.0)
    device_id = status["device_id"]

    rule = guardian.client.create_policy_rule(
        device_id,
        "app_usage",
        "daily_quota",
        {
            "package_id": package_id,
            "daily_limit_sec": 120,
            "weekday_limit_sec": 120,
            "weekend_limit_sec": 120,
            "warn_threshold_sec": 30,
            "action": "HARD_BLOCK",
        },
    ).assert_status(201).json()
    wait_agent_policy_version(agent, rule["policy_version"], timeout=6.0)

    agent.control.app_switch(
        package_id, display_name="Blocked Game", category="games"
    ).assert_status(200)
    blocked = agent.control.tick(125).assert_status(200).json()
    assert blocked["decision"] == "HARD_BLOCK"
    return agent, device_id


def test_f11_unlock_request_submission_and_guardian_realtime_notification(
    admin_guardian: GuardianContext,
    paired_device: PairedDeviceContext,
) -> None:
    """Device unlock request creates pending entry and broadcasts `unlock_request.created` to Guardian WS."""
    with admin_guardian.ws_guardian() as gws:
        gws.wait_for_snapshot(timeout=5.0)
        ws_start = len(gws.history)

        created = paired_device.client.create_unlock_request(
            paired_device.device_id,
            "com.example.game",
            900,
            reason="Finish final level",
        ).assert_status(201).json()
        req_obj = created.get("unlock_request", created)
        rid = req_obj["id"]

        assert isinstance(rid, str) and rid
        assert req_obj["package_id"] == "com.example.game"
        assert req_obj["requested_sec"] == 900
        assert req_obj["status"] == "pending"

        ws_msg = wait_ws_event(
            gws,
            "unlock_request.created",
            predicate=lambda m: (
                msg_mentions_device(m, paired_device.device_id)
                or rid in str(m)
            ),
            timeout=5.0,
            start_index=ws_start,
        )
        assert ws_msg is not None

    pending = admin_guardian.client.list_unlock_requests(
        admin_guardian.group_id, status="pending"
    ).assert_status(200).json()["unlock_requests"]
    assert any(r.get("id") == rid and r.get("status") == "pending" for r in pending)


def test_f11_guardian_approve_adjusted_duration_creates_grant_and_unlocks_agent(
    running_server: ServerProcess,
    admin_guardian: GuardianContext,
    agent_factory: Callable[..., AgentProcess],
) -> None:
    """Guardian approves agent unlock request with adjusted duration, pushing grant live to unlock app."""
    pkg = "com.example.unlock_approve"
    agent, device_id = _setup_blocked_agent(
        admin_guardian,
        agent_factory,
        running_server.base_url,
        device_name="UnlockApprove-Agent",
        package_id=pkg,
    )

    with admin_guardian.ws_guardian() as gws:
        gws.wait_for_snapshot(timeout=5.0)
        ws_start = len(gws.history)

        agent.control.unlock_request(
            pkg, requested_sec=900, reason="Need 15m"
        ).assert_status(200, 201)

        wait_ws_event(
            gws,
            "unlock_request.created",
            predicate=lambda m: msg_mentions_device(m, device_id) or pkg in str(m),
            timeout=5.0,
            start_index=ws_start,
        )

        pending_req = poll_until(
            lambda: next(
                (
                    r
                    for r in admin_guardian.client.list_unlock_requests(
                        admin_guardian.group_id, status="pending"
                    )
                    .assert_status(200)
                    .json()["unlock_requests"]
                    if r.get("device_id") == device_id and r.get("package_id") == pkg
                ),
                None,
            ),
            timeout=5.0,
            description="pending unlock request from agent",
        )
        rid = pending_req["id"]

        resolve_start = len(gws.history)
        decision = admin_guardian.client.decide_unlock_request(
            rid,
            "approve",
            granted_sec=600,
            note="10 minutes granted",
        ).assert_status(200).json()

        assert decision["unlock_request"]["status"] == "approved"
        assert decision["grant"] is not None
        assert decision["grant"]["duration_sec"] == 600
        new_ver = decision["policy_version"]
        assert isinstance(new_ver, int) and new_ver >= 1

        wait_ws_event(
            gws,
            "unlock_request.resolved",
            predicate=lambda m: rid in str(m) or msg_mentions_device(m, device_id),
            timeout=5.0,
            start_index=resolve_start,
        )

    wait_agent_policy_version(agent, new_ver, timeout=6.0)
    unlocked = agent.control.app_switch(
        pkg, display_name="Blocked Game", category="games"
    ).assert_status(200).json()
    assert unlocked["decision"] == "ALLOW"


def test_f11_guardian_deny_unlock_request_keeps_app_blocked(
    running_server: ServerProcess,
    admin_guardian: GuardianContext,
    agent_factory: Callable[..., AgentProcess],
) -> None:
    """Denying an unlock request creates no grant and leaves the guarded app `HARD_BLOCK`."""
    pkg = "com.example.unlock_deny"
    agent, device_id = _setup_blocked_agent(
        admin_guardian,
        agent_factory,
        running_server.base_url,
        device_name="UnlockDeny-Agent",
        package_id=pkg,
    )

    agent.control.unlock_request(
        pkg, requested_sec=900, reason="Just 5 more minutes"
    ).assert_status(200, 201)

    pending_req = poll_until(
        lambda: next(
            (
                r
                for r in admin_guardian.client.list_unlock_requests(
                    admin_guardian.group_id, status="pending"
                )
                .assert_status(200)
                .json()["unlock_requests"]
                if r.get("device_id") == device_id and r.get("package_id") == pkg
            ),
            None,
        ),
        timeout=5.0,
        description="pending unlock request to deny",
    )
    rid = pending_req["id"]

    denied = admin_guardian.client.decide_unlock_request(
        rid, "deny", note="Homework time"
    ).assert_status(200).json()
    assert denied["unlock_request"]["status"] == "denied"
    assert denied["grant"] is None

    denied_list = admin_guardian.client.list_unlock_requests(
        admin_guardian.group_id, status="denied"
    ).assert_status(200).json()["unlock_requests"]
    assert any(r.get("id") == rid for r in denied_list)

    pending_after = admin_guardian.client.list_unlock_requests(
        admin_guardian.group_id, status="pending"
    ).assert_status(200).json()["unlock_requests"]
    assert all(r.get("id") != rid for r in pending_after)

    still_blocked = agent.control.app_switch(
        pkg, display_name="Blocked Game", category="games"
    ).assert_status(200).json()
    assert still_blocked["decision"] == "HARD_BLOCK"


def test_f11_direct_temporary_grant_lifecycle(
    admin_guardian: GuardianContext,
    paired_device: PairedDeviceContext,
) -> None:
    """Guardian creates and revokes a direct `TemporaryGrant`, monotonically advancing `policy_version`."""
    v0 = admin_guardian.client.get_policy(
        paired_device.device_id
    ).assert_status(200).json()["policy_version"]

    created = admin_guardian.client.create_grant(
        paired_device.device_id,
        "app_usage",
        "extra_time",
        900,
        payload={"package_id": "com.example.directgrant"},
        override_hard_block=False,
    ).assert_status(201).json()
    grant = created["grant"]
    grant_id = grant["id"]
    v1 = created["policy_version"]
    assert isinstance(grant_id, str) and grant_id
    assert grant["duration_sec"] == 900
    assert v1 > v0

    policy_with_grant = paired_device.client.get_policy(
        paired_device.device_id
    ).assert_status(200).json()
    assert policy_with_grant["policy_version"] == v1
    assert isinstance(policy_with_grant.get("active_grants"), list)
    assert any(g.get("id") == grant_id for g in policy_with_grant["active_grants"])

    deleted = admin_guardian.client.delete_grant(
        paired_device.device_id, grant_id
    ).assert_status(200).json()
    v2 = deleted["policy_version"]
    assert v2 > v1

    policy_after_del = paired_device.client.get_policy(
        paired_device.device_id
    ).assert_status(200).json()
    assert policy_after_del["policy_version"] == v2
    assert isinstance(policy_after_del.get("active_grants"), list)
    assert all(g.get("id") != grant_id for g in policy_after_del["active_grants"])


def test_f11_offline_hmac_code_generation_all_buckets_matches_frozen_spec(
    admin_guardian: GuardianContext,
    paired_device: PairedDeviceContext,
) -> None:
    """Server-generated 8-digit offline unlock codes for 15/30/60m match frozen HMAC-SHA256 formula."""
    codes: dict[int, str] = {}
    redeemed: set[tuple[int, str]] = set()

    for bucket in SUPPORTED_UNLOCK_BUCKETS:
        before_gen = datetime.now(timezone.utc) - timedelta(seconds=1)
        resp = admin_guardian.client.generate_offline_unlock_code(
            paired_device.device_id, duration_bucket_min=bucket
        ).assert_status(200).json()
        t_after = time.time()

        code = resp["code"]
        assert isinstance(code, str) and len(code) == 8
        assert code.isascii() and code.isdigit()
        assert resp["duration_bucket_min"] == bucket
        assert is_valid_iso8601(resp["valid_until"])
        valid_until = datetime.fromisoformat(resp["valid_until"].replace("Z", "+00:00"))
        assert valid_until > before_gen

        matched = match_offline_unlock_code(
            paired_device.offline_unlock_secret,
            paired_device.device_id,
            code,
            duration_bucket_min=bucket,
            unix_now=t_after,
        )
        assert matched is not None, (
            f"Server offline code {code!r} for bucket={bucket} did not match frozen HMAC spec"
        )
        assert matched.duration_bucket_min == bucket
        cur_slot = compute_slot(unix_now=t_after)
        assert matched.matched_slot in (cur_slot, cur_slot - 1)

        assert verify_offline_unlock_code(
            paired_device.offline_unlock_secret,
            paired_device.device_id,
            code,
            duration_bucket_min=bucket,
            unix_now=t_after,
            redeemed=redeemed,
            record_redemption=True,
        )
        codes[bucket] = code

    assert len(set(codes.values())) == len(SUPPORTED_UNLOCK_BUCKETS)


def test_f11_agent_offline_hmac_unlock_zero_server_traffic(
    counting_proxy: CountingProxy,
    admin_guardian: GuardianContext,
    agent_factory: Callable[..., AgentProcess],
) -> None:
    """While agent network is cut, Guardian-generated 8-digit code unlocks the blocked app locally with 0 bytes."""
    pkg = "com.example.offline_hmac_game"
    agent, device_id = _setup_blocked_agent(
        admin_guardian,
        agent_factory,
        counting_proxy.base_url,
        device_name="OfflineHMAC-Agent",
        package_id=pkg,
    )

    counting_proxy.cut_network()
    snap = counting_proxy.snapshot()

    # Guardian talks directly to running_server (not through agent's counting_proxy).
    gen = admin_guardian.client.generate_offline_unlock_code(
        device_id, duration_bucket_min=15
    ).assert_status(200).json()
    code = gen["code"]
    assert len(code) == 8 and code.isdigit()

    agent.control.offline_unlock(code, pkg).assert_status(200)

    unlocked = agent.control.app_switch(
        pkg, display_name="Blocked Game", category="games"
    ).assert_status(200).json()
    assert unlocked["decision"] == "ALLOW"

    # Active-mode airplane invariant: strictly 0 requests, 0 bytes, 0 WS frames, 0 active sockets.
    delta = counting_proxy.delta_since(snap)
    assert delta.http_requests == 0
    assert delta.total_bytes == 0
    assert delta.ws_frames_client_to_server == 0
    assert delta.ws_frames_server_to_client == 0
    assert delta.active_connections == 0
