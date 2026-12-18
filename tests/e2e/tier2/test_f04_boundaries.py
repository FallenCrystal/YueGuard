"""Tier 2 boundary, optimistic concurrency, ETag, and isolation tests for F04:
Versioned Policy Engine, ETag Conditional Sync & Optimistic Concurrency.
"""

from __future__ import annotations

import threading
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor

from harness.api_client import APIResponse, GuardianContext, PairedDeviceContext
from tier2._helpers import JSON_HEADERS


def test_f04_stale_if_match_and_expected_policy_version_409_without_mutation(
    admin_guardian: GuardianContext,
    paired_device: PairedDeviceContext,
) -> None:
    """Stale If-Match and expected_policy_version reject create/update/delete with 409 cleanly."""
    p0 = admin_guardian.client.get_policy(paired_device.device_id).assert_status(200)
    etag0 = p0.etag
    assert etag0
    v0 = p0.json()["policy_version"]

    r1 = (
        admin_guardian.client.create_policy_rule(
            paired_device.device_id,
            "app_usage",
            "app_block",
            {"package_id": "com.example.game1", "action": "HARD_BLOCK"},
        )
        .assert_status(201)
        .json()
    )
    rule1_id = r1["rule"]["id"]
    v1 = r1["policy_version"]
    assert v1 > v0

    update_body = {
        "module_id": "app_usage",
        "rule_type": "app_block",
        "schema_version": 1,
        "enabled": True,
        "priority": 50,
        "payload": {"package_id": "com.example.game1", "action": "SOFT_BLOCK"},
    }

    # All 6 stale optimistic-concurrency probes must fail with 409.
    admin_guardian.client.create_policy_rule(
        paired_device.device_id,
        "app_usage",
        "whitelist",
        {"package_id": "com.example.safe1"},
        if_match=etag0,
    ).assert_error(409)
    admin_guardian.client.create_policy_rule(
        paired_device.device_id,
        "app_usage",
        "whitelist",
        {"package_id": "com.example.safe2"},
        expected_policy_version=v0,
    ).assert_error(409)
    admin_guardian.client.update_policy_rule(
        paired_device.device_id, rule1_id, update_body, if_match=etag0
    ).assert_error(409)
    admin_guardian.client.update_policy_rule(
        paired_device.device_id, rule1_id, update_body, expected_policy_version=v0
    ).assert_error(409)
    admin_guardian.client.delete_policy_rule(
        paired_device.device_id, rule1_id, if_match=etag0
    ).assert_error(409)
    admin_guardian.client.delete_policy_rule(
        paired_device.device_id, rule1_id, expected_policy_version=v0
    ).assert_error(409)

    # Policy version and existing rule must be completely untouched.
    final_bundle = (
        admin_guardian.client.get_policy(paired_device.device_id)
        .assert_status(200)
        .json()
    )
    assert final_bundle["policy_version"] == v1
    rules = final_bundle.get("rules", [])
    assert len(rules) == 1
    assert rules[0]["id"] == rule1_id
    assert rules[0]["payload"]["action"] == "HARD_BLOCK"


def test_f04_device_token_and_cross_group_cannot_mutate_policy_or_grants(
    admin_guardian: GuardianContext,
    guardian_factory: Callable[..., GuardianContext],
    paired_device: PairedDeviceContext,
) -> None:
    """device_token and cross-group Guardians are blocked with 403 on policy & grant writes."""
    rule_id = (
        admin_guardian.client.create_policy_rule(
            paired_device.device_id,
            "app_usage",
            "app_block",
            {"package_id": "com.example.locked", "action": "HARD_BLOCK"},
        )
        .assert_status(201)
        .json()["rule"]["id"]
    )
    grant_id = (
        admin_guardian.client.create_grant(
            paired_device.device_id,
            "app_usage",
            "extra_time",
            600,
            payload={"package_id": "com.example.locked"},
        )
        .assert_status(201)
        .json()["grant"]["id"]
    )
    v_before = (
        admin_guardian.client.get_policy(paired_device.device_id)
        .assert_status(200)
        .json()["policy_version"]
    )

    update_body = {
        "module_id": "app_usage",
        "rule_type": "app_block",
        "schema_version": 1,
        "enabled": False,
        "priority": 100,
        "payload": {"package_id": "com.example.locked", "action": "SOFT_BLOCK"},
    }

    # Device token cannot mutate policy rules or grants (403).
    paired_device.client.create_policy_rule(
        paired_device.device_id,
        "app_usage",
        "whitelist",
        {"package_id": "com.example.bypass"},
    ).assert_error(403)
    paired_device.client.update_policy_rule(
        paired_device.device_id, rule_id, update_body
    ).assert_error(403)
    paired_device.client.delete_policy_rule(
        paired_device.device_id, rule_id
    ).assert_error(403)
    paired_device.client.create_grant(
        paired_device.device_id,
        "app_usage",
        "extra_time",
        900,
        payload={"package_id": "com.example.locked"},
    ).assert_error(403)
    paired_device.client.delete_grant(paired_device.device_id, grant_id).assert_error(
        403
    )

    # Cross-group Guardian cannot read or mutate foreign device policy/grants (403).
    guardian_b = guardian_factory(group_name="Foreign Group")
    assert guardian_b.is_admin is False
    guardian_b.client.get_policy(paired_device.device_id).assert_error(403)
    guardian_b.client.create_policy_rule(
        paired_device.device_id,
        "app_usage",
        "whitelist",
        {"package_id": "com.example.foreign"},
    ).assert_error(403)
    guardian_b.client.update_policy_rule(
        paired_device.device_id, rule_id, update_body
    ).assert_error(403)
    guardian_b.client.delete_policy_rule(
        paired_device.device_id, rule_id
    ).assert_error(403)
    guardian_b.client.create_grant(
        paired_device.device_id,
        "app_usage",
        "extra_time",
        300,
        payload={"package_id": "com.example.locked"},
    ).assert_error(403)
    guardian_b.client.delete_grant(paired_device.device_id, grant_id).assert_error(403)

    # Policy version, rule, and grant remain intact.
    after_bundle = (
        admin_guardian.client.get_policy(paired_device.device_id)
        .assert_status(200)
        .json()
    )
    assert after_bundle["policy_version"] == v_before
    assert any(r["id"] == rule_id for r in after_bundle.get("rules", []))
    assert isinstance(after_bundle.get("active_grants"), list)
    assert any(g["id"] == grant_id for g in after_bundle["active_grants"])


def test_f04_invalid_rule_type_malformed_payload_and_malformed_json_400(
    admin_guardian: GuardianContext,
    paired_device: PairedDeviceContext,
) -> None:
    """Invalid rule types, bad payloads, non-positive grant durations, and malformed JSON fail 400."""
    v0 = (
        admin_guardian.client.get_policy(paired_device.device_id)
        .assert_status(200)
        .json()["policy_version"]
    )

    # Invalid rule_type and unknown module_id.
    admin_guardian.client.create_policy_rule(
        paired_device.device_id,
        "app_usage",
        "bogus_rule_type",
        {"package_id": "com.example.a"},
    ).assert_error(400)
    admin_guardian.client.create_policy_rule(
        paired_device.device_id,
        "no_such_module",
        "app_block",
        {"package_id": "com.example.a", "action": "HARD_BLOCK"},
    ).assert_error((400, 404))

    # Missing package_id and invalid action enum on app_block.
    admin_guardian.client.create_policy_rule(
        paired_device.device_id,
        "app_usage",
        "app_block",
        {},
    ).assert_error(400)
    admin_guardian.client.create_policy_rule(
        paired_device.device_id,
        "app_usage",
        "app_block",
        {"package_id": "com.example.a", "action": "INVALID_ACTION"},
    ).assert_error(400)

    # Zero and negative grant durations.
    for bad_dur in (0, -300):
        admin_guardian.client.create_grant(
            paired_device.device_id,
            "app_usage",
            "extra_time",
            bad_dur,
            payload={"package_id": "com.example.a"},
        ).assert_error(400)

    # Malformed raw JSON bodies on rules and grants endpoints.
    for path in (
        f"/api/v1/devices/{paired_device.device_id}/policy/rules",
        f"/api/v1/devices/{paired_device.device_id}/grants",
    ):
        admin_guardian.client.request(
            "POST",
            path,
            raw_body=b'{"module_id":"app_usage",',
            headers=JSON_HEADERS,
        ).assert_error(400)

    # Version remained unchanged across all rejected payloads.
    v_after = (
        admin_guardian.client.get_policy(paired_device.device_id)
        .assert_status(200)
        .json()["policy_version"]
    )
    assert v_after == v0


def test_f04_nonexistent_rule_id_and_grant_id_return_404(
    admin_guardian: GuardianContext,
    paired_device: PairedDeviceContext,
) -> None:
    """Unknown rule/grant/device IDs and double-delete of a removed rule return 404."""
    valid_body = {
        "module_id": "app_usage",
        "rule_type": "app_block",
        "schema_version": 1,
        "enabled": True,
        "priority": 100,
        "payload": {"package_id": "com.example.ghost", "action": "HARD_BLOCK"},
    }
    admin_guardian.client.update_policy_rule(
        paired_device.device_id, "nonexistent-rule-404", valid_body
    ).assert_error(404)
    admin_guardian.client.delete_policy_rule(
        paired_device.device_id, "nonexistent-rule-404"
    ).assert_error(404)
    admin_guardian.client.delete_grant(
        paired_device.device_id, "nonexistent-grant-404"
    ).assert_error(404)
    admin_guardian.client.get_policy("nonexistent-device-404").assert_error(404)

    # Create -> delete -> second delete returns 404.
    created = (
        admin_guardian.client.create_policy_rule(
            paired_device.device_id,
            "app_usage",
            "app_block",
            {"package_id": "com.example.once", "action": "HARD_BLOCK"},
        )
        .assert_status(201)
        .json()
    )
    rid = created["rule"]["id"]
    admin_guardian.client.delete_policy_rule(
        paired_device.device_id, rid
    ).assert_status(200)
    admin_guardian.client.delete_policy_rule(
        paired_device.device_id, rid
    ).assert_error(404)


def test_f04_concurrent_conflicting_updates_yield_exact_409_loser(
    admin_guardian: GuardianContext,
    paired_device: PairedDeviceContext,
) -> None:
    """Two synchronized concurrent updates against the same ETag/version yield exact [200, 409]."""
    created = (
        admin_guardian.client.create_policy_rule(
            paired_device.device_id,
            "app_usage",
            "app_block",
            {"package_id": "com.example.race", "action": "SOFT_BLOCK"},
            priority=50,
        )
        .assert_status(201)
        .json()
    )
    rule_id = created["rule"]["id"]

    snap = admin_guardian.client.get_policy(paired_device.device_id).assert_status(200)
    etag1 = snap.etag
    assert etag1
    v1 = snap.json()["policy_version"]

    body_a = {
        "module_id": "app_usage",
        "rule_type": "app_block",
        "schema_version": 1,
        "enabled": True,
        "priority": 10,
        "payload": {"package_id": "com.example.race", "action": "HARD_BLOCK"},
    }
    body_b = {
        "module_id": "app_usage",
        "rule_type": "app_block",
        "schema_version": 1,
        "enabled": True,
        "priority": 20,
        "payload": {"package_id": "com.example.race", "action": "SOFT_BLOCK"},
    }

    barrier = threading.Barrier(2, timeout=5.0)

    def _run_update(body: dict[str, object]) -> tuple[dict[str, object], APIResponse]:
        client = admin_guardian.client.with_token(admin_guardian.access_token)
        barrier.wait()
        resp = client.update_policy_rule(
            paired_device.device_id,
            rule_id,
            body,
            if_match=etag1,
            expected_policy_version=v1,
        )
        return body, resp

    with ThreadPoolExecutor(max_workers=2) as pool:
        f_a = pool.submit(_run_update, body_a)
        f_b = pool.submit(_run_update, body_b)
        results = [f_a.result(), f_b.result()]

    statuses = sorted(resp.status for _, resp in results)
    assert statuses == [200, 409], f"Expected exact [200, 409], got {statuses}"

    winner_body, winner_resp = next((b, r) for b, r in results if r.status == 200)
    _, loser_resp = next((b, r) for b, r in results if r.status == 409)

    loser_resp.assert_error(409)
    assert winner_resp.json()["policy_version"] == v1 + 1

    final_policy = (
        admin_guardian.client.get_policy(paired_device.device_id)
        .assert_status(200)
        .json()
    )
    assert final_policy["policy_version"] == v1 + 1
    matched = [r for r in final_policy.get("rules", []) if r["id"] == rule_id]
    assert len(matched) == 1
    assert matched[0]["priority"] == winner_body["priority"]
    assert matched[0]["payload"]["action"] == winner_body["payload"]["action"]  # type: ignore[index]


def test_f04_if_none_match_etag_304_vs_mismatch_and_malformed_200(
    admin_guardian: GuardianContext,
    paired_device: PairedDeviceContext,
) -> None:
    """Matching If-None-Match returns 304 (0 body bytes); mismatch/malformed/post-mutation return 200."""
    r0 = paired_device.client.get_policy(paired_device.device_id).assert_status(200)
    etag0 = r0.etag
    assert etag0
    v0 = r0.json()["policy_version"]

    # Matching ETag -> 304 Not Modified with strictly empty body.
    r304 = paired_device.client.get_policy(
        paired_device.device_id, if_none_match=etag0
    ).assert_status(304)
    assert r304.body == b""

    # Mismatched ETag -> 200 full PolicyBundle.
    r_mis = paired_device.client.get_policy(
        paired_device.device_id, if_none_match='"deadbeef0000"'
    ).assert_status(200)
    assert r_mis.etag == etag0
    assert r_mis.json()["policy_version"] == v0

    # Malformed If-None-Match headers never crash and safely return 200.
    for bad_inm in ("", "not-quoted-garbage", "W/broken"):
        r_bad = paired_device.client.get_policy(
            paired_device.device_id, if_none_match=bad_inm
        ).assert_status(200)
        assert r_bad.etag == etag0
        assert r_bad.json()["policy_version"] == v0

    # Mutating policy invalidates old ETag; new ETag returns 304 again.
    admin_guardian.client.create_policy_rule(
        paired_device.device_id,
        "app_usage",
        "app_block",
        {"package_id": "com.example.invalidation", "action": "HARD_BLOCK"},
    ).assert_status(201)

    r_after = paired_device.client.get_policy(
        paired_device.device_id, if_none_match=etag0
    ).assert_status(200)
    assert r_after.etag and r_after.etag != etag0
    assert r_after.json()["policy_version"] > v0

    r_after_304 = paired_device.client.get_policy(
        paired_device.device_id, if_none_match=r_after.etag
    ).assert_status(304)
    assert r_after_304.body == b""
