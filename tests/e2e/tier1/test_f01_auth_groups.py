"""Tier 1 — F01: Guardian Auth, Guard Groups & Role Isolation (happy paths)."""

from __future__ import annotations

from collections.abc import Callable

from harness.api_client import GuardianContext, YueGuardAPIClient


def _member_matches(member: dict[str, object], *, email: str, user_id: str) -> bool:
    return (
        member.get("email") == email
        or member.get("user_id") == user_id
        or member.get("id") == user_id
    )


def test_f01_register_first_user_is_admin_and_second_user_is_standard(
    api_client: YueGuardAPIClient,
) -> None:
    """First registered guardian is bootstrap admin; second user is non-admin OWNER."""
    first = api_client.register(
        "first_owner@yueguard.test",
        "StrongPass#2026!",
        "First Owner",
        group_name="Alpha Family",
    ).assert_status(201).json()

    user1 = first["user"]
    group1 = first["group"]
    assert isinstance(user1.get("id"), str) and user1["id"]
    assert user1["email"] == "first_owner@yueguard.test"
    assert user1["display_name"] == "First Owner"
    assert str(user1.get("role", "")).upper() in ("OWNER", "ADMIN")
    assert user1.get("is_admin") is True or str(user1.get("role", "")).upper() == "ADMIN"

    assert isinstance(group1.get("id"), str) and group1["id"]
    assert group1["name"] == "Alpha Family"
    assert group1["has_protection_pin"] is False
    assert isinstance(first.get("access_token"), str) and first["access_token"]
    assert isinstance(first.get("refresh_token"), str) and first["refresh_token"]

    second = api_client.register(
        "second_owner@yueguard.test",
        "StrongPass#2026!",
        "Second Owner",
        group_name="Beta Family",
    ).assert_status(201).json()

    user2 = second["user"]
    group2 = second["group"]
    assert user2["id"] != user1["id"]
    assert group2["id"] != group1["id"]
    assert group2["name"] == "Beta Family"
    assert group2["has_protection_pin"] is False
    assert user2.get("is_admin", False) is False
    assert str(user2.get("role", "")).upper() != "ADMIN"
    assert isinstance(second.get("access_token"), str) and second["access_token"]
    assert isinstance(second.get("refresh_token"), str) and second["refresh_token"]


def test_f01_login_returns_profile_and_working_tokens(
    api_client: YueGuardAPIClient,
) -> None:
    """Registered guardian can log in and authenticate subsequent API requests."""
    reg = api_client.register(
        "login_user@yueguard.test",
        "LoginPass#2026!",
        "Login Guardian",
        group_name="Login Group",
    ).assert_status(201).json()

    logged = api_client.login(
        "login_user@yueguard.test", "LoginPass#2026!"
    ).assert_status(200).json()

    assert logged["user"]["id"] == reg["user"]["id"]
    assert logged["user"]["email"] == "login_user@yueguard.test"
    assert logged["group"]["id"] == reg["group"]["id"]
    assert isinstance(logged.get("access_token"), str) and logged["access_token"]
    assert isinstance(logged.get("refresh_token"), str) and logged["refresh_token"]

    me = api_client.with_token(logged["access_token"]).me().assert_status(200).json()
    assert me["user"]["id"] == reg["user"]["id"]
    assert me["group"]["id"] == reg["group"]["id"]


def test_f01_auth_me_returns_authenticated_user_and_group(
    admin_guardian: GuardianContext,
) -> None:
    """`GET /api/v1/auth/me` returns complete profile and owning Guard Group metadata."""
    data = admin_guardian.client.me().assert_status(200).json()

    assert data["user"]["id"] == admin_guardian.user_id
    assert data["user"]["email"] == admin_guardian.email
    assert data["user"]["display_name"] == admin_guardian.display_name
    assert data["group"]["id"] == admin_guardian.group_id
    assert data["group"]["name"] == "Family Alpha"
    assert data["group"]["has_protection_pin"] is False


def test_f01_refresh_rotates_refresh_token_and_preserves_session(
    admin_guardian: GuardianContext,
    api_client: YueGuardAPIClient,
) -> None:
    """`POST /api/v1/auth/refresh` rotates refresh tokens and rejects revoked prior tokens."""
    first_refresh = admin_guardian.refresh_token

    rotated1 = api_client.refresh(first_refresh).assert_status(200).json()
    access1 = rotated1["access_token"]
    refresh1 = rotated1["refresh_token"]
    assert isinstance(access1, str) and access1
    assert isinstance(refresh1, str) and refresh1
    assert refresh1 != first_refresh

    me1 = api_client.with_token(access1).me().assert_status(200).json()
    assert me1["user"]["id"] == admin_guardian.user_id
    assert me1["group"]["id"] == admin_guardian.group_id

    rotated2 = api_client.refresh(refresh1).assert_status(200).json()
    refresh2 = rotated2["refresh_token"]
    assert isinstance(rotated2["access_token"], str) and rotated2["access_token"]
    assert refresh2 != refresh1 and refresh2 != first_refresh

    api_client.refresh(first_refresh).assert_error(401)


def test_f01_logout_returns_204_and_invalidates_refresh_token(
    admin_guardian: GuardianContext,
    api_client: YueGuardAPIClient,
) -> None:
    """`POST /api/v1/auth/logout` returns 204 empty body and revokes the refresh token."""
    resp = admin_guardian.client.logout(admin_guardian.refresh_token).assert_status(204)
    assert resp.body == b""

    api_client.refresh(admin_guardian.refresh_token).assert_error(401)


def test_f01_owner_adds_guardian_member_and_shares_group_visibility(
    admin_guardian: GuardianContext,
    guardian_factory: Callable[..., GuardianContext],
) -> None:
    """Group OWNER can invite another registered user as GUARDIAN with shared visibility."""
    co_guardian = guardian_factory(
        display_name="Co-Guardian",
        group_name="Co-Guardian Personal",
    )

    admin_guardian.client.add_group_member(
        admin_guardian.group_id,
        co_guardian.email,
        role="GUARDIAN",
    ).assert_status(201)

    owner_view = admin_guardian.client.get_group(
        admin_guardian.group_id
    ).assert_status(200).json()
    assert owner_view["id"] == admin_guardian.group_id
    assert owner_view["name"] == "Family Alpha"
    assert owner_view["has_protection_pin"] is False

    members = owner_view["members"]
    assert isinstance(members, list) and len(members) >= 2
    assert any(
        _member_matches(m, email=admin_guardian.email, user_id=admin_guardian.user_id)
        for m in members
    )
    assert any(
        _member_matches(m, email=co_guardian.email, user_id=co_guardian.user_id)
        for m in members
    )

    co_view = co_guardian.client.get_group(admin_guardian.group_id).assert_status(200).json()
    assert co_view["id"] == admin_guardian.group_id
    assert any(
        _member_matches(m, email=co_guardian.email, user_id=co_guardian.user_id)
        for m in co_view["members"]
    )
