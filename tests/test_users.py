"""Tests for authenticated user profile retrieval and update endpoints."""

from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.user import User


async def test_get_current_user_profile(client: AsyncClient) -> None:
    login_resp = await client.post(
        "/api/auth/login",
        json={"email": "user@example.com", "password": "UserPassword123!"},
    )
    access_token = login_resp.json()["accessToken"]

    me_resp = await client.get(
        "/api/users/me",
        headers={"Authorization": f"Bearer {access_token}"},
    )
    assert me_resp.status_code == 200
    body = me_resp.json()
    assert body["email"] == "user@example.com"
    assert body["name"] == "Regular User"
    assert body["role"] == "user"
    assert "password_hash" not in body


async def test_get_current_user_missing_or_invalid_auth_returns_401(
    client: AsyncClient,
) -> None:
    no_auth = await client.get("/api/users/me")
    assert no_auth.status_code == 401

    bad_auth = await client.get(
        "/api/users/me",
        headers={"Authorization": "Bearer invalid.token.value"},
    )
    assert bad_auth.status_code == 401

    login_resp = await client.post(
        "/api/auth/login",
        json={"email": "user@example.com", "password": "UserPassword123!"},
    )
    refresh_token = login_resp.json()["refreshToken"]
    wrong_token_type = await client.get(
        "/api/users/me",
        headers={"Authorization": f"Bearer {refresh_token}"},
    )
    assert wrong_token_type.status_code == 401


async def test_update_current_user_profile_persists_and_blocks_role_escalation(
    client: AsyncClient,
    db_session: AsyncSession,
) -> None:
    login_resp = await client.post(
        "/api/auth/login",
        json={"email": "user@example.com", "password": "UserPassword123!"},
    )
    access_token = login_resp.json()["accessToken"]

    patch_resp = await client.patch(
        "/api/users/me",
        headers={"Authorization": f"Bearer {access_token}"},
        json={"name": "Updated Regular User", "role": "admin"},
    )
    assert patch_resp.status_code == 200
    body = patch_resp.json()
    assert body["name"] == "Updated Regular User"
    assert body["role"] == "user"

    user = await db_session.scalar(select(User).where(User.email == "user@example.com"))
    assert user is not None
    assert user.name == "Updated Regular User"
    assert user.role == "user"

    # Attempt to send only role without name fails validation (400)
    role_only = await client.patch(
        "/api/users/me",
        headers={"Authorization": f"Bearer {access_token}"},
        json={"role": "admin"},
    )
    assert role_only.status_code == 400
