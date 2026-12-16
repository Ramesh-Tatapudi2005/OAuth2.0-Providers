"""Tests for Role-Based Access Control (RBAC) enforcement."""

from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token
from app.models.user import User


async def test_admin_can_list_all_users(client: AsyncClient) -> None:
    login_resp = await client.post(
        "/api/auth/login",
        json={"email": "admin@example.com", "password": "AdminPassword123!"},
    )
    admin_token = login_resp.json()["accessToken"]

    users_resp = await client.get(
        "/api/users",
        headers={"Authorization": f"Bearer {admin_token}"},
    )
    assert users_resp.status_code == 200
    users_list = users_resp.json()
    assert isinstance(users_list, list)
    emails = {item["email"] for item in users_list}
    assert {"admin@example.com", "user@example.com"}.issubset(emails)
    for item in users_list:
        assert "password_hash" not in item


async def test_regular_user_denied_admin_endpoint_returns_403(
    client: AsyncClient,
) -> None:
    login_resp = await client.post(
        "/api/auth/login",
        json={"email": "user@example.com", "password": "UserPassword123!"},
    )
    user_token = login_resp.json()["accessToken"]

    users_resp = await client.get(
        "/api/users",
        headers={"Authorization": f"Bearer {user_token}"},
    )
    assert users_resp.status_code == 403


async def test_rbac_missing_auth_returns_401(client: AsyncClient) -> None:
    resp = await client.get("/api/users")
    assert resp.status_code == 401


async def test_rbac_derives_role_from_database_not_token_claim(
    client: AsyncClient,
    db_session: AsyncSession,
) -> None:
    regular_user = await db_session.scalar(
        select(User).where(User.email == "user@example.com")
    )
    assert regular_user is not None

    # Even if a JWT carries role='admin' claim, DB lookup enforces actual DB role ('user')
    forged_claim_token, _, _ = create_access_token(
        user_id=regular_user.id,
        email=regular_user.email,
        role="admin",
    )
    resp = await client.get(
        "/api/users",
        headers={"Authorization": f"Bearer {forged_claim_token}"},
    )
    assert resp.status_code == 403
