"""Tests for local registration, login, bcrypt hashing, and JWT refresh rotation."""

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import uuid

import bcrypt
from httpx import AsyncClient
import jwt
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.core.security import decode_access_token, decode_refresh_token
from app.models.user import User


async def test_register_success_and_password_hashed(
    client: AsyncClient,
    db_session: AsyncSession,
) -> None:
    response = await client.post(
        "/api/auth/register",
        json={
            "name": "Test User",
            "email": "test@example.com",
            "password": "Password123!",
        },
    )
    assert response.status_code == 201
    data = response.json()
    assert data["name"] == "Test User"
    assert data["email"] == "test@example.com"
    assert data["role"] == "user"
    assert uuid.UUID(data["id"])
    assert "password" not in data
    assert "password_hash" not in data

    user = await db_session.scalar(select(User).where(User.email == "test@example.com"))
    assert user is not None
    assert user.password_hash is not None
    assert user.password_hash != "Password123!"
    assert user.password_hash.startswith("$2b$")
    assert bcrypt.checkpw(b"Password123!", user.password_hash.encode("utf-8"))


async def test_register_duplicate_email_returns_409(client: AsyncClient) -> None:
    payload = {
        "name": "First User",
        "email": "dup@example.com",
        "password": "Password123!",
    }
    first = await client.post("/api/auth/register", json=payload)
    assert first.status_code == 201

    second = await client.post(
        "/api/auth/register",
        json={
            "name": "Second User",
            "email": "DUP@example.com",
            "password": "AnotherPassword123!",
        },
    )
    assert second.status_code == 409


async def test_register_invalid_input_returns_400(client: AsyncClient) -> None:
    bad_email = await client.post(
        "/api/auth/register",
        json={
            "name": "Invalid Email User",
            "email": "not-an-email",
            "password": "Password123!",
        },
    )
    assert bad_email.status_code == 400

    short_password = await client.post(
        "/api/auth/register",
        json={
            "name": "Short Pass",
            "email": "short@example.com",
            "password": "short",
        },
    )
    assert short_password.status_code == 400

    missing_fields = await client.post(
        "/api/auth/register",
        json={"email": "missing@example.com"},
    )
    assert missing_fields.status_code == 400


async def test_seeded_submission_credentials_login_and_seed_sql_hashes(
    client: AsyncClient,
) -> None:
    root_dir = Path(__file__).resolve().parent.parent
    submission = json.loads((root_dir / "submission.json").read_text(encoding="utf-8"))
    creds = submission["testCredentials"]

    for key in ("adminUser", "regularUser"):
        resp = await client.post("/api/auth/login", json=creds[key])
        assert resp.status_code == 200
        body = resp.json()
        assert "accessToken" in body
        assert "refreshToken" in body

    sql_text = (root_dir / "seeds" / "01_init.sql").read_text(encoding="utf-8")
    assert "admin@example.com" in sql_text
    assert "user@example.com" in sql_text
    assert "AdminPassword123!" not in sql_text
    assert "UserPassword123!" not in sql_text

    import re

    hashes = re.findall(r"\$2b\$12\$[./A-Za-z0-9]{53}", sql_text)
    assert len(hashes) == 2
    assert bcrypt.checkpw(b"AdminPassword123!", hashes[0].encode("utf-8"))
    assert bcrypt.checkpw(b"UserPassword123!", hashes[1].encode("utf-8"))


async def test_login_success_and_token_claims(client: AsyncClient) -> None:
    response = await client.post(
        "/api/auth/login",
        json={"email": "user@example.com", "password": "UserPassword123!"},
    )
    assert response.status_code == 200
    body = response.json()
    access_token = body["accessToken"]
    refresh_token = body["refreshToken"]

    settings = get_settings()
    access_claims = decode_access_token(access_token, settings)
    assert access_claims["email"] == "user@example.com"
    assert access_claims["role"] == "user"
    assert access_claims["type"] == "access"
    assert uuid.UUID(access_claims["jti"])

    refresh_claims = decode_refresh_token(refresh_token, settings)
    assert refresh_claims["type"] == "refresh"
    assert refresh_claims["sub"] == access_claims["sub"]
    assert uuid.UUID(refresh_claims["jti"])
    assert uuid.UUID(refresh_claims["family_id"])

    set_cookie = response.headers.get("set-cookie", "")
    assert "refresh_token=" in set_cookie
    assert "HttpOnly" in set_cookie
    assert "SameSite=lax" in set_cookie or "samesite=lax" in set_cookie.lower()


async def test_login_incorrect_password_and_unknown_email_return_401(
    client: AsyncClient,
) -> None:
    wrong_pw = await client.post(
        "/api/auth/login",
        json={"email": "user@example.com", "password": "WrongPassword123!"},
    )
    assert wrong_pw.status_code == 401

    unknown = await client.post(
        "/api/auth/login",
        json={"email": "nobody@example.com", "password": "UserPassword123!"},
    )
    assert unknown.status_code == 401


async def test_refresh_token_rotation_and_reuse_detection(
    client: AsyncClient,
) -> None:
    login_resp = await client.post(
        "/api/auth/login",
        json={"email": "user@example.com", "password": "UserPassword123!"},
    )
    assert login_resp.status_code == 200
    tokens_1 = login_resp.json()

    refresh_resp = await client.post(
        "/api/auth/refresh",
        json={"refreshToken": tokens_1["refreshToken"]},
    )
    assert refresh_resp.status_code == 200
    tokens_2 = refresh_resp.json()
    assert tokens_2["accessToken"] != tokens_1["accessToken"]
    assert tokens_2["refreshToken"] != tokens_1["refreshToken"]

    # New access token works on protected endpoint
    me_resp = await client.get(
        "/api/users/me",
        headers={"Authorization": f"Bearer {tokens_2['accessToken']}"},
    )
    assert me_resp.status_code == 200

    # Reusing rotated refresh token must fail with 401 AND revoke entire family
    replay_resp = await client.post(
        "/api/auth/refresh",
        json={"refreshToken": tokens_1["refreshToken"]},
    )
    assert replay_resp.status_code == 401

    # Even the latest descendant token in the compromised family is now revoked
    compromised_resp = await client.post(
        "/api/auth/refresh",
        json={"refreshToken": tokens_2["refreshToken"]},
    )
    assert compromised_resp.status_code == 401


async def test_refresh_rejects_missing_invalid_expired_and_wrong_type_tokens(
    client: AsyncClient,
) -> None:
    login_resp = await client.post(
        "/api/auth/login",
        json={"email": "user@example.com", "password": "UserPassword123!"},
    )
    access_token = login_resp.json()["accessToken"]

    # Clear cookies so cookie fallback doesn't trigger
    client.cookies.clear()

    missing_resp = await client.post("/api/auth/refresh", json={})
    assert missing_resp.status_code == 401

    invalid_resp = await client.post(
        "/api/auth/refresh",
        json={"refreshToken": "not.a.valid.jwt"},
    )
    assert invalid_resp.status_code == 401

    # Access token must not be accepted as a refresh token
    wrong_type_resp = await client.post(
        "/api/auth/refresh",
        json={"refreshToken": access_token},
    )
    assert wrong_type_resp.status_code == 401

    # Expired refresh token signed with JWT_REFRESH_SECRET
    settings = get_settings()
    expired_payload = {
        "sub": str(uuid.uuid4()),
        "type": "refresh",
        "jti": str(uuid.uuid4()),
        "family_id": str(uuid.uuid4()),
        "iat": datetime.now(timezone.utc) - timedelta(days=10),
        "exp": datetime.now(timezone.utc) - timedelta(days=1),
    }
    expired_token = jwt.encode(
        expired_payload,
        settings.JWT_REFRESH_SECRET,
        algorithm=settings.JWT_ALGORITHM,
    )
    expired_resp = await client.post(
        "/api/auth/refresh",
        json={"refreshToken": expired_token},
    )
    assert expired_resp.status_code == 401


async def test_access_token_rejects_expired_and_wrong_secret_tokens(
    client: AsyncClient,
) -> None:
    settings = get_settings()
    now = datetime.now(timezone.utc)

    wrong_secret_token = jwt.encode(
        {
            "sub": str(uuid.uuid4()),
            "email": "user@example.com",
            "role": "user",
            "type": "access",
            "jti": str(uuid.uuid4()),
            "iat": now,
            "exp": now + timedelta(minutes=15),
        },
        settings.JWT_REFRESH_SECRET,
        algorithm=settings.JWT_ALGORITHM,
    )
    wrong_secret_resp = await client.get(
        "/api/users/me",
        headers={"Authorization": f"Bearer {wrong_secret_token}"},
    )
    assert wrong_secret_resp.status_code == 401

    expired_access_token = jwt.encode(
        {
            "sub": str(uuid.uuid4()),
            "email": "user@example.com",
            "role": "user",
            "type": "access",
            "jti": str(uuid.uuid4()),
            "iat": now - timedelta(minutes=30),
            "exp": now - timedelta(minutes=5),
        },
        settings.JWT_SECRET,
        algorithm=settings.JWT_ALGORITHM,
    )
    expired_resp = await client.get(
        "/api/users/me",
        headers={"Authorization": f"Bearer {expired_access_token}"},
    )
    assert expired_resp.status_code == 401
