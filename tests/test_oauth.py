"""Tests for Google & GitHub OAuth 2.0 flows, Authlib transport, and account linking."""

import json
from urllib.parse import parse_qs, urlparse

import httpx
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.models.auth_provider import AuthProvider
from app.models.user import User
from app.services.oauth_service import (
    GitHubOAuthProvider,
    GoogleOAuthProvider,
    OAuthUserInfo,
)
from tests.conftest import MockOAuthProvider


async def test_google_oauth_initiation_redirects_with_state(client: AsyncClient) -> None:
    response = await client.get("/api/auth/google", follow_redirects=False)
    assert response.status_code == 302
    location = response.headers["location"]
    assert location.startswith("https://accounts.google.com/o/oauth2/v2/auth")

    parsed = urlparse(location)
    params = parse_qs(parsed.query)
    assert params["response_type"] == ["code"]
    assert params["client_id"] == ["test-google-client-id"]
    assert params["redirect_uri"] == ["http://localhost:8080/api/auth/google/callback"]
    assert len(params["state"][0]) >= 20
    assert "oauth_state=" in response.headers.get("set-cookie", "")


async def test_github_oauth_initiation_redirects_with_state(client: AsyncClient) -> None:
    response = await client.get("/api/auth/github", follow_redirects=False)
    assert response.status_code == 302
    location = response.headers["location"]
    assert location.startswith("https://github.com/login/oauth/authorize")

    parsed = urlparse(location)
    params = parse_qs(parsed.query)
    assert params["client_id"] == ["test-github-client-id"]
    assert params["redirect_uri"] == ["http://localhost:8080/api/auth/github/callback"]
    assert len(params["state"][0]) >= 20


async def test_oauth_callback_creates_new_user_and_reuses_on_repeat_login(
    client: AsyncClient,
    db_session: AsyncSession,
    mock_oauth_providers: dict[str, MockOAuthProvider],
) -> None:
    mock_oauth_providers["google"].next_user = OAuthUserInfo(
        provider="google",
        provider_user_id="google-new-9001",
        email="alice.oauth@example.com",
        email_verified=True,
        name="Alice OAuth",
    )

    init_resp = await client.get("/api/auth/google", follow_redirects=False)
    state_1 = parse_qs(urlparse(init_resp.headers["location"]).query)["state"][0]

    cb_1 = await client.get(
        "/api/auth/google/callback",
        params={"code": "mock-code-1", "state": state_1},
    )
    assert cb_1.status_code == 200
    body_1 = cb_1.json()
    assert "accessToken" in body_1
    assert "refreshToken" in body_1
    assert body_1["user"]["email"] == "alice.oauth@example.com"
    assert body_1["user"]["role"] == "user"

    # Verify DB state: 1 user + 1 auth_providers link
    users = list(
        (await db_session.scalars(select(User).where(User.email == "alice.oauth@example.com"))).all()
    )
    assert len(users) == 1
    assert users[0].password_hash is None

    links = list(
        (await db_session.scalars(select(AuthProvider).where(AuthProvider.user_id == users[0].id))).all()
    )
    assert len(links) == 1
    assert links[0].provider == "google"
    assert links[0].provider_user_id == "google-new-9001"

    # Second login with same Google user must NOT create a new user or duplicate link
    init_resp_2 = await client.get("/api/auth/google", follow_redirects=False)
    state_2 = parse_qs(urlparse(init_resp_2.headers["location"]).query)["state"][0]

    cb_2 = await client.get(
        "/api/auth/google/callback",
        params={"code": "mock-code-2", "state": state_2},
    )
    assert cb_2.status_code == 200
    assert cb_2.json()["user"]["id"] == body_1["user"]["id"]

    users_after = list(
        (await db_session.scalars(select(User).where(User.email == "alice.oauth@example.com"))).all()
    )
    links_after = list(
        (await db_session.scalars(select(AuthProvider).where(AuthProvider.user_id == users[0].id))).all()
    )
    assert len(users_after) == 1
    assert len(links_after) == 1


async def test_multiple_oauth_providers_linked_to_single_user(
    client: AsyncClient,
    db_session: AsyncSession,
    mock_oauth_providers: dict[str, MockOAuthProvider],
) -> None:
    shared_email = "multi.oauth@example.com"
    mock_oauth_providers["google"].next_user = OAuthUserInfo(
        provider="google",
        provider_user_id="google-multi-1",
        email=shared_email,
        email_verified=True,
        name="Multi User",
    )
    mock_oauth_providers["github"].next_user = OAuthUserInfo(
        provider="github",
        provider_user_id="github-multi-1",
        email=shared_email,
        email_verified=True,
        name="Multi User GH",
    )

    g_init = await client.get("/api/auth/google", follow_redirects=False)
    g_state = parse_qs(urlparse(g_init.headers["location"]).query)["state"][0]
    g_cb = await client.get(
        "/api/auth/google/callback",
        params={"code": "g-code", "state": g_state},
    )
    assert g_cb.status_code == 200
    user_id = g_cb.json()["user"]["id"]

    gh_init = await client.get("/api/auth/github", follow_redirects=False)
    gh_state = parse_qs(urlparse(gh_init.headers["location"]).query)["state"][0]
    gh_cb = await client.get(
        "/api/auth/github/callback",
        params={"code": "gh-code", "state": gh_state},
    )
    assert gh_cb.status_code == 200
    assert gh_cb.json()["user"]["id"] == user_id

    user = await db_session.scalar(select(User).where(User.email == shared_email))
    assert user is not None
    links = list(
        (await db_session.scalars(select(AuthProvider).where(AuthProvider.user_id == user.id))).all()
    )
    assert len(links) == 2
    assert {(link.provider, link.provider_user_id) for link in links} == {
        ("google", "google-multi-1"),
        ("github", "github-multi-1"),
    }


async def test_oauth_csrf_state_and_account_takeover_protections(
    client: AsyncClient,
    db_session: AsyncSession,
    mock_oauth_providers: dict[str, MockOAuthProvider],
) -> None:
    # 1. Forged / missing state rejected
    forged_cb = await client.get(
        "/api/auth/google/callback",
        params={"code": "mock-code", "state": "forged-state"},
    )
    assert forged_cb.status_code == 400

    # 2. State generated for Google cannot be used on GitHub callback
    g_init = await client.get("/api/auth/google", follow_redirects=False)
    g_state = parse_qs(urlparse(g_init.headers["location"]).query)["state"][0]
    mismatch_cb = await client.get(
        "/api/auth/github/callback",
        params={"code": "mock-code", "state": g_state},
    )
    assert mismatch_cb.status_code == 400

    # 3. Unverified OAuth email must be rejected
    mock_oauth_providers["github"].next_user = OAuthUserInfo(
        provider="github",
        provider_user_id="gh-unverified-1",
        email="unverified@example.com",
        email_verified=False,
        name="Unverified",
    )
    gh_init = await client.get("/api/auth/github", follow_redirects=False)
    gh_state = parse_qs(urlparse(gh_init.headers["location"]).query)["state"][0]
    unverified_cb = await client.get(
        "/api/auth/github/callback",
        params={"code": "gh-code", "state": gh_state},
    )
    assert unverified_cb.status_code == 401

    # 4. Unauthenticated OAuth cannot auto-takeover an existing local password account
    mock_oauth_providers["google"].next_user = OAuthUserInfo(
        provider="google",
        provider_user_id="google-takeover-attempt",
        email="user@example.com",
        email_verified=True,
        name="Attacker",
    )
    g_init_2 = await client.get("/api/auth/google", follow_redirects=False)
    g_state_2 = parse_qs(urlparse(g_init_2.headers["location"]).query)["state"][0]
    takeover_cb = await client.get(
        "/api/auth/google/callback",
        params={"code": "mock-code", "state": g_state_2},
    )
    assert takeover_cb.status_code == 409

    # 5. Authenticated local user CAN explicitly link OAuth with ?link=true
    login_resp = await client.post(
        "/api/auth/login",
        json={"email": "user@example.com", "password": "UserPassword123!"},
    )
    access_token = login_resp.json()["accessToken"]
    link_init = await client.get(
        "/api/auth/google",
        params={"link": "true"},
        headers={"Authorization": f"Bearer {access_token}"},
        follow_redirects=False,
    )
    assert link_init.status_code == 302
    link_state = parse_qs(urlparse(link_init.headers["location"]).query)["state"][0]
    link_cb = await client.get(
        "/api/auth/google/callback",
        params={"code": "mock-link-code", "state": link_state},
    )
    assert link_cb.status_code == 200
    assert link_cb.json()["user"]["email"] == "user@example.com"

    local_user = await db_session.scalar(select(User).where(User.email == "user@example.com"))
    assert local_user is not None
    link_row = await db_session.scalar(
        select(AuthProvider).where(
            AuthProvider.user_id == local_user.id,
            AuthProvider.provider == "google",
        )
    )
    assert link_row is not None
    assert link_row.provider_user_id == "google-takeover-attempt"


async def test_real_authlib_providers_with_mock_http_transport() -> None:
    """Exercise Authlib AsyncOAuth2Client token exchange & profile parsing directly."""
    settings = get_settings()

    def google_handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == GoogleOAuthProvider.TOKEN_URL:
            return httpx.Response(
                200,
                json={"access_token": "g-access", "token_type": "Bearer", "expires_in": 3600},
            )
        if str(request.url) == GoogleOAuthProvider.USERINFO_URL:
            return httpx.Response(
                200,
                json={
                    "sub": "g-transport-123",
                    "email": "Transport.Google@example.com",
                    "email_verified": True,
                    "name": "Transport Google",
                },
            )
        return httpx.Response(404)

    google_provider = GoogleOAuthProvider(
        settings=settings,
        transport=httpx.MockTransport(google_handler),
    )
    g_info = await google_provider.fetch_user_info("auth-code-123")
    assert g_info.provider == "google"
    assert g_info.provider_user_id == "g-transport-123"
    assert g_info.email == "transport.google@example.com"
    assert g_info.email_verified is True

    def github_handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == GitHubOAuthProvider.TOKEN_URL:
            return httpx.Response(
                200,
                content=json.dumps({"access_token": "gh-access", "token_type": "bearer"}),
                headers={"Content-Type": "application/json"},
            )
        if str(request.url) == GitHubOAuthProvider.USER_URL:
            return httpx.Response(200, json={"id": 998877, "login": "gh_dev", "name": "GH Dev"})
        if str(request.url) == GitHubOAuthProvider.EMAILS_URL:
            return httpx.Response(
                200,
                json=[
                    {"email": "secondary@example.com", "primary": False, "verified": True},
                    {"email": "primary.gh@example.com", "primary": True, "verified": True},
                ],
            )
        return httpx.Response(404)

    github_provider = GitHubOAuthProvider(
        settings=settings,
        transport=httpx.MockTransport(github_handler),
    )
    gh_info = await github_provider.fetch_user_info("gh-code-456")
    assert gh_info.provider == "github"
    assert gh_info.provider_user_id == "998877"
    assert gh_info.email == "primary.gh@example.com"
    assert gh_info.email_verified is True
    assert gh_info.name == "GH Dev"
