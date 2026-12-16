"""Shared pytest fixtures for async API, DB, Redis, and mock OAuth testing."""

import os
from collections.abc import AsyncGenerator

# Configure deterministic test environment variables before importing app settings.
os.environ.setdefault("ENVIRONMENT", "test")
os.environ.setdefault("DATABASE_URL", "sqlite+aiosqlite:///:memory:")
os.environ.setdefault("REDIS_URL", "redis://localhost:6379/0")
os.environ.setdefault("JWT_SECRET", "test-access-secret-key-32-bytes-minimum")
os.environ.setdefault("JWT_REFRESH_SECRET", "test-refresh-secret-key-32-bytes-min")
os.environ.setdefault("JWT_EXPIRATION", "15m")
os.environ.setdefault("JWT_REFRESH_EXPIRATION", "7d")
os.environ.setdefault("GOOGLE_CLIENT_ID", "test-google-client-id")
os.environ.setdefault("GOOGLE_CLIENT_SECRET", "test-google-client-secret")
os.environ.setdefault(
    "GOOGLE_REDIRECT_URI", "http://localhost:8080/api/auth/google/callback"
)
os.environ.setdefault("GITHUB_CLIENT_ID", "test-github-client-id")
os.environ.setdefault("GITHUB_CLIENT_SECRET", "test-github-client-secret")
os.environ.setdefault(
    "GITHUB_REDIRECT_URI", "http://localhost:8080/api/auth/github/callback"
)

import fakeredis.aioredis
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.api.dependencies import get_oauth_providers
from app.core.config import get_settings
from app.core.database import Base, get_db_session
from app.core.redis import get_redis
from app.core.security import hash_password
from app.main import create_app
from app.models.auth_provider import AuthProvider  # noqa: F401
from app.models.user import User
from app.services.oauth_service import (
    GitHubOAuthProvider,
    GoogleOAuthProvider,
    OAuthProviderClient,
    OAuthUserInfo,
)


class MockOAuthProvider(OAuthProviderClient):
    """Configurable mock OAuth provider for simulating external OAuth callbacks."""

    def __init__(
        self,
        *,
        provider_name: str,
        real_delegate: OAuthProviderClient,
        default_user: OAuthUserInfo,
    ) -> None:
        self.provider_name = provider_name
        self._delegate = real_delegate
        self.next_user: OAuthUserInfo = default_user
        self.received_codes: list[str] = []

    def get_authorization_url(self, state: str) -> str:
        return self._delegate.get_authorization_url(state)

    async def fetch_user_info(self, code: str) -> OAuthUserInfo:
        self.received_codes.append(code)
        return self.next_user


@pytest.fixture
async def fake_redis() -> AsyncGenerator[fakeredis.aioredis.FakeRedis, None]:
    client = fakeredis.aioredis.FakeRedis(decode_responses=True)
    try:
        yield client
    finally:
        await client.flushall()
        await client.aclose()


_SEED_ADMIN_HASH = hash_password("AdminPassword123!")
_SEED_USER_HASH = hash_password("UserPassword123!")


@pytest.fixture
async def db_session_factory() -> AsyncGenerator[async_sessionmaker[AsyncSession], None]:
    engine = create_async_engine("sqlite+aiosqlite:///:memory:", echo=False)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    factory = async_sessionmaker(
        bind=engine,
        class_=AsyncSession,
        expire_on_commit=False,
        autoflush=False,
    )

    async with factory() as session:
        session.add_all(
            [
                User(
                    email="admin@example.com",
                    password_hash=_SEED_ADMIN_HASH,
                    name="Admin User",
                    role="admin",
                ),
                User(
                    email="user@example.com",
                    password_hash=_SEED_USER_HASH,
                    name="Regular User",
                    role="user",
                ),
            ]
        )
        await session.commit()

    try:
        yield factory
    finally:
        await engine.dispose()


@pytest.fixture
async def db_session(
    db_session_factory: async_sessionmaker[AsyncSession],
) -> AsyncGenerator[AsyncSession, None]:
    async with db_session_factory() as session:
        yield session


@pytest.fixture
def mock_oauth_providers() -> dict[str, MockOAuthProvider]:
    settings = get_settings()
    return {
        "google": MockOAuthProvider(
            provider_name="google",
            real_delegate=GoogleOAuthProvider(settings),
            default_user=OAuthUserInfo(
                provider="google",
                provider_user_id="google-uid-1001",
                email="oauth.user@example.com",
                email_verified=True,
                name="OAuth User",
            ),
        ),
        "github": MockOAuthProvider(
            provider_name="github",
            real_delegate=GitHubOAuthProvider(settings),
            default_user=OAuthUserInfo(
                provider="github",
                provider_user_id="github-uid-2002",
                email="oauth.user@example.com",
                email_verified=True,
                name="OAuth GitHub User",
            ),
        ),
    }


@pytest.fixture
def test_app(
    db_session_factory: async_sessionmaker[AsyncSession],
    fake_redis: fakeredis.aioredis.FakeRedis,
    mock_oauth_providers: dict[str, MockOAuthProvider],
) -> FastAPI:
    get_settings.cache_clear()
    app = create_app()
    app.state.redis = fake_redis

    async def override_db() -> AsyncGenerator[AsyncSession, None]:
        async with db_session_factory() as session:
            try:
                yield session
            except Exception:
                await session.rollback()
                raise

    async def override_redis() -> fakeredis.aioredis.FakeRedis:
        return fake_redis

    def override_oauth_providers() -> dict[str, OAuthProviderClient]:
        return dict(mock_oauth_providers)

    app.dependency_overrides[get_db_session] = override_db
    app.dependency_overrides[get_redis] = override_redis
    app.dependency_overrides[get_oauth_providers] = override_oauth_providers
    return app


@pytest.fixture
async def client(test_app: FastAPI) -> AsyncGenerator[AsyncClient, None]:
    transport = ASGITransport(app=test_app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as ac:
        yield ac
