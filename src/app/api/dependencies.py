"""Reusable FastAPI dependencies for repositories, services, auth, and RBAC."""

from collections.abc import Callable, Coroutine
from typing import Annotated, Any
import uuid

from fastapi import Depends
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from redis.asyncio import Redis
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings, get_settings
from app.core.database import get_db_session
from app.core.exceptions import ForbiddenError, UnauthorizedError
from app.core.redis import get_redis
from app.core.security import decode_access_token
from app.models.user import User
from app.repositories.auth_repository import AuthRepository
from app.repositories.user_repository import UserRepository
from app.services.auth_service import AuthService
from app.services.oauth_service import (
    GitHubOAuthProvider,
    GoogleOAuthProvider,
    OAuthProviderClient,
    OAuthService,
)
from app.services.token_service import TokenService
from app.services.user_service import UserService

bearer_scheme = HTTPBearer(auto_error=False)


def get_user_repository(
    session: Annotated[AsyncSession, Depends(get_db_session)],
) -> UserRepository:
    return UserRepository(session)


def get_auth_repository(
    session: Annotated[AsyncSession, Depends(get_db_session)],
) -> AuthRepository:
    return AuthRepository(session)


def get_token_service(
    redis_client: Annotated[Redis, Depends(get_redis)],
    user_repo: Annotated[UserRepository, Depends(get_user_repository)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> TokenService:
    return TokenService(
        redis_client=redis_client,
        user_repo=user_repo,
        settings=settings,
    )


def get_auth_service(
    user_repo: Annotated[UserRepository, Depends(get_user_repository)],
    token_service: Annotated[TokenService, Depends(get_token_service)],
) -> AuthService:
    return AuthService(user_repo=user_repo, token_service=token_service)


def get_oauth_providers(
    settings: Annotated[Settings, Depends(get_settings)],
) -> dict[str, OAuthProviderClient]:
    return {
        "google": GoogleOAuthProvider(settings=settings),
        "github": GitHubOAuthProvider(settings=settings),
    }


def get_oauth_service(
    redis_client: Annotated[Redis, Depends(get_redis)],
    user_repo: Annotated[UserRepository, Depends(get_user_repository)],
    auth_repo: Annotated[AuthRepository, Depends(get_auth_repository)],
    token_service: Annotated[TokenService, Depends(get_token_service)],
    providers: Annotated[dict[str, OAuthProviderClient], Depends(get_oauth_providers)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> OAuthService:
    return OAuthService(
        redis_client=redis_client,
        user_repo=user_repo,
        auth_repo=auth_repo,
        token_service=token_service,
        providers=providers,
        settings=settings,
    )


def get_user_service(
    user_repo: Annotated[UserRepository, Depends(get_user_repository)],
) -> UserService:
    return UserService(user_repo=user_repo)


async def get_current_user(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer_scheme)],
    user_repo: Annotated[UserRepository, Depends(get_user_repository)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> User:
    """Authenticate Bearer JWT and resolve the trusted User row from PostgreSQL."""
    if (
        credentials is None
        or credentials.scheme.lower() != "bearer"
        or not credentials.credentials
    ):
        raise UnauthorizedError("Missing or invalid Authorization header")

    payload = decode_access_token(credentials.credentials, settings=settings)
    try:
        user_id = uuid.UUID(str(payload["sub"]))
    except ValueError as exc:
        raise UnauthorizedError("Invalid subject claim in access token") from exc

    user = await user_repo.get_by_id(user_id)
    if user is None:
        raise UnauthorizedError("Authenticated user no longer exists")
    return user


async def get_optional_current_user(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer_scheme)],
    user_repo: Annotated[UserRepository, Depends(get_user_repository)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> User | None:
    """Resolve authenticated user if an Authorization header is present."""
    if credentials is None:
        return None
    return await get_current_user(credentials, user_repo, settings)


def require_roles(
    *allowed_roles: str,
) -> Callable[..., Coroutine[Any, Any, User]]:
    """RBAC dependency factory enforcing trusted server-side user roles."""

    async def _role_checker(
        current_user: Annotated[User, Depends(get_current_user)],
    ) -> User:
        if current_user.role not in allowed_roles:
            raise ForbiddenError("Insufficient permissions to access this resource")
        return current_user

    return _role_checker


require_admin = require_roles("admin")
