"""Local email/password authentication and token refresh service."""

from app.core.exceptions import ConflictError, UnauthorizedError
from app.core.security import hash_password_async, verify_password_async
from app.repositories.user_repository import UserRepository
from app.schemas.auth import LoginRequest, RegisterRequest, TokenPairResponse
from app.schemas.user import UserResponse
from app.services.token_service import TokenService


class AuthService:
    """Handles local registration, password login, and token refresh."""

    def __init__(
        self,
        user_repo: UserRepository,
        token_service: TokenService,
    ) -> None:
        self._user_repo = user_repo
        self._token_service = token_service

    async def register(self, payload: RegisterRequest) -> UserResponse:
        existing = await self._user_repo.get_by_email(payload.email)
        if existing is not None:
            raise ConflictError("A user with this email already exists")

        password_hash = await hash_password_async(payload.password)
        user = await self._user_repo.create(
            email=payload.email,
            name=payload.name,
            password_hash=password_hash,
            role="user",
        )
        return UserResponse.model_validate(user)

    async def login(self, payload: LoginRequest) -> TokenPairResponse:
        user = await self._user_repo.get_by_email(payload.email)
        hashed = user.password_hash if user is not None else None
        is_valid = await verify_password_async(payload.password, hashed)

        if user is None or not is_valid:
            raise UnauthorizedError("Invalid email or password")

        return await self._token_service.issue_token_pair(user)

    async def refresh(self, refresh_token: str | None) -> TokenPairResponse:
        if not refresh_token:
            raise UnauthorizedError("Refresh token is missing")
        return await self._token_service.rotate_refresh_token(refresh_token)
