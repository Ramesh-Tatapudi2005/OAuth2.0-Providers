"""JWT generation, Redis session tracking, and refresh token rotation service."""

import json
import uuid

from redis.asyncio import Redis

from app.core.config import Settings, get_settings
from app.core.exceptions import UnauthorizedError
from app.core.security import (
    create_access_token,
    create_refresh_token,
    decode_refresh_token,
)
from app.models.user import User
from app.repositories.user_repository import UserRepository
from app.schemas.auth import TokenPairResponse


class TokenService:
    """Manages access/refresh JWT pairs and Redis-backed single-use rotation."""

    def __init__(
        self,
        redis_client: Redis,
        user_repo: UserRepository,
        settings: Settings | None = None,
    ) -> None:
        self._redis = redis_client
        self._user_repo = user_repo
        self._settings = settings or get_settings()

    async def issue_token_pair(
        self,
        user: User,
        *,
        family_id: str | None = None,
    ) -> TokenPairResponse:
        """Issue a fresh access token and a tracked refresh token."""
        access_token, _, _ = create_access_token(
            user_id=user.id,
            email=user.email,
            role=user.role,
            settings=self._settings,
        )
        refresh_token, jti, token_family_id, refresh_ttl = create_refresh_token(
            user_id=user.id,
            family_id=family_id,
            settings=self._settings,
        )

        active_payload = json.dumps(
            {
                "user_id": str(user.id),
                "family_id": token_family_id,
            }
        )
        active_key = f"refresh_active:{jti}"
        seen_key = f"refresh_seen:{jti}"
        family_key = f"refresh_family:{token_family_id}"

        async with self._redis.pipeline(transaction=True) as pipe:
            pipe.set(active_key, active_payload, ex=refresh_ttl)
            pipe.set(seen_key, token_family_id, ex=refresh_ttl)
            pipe.sadd(family_key, jti)
            pipe.expire(family_key, refresh_ttl)
            await pipe.execute()

        return TokenPairResponse(
            accessToken=access_token,
            refreshToken=refresh_token,
        )

    async def rotate_refresh_token(self, refresh_token: str) -> TokenPairResponse:
        """Validate and atomically rotate a refresh token, revoking family on reuse."""
        payload = decode_refresh_token(refresh_token, settings=self._settings)
        jti = str(payload["jti"])
        sub = str(payload["sub"])
        family_id = str(payload["family_id"])

        active_raw = await self._redis.getdel(f"refresh_active:{jti}")
        if active_raw is None:
            seen_family = await self._redis.get(f"refresh_seen:{jti}")
            if seen_family:
                await self.revoke_family(str(seen_family))
                raise UnauthorizedError("Refresh token reuse detected; session revoked")
            raise UnauthorizedError("Refresh token is invalid or expired")

        try:
            active_data = json.loads(active_raw)
        except json.JSONDecodeError as exc:
            raise UnauthorizedError("Invalid refresh session state") from exc

        if active_data.get("user_id") != sub or active_data.get("family_id") != family_id:
            await self.revoke_family(family_id)
            raise UnauthorizedError("Invalid refresh session metadata")

        try:
            user_uuid = uuid.UUID(sub)
        except ValueError as exc:
            raise UnauthorizedError("Invalid subject in refresh token") from exc

        user = await self._user_repo.get_by_id(user_uuid)
        if user is None:
            await self.revoke_family(family_id)
            raise UnauthorizedError("User account no longer exists")

        return await self.issue_token_pair(user, family_id=family_id)

    async def revoke_family(self, family_id: str) -> None:
        """Invalidate all active refresh tokens belonging to a token family."""
        family_key = f"refresh_family:{family_id}"
        members = await self._redis.smembers(family_key)
        async with self._redis.pipeline(transaction=True) as pipe:
            for member_jti in members:
                pipe.delete(f"refresh_active:{member_jti}")
            pipe.delete(family_key)
            await pipe.execute()
