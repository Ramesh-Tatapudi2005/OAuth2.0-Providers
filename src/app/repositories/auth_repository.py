"""Repository for OAuth provider connection persistence."""

import uuid

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.core.exceptions import ConflictError
from app.models.auth_provider import AuthProvider


class AuthRepository:
    """Data access methods for the auth_providers table."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def get_by_provider(
        self, provider: str, provider_user_id: str
    ) -> AuthProvider | None:
        stmt = (
            select(AuthProvider)
            .options(selectinload(AuthProvider.user))
            .where(
                AuthProvider.provider == provider,
                AuthProvider.provider_user_id == provider_user_id,
            )
        )
        return await self._session.scalar(stmt)

    async def get_by_user_and_provider(
        self, user_id: uuid.UUID, provider: str
    ) -> AuthProvider | None:
        stmt = select(AuthProvider).where(
            AuthProvider.user_id == user_id,
            AuthProvider.provider == provider,
        )
        return await self._session.scalar(stmt)

    async def list_by_user(self, user_id: uuid.UUID) -> list[AuthProvider]:
        stmt = select(AuthProvider).where(AuthProvider.user_id == user_id)
        result = await self._session.scalars(stmt)
        return list(result.all())

    async def create_link(
        self,
        *,
        user_id: uuid.UUID,
        provider: str,
        provider_user_id: str,
    ) -> AuthProvider:
        link = AuthProvider(
            user_id=user_id,
            provider=provider,
            provider_user_id=provider_user_id,
        )
        self._session.add(link)
        try:
            await self._session.commit()
        except IntegrityError as exc:
            await self._session.rollback()
            raise ConflictError("OAuth provider account is already linked") from exc
        await self._session.refresh(link)
        return link
