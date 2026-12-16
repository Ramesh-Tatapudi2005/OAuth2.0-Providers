"""Repository for user data persistence."""

import uuid

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import ConflictError
from app.models.user import User


class UserRepository:
    """Data access methods for the users table."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def get_by_id(self, user_id: uuid.UUID) -> User | None:
        stmt = select(User).where(User.id == user_id)
        return await self._session.scalar(stmt)

    async def get_by_email(self, email: str) -> User | None:
        normalized = email.strip().lower()
        stmt = select(User).where(User.email == normalized)
        return await self._session.scalar(stmt)

    async def list_all(self) -> list[User]:
        stmt = select(User).order_by(User.created_at.asc(), User.email.asc())
        result = await self._session.scalars(stmt)
        return list(result.all())

    async def create(
        self,
        *,
        email: str,
        name: str,
        password_hash: str | None = None,
        role: str = "user",
    ) -> User:
        user = User(
            email=email.strip().lower(),
            name=name.strip(),
            password_hash=password_hash,
            role=role,
        )
        self._session.add(user)
        try:
            await self._session.commit()
        except IntegrityError as exc:
            await self._session.rollback()
            raise ConflictError("A user with this email already exists") from exc
        await self._session.refresh(user)
        return user

    async def update_name(self, user: User, name: str) -> User:
        user.name = name.strip()
        await self._session.commit()
        await self._session.refresh(user)
        return user
