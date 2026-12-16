"""Async SQLAlchemy 2.0 database engine, session management, and initialization."""

from collections.abc import AsyncGenerator
import logging

from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.orm import DeclarativeBase

from app.core.config import get_settings

logger = logging.getLogger(__name__)


class Base(DeclarativeBase):
    """Declarative base for all ORM models."""


_engine: AsyncEngine | None = None
_session_factory: async_sessionmaker[AsyncSession] | None = None


def get_engine() -> AsyncEngine:
    """Create or return the singleton async database engine."""
    global _engine
    if _engine is None:
        settings = get_settings()
        engine_kwargs: dict[str, object] = {
            "echo": False,
            "pool_pre_ping": True,
        }
        if not settings.async_database_url.startswith("sqlite"):
            engine_kwargs["pool_size"] = 10
            engine_kwargs["max_overflow"] = 20
        _engine = create_async_engine(settings.async_database_url, **engine_kwargs)
    return _engine


def get_session_factory() -> async_sessionmaker[AsyncSession]:
    """Create or return the singleton async session factory."""
    global _session_factory
    if _session_factory is None:
        _session_factory = async_sessionmaker(
            bind=get_engine(),
            class_=AsyncSession,
            expire_on_commit=False,
            autoflush=False,
        )
    return _session_factory


async def get_db_session() -> AsyncGenerator[AsyncSession, None]:
    """FastAPI dependency yielding a scoped AsyncSession."""
    session_factory = get_session_factory()
    async with session_factory() as session:
        try:
            yield session
        except Exception:
            await session.rollback()
            raise


async def init_db() -> None:
    """Ensure database tables and seed accounts exist idempotently."""
    from app.core.security import hash_password_async
    from app.models.auth_provider import AuthProvider  # noqa: F401
    from app.models.user import User

    engine = get_engine()
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
        if engine.dialect.name == "postgresql":
            await conn.execute(
                text("ALTER TABLE users ALTER COLUMN id SET DEFAULT gen_random_uuid()")
            )
            await conn.execute(
                text(
                    "ALTER TABLE auth_providers ALTER COLUMN id SET DEFAULT gen_random_uuid()"
                )
            )

    session_factory = get_session_factory()
    seed_accounts = [
        ("admin@example.com", "AdminPassword123!", "Admin User", "admin"),
        ("user@example.com", "UserPassword123!", "Regular User", "user"),
    ]
    async with session_factory() as session:
        for email, password, name, role in seed_accounts:
            existing = await session.scalar(select(User).where(User.email == email))
            if existing is None:
                hashed = await hash_password_async(password)
                session.add(
                    User(
                        email=email,
                        password_hash=hashed,
                        name=name,
                        role=role,
                    )
                )
        await session.commit()


async def check_db_health() -> bool:
    """Verify PostgreSQL connectivity via a lightweight SELECT 1 probe."""
    try:
        engine = get_engine()
        async with engine.connect() as conn:
            await conn.execute(text("SELECT 1"))
        return True
    except Exception:
        logger.exception("Database health check failed")
        return False


async def close_db() -> None:
    """Dispose the SQLAlchemy engine cleanly on shutdown."""
    global _engine, _session_factory
    if _engine is not None:
        await _engine.dispose()
        _engine = None
        _session_factory = None
