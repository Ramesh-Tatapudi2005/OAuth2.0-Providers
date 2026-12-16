"""Async Redis client lifecycle and health check utilities."""

import logging

from fastapi import Request
from redis.asyncio import Redis

from app.core.config import get_settings

logger = logging.getLogger(__name__)

_redis_client: Redis | None = None


async def init_redis() -> Redis:
    """Initialize and return the async Redis client."""
    global _redis_client
    if _redis_client is None:
        settings = get_settings()
        _redis_client = Redis.from_url(
            settings.REDIS_URL,
            encoding="utf-8",
            decode_responses=True,
        )
    return _redis_client


async def close_redis() -> None:
    """Close the async Redis connection pool on shutdown."""
    global _redis_client
    if _redis_client is not None:
        await _redis_client.aclose()
        _redis_client = None


def get_redis_client() -> Redis:
    """Return the initialized Redis client or construct one lazily."""
    global _redis_client
    if _redis_client is None:
        settings = get_settings()
        _redis_client = Redis.from_url(
            settings.REDIS_URL,
            encoding="utf-8",
            decode_responses=True,
        )
    return _redis_client


async def get_redis(request: Request) -> Redis:
    """FastAPI dependency returning the app-scoped Redis client."""
    redis_client: Redis | None = getattr(request.app.state, "redis", None)
    if redis_client is not None:
        return redis_client
    return get_redis_client()


async def check_redis_health(redis_client: Redis | None = None) -> bool:
    """Verify Redis connectivity using PING."""
    try:
        client = redis_client or get_redis_client()
        return bool(await client.ping())
    except Exception:
        logger.exception("Redis health check failed")
        return False
