"""Distributed Redis rate-limiting middleware for authentication endpoints."""

import logging
import time

from fastapi import Request
from redis.asyncio import Redis
from redis.exceptions import RedisError
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.responses import Response

from app.core.config import get_settings
from app.core.redis import get_redis_client
from app.utils.responses import error_response

logger = logging.getLogger(__name__)

# Atomically checks if failed-attempt limit is reached; if not, reserves 1 slot.
_RESERVE_SCRIPT = """
local key = KEYS[1]
local limit = tonumber(ARGV[1])
local window = tonumber(ARGV[2])

local current = tonumber(redis.call('GET', key) or '0')
if current >= limit then
    local ttl = redis.call('TTL', key)
    if ttl < 0 then
        ttl = window
    end
    return {0, current, ttl}
end

local updated = redis.call('INCR', key)
if updated == 1 then
    redis.call('EXPIRE', key, window)
end

local ttl = redis.call('TTL', key)
if ttl < 0 then
    redis.call('EXPIRE', key, window)
    ttl = window
end
return {1, updated, ttl}
"""

# Atomically releases a reserved slot when an authentication request succeeds.
_RELEASE_SCRIPT = """
local key = KEYS[1]
local window = tonumber(ARGV[1])

local current = tonumber(redis.call('GET', key) or '0')
if current <= 1 then
    redis.call('DEL', key)
    return {0, window}
end

local updated = redis.call('DECR', key)
local ttl = redis.call('TTL', key)
if ttl < 0 then
    ttl = window
end
return {updated, ttl}
"""

_PROTECTED_AUTH_PATHS: dict[str, str] = {
    "/api/auth/login": "login",
    "/api/auth/register": "register",
}


class RateLimiterMiddleware(BaseHTTPMiddleware):
    """Enforces per-IP failed-attempt rate limiting using atomic Redis scripts."""

    async def dispatch(
        self,
        request: Request,
        call_next: RequestResponseEndpoint,
    ) -> Response:
        normalized_path = request.url.path.rstrip("/")
        bucket = _PROTECTED_AUTH_PATHS.get(normalized_path)
        if request.method.upper() != "POST" or bucket is None:
            return await call_next(request)

        settings = get_settings()
        limit = settings.RATE_LIMIT_MAX_ATTEMPTS
        window = settings.RATE_LIMIT_WINDOW_SECONDS
        client_ip = self._extract_client_ip(request, settings.TRUST_PROXY_HEADERS)
        redis_key = f"rate_limit:auth:{bucket}:{client_ip}"
        redis_client = self._resolve_redis(request)

        try:
            allowed, count, ttl = await redis_client.eval(
                _RESERVE_SCRIPT,
                1,
                redis_key,
                limit,
                window,
            )
        except RedisError:
            logger.exception("Redis unavailable during rate limit check")
            return error_response(
                status_code=503,
                code="SERVICE_UNAVAILABLE",
                message="Rate limiter backend temporarily unavailable",
            )

        ttl_int = max(1, int(ttl))
        reset_timestamp = int(time.time()) + ttl_int

        if int(allowed) == 0:
            headers = {
                "X-RateLimit-Limit": str(limit),
                "X-RateLimit-Remaining": "0",
                "X-RateLimit-Reset": str(reset_timestamp),
                "Retry-After": str(ttl_int),
            }
            return error_response(
                status_code=429,
                code="RATE_LIMIT_EXCEEDED",
                message="Too many failed requests. Please try again later.",
                headers=headers,
            )

        response = await call_next(request)
        current_count = int(count)

        # Successful requests (2xx/3xx) must not count toward failed attempts.
        if response.status_code < 400:
            try:
                released_count, released_ttl = await redis_client.eval(
                    _RELEASE_SCRIPT,
                    1,
                    redis_key,
                    window,
                )
                current_count = int(released_count)
                ttl_int = max(1, int(released_ttl))
                reset_timestamp = int(time.time()) + ttl_int
            except RedisError:
                logger.warning("Failed to release rate limit slot after success")

        remaining = max(0, limit - current_count)
        response.headers["X-RateLimit-Limit"] = str(limit)
        response.headers["X-RateLimit-Remaining"] = str(remaining)
        response.headers["X-RateLimit-Reset"] = str(reset_timestamp)
        return response

    @staticmethod
    def _resolve_redis(request: Request) -> Redis:
        app_redis: Redis | None = getattr(request.app.state, "redis", None)
        if app_redis is not None:
            return app_redis
        return get_redis_client()

    @staticmethod
    def _extract_client_ip(request: Request, trust_proxy_headers: bool) -> str:
        if trust_proxy_headers:
            forwarded_for = request.headers.get("X-Forwarded-For")
            if forwarded_for:
                first_ip = forwarded_for.split(",")[0].strip()
                if first_ip:
                    return first_ip
        if request.client and request.client.host:
            return request.client.host
        return "unknown"
