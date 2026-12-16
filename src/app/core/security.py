"""Cryptographic security utilities: bcrypt password hashing and PyJWT tokens."""

import asyncio
from datetime import datetime, timedelta, timezone
import hmac
from typing import Any
import uuid

import bcrypt
import jwt
from jwt import InvalidTokenError

from app.core.config import Settings, get_settings
from app.core.exceptions import BadRequestError, UnauthorizedError


# Precomputed valid bcrypt hash used to equalize timing for nonexistent/OAuth users.
_DUMMY_BCRYPT_HASH = b"$2b$12$gofOwrjS8Dt33QJLKB2Rju1exfpHjn2krMbDI3NkZNynmlHpfPLiO"
_MAX_BCRYPT_BYTES = 72


def hash_password(password: str) -> str:
    """Hash a plaintext password using bcrypt with a random per-password salt."""
    password_bytes = password.encode("utf-8")
    if len(password_bytes) > _MAX_BCRYPT_BYTES:
        raise BadRequestError("Password must not exceed 72 bytes")
    salt = bcrypt.gensalt(rounds=12)
    return bcrypt.hashpw(password_bytes, salt).decode("utf-8")


async def hash_password_async(password: str) -> str:
    """Offload CPU-bound bcrypt hashing to a worker thread."""
    return await asyncio.to_thread(hash_password, password)


def verify_password(plain_password: str, hashed_password: str | None) -> bool:
    """Verify a plaintext password against a stored bcrypt hash in constant-time style."""
    password_bytes = plain_password.encode("utf-8")
    if len(password_bytes) > _MAX_BCRYPT_BYTES:
        return False

    if not hashed_password:
        bcrypt.checkpw(password_bytes, _DUMMY_BCRYPT_HASH)
        return False

    try:
        return bcrypt.checkpw(password_bytes, hashed_password.encode("utf-8"))
    except ValueError:
        return False


async def verify_password_async(plain_password: str, hashed_password: str | None) -> bool:
    """Offload CPU-bound bcrypt verification to a worker thread."""
    return await asyncio.to_thread(verify_password, plain_password, hashed_password)


def constant_time_compare(val1: str, val2: str) -> bool:
    """Compare two strings using constant-time comparison."""
    return hmac.compare_digest(val1.encode("utf-8"), val2.encode("utf-8"))


def create_access_token(
    user_id: str | uuid.UUID,
    email: str,
    role: str,
    settings: Settings | None = None,
) -> tuple[str, str, int]:
    """Create a short-lived signed JWT access token.

    Returns (token, jti, expires_in_seconds).
    """
    cfg = settings or get_settings()
    now = datetime.now(timezone.utc)
    expires_in = cfg.access_token_expire_seconds
    jti = str(uuid.uuid4())

    payload: dict[str, Any] = {
        "sub": str(user_id),
        "email": email,
        "role": role,
        "type": "access",
        "jti": jti,
        "iat": now,
        "exp": now + timedelta(seconds=expires_in),
    }
    token = jwt.encode(payload, cfg.JWT_SECRET, algorithm=cfg.JWT_ALGORITHM)
    return token, jti, expires_in


def create_refresh_token(
    user_id: str | uuid.UUID,
    family_id: str | None = None,
    settings: Settings | None = None,
) -> tuple[str, str, str, int]:
    """Create a long-lived signed JWT refresh token with unique jti and family_id.

    Returns (token, jti, family_id, expires_in_seconds).
    """
    cfg = settings or get_settings()
    now = datetime.now(timezone.utc)
    expires_in = cfg.refresh_token_expire_seconds
    jti = str(uuid.uuid4())
    token_family_id = family_id or str(uuid.uuid4())

    payload: dict[str, Any] = {
        "sub": str(user_id),
        "type": "refresh",
        "jti": jti,
        "family_id": token_family_id,
        "iat": now,
        "exp": now + timedelta(seconds=expires_in),
    }
    token = jwt.encode(payload, cfg.JWT_REFRESH_SECRET, algorithm=cfg.JWT_ALGORITHM)
    return token, jti, token_family_id, expires_in


def decode_access_token(token: str, settings: Settings | None = None) -> dict[str, Any]:
    """Validate and decode a JWT access token."""
    cfg = settings or get_settings()
    try:
        payload = jwt.decode(
            token,
            cfg.JWT_SECRET,
            algorithms=[cfg.JWT_ALGORITHM],
            options={"require": ["exp", "iat", "sub", "jti", "type"]},
        )
    except InvalidTokenError as exc:
        raise UnauthorizedError("Invalid or expired access token") from exc

    if payload.get("type") != "access":
        raise UnauthorizedError("Invalid token type")
    return payload


def decode_refresh_token(token: str, settings: Settings | None = None) -> dict[str, Any]:
    """Validate and decode a JWT refresh token."""
    cfg = settings or get_settings()
    try:
        payload = jwt.decode(
            token,
            cfg.JWT_REFRESH_SECRET,
            algorithms=[cfg.JWT_ALGORITHM],
            options={"require": ["exp", "iat", "sub", "jti", "type", "family_id"]},
        )
    except InvalidTokenError as exc:
        raise UnauthorizedError("Invalid or expired refresh token") from exc

    if payload.get("type") != "refresh":
        raise UnauthorizedError("Invalid token type")
    return payload
