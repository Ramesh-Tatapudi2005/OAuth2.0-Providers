"""Application settings loaded from environment variables."""

from functools import lru_cache
import re
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from pydantic import field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


_DURATION_RE = re.compile(r"^\s*(\d+)\s*([smhdSMHD]?)\s*$")
_UNIT_SECONDS = {
    "": 1,
    "s": 1,
    "m": 60,
    "h": 3600,
    "d": 86400,
}


def parse_duration_seconds(value: str | int) -> int:
    """Parse duration strings like '15m', '7d', '30s', or integer seconds."""
    if isinstance(value, int):
        if value <= 0:
            raise ValueError("Duration must be positive")
        return value
    match = _DURATION_RE.match(str(value))
    if not match:
        raise ValueError(f"Invalid duration format: {value!r}")
    amount = int(match.group(1))
    unit = match.group(2).lower()
    seconds = amount * _UNIT_SECONDS[unit]
    if seconds <= 0:
        raise ValueError("Duration must be greater than zero")
    return seconds


class Settings(BaseSettings):
    """Typed runtime configuration populated from environment variables."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    APP_NAME: str = "Multi-Provider OAuth 2.0 Authentication Service"
    APP_VERSION: str = "1.0.0"
    ENVIRONMENT: str = "development"
    API_PORT: int = 8080

    # Database
    DB_HOST: str = "db"
    DB_PORT: int = 5432
    DB_USER: str = "user"
    DB_PASSWORD: str = "change_me"
    DB_NAME: str = "auth_service"
    DATABASE_URL: str = "postgresql+asyncpg://user:change_me@db:5432/auth_service"

    # Redis
    REDIS_URL: str = "redis://cache:6379/0"

    # JWT
    JWT_SECRET: str = "replace_with_secure_secret"
    JWT_REFRESH_SECRET: str = "replace_with_another_secure_secret"
    JWT_EXPIRATION: str = "15m"
    JWT_REFRESH_EXPIRATION: str = "7d"
    JWT_ALGORITHM: str = "HS256"

    # OAuth 2.0
    GOOGLE_CLIENT_ID: str = "your_google_client_id"
    GOOGLE_CLIENT_SECRET: str = "your_google_client_secret"
    GOOGLE_REDIRECT_URI: str = "http://localhost:8080/api/auth/google/callback"

    GITHUB_CLIENT_ID: str = "your_github_client_id"
    GITHUB_CLIENT_SECRET: str = "your_github_client_secret"
    GITHUB_REDIRECT_URI: str = "http://localhost:8080/api/auth/github/callback"

    OAUTH_STATE_TTL_SECONDS: int = 600

    # Security & Rate Limiting
    CORS_ORIGINS: str = ""
    COOKIE_SECURE: bool | None = None
    TRUST_PROXY_HEADERS: bool = False
    RATE_LIMIT_MAX_ATTEMPTS: int = 10
    RATE_LIMIT_WINDOW_SECONDS: int = 60

    @field_validator("JWT_EXPIRATION", "JWT_REFRESH_EXPIRATION")
    @classmethod
    def validate_durations(cls, v: str) -> str:
        parse_duration_seconds(v)
        return v

    @model_validator(mode="after")
    def validate_secrets(self) -> "Settings":
        if not self.JWT_SECRET or not self.JWT_REFRESH_SECRET:
            raise ValueError("JWT_SECRET and JWT_REFRESH_SECRET must not be empty")
        if self.JWT_SECRET == self.JWT_REFRESH_SECRET:
            raise ValueError("JWT_SECRET and JWT_REFRESH_SECRET must be distinct")
        return self

    @property
    def async_database_url(self) -> str:
        """Normalize Postgres URLs for SQLAlchemy asyncpg compatibility."""
        url = self.DATABASE_URL
        if url.startswith("postgres://"):
            url = "postgresql+asyncpg://" + url[len("postgres://") :]
        elif url.startswith("postgresql://"):
            url = "postgresql+asyncpg://" + url[len("postgresql://") :]

        if url.startswith("postgresql+asyncpg://"):
            parsed = urlparse(url)
            filtered_qs = [
                (k, v)
                for k, v in parse_qsl(parsed.query, keep_blank_values=True)
                if k.lower() != "schema"
            ]
            url = urlunparse(parsed._replace(query=urlencode(filtered_qs)))
        return url

    @property
    def access_token_expire_seconds(self) -> int:
        return parse_duration_seconds(self.JWT_EXPIRATION)

    @property
    def refresh_token_expire_seconds(self) -> int:
        return parse_duration_seconds(self.JWT_REFRESH_EXPIRATION)

    @property
    def cors_origins_list(self) -> list[str]:
        if not self.CORS_ORIGINS:
            return []
        return [origin.strip() for origin in self.CORS_ORIGINS.split(",") if origin.strip()]

    @property
    def is_cookie_secure(self) -> bool:
        if self.COOKIE_SECURE is not None:
            return self.COOKIE_SECURE
        return self.ENVIRONMENT.lower() == "production"


@lru_cache
def get_settings() -> Settings:
    """Return cached application settings instance."""
    return Settings()
