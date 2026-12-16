"""Centralized domain and HTTP exception types."""

from typing import Any


class AppException(Exception):
    """Base application exception mapped to a consistent HTTP JSON error."""

    def __init__(
        self,
        message: str,
        status_code: int = 500,
        code: str = "INTERNAL_ERROR",
        details: Any | None = None,
        headers: dict[str, str] | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.code = code
        self.details = details
        self.headers = headers


class BadRequestError(AppException):
    def __init__(self, message: str = "Bad request", details: Any | None = None) -> None:
        super().__init__(message=message, status_code=400, code="BAD_REQUEST", details=details)


class UnauthorizedError(AppException):
    def __init__(
        self,
        message: str = "Invalid or missing authentication credentials",
        headers: dict[str, str] | None = None,
    ) -> None:
        merged_headers = {"WWW-Authenticate": "Bearer"}
        if headers:
            merged_headers.update(headers)
        super().__init__(
            message=message,
            status_code=401,
            code="UNAUTHORIZED",
            headers=merged_headers,
        )


class ForbiddenError(AppException):
    def __init__(self, message: str = "Insufficient permissions") -> None:
        super().__init__(message=message, status_code=403, code="FORBIDDEN")


class NotFoundError(AppException):
    def __init__(self, message: str = "Resource not found") -> None:
        super().__init__(message=message, status_code=404, code="NOT_FOUND")


class ConflictError(AppException):
    def __init__(self, message: str = "Resource already exists") -> None:
        super().__init__(message=message, status_code=409, code="CONFLICT")


class RateLimitExceededError(AppException):
    def __init__(
        self,
        message: str = "Too many failed attempts. Please try again later.",
        headers: dict[str, str] | None = None,
    ) -> None:
        super().__init__(
            message=message,
            status_code=429,
            code="RATE_LIMIT_EXCEEDED",
            headers=headers,
        )


class OAuthProviderError(AppException):
    def __init__(
        self,
        message: str = "OAuth provider authentication failed",
        status_code: int = 400,
    ) -> None:
        super().__init__(
            message=message,
            status_code=status_code,
            code="OAUTH_ERROR",
        )


class ServiceUnavailableError(AppException):
    def __init__(self, message: str = "Service temporarily unavailable") -> None:
        super().__init__(
            message=message,
            status_code=503,
            code="SERVICE_UNAVAILABLE",
        )
