"""Centralized exception handlers mapping errors to consistent JSON payloads."""

import logging
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.core.exceptions import AppException
from app.utils.responses import error_response

logger = logging.getLogger(__name__)


def _sanitize_validation_errors(errors: list[Any]) -> list[dict[str, Any]]:
    """Strip raw input values from Pydantic errors to avoid echoing secrets."""
    sanitized: list[dict[str, Any]] = []
    for err in errors:
        if not isinstance(err, dict):
            continue
        sanitized.append(
            {
                "loc": list(err.get("loc", ())),
                "message": str(err.get("msg", "Invalid input")),
                "type": str(err.get("type", "value_error")),
            }
        )
    return sanitized


def register_exception_handlers(app: FastAPI) -> None:
    """Attach centralized exception handlers to the FastAPI application."""

    @app.exception_handler(AppException)
    async def app_exception_handler(_: Request, exc: AppException):
        return error_response(
            status_code=exc.status_code,
            code=exc.code,
            message=exc.message,
            details=exc.details,
            headers=exc.headers,
        )

    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(_: Request, exc: RequestValidationError):
        details = _sanitize_validation_errors(list(exc.errors()))
        first_msg = details[0]["message"] if details else "Invalid request payload"
        return error_response(
            status_code=400,
            code="BAD_REQUEST",
            message=first_msg,
            details=details,
        )

    @app.exception_handler(StarletteHTTPException)
    async def http_exception_handler(_: Request, exc: StarletteHTTPException):
        return error_response(
            status_code=exc.status_code,
            code="HTTP_ERROR",
            message=str(exc.detail) if exc.detail else "Request failed",
            headers=getattr(exc, "headers", None),
        )

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(request: Request, exc: Exception):
        logger.exception(
            "Unhandled error processing %s %s",
            request.method,
            request.url.path,
            exc_info=exc,
        )
        return error_response(
            status_code=500,
            code="INTERNAL_SERVER_ERROR",
            message="Internal server error",
        )
