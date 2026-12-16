"""Standardized JSON response helpers."""

from typing import Any

from fastapi.responses import JSONResponse


def error_response(
    *,
    status_code: int,
    code: str,
    message: str,
    details: Any | None = None,
    headers: dict[str, str] | None = None,
) -> JSONResponse:
    """Build a consistent JSON error payload without exposing sensitive internals."""
    error_body: dict[str, Any] = {
        "code": code,
        "message": message,
        "status": status_code,
    }
    if details is not None:
        error_body["details"] = details

    payload: dict[str, Any] = {
        "detail": message,
        "error": error_body,
    }
    return JSONResponse(status_code=status_code, content=payload, headers=headers)
