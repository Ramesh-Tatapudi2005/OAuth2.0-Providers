"""Authentication and OAuth 2.0 API endpoints."""

from typing import Annotated

from fastapi import APIRouter, Body, Cookie, Depends, Query, Request, Response, status
from fastapi.responses import JSONResponse, RedirectResponse

from app.api.dependencies import (
    get_auth_service,
    get_oauth_service,
    get_optional_current_user,
)
from app.core.config import Settings, get_settings
from app.core.exceptions import OAuthProviderError, UnauthorizedError
from app.models.user import User
from app.schemas.auth import (
    LoginRequest,
    OAuthCallbackResponse,
    RefreshTokenRequest,
    RegisterRequest,
    TokenPairResponse,
)
from app.schemas.user import UserResponse
from app.services.auth_service import AuthService
from app.services.oauth_service import OAuthService

router = APIRouter(prefix="/api/auth", tags=["Authentication"])


def _set_refresh_cookie(
    response: Response,
    refresh_token: str,
    settings: Settings,
) -> None:
    response.set_cookie(
        key="refresh_token",
        value=refresh_token,
        httponly=True,
        secure=settings.is_cookie_secure,
        samesite="lax",
        max_age=settings.refresh_token_expire_seconds,
        path="/api/auth",
    )


async def _initiate_oauth_flow(
    *,
    provider: str,
    link: bool,
    current_user: User | None,
    oauth_service: OAuthService,
    settings: Settings,
) -> RedirectResponse:
    link_user_id = None
    if link:
        if current_user is None:
            raise UnauthorizedError(
                "Authentication is required to link an OAuth provider"
            )
        link_user_id = current_user.id

    auth_url, state = await oauth_service.initiate_auth(
        provider,
        link_user_id=link_user_id,
    )
    redirect_response = RedirectResponse(url=auth_url, status_code=status.HTTP_302_FOUND)
    redirect_response.set_cookie(
        key="oauth_state",
        value=state,
        httponly=True,
        secure=settings.is_cookie_secure,
        samesite="lax",
        max_age=settings.OAUTH_STATE_TTL_SECONDS,
        path="/api/auth",
    )
    return redirect_response


async def _process_oauth_callback(
    *,
    provider: str,
    code: str | None,
    state: str | None,
    error: str | None,
    oauth_state_cookie: str | None,
    oauth_service: OAuthService,
    settings: Settings,
) -> JSONResponse:
    if error:
        raise OAuthProviderError(f"OAuth provider returned an error: {error}")

    result: OAuthCallbackResponse = await oauth_service.handle_callback(
        provider,
        code=code,
        state=state,
        state_cookie=oauth_state_cookie,
    )
    json_response = JSONResponse(
        status_code=status.HTTP_200_OK,
        content=result.model_dump(mode="json"),
    )
    json_response.delete_cookie(key="oauth_state", path="/api/auth")
    _set_refresh_cookie(json_response, result.refreshToken, settings)
    return json_response


@router.post(
    "/register",
    response_model=UserResponse,
    status_code=status.HTTP_201_CREATED,
)
async def register(
    payload: RegisterRequest,
    auth_service: Annotated[AuthService, Depends(get_auth_service)],
) -> UserResponse:
    """Register a new local user with a bcrypt-hashed password."""
    return await auth_service.register(payload)


@router.post(
    "/login",
    response_model=TokenPairResponse,
    status_code=status.HTTP_200_OK,
)
async def login(
    payload: LoginRequest,
    response: Response,
    auth_service: Annotated[AuthService, Depends(get_auth_service)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> TokenPairResponse:
    """Authenticate local credentials and issue access + refresh JWTs."""
    tokens = await auth_service.login(payload)
    _set_refresh_cookie(response, tokens.refreshToken, settings)
    return tokens


@router.post(
    "/refresh",
    response_model=TokenPairResponse,
    status_code=status.HTTP_200_OK,
)
async def refresh_token(
    request: Request,
    response: Response,
    auth_service: Annotated[AuthService, Depends(get_auth_service)],
    settings: Annotated[Settings, Depends(get_settings)],
    payload: RefreshTokenRequest | None = Body(default=None),
) -> TokenPairResponse:
    """Rotate refresh token and issue a fresh access + refresh token pair."""
    token_value = payload.refreshToken if payload else None
    if not token_value:
        token_value = request.cookies.get("refresh_token")

    tokens = await auth_service.refresh(token_value)
    _set_refresh_cookie(response, tokens.refreshToken, settings)
    return tokens


@router.get(
    "/google",
    status_code=status.HTTP_302_FOUND,
    responses={302: {"description": "Redirect to Google OAuth 2.0 authorization URL"}},
)
async def initiate_google_oauth(
    oauth_service: Annotated[OAuthService, Depends(get_oauth_service)],
    settings: Annotated[Settings, Depends(get_settings)],
    current_user: Annotated[User | None, Depends(get_optional_current_user)],
    link: bool = Query(default=False),
) -> RedirectResponse:
    """Initiate Google OAuth 2.0 Authorization Code flow."""
    return await _initiate_oauth_flow(
        provider="google",
        link=link,
        current_user=current_user,
        oauth_service=oauth_service,
        settings=settings,
    )


@router.get(
    "/github",
    status_code=status.HTTP_302_FOUND,
    responses={302: {"description": "Redirect to GitHub OAuth 2.0 authorization URL"}},
)
async def initiate_github_oauth(
    oauth_service: Annotated[OAuthService, Depends(get_oauth_service)],
    settings: Annotated[Settings, Depends(get_settings)],
    current_user: Annotated[User | None, Depends(get_optional_current_user)],
    link: bool = Query(default=False),
) -> RedirectResponse:
    """Initiate GitHub OAuth 2.0 Authorization Code flow."""
    return await _initiate_oauth_flow(
        provider="github",
        link=link,
        current_user=current_user,
        oauth_service=oauth_service,
        settings=settings,
    )


@router.get(
    "/google/callback",
    response_model=OAuthCallbackResponse,
    status_code=status.HTTP_200_OK,
)
async def google_oauth_callback(
    oauth_service: Annotated[OAuthService, Depends(get_oauth_service)],
    settings: Annotated[Settings, Depends(get_settings)],
    code: str | None = Query(default=None),
    state: str | None = Query(default=None),
    error: str | None = Query(default=None),
    oauth_state: Annotated[str | None, Cookie()] = None,
) -> JSONResponse:
    """Handle Google OAuth 2.0 callback, link/create user, and issue JWT tokens."""
    return await _process_oauth_callback(
        provider="google",
        code=code,
        state=state,
        error=error,
        oauth_state_cookie=oauth_state,
        oauth_service=oauth_service,
        settings=settings,
    )


@router.get(
    "/github/callback",
    response_model=OAuthCallbackResponse,
    status_code=status.HTTP_200_OK,
)
async def github_oauth_callback(
    oauth_service: Annotated[OAuthService, Depends(get_oauth_service)],
    settings: Annotated[Settings, Depends(get_settings)],
    code: str | None = Query(default=None),
    state: str | None = Query(default=None),
    error: str | None = Query(default=None),
    oauth_state: Annotated[str | None, Cookie()] = None,
) -> JSONResponse:
    """Handle GitHub OAuth 2.0 callback, link/create user, and issue JWT tokens."""
    return await _process_oauth_callback(
        provider="github",
        code=code,
        state=state,
        error=error,
        oauth_state_cookie=oauth_state,
        oauth_service=oauth_service,
        settings=settings,
    )
