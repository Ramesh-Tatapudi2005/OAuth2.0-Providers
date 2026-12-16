"""OAuth 2.0 service and provider client abstractions using Authlib."""

from abc import ABC, abstractmethod
from dataclasses import dataclass
import json
import secrets
import uuid

from authlib.integrations.httpx_client import AsyncOAuth2Client
import httpx

from app.core.config import Settings, get_settings
from app.core.exceptions import (
    BadRequestError,
    ConflictError,
    OAuthProviderError,
    UnauthorizedError,
)
from app.core.security import constant_time_compare
from app.repositories.auth_repository import AuthRepository
from app.repositories.user_repository import UserRepository
from app.schemas.auth import OAuthCallbackResponse
from app.schemas.user import UserResponse
from app.services.token_service import TokenService
from redis.asyncio import Redis


@dataclass(frozen=True, slots=True)
class OAuthUserInfo:
    """Normalized user identity returned by an OAuth 2.0 provider."""

    provider: str
    provider_user_id: str
    email: str
    email_verified: bool
    name: str


class OAuthProviderClient(ABC):
    """Abstract OAuth 2.0 provider interface (mockable in tests)."""

    provider_name: str

    @abstractmethod
    def get_authorization_url(self, state: str) -> str:
        """Build the provider authorization URL for the authorization code flow."""

    @abstractmethod
    async def fetch_user_info(self, code: str) -> OAuthUserInfo:
        """Exchange authorization code for a token and fetch user profile."""


class GoogleOAuthProvider(OAuthProviderClient):
    """Google OAuth 2.0 provider powered by Authlib AsyncOAuth2Client."""

    provider_name = "google"
    AUTHORIZE_URL = "https://accounts.google.com/o/oauth2/v2/auth"
    TOKEN_URL = "https://oauth2.googleapis.com/token"
    USERINFO_URL = "https://openidconnect.googleapis.com/v1/userinfo"

    def __init__(
        self,
        settings: Settings,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._settings = settings
        self._transport = transport

    def _build_client(self) -> AsyncOAuth2Client:
        kwargs: dict[str, object] = {
            "client_id": self._settings.GOOGLE_CLIENT_ID,
            "client_secret": self._settings.GOOGLE_CLIENT_SECRET,
            "scope": "openid email profile",
            "redirect_uri": self._settings.GOOGLE_REDIRECT_URI,
            "timeout": 15.0,
        }
        if self._transport is not None:
            kwargs["transport"] = self._transport
        return AsyncOAuth2Client(**kwargs)

    def get_authorization_url(self, state: str) -> str:
        client = self._build_client()
        url, _ = client.create_authorization_url(
            self.AUTHORIZE_URL,
            state=state,
            access_type="offline",
            prompt="consent",
        )
        return str(url)

    async def fetch_user_info(self, code: str) -> OAuthUserInfo:
        async with self._build_client() as client:
            try:
                await client.fetch_token(self.TOKEN_URL, code=code)
                response = await client.get(self.USERINFO_URL)
                response.raise_for_status()
                profile = response.json()
            except Exception as exc:
                raise OAuthProviderError(
                    "Failed to authenticate with Google OAuth provider"
                ) from exc

        provider_user_id = str(profile.get("sub") or "").strip()
        email = str(profile.get("email") or "").strip().lower()
        email_verified = bool(profile.get("email_verified", False))
        name = str(profile.get("name") or "").strip() or (
            email.split("@")[0] if "@" in email else "Google User"
        )

        if not provider_user_id or not email:
            raise OAuthProviderError("Incomplete user profile returned by Google")

        return OAuthUserInfo(
            provider=self.provider_name,
            provider_user_id=provider_user_id,
            email=email,
            email_verified=email_verified,
            name=name,
        )


class GitHubOAuthProvider(OAuthProviderClient):
    """GitHub OAuth 2.0 provider powered by Authlib AsyncOAuth2Client."""

    provider_name = "github"
    AUTHORIZE_URL = "https://github.com/login/oauth/authorize"
    TOKEN_URL = "https://github.com/login/oauth/access_token"
    USER_URL = "https://api.github.com/user"
    EMAILS_URL = "https://api.github.com/user/emails"

    def __init__(
        self,
        settings: Settings,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._settings = settings
        self._transport = transport

    def _build_client(self) -> AsyncOAuth2Client:
        kwargs: dict[str, object] = {
            "client_id": self._settings.GITHUB_CLIENT_ID,
            "client_secret": self._settings.GITHUB_CLIENT_SECRET,
            "scope": "read:user user:email",
            "redirect_uri": self._settings.GITHUB_REDIRECT_URI,
            "token_endpoint_auth_method": "client_secret_post",
            "timeout": 15.0,
        }
        if self._transport is not None:
            kwargs["transport"] = self._transport
        return AsyncOAuth2Client(**kwargs)

    def get_authorization_url(self, state: str) -> str:
        client = self._build_client()
        url, _ = client.create_authorization_url(self.AUTHORIZE_URL, state=state)
        return str(url)

    async def fetch_user_info(self, code: str) -> OAuthUserInfo:
        async with self._build_client() as client:
            try:
                await client.fetch_token(
                    self.TOKEN_URL,
                    code=code,
                    headers={"Accept": "application/json"},
                )
                user_resp = await client.get(
                    self.USER_URL,
                    headers={"Accept": "application/vnd.github+json"},
                )
                user_resp.raise_for_status()
                profile = user_resp.json()

                emails_resp = await client.get(
                    self.EMAILS_URL,
                    headers={"Accept": "application/vnd.github+json"},
                )
                emails_data = (
                    emails_resp.json() if emails_resp.status_code == 200 else []
                )
            except Exception as exc:
                raise OAuthProviderError(
                    "Failed to authenticate with GitHub OAuth provider"
                ) from exc

        provider_user_id = str(profile.get("id") or "").strip()
        email, email_verified = self._select_email(profile, emails_data)
        name = (
            str(profile.get("name") or "").strip()
            or str(profile.get("login") or "").strip()
            or (email.split("@")[0] if "@" in email else "GitHub User")
        )

        if not provider_user_id or not email:
            raise OAuthProviderError("Incomplete user profile returned by GitHub")

        return OAuthUserInfo(
            provider=self.provider_name,
            provider_user_id=provider_user_id,
            email=email,
            email_verified=email_verified,
            name=name,
        )

    @staticmethod
    def _select_email(profile: dict, emails_data: object) -> tuple[str, bool]:
        if isinstance(emails_data, list):
            verified_emails = [
                item
                for item in emails_data
                if isinstance(item, dict) and item.get("verified") and item.get("email")
            ]
            for item in verified_emails:
                if item.get("primary"):
                    return str(item["email"]).strip().lower(), True
            if verified_emails:
                return str(verified_emails[0]["email"]).strip().lower(), True
            for item in emails_data:
                if isinstance(item, dict) and item.get("email"):
                    return str(item["email"]).strip().lower(), bool(
                        item.get("verified", False)
                    )

        fallback_email = str(profile.get("email") or "").strip().lower()
        return fallback_email, False


class OAuthService:
    """Coordinates OAuth 2.0 state validation, profile resolution, and account linking."""

    def __init__(
        self,
        *,
        redis_client: Redis,
        user_repo: UserRepository,
        auth_repo: AuthRepository,
        token_service: TokenService,
        providers: dict[str, OAuthProviderClient] | None = None,
        settings: Settings | None = None,
    ) -> None:
        self._redis = redis_client
        self._user_repo = user_repo
        self._auth_repo = auth_repo
        self._token_service = token_service
        self._settings = settings or get_settings()
        self._providers = providers or {
            "google": GoogleOAuthProvider(self._settings),
            "github": GitHubOAuthProvider(self._settings),
        }

    def _get_provider(self, provider: str) -> OAuthProviderClient:
        client = self._providers.get(provider.lower())
        if client is None:
            raise BadRequestError(f"Unsupported OAuth provider: {provider}")
        return client

    async def initiate_auth(
        self,
        provider: str,
        *,
        link_user_id: uuid.UUID | None = None,
    ) -> tuple[str, str]:
        """Generate CSRF state in Redis and build the provider redirect URL."""
        client = self._get_provider(provider)
        state = secrets.token_urlsafe(32)
        state_payload = json.dumps(
            {
                "provider": client.provider_name,
                "link_user_id": str(link_user_id) if link_user_id else None,
            }
        )
        await self._redis.set(
            f"oauth_state:{state}",
            state_payload,
            ex=self._settings.OAUTH_STATE_TTL_SECONDS,
        )
        authorization_url = client.get_authorization_url(state)
        return authorization_url, state

    async def handle_callback(
        self,
        provider: str,
        *,
        code: str | None,
        state: str | None,
        state_cookie: str | None = None,
    ) -> OAuthCallbackResponse:
        """Validate CSRF state, exchange code, resolve/link user, and issue JWTs."""
        client = self._get_provider(provider)

        if not code or not code.strip():
            raise BadRequestError("Missing OAuth authorization code")
        if not state or not state.strip():
            raise BadRequestError("Missing OAuth state parameter")

        state_raw = await self._redis.getdel(f"oauth_state:{state}")
        if state_raw is None:
            raise BadRequestError("Invalid or expired OAuth state")

        try:
            state_data = json.loads(state_raw)
        except json.JSONDecodeError as exc:
            raise BadRequestError("Corrupted OAuth state payload") from exc

        if state_data.get("provider") != client.provider_name:
            raise BadRequestError("OAuth state provider mismatch")

        if state_cookie is not None and not constant_time_compare(state_cookie, state):
            raise BadRequestError("OAuth state verification failed")

        link_user_id_raw = state_data.get("link_user_id")
        user_info = await client.fetch_user_info(code.strip())
        normalized_email = user_info.email.strip().lower()

        existing_link = await self._auth_repo.get_by_provider(
            client.provider_name, user_info.provider_user_id
        )

        if existing_link is not None:
            if link_user_id_raw and str(existing_link.user_id) != link_user_id_raw:
                raise ConflictError(
                    "This OAuth account is already linked to another user"
                )
            user = existing_link.user
        elif link_user_id_raw:
            user = await self._link_authenticated_user(
                link_user_id_raw=link_user_id_raw,
                provider=client.provider_name,
                provider_user_id=user_info.provider_user_id,
            )
        else:
            if not user_info.email_verified:
                raise UnauthorizedError(
                    "OAuth provider email address is not verified"
                )

            existing_user = await self._user_repo.get_by_email(normalized_email)
            if existing_user is None:
                user = await self._user_repo.create(
                    email=normalized_email,
                    name=user_info.name,
                    password_hash=None,
                    role="user",
                )
                await self._auth_repo.create_link(
                    user_id=user.id,
                    provider=client.provider_name,
                    provider_user_id=user_info.provider_user_id,
                )
            else:
                if existing_user.password_hash is not None:
                    raise ConflictError(
                        "An account with this email already exists. "
                        "Sign in with your password to link this OAuth provider."
                    )

                existing_same_provider = (
                    await self._auth_repo.get_by_user_and_provider(
                        existing_user.id, client.provider_name
                    )
                )
                if existing_same_provider is not None:
                    raise ConflictError(
                        f"A {client.provider_name} account is already linked to this user"
                    )

                await self._auth_repo.create_link(
                    user_id=existing_user.id,
                    provider=client.provider_name,
                    provider_user_id=user_info.provider_user_id,
                )
                user = existing_user

        token_pair = await self._token_service.issue_token_pair(user)
        return OAuthCallbackResponse(
            accessToken=token_pair.accessToken,
            refreshToken=token_pair.refreshToken,
            user=UserResponse.model_validate(user),
        )

    async def _link_authenticated_user(
        self,
        *,
        link_user_id_raw: str,
        provider: str,
        provider_user_id: str,
    ):
        try:
            user_uuid = uuid.UUID(link_user_id_raw)
        except ValueError as exc:
            raise BadRequestError("Invalid user identifier in OAuth state") from exc

        user = await self._user_repo.get_by_id(user_uuid)
        if user is None:
            raise UnauthorizedError("Authenticated user no longer exists")

        existing_same_provider = await self._auth_repo.get_by_user_and_provider(
            user.id, provider
        )
        if existing_same_provider is not None:
            if existing_same_provider.provider_user_id == provider_user_id:
                return user
            raise ConflictError(
                f"A different {provider} account is already linked to this user"
            )

        await self._auth_repo.create_link(
            user_id=user.id,
            provider=provider,
            provider_user_id=provider_user_id,
        )
        return user
