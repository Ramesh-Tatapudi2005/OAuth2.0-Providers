# Complete Project Walkthrough & Line-by-Line Code Explanation

This document explains the **Multi-Provider OAuth 2.0 Authentication Service with JWT and RBAC** from the ground up—starting with an end-to-end real-world example, followed by a line-by-line explanation of every file in the repository.

---

## 1. Overall Project Overview & Real-World Example

### What This System Solves

Modern SaaS and FinTech platforms rarely rely on a single login method. Some users register with an email and password, others sign in with Google or GitHub, and power users often connect multiple social logins to a single account. At the same time, the backend must protect every API route against:

- **Brute-force password guessing** (rate limiting failed attempts per IP in Redis)
- **Stolen long-lived credentials** (short-lived 15-minute access tokens + single-use rotating refresh tokens with reuse detection)
- **OAuth CSRF & account takeover** (single-use Redis `state`, verified email enforcement, and blocking unauthenticated OAuth linking onto local password accounts)
- **Privilege escalation** (server-side RBAC checked against PostgreSQL rather than trusting client inputs or stale claims)

### Real-World Scenario: "CloudForge" Developer Platform

Imagine **CloudForge**, a cloud deployment portal with three people and one attacker interacting with this exact authentication service:

1. **Startup & Seeding (`docker-compose.yml` + `seeds/01_init.sql`)**
   When CloudForge's operations team runs `docker-compose up --build`, Docker brings up PostgreSQL (`db`) and Redis (`cache`) first. PostgreSQL runs `seeds/01_init.sql` automatically, creating the `users` and `auth_providers` tables and inserting two pre-seeded accounts (`admin@example.com` for **Sofia**, the platform administrator, and `user@example.com` for **Demo User**), storing only cost-12 bcrypt password hashes. Once both `db` and `cache` pass their health checks, the FastAPI `app` container boots on port `8080` and exposes `GET /health`.

2. **Local Registration & Login (Maya, a freelance engineer)**
   - Maya signs up via `POST /api/auth/register` with her name, email, and password (`>= 8` characters). `RegisterRequest` lowercases her email, checks UTF-8 byte length `<= 72`, and `AuthService` hashes her password off the event loop (`bcrypt.gensalt(12)`) before saving her with `role="user"`.
   - Maya logs in via `POST /api/auth/login`. Because she succeeds (`200 OK`), `RateLimiterMiddleware` immediately releases her reserved rate-limit slot in Redis so legitimate logins never trigger rate limits. She receives a 15-minute `accessToken` (signed with `JWT_SECRET`), a 7-day `refreshToken` (signed with `JWT_REFRESH_SECRET`), and an `HttpOnly`, `SameSite=Lax` `refresh_token` cookie.
   - Maya fetches (`GET /api/users/me`) and updates (`PATCH /api/users/me`) her display name. Even if an intercepted payload tries adding `"role": "admin"`, `UserUpdateRequest` and `UserService` only update `name` in PostgreSQL.

3. **Multi-Provider OAuth 2.0 Social Login (Liam, a team developer)**
   - Liam clicks **"Continue with Google"** (`GET /api/auth/google`). The API creates a cryptographically random `state` (`secrets.token_urlsafe(32)`), saves `{"provider": "google", "link_user_id": null}` in Redis for 10 minutes, sets an `HttpOnly` `oauth_state` cookie, and responds with `302 Found` pointing to `accounts.google.com`.
   - Google redirects back to `GET /api/auth/google/callback?code=...&state=...`. `OAuthService` atomically consumes the `state` via Redis `GETDEL` (so it can never be replayed), validates the cookie if present, exchanges the `code` using Authlib's `AsyncOAuth2Client`, verifies `email_verified=True`, creates Liam's internal `users` row (`password_hash=None`), creates a row in `auth_providers` (`provider='google'`, `provider_user_id=sub`), and issues JWT tokens.
   - Next week, Liam clicks **"Continue with GitHub"** using the same verified email. GitHub's `/user/emails` endpoint confirms his email is verified. Because his internal user was created via verified OAuth (`password_hash is None`), `OAuthService` automatically links `('github', github_id)` to Liam's **same** `users.id` row—giving him one unified profile with two linked OAuth providers.

4. **Security Defenses in Action (An Attacker)**
   - **Brute-force attack**: An attacker fires 11 wrong passwords at `POST /api/auth/login`. Requests 1–10 return `401 Unauthorized` with `X-RateLimit-Remaining` counting down from `9` to `0`. Request 11 is immediately blocked at the middleware layer with `429 Too Many Requests` before touching PostgreSQL or bcrypt.
   - **Token theft & replay**: The attacker steals Liam's refresh token `R1` after Liam has already rotated `R1` for `R2`. When the attacker sends `R1` to `POST /api/auth/refresh`, `GETDEL refresh_active:<jti>` returns `None`, while `refresh_seen:<jti>` still points to Liam's token `family_id`. `TokenService` detects reuse, immediately revokes every active token in Liam's `family_id` (invalidating `R2` as well), and returns `401`.
   - **OAuth pre-hijacking / takeover**: If an attacker tries an unauthenticated OAuth login using Maya's email (`maya@...`), `OAuthService` sees `existing_user.password_hash is not None` and blocks automatic linking with `409 Conflict`—preventing takeover of local password accounts. To link Google to her local account, Maya must first log in with her password and initiate `GET /api/auth/google?link=true` with her valid Bearer token.

5. **RBAC Enforcement (Sofia, the Admin)**
   - Maya calls `GET /api/users` with her valid access token. `require_admin` loads her user row directly from PostgreSQL, checks `user.role in ("admin",)`, sees `"user"`, and returns `403 Forbidden`.
   - Sofia logs in as `admin@example.com` and calls `GET /api/users`. PostgreSQL confirms `role == "admin"`, and she receives `200 OK` with the sanitized user list (no `password_hash` ever serialized).

### Request Processing Architecture

```mermaid
flowchart LR
    Client["Client / Browser"] --> CORS["CORSMiddleware (if configured)"]
    CORS --> RL["RateLimiterMiddleware\n(Redis Lua Scripts on /login & /register)"]
    RL -->|429 if >=10 failures| Client
    RL --> Ex["ExceptionMiddleware\n(error_handler.py -> JSON 400/401/403/409/500)"]
    Ex --> Router["FastAPI Routers\n(/api/auth/*, /api/users/*, /health)"]
    Router --> Deps["Dependencies\n(get_current_user, require_admin)"]
    Deps --> Services["Services\n(Auth, OAuth, Token, User)"]
    Services --> Repos["Repositories\n(SQLAlchemy 2.0 Async)"]
    Services --> Redis[("Redis Cache\nRate Limits, OAuth State, Refresh Families")]
    Repos --> PG[("PostgreSQL\nusers & auth_providers")]
```

---

## 2. Line-by-Line Explanation of Every File

### 2.1 Root Configuration, Packaging & Infrastructure

#### `.env.example`
Template documenting every required environment variable without exposing real secrets.

- `L1`: `API_PORT=8080` — Port on which Uvicorn listens inside the container and exposes on the host.
- `L2–L6`: `DB_HOST`, `DB_PORT`, `DB_USER`, `DB_PASSWORD`, `DB_NAME` — Individual PostgreSQL connection parameters used by `docker-compose.yml` to initialize the `db` container.
- `L7`: `DATABASE_URL=postgresql+asyncpg://user:change_me@db:5432/auth_service` — Async SQLAlchemy connection string pointing to the `db` Docker service name.
- `L8`: `REDIS_URL=redis://cache:6379/0` — Redis connection string pointing to the `cache` Docker service name, database `0`.
- `L9–L10`: `JWT_SECRET`, `JWT_REFRESH_SECRET` — Distinct placeholder signing secrets for access and refresh JWTs.
- `L11–L12`: `JWT_EXPIRATION=15m`, `JWT_REFRESH_EXPIRATION=7d` — Default token lifetimes (`15m` access, `7d` refresh).
- `L13–L15`: `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `GOOGLE_REDIRECT_URI` — Google OAuth 2.0 credentials and callback URL.
- `L16–L18`: `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET`, `GITHUB_REDIRECT_URI` — GitHub OAuth 2.0 credentials and callback URL.

#### `.gitignore`
Prevents build artifacts, environments, local databases, and real secret files from being committed.

- `L1–L21`: Standard Python bytecode (`__pycache__/`, `*.py[cod]`), C extensions (`*.so`), and packaging artifacts (`build/`, `dist/`, `*.egg-info/`).
- `L23–L27`: Virtual environment directories (`.venv/`, `venv/`, `ENV/`, `env/`).
- `L29–L32`: Secret environment files (`.env`, `.env.local`, `.env.*.local`) so actual credentials stay untracked.
- `L34–L41`: Test/coverage artifacts (`.pytest_cache/`, `.coverage`, `htmlcov/`, `.tox/`, `.nox/`) and local SQLite files (`*.db`, `*.sqlite3`).
- `L43–L49`: IDE and OS metadata folders/files (`.vscode/`, `.idea/`, `*.swp`, `*.swo`, `.DS_Store`, `Thumbs.db`).

#### `pyproject.toml`
Configures `pytest` discovery and async test behavior.

- `L1`: `[tool.pytest.ini_options]` — Standard `pyproject.toml` table for pytest settings.
- `L2`: `pythonpath = ["src"]` — Automatically places `src/` on Python's module search path so `import app...` works without manually exporting `PYTHONPATH`.
- `L3`: `testpaths = ["tests"]` — Restricts default test discovery to the `tests/` folder.
- `L4`: `asyncio_mode = "auto"` — Enables `pytest-asyncio` to execute `async def test_*` functions automatically without needing `@pytest.mark.asyncio` on every test.
- `L5`: `asyncio_default_fixture_loop_scope = "function"` — Gives each test function an isolated event loop scope so async DB engines and Redis pools never bleed across tests.

#### `requirements.txt`
Pins the Python runtime and testing dependencies.

- `L1–L2`: `fastapi` and `uvicorn[standard]` — ASGI web framework and server (with `httptools`/`uvloop` extras where supported).
- `L3–L4`: `sqlalchemy[asyncio]` and `asyncpg` — Async ORM and PostgreSQL driver.
- `L5–L7`: `pydantic`, `pydantic-settings`, `email-validator` — Request/response validation, `.env` settings loading, and RFC-compliant email syntax checks.
- `L8`: `redis` — Official Python Redis client with `redis.asyncio` support.
- `L9–L11`: `PyJWT`, `bcrypt`, `authlib` — JWT signing/verification, salted password hashing, and OAuth 2.0 client protocol handling.
- `L12–L13`: `httpx`, `python-dotenv` — Async HTTP transport for Authlib/testing and `.env` loading.
- `L14–L18`: `pytest`, `pytest-asyncio`, `aiosqlite`, `fakeredis[lua]`, `pyyaml` — Automated async testing, in-memory SQLite test DB, Redis + Lua mock (`lupa`), and Docker Compose YAML inspection.

#### `submission.json`
Provides standardized test credentials matching the seeded accounts for automated verification.

- `L1–L12`: JSON object containing `"testCredentials"` with `"adminUser"` (`admin@example.com` / `AdminPassword123!`) and `"regularUser"` (`user@example.com` / `UserPassword123!`).

#### `Dockerfile`
Builds a hardened, non-root Python 3.12 container image for the FastAPI application.

- `L1`: `FROM python:3.12-slim` — Lightweight Debian-based Python 3.12 image.
- `L3–L6`: Sets `PYTHONDONTWRITEBYTECODE=1` (no `.pyc` clutter), `PYTHONUNBUFFERED=1` (instant container logs), `PYTHONPATH=/app/src` (resolves `app.*` imports), and default `API_PORT=8080`.
- `L8`: `WORKDIR /app` — Sets working directory inside the container.
- `L10–L12`: Installs `curl` (required by the Docker Compose health check) and clears APT caches to keep the image small.
- `L14–L15`: Copies `requirements.txt` first and runs `pip install --no-cache-dir` so Docker caches dependency layers across code edits.
- `L17–L19`: Copies `src/`, `seeds/`, `submission.json`, and `pyproject.toml` into `/app`.
- `L21–L24`: Creates a non-root system group/user (`appgroup`/`appuser`), assigns ownership of `/app`, and switches to `USER appuser` for least-privilege container execution.
- `L26`: `EXPOSE 8080` — Documents the default listening port.
- `L28–L29`: Container `HEALTHCHECK` probing `http://127.0.0.1:${API_PORT:-8080}/health` via `curl -fsS`.
- `L31`: `CMD ["sh", "-c", "exec uvicorn app.main:app --host 0.0.0.0 --port ${API_PORT:-8080}"]` — Uses `exec` so PID 1 receives OS termination signals cleanly, binding `0.0.0.0` on `${API_PORT}`.

#### `docker-compose.yml`
Orchestrates the `app`, `db`, and `cache` services with health checks and automatic DB seeding.

- `L1–L5`: Defines service `app` built from the local `Dockerfile`.
- `L6–L7`: Maps `${API_PORT:-8080}` on host to `${API_PORT:-8080}` in container (works with or without a `.env` file).
- `L8–L12`: Configures `depends_on` so `app` waits until both `db` and `cache` reach `service_healthy`.
- `L13–L31`: Injects all required environment variables (`API_PORT`, DB settings, `REDIS_URL`, JWT secrets/expirations, Google/GitHub OAuth credentials/redirect URIs) with safe fallback defaults matching `.env.example`.
- `L32–L37`: Defines `app` health check probing `/health` every 10s with a 20s startup grace period.
- `L39–L46`: Defines service `db` using `postgres:15-alpine`, configuring `POSTGRES_USER`, `POSTGRES_PASSWORD`, `POSTGRES_DB`, and exposing port `5432`.
- `L47–L49`: Mounts named volume `postgres_data` for persistent database storage and mounts `./seeds:/docker-entrypoint-initdb.d:ro` read-only so PostgreSQL runs `01_init.sql` automatically on first startup.
- `L50–L54`: Defines `db` health check running `pg_isready`.
- `L56–L64`: Defines service `cache` using `redis:7-alpine`, exposing port `6379` with a `redis-cli ping` health check.
- `L66–L67`: Declares top-level named volume `postgres_data`.

---

### 2.2 Database Initialization & Seeding

#### `seeds/01_init.sql`
Idempotent PostgreSQL DDL and seed script executed automatically at container startup.

- `L1–L2`: Comments documenting automatic execution via `/docker-entrypoint-initdb.d`.
- `L4–L11`: Creates `users` table if absent: `id` (`UUID` PK defaulting to `gen_random_uuid()`), `email` (`VARCHAR(255) UNIQUE NOT NULL`), `password_hash` (`VARCHAR(255)` nullable for OAuth-only users), `name` (`VARCHAR(255) NOT NULL`), `role` (`VARCHAR(50) NOT NULL DEFAULT 'user'`), and `created_at` (`TIMESTAMP DEFAULT NOW()`).
- `L13–L19`: Creates `auth_providers` table if absent: `id` (`UUID` PK defaulting to `gen_random_uuid()`), `user_id` (`UUID NOT NULL` FK referencing `users(id)` with `ON DELETE CASCADE`), `provider` (`VARCHAR(50) NOT NULL`), `provider_user_id` (`VARCHAR(255) NOT NULL`), and `CONSTRAINT uq_auth_providers_provider_user_id UNIQUE (provider, provider_user_id)`.
- `L21`: Creates index `idx_auth_providers_user_id` for fast lookups of all providers linked to a user.
- `L23–L38`: Inserts `admin@example.com` (`role='admin'`) and `user@example.com` (`role='user'`) with pre-computed cost-12 bcrypt `$2b$12$...` hashes (never plaintext), using `ON CONFLICT (email) DO NOTHING` so re-running the script never fails or overwrites existing records.

---

### 2.3 Application Entry & Core Layer (`src/app/`)

#### `src/app/__init__.py`
Package initializer ensuring `src/` is importable regardless of working directory.

- `L1`: Package docstring.
- `L3–L4`: Imports `sys` and `Path`.
- `L6–L8`: Resolves the parent `src/` directory and prepends it to `sys.path` if missing, so both `uvicorn app.main:app --app-dir src` and `uvicorn src.app.main:app` succeed.

#### `src/app/main.py`
FastAPI application factory, lifecycle management, middleware wiring, and `/health` endpoint.

- `L1–L16`: Module docstring and imports (`asynccontextmanager`, `logging`, FastAPI/Starlette middleware, routers, core DB/Redis helpers, exception handlers, rate limiter).
- `L18–L22`: Configures standard `logging` format and module logger.
- `L25–L36`: `lifespan(app)` async context manager: calls `await init_db()` (L28) to guarantee tables and seed users exist, initializes Redis into `app.state.redis` (L29), yields control while serving requests (L32), and closes Redis and SQLAlchemy pools cleanly on shutdown (L34–L35).
- `L39–L46`: `create_app()` loads cached `Settings` and instantiates `FastAPI` with title, version, and `lifespan`.
- `L48`: Registers `RateLimiterMiddleware` first.
- `L49–L56`: If `CORS_ORIGINS` is configured, registers `CORSMiddleware` *after* `RateLimiterMiddleware` so `CORSMiddleware` sits outermost and attaches CORS headers even to `429` rate-limit responses.
- `L58`: Registers centralized exception handlers via `register_exception_handlers(app)`.
- `L60–L61`: Mounts `auth_router` (`/api/auth/*`) and `users_router` (`/api/users/*`).
- `L63–L76`: Defines `GET /health`: runs `check_db_health()` and `check_redis_health()`, returning `200` when both dependencies are healthy or `503` with per-dependency connection status when either is down.
- `L78–L81`: Returns configured app from `create_app()` and creates the module-level `app` ASGI instance.

#### `src/app/core/__init__.py`
- `L1`: Package docstring marking `core/` as a Python package.

#### `src/app/core/config.py`
Typed Pydantic v2 configuration loader and duration/URL normalizer.

- `L1–L8`: Imports `lru_cache`, `re`, `urllib.parse` helpers, and Pydantic v2 settings validators.
- `L11–L18`: Compiled regex `_DURATION_RE` and `_UNIT_SECONDS` map for parsing durations (`s`, `m`, `h`, `d`).
- `L21–L35`: `parse_duration_seconds(value)` converts integers or strings like `"15m"` (`900`) and `"7d"` (`604800`) into positive integer seconds, rejecting zero/negative or malformed inputs.
- `L38–L46`: `Settings(BaseSettings)` configures loading from `.env` (UTF-8, case-insensitive, ignoring extra variables).
- `L48–L87`: Declares all typed application settings: metadata (`APP_NAME`, `ENVIRONMENT`, `API_PORT`), PostgreSQL connection fields, `REDIS_URL`, JWT secrets/expirations/algorithm, Google & GitHub OAuth credentials/redirect URIs, `OAUTH_STATE_TTL_SECONDS=600`, `CORS_ORIGINS`, `COOKIE_SECURE`, `TRUST_PROXY_HEADERS=False`, `RATE_LIMIT_MAX_ATTEMPTS=10`, and `RATE_LIMIT_WINDOW_SECONDS=60`.
- `L89–L93`: `@field_validator` ensures `JWT_EXPIRATION` and `JWT_REFRESH_EXPIRATION` parse validly at startup.
- `L95–L101`: `@model_validator(mode="after")` enforces that `JWT_SECRET` and `JWT_REFRESH_SECRET` are non-empty and strictly distinct.
- `L103–L120`: `async_database_url` property normalizes `postgres://` or `postgresql://` URLs to `postgresql+asyncpg://` and strips unsupported `?schema=...` query parameters so `asyncpg` connects reliably.
- `L122–L128`: `access_token_expire_seconds` and `refresh_token_expire_seconds` properties expose integer TTLs.
- `L130–L134`: `cors_origins_list` parses comma-separated CORS origins cleanly.
- `L136–L140`: `is_cookie_secure` returns explicit `COOKIE_SECURE` if set, otherwise `True` only when `ENVIRONMENT == "production"` (allowing local HTTP development without silently dropping cookies while enforcing `Secure` in production).
- `L143–L146`: `@lru_cache def get_settings()` returns the singleton `Settings` instance.

#### `src/app/core/exceptions.py`
Domain exception hierarchy mapped to consistent HTTP responses.

- `L1–L4`: Imports `Any`.
- `L6–L22`: `AppException(Exception)` base class storing `message`, `status_code`, `code`, optional `details`, and optional HTTP `headers`.
- `L25–L27`: `BadRequestError` -> HTTP `400`, `"BAD_REQUEST"`.
- `L30–L44`: `UnauthorizedError` -> HTTP `401`, `"UNAUTHORIZED"`, automatically setting `WWW-Authenticate: Bearer` header (merged with any custom headers).
- `L47–L49`: `ForbiddenError` -> HTTP `403`, `"FORBIDDEN"`.
- `L52–L54`: `NotFoundError` -> HTTP `404`, `"NOT_FOUND"`.
- `L57–L59`: `ConflictError` -> HTTP `409`, `"CONFLICT"`.
- `L62–L73`: `RateLimitExceededError` -> HTTP `429`, `"RATE_LIMIT_EXCEEDED"`.
- `L76–L86`: `OAuthProviderError` -> default HTTP `400`, `"OAUTH_ERROR"`.
- `L89–L95`: `ServiceUnavailableError` -> HTTP `503`, `"SERVICE_UNAVAILABLE"`.

#### `src/app/core/security.py`
Cryptographic password hashing (`bcrypt`) and JWT creation/verification (`PyJWT`).

- `L1–L14`: Imports `asyncio`, `datetime`/`timedelta`/`timezone`, `hmac`, `uuid`, `bcrypt`, `jwt`, and app config/exceptions.
- `L18–L19`: `_DUMMY_BCRYPT_HASH` (precomputed cost-12 hash used to equalize response timing when an account doesn't exist or has no password) and `_MAX_BCRYPT_BYTES = 72` (bcrypt's hard input limit).
- `L22–L28`: `hash_password(password)` encodes UTF-8, rejects inputs > 72 bytes (`BadRequestError`), generates a fresh per-password salt (`bcrypt.gensalt(rounds=12)`), and returns the UTF-8 hash string.
- `L31–L33`: `hash_password_async` offloads CPU-heavy hashing via `asyncio.to_thread` so the FastAPI event loop stays responsive.
- `L36–L49`: `verify_password(plain_password, hashed_password)` rejects >72-byte inputs safely (`False`), runs `bcrypt.checkpw` against `_DUMMY_BCRYPT_HASH` when `hashed_password` is `None` (preventing timing-based email enumeration), and verifies real hashes catching `ValueError`.
- `L52–L54`: `verify_password_async` offloads verification via `asyncio.to_thread`.
- `L57–L59`: `constant_time_compare` wraps `hmac.compare_digest` for timing-safe token/state comparison.
- `L62–L87`: `create_access_token` builds a short-lived JWT containing `sub`, `email`, `role`, `type="access"`, unique `jti`, `iat`, and `exp`, signed with `cfg.JWT_SECRET` using `HS256`.
- `L90–L114`: `create_refresh_token` builds a long-lived JWT containing `sub`, `type="refresh"`, unique `jti`, `family_id` (new UUID or inherited rotation family), `iat`, and `exp`, signed with `cfg.JWT_REFRESH_SECRET` (separate secret).
- `L117–L132`: `decode_access_token` validates signature against `JWT_SECRET`, restricts `algorithms=[cfg.JWT_ALGORITHM]` (preventing `alg=none` or algorithm confusion), requires `exp`, `iat`, `sub`, `jti`, `type`, and rejects non-`access` tokens with `UnauthorizedError`.
- `L135–L150`: `decode_refresh_token` validates signature against `JWT_REFRESH_SECRET`, requires `exp`, `iat`, `sub`, `jti`, `type`, `family_id`, and rejects non-`refresh` tokens with `UnauthorizedError`.

#### `src/app/core/database.py`
Async SQLAlchemy 2.0 engine, session dependency, idempotent table/seed setup, and health check.

- `L1–L17`: Imports SQLAlchemy async engine/session primitives, `DeclarativeBase`, settings, and logger.
- `L20–L21`: `class Base(DeclarativeBase)` shared by ORM models.
- `L24–L25`: Module-level singleton `_engine` and `_session_factory`.
- `L28–L41`: `get_engine()` lazily builds the async engine with `pool_pre_ping=True`, adding `pool_size=10, max_overflow=20` for non-SQLite databases (like PostgreSQL).
- `L44–L54`: `get_session_factory()` lazily builds `async_sessionmaker` with `expire_on_commit=False`.
- `L57–L65`: `get_db_session()` FastAPI dependency yielding a scoped `AsyncSession` and rolling back on exception.
- `L68–L105`: `init_db()` ensures tables exist (`Base.metadata.create_all`), sets `DEFAULT gen_random_uuid()` on PostgreSQL columns if needed, and idempotently seeds `admin@example.com` and `user@example.com` if absent (allowing standalone startup even outside Docker).
- `L108–L117`: `check_db_health()` executes `SELECT 1` and returns `True`/`False`.
- `L120–L126`: `close_db()` disposes the engine and resets singletons on shutdown.

#### `src/app/core/redis.py`
Async Redis lifecycle management and health probing.

- `L1–L12`: Imports `Request`, `redis.asyncio.Redis`, settings, and logger; initializes `_redis_client = None`.
- `L15–L25`: `init_redis()` creates an async Redis pool from `settings.REDIS_URL` with `decode_responses=True`.
- `L28–L33`: `close_redis()` closes the Redis connection cleanly on shutdown.
- `L36–L46`: `get_redis_client()` returns the singleton Redis client (or creates it lazily).
- `L49–L54`: `get_redis(request)` FastAPI dependency preferring `request.app.state.redis` (which allows clean overrides in tests) with fallback to `get_redis_client()`.
- `L57–L64`: `check_redis_health()` runs `PING` and returns `True`/`False`.

---

### 2.4 ORM Models (`src/app/models/`)

#### `src/app/models/__init__.py`
- `L1–L6`: Imports `AuthProvider` and `User` so `Base.metadata` discovers both tables whenever `app.models` is imported, and exports them via `__all__`.

#### `src/app/models/user.py`
SQLAlchemy 2.0 ORM mapping for the `users` table.

- `L1–L9`: Imports `datetime`/`timezone`, `uuid`, SQLAlchemy 2.0 `Mapped`/`mapped_column`/`relationship`, `Uuid`, and `Base`.
- `L12–L13`: `_utc_now_naive()` returns timezone-naive UTC `datetime` matching PostgreSQL's `TIMESTAMP` (without time zone) column type.
- `L16–L19`: `class User(Base)` mapped to `__tablename__ = "users"`.
- `L21–L25`: `id` — `Uuid(as_uuid=True)` primary key with `default=uuid.uuid4`.
- `L26–L31`: `email` — `VARCHAR(255)`, unique, non-null, indexed.
- `L32–L35`: `password_hash` — nullable `VARCHAR(255)` (null for OAuth-only accounts).
- `L36–L39`: `name` — `VARCHAR(255)`, non-null.
- `L40–L45`: `role` — `VARCHAR(50)`, non-null, Python default `'user'` and SQL `server_default=text("'user'")`.
- `L46–L51`: `created_at` — `DateTime(timezone=False)`, nullable, defaults to UTC now in Python and `func.now()` in SQL.
- `L53–L58`: `auth_providers` — one-to-many `relationship` to `AuthProvider` with `cascade="all, delete-orphan"` and `lazy="selectin"`.

#### `src/app/models/auth_provider.py`
SQLAlchemy 2.0 ORM mapping for the `auth_providers` table.

- `L1–L8`: Imports `uuid`, SQLAlchemy constraints/types, and `Base`.
- `L11–L21`: `class AuthProvider(Base)` mapped to `"auth_providers"`, declaring `UniqueConstraint("provider", "provider_user_id", name="uq_auth_providers_provider_user_id")` in `__table_args__`.
- `L23–L27`: `id` — `Uuid(as_uuid=True)` primary key.
- `L28–L33`: `user_id` — indexed `Uuid(as_uuid=True)` foreign key to `users.id` with `ondelete="CASCADE"`.
- `L34–L37`: `provider` — `VARCHAR(50)`, non-null (e.g., `"google"`, `"github"`).
- `L38–L41`: `provider_user_id` — `VARCHAR(255)`, non-null (external user identifier).
- `L43–L46`: `user` — many-to-one `relationship` back to `User.auth_providers`.

---

### 2.5 Pydantic v2 Schemas (`src/app/schemas/`)

#### `src/app/schemas/__init__.py`
- `L1–L20`: Re-exports all request and response schemas (`RegisterRequest`, `LoginRequest`, `RefreshTokenRequest`, `TokenPairResponse`, `OAuthCallbackResponse`, `UserResponse`, `UserUpdateRequest`).

#### `src/app/schemas/auth.py`
Input validation and token output DTOs for authentication endpoints.

- `L1–L5`: Imports Pydantic v2 `BaseModel`, `EmailStr`, `Field`, `field_validator`, and `UserResponse`.
- `L8–L13`: `RegisterRequest` requires `name` (1–255 chars), `email` (`EmailStr` max 255), and `password` (8–72 chars).
- `L15–L21`: `validate_name` strips whitespace and rejects blank strings.
- `L23–L26`: `normalize_email` strips whitespace and lowercases emails for canonical storage/comparison.
- `L28–L33`: `validate_password_bytes` guarantees UTF-8 byte length does not exceed bcrypt's 72-byte cap.
- `L36–L45`: `LoginRequest` validates `EmailStr` (normalized lowercase) and non-empty `password`.
- `L48–L51`: `RefreshTokenRequest` makes `refreshToken` optional (`None` default) so missing tokens reach the service and raise HTTP `401` (rather than validation `400`), or fall back to cookies.
- `L54–L58`: `TokenPairResponse` serializes `{"accessToken": ..., "refreshToken": ...}`.
- `L61–L66`: `OAuthCallbackResponse` serializes `accessToken`, `refreshToken`, and `user: UserResponse`.

#### `src/app/schemas/user.py`
User response and profile update DTOs.

- `L1–L5`: Imports `uuid` and Pydantic v2 helpers.
- `L8–L16`: `UserResponse` enables `from_attributes=True` and exposes only `id`, `name`, `email`, and `role` (excluding `password_hash`).
- `L19–L29`: `UserUpdateRequest` accepts only `name` (stripped, non-empty); `role` is intentionally absent so users cannot escalate their own role via `PATCH /api/users/me`.

---

### 2.6 Repository Layer (`src/app/repositories/`)

#### `src/app/repositories/__init__.py`
- `L1–L6`: Re-exports `UserRepository` and `AuthRepository`.

#### `src/app/repositories/user_repository.py`
Parameterized async SQLAlchemy queries for `users`.

- `L1–L10`: Imports `uuid`, SQLAlchemy `select`, `IntegrityError`, `AsyncSession`, `ConflictError`, and `User`.
- `L13–L17`: `UserRepository` wraps an injected `AsyncSession`.
- `L19–L21`: `get_by_id` fetches a user by UUID.
- `L23–L26`: `get_by_email` normalizes email lowercase and queries `User.email`.
- `L28–L31`: `list_all` returns all users ordered deterministically by `created_at` then `email`.
- `L33–L54`: `create` inserts a `User`, catches `IntegrityError` (e.g., concurrent duplicate registrations), rolls back, and raises `ConflictError` (`409`), then refreshes the instance.
- `L56–L60`: `update_name` updates `user.name`, commits, and refreshes the instance.

#### `src/app/repositories/auth_repository.py`
Parameterized async SQLAlchemy queries for `auth_providers`.

- `L1–L11`: Imports `uuid`, `select`, `IntegrityError`, `selectinload`, `ConflictError`, and `AuthProvider`.
- `L14–L18`: `AuthRepository` wraps an injected `AsyncSession`.
- `L20–L31`: `get_by_provider` looks up `(provider, provider_user_id)` and eagerly loads `AuthProvider.user` via `selectinload` to avoid async lazy-load errors.
- `L33–L40`: `get_by_user_and_provider` checks if a user already has a connection for a given provider (preventing duplicate links).
- `L42–L45`: `list_by_user` returns all OAuth provider links belonging to a `user_id`.
- `L47–L66`: `create_link` inserts an `AuthProvider` row and translates `IntegrityError` into `ConflictError`.

---

### 2.7 Service Layer (`src/app/services/`)

#### `src/app/services/__init__.py`
- `L1–L8`: Re-exports `AuthService`, `OAuthService`, `TokenService`, and `UserService`.

#### `src/app/services/token_service.py`
JWT pair generation and Redis-backed single-use refresh token rotation with reuse detection.

- `L1–L17`: Imports `json`, `uuid`, `Redis`, settings, `UnauthorizedError`, JWT helpers, `User`, `UserRepository`, and `TokenPairResponse`.
- `L20–L31`: `TokenService` stores Redis client, `UserRepository`, and `Settings`.
- `L33–L72`: `issue_token_pair(user, family_id=None)`:
  - `L40–L50`: Creates a fresh access token (`JWT_SECRET`) and refresh token (`JWT_REFRESH_SECRET`) sharing a `family_id`.
  - `L52–L67`: Uses an atomic Redis `pipeline(transaction=True)` to store `refresh_active:{jti}` (active session JSON), `refresh_seen:{jti}` (remembers every issued `jti` until TTL for reuse detection), and adds `jti` to the set `refresh_family:{family_id}`.
  - `L69–L72`: Returns `TokenPairResponse`.
- `L74–L108`: `rotate_refresh_token(refresh_token)`:
  - `L76–L79`: Verifies signature, expiry, `type == "refresh"`, and extracts `jti`, `sub`, `family_id`.
  - `L81–L87`: Atomically consumes `refresh_active:{jti}` with Redis `GETDEL`. If `None`: checks `refresh_seen:{jti}`. If `seen_family` exists, a rotated token was replayed—calls `revoke_family` to invalidate the entire compromised family and raises `401`; otherwise raises `401` as invalid/expired.
  - `L89–L96`: Parses session JSON and verifies `user_id` and `family_id` match the JWT claims.
  - `L98–L106`: Parses UUID and loads the current user from PostgreSQL (revoking family if the user was deleted).
  - `L108`: Issues a rotated token pair in the same `family_id` using fresh DB `email` and `role`.
- `L110–L118`: `revoke_family(family_id)` fetches all JTIs in `refresh_family:{family_id}` and deletes every `refresh_active:{member_jti}` plus the family set in a single Redis transaction.

#### `src/app/services/auth_service.py`
Business logic for local registration, login, and refresh delegation.

- `L1–L8`: Imports exceptions, async bcrypt helpers, `UserRepository`, schemas, and `TokenService`.
- `L11–L20`: `AuthService` takes `UserRepository` and `TokenService`.
- `L22–L34`: `register(payload)` checks duplicate email (`409`), hashes password asynchronously with bcrypt (`L27`), creates user strictly with `role="user"` (`L32`), and returns `UserResponse`.
- `L36–L44`: `login(payload)` looks up user by email (`L37`), runs `verify_password_async` even when `user is None` (`L38–L39`) to avoid user-enumeration timing leaks, raises `UnauthorizedError` (`401`) on failure (`L41–L42`), and issues a new token pair (`L44`).
- `L46–L49`: `refresh(refresh_token)` rejects missing tokens with `401` and delegates to `TokenService.rotate_refresh_token`.

#### `src/app/services/user_service.py`
Profile and user-listing service logic.

- `L1–L5`: Imports `User`, `UserRepository`, `UserResponse`, `UserUpdateRequest`.
- `L8–L12`: `UserService` wraps `UserRepository`.
- `L14–L15`: `get_profile(user)` maps ORM `User` to `UserResponse`.
- `L17–L23`: `update_profile(user, payload)` updates only `name` via `UserRepository.update_name`.
- `L25–L27`: `list_users()` fetches all users and serializes them via `UserResponse`.

#### `src/app/services/oauth_service.py`
Authlib-powered Google & GitHub OAuth 2.0 providers, CSRF state handling, and secure account linking.

- `L1–L25`: Imports `ABC`, `dataclass`, `json`, `secrets`, `uuid`, `AsyncOAuth2Client` (Authlib), `httpx`, exceptions, `constant_time_compare`, repositories, schemas, `TokenService`, and `Redis`.
- `L28–L36`: `OAuthUserInfo` frozen dataclass standardizing provider identity (`provider`, `provider_user_id`, `email`, `email_verified`, `name`).
- `L39–L50`: `OAuthProviderClient` abstract base class defining `get_authorization_url(state)` and `fetch_user_info(code)` so tests can swap in mock providers cleanly.
- `L53–L119`: `GoogleOAuthProvider`:
  - `L56–L67`: Configures Google v2 authorize, token, and OIDC userinfo endpoints, accepting an optional `httpx.AsyncBaseTransport` for HTTP transport testing.
  - `L69–L79`: `_build_client()` instantiates Authlib `AsyncOAuth2Client` with `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `"openid email profile"` scope, and `GOOGLE_REDIRECT_URI`.
  - `L81–L89`: `get_authorization_url(state)` delegates to Authlib's `create_authorization_url`.
  - `L91–L119`: `fetch_user_info(code)` exchanges `code` via `fetch_token`, queries Google's userinfo endpoint, normalizes lowercase email, reads `email_verified`, validates `sub` + `email`, and returns `OAuthUserInfo`.
- `L122–L223`: `GitHubOAuthProvider`:
  - `L125–L150`: Configures GitHub authorize/token/user/emails URLs and `AsyncOAuth2Client` with `token_endpoint_auth_method="client_secret_post"`.
  - `L152–L155`: `get_authorization_url(state)` builds GitHub's authorization redirect URL.
  - `L157–L201`: `fetch_user_info(code)` exchanges `code` with `Accept: application/json`, fetches `/user` and `/user/emails`, selects verified email, derives display name (`name` -> `login` -> email prefix), and returns `OAuthUserInfo`.
  - `L203–L223`: `_select_email` prioritizes `primary` + `verified` emails from `/user/emails`, falls back to any verified email, and never marks unconfirmed profile emails as verified.
- `L226–L253`: `OAuthService` coordinates Redis state, repositories, token issuance, and provider dispatch (`_get_provider`).
- `L255–L276`: `initiate_auth(provider, link_user_id=None)` generates a 32-byte URL-safe `state`, stores `{"provider", "link_user_id"}` in Redis with `OAUTH_STATE_TTL_SECONDS`, and returns `(authorization_url, state)`.
- `L278–L377`: `handle_callback(provider, code, state, state_cookie=None)`:
  - `L289–L292`: Validates non-empty `code` and `state`.
  - `L294–L307`: Atomically consumes `oauth_state:{state}` via Redis `GETDEL`, checks JSON integrity, matches `provider`, and performs constant-time comparison with `state_cookie` if sent.
  - `L309–L315`: Exchanges `code` for `user_info` and checks if `(provider, provider_user_id)` is already linked.
  - `L317–L322`: If already linked, rejects cross-user hijacking during `link=true` (`409`) or logs in `existing_link.user`.
  - `L323–L328`: If initiated by an authenticated user (`link_user_id_raw`), delegates to `_link_authenticated_user`.
  - `L329–L370`: For unauthenticated social login: requires `user_info.email_verified is True` (`401` otherwise); creates a new OAuth-only user (`password_hash=None`) if email is new; if email exists with `password_hash is not None`, rejects auto-linking (`409`) to prevent pre-authentication takeover; if email exists as a verified OAuth-only user without this provider yet, links the new provider cleanly.
  - `L372–L377`: Issues access/refresh JWT pair and returns `OAuthCallbackResponse`.
- `L379–L410`: `_link_authenticated_user` validates the authenticated user ID, checks for duplicate provider connections (`409` if a different account of the same provider is already linked), and persists the new `AuthProvider` link.

---

### 2.8 Middleware & Utilities (`src/app/middleware/`, `src/app/utils/`)

#### `src/app/utils/__init__.py`
- `L1`: Package docstring.

#### `src/app/utils/responses.py`
- `L1–L29`: `error_response(...)` constructs a standardized JSON error structure containing `"detail"` and `"error": {"code", "message", "status", ...}` with optional `details` and HTTP `headers`.

#### `src/app/middleware/__init__.py`
- `L1–L6`: Re-exports `RateLimiterMiddleware` and `register_exception_handlers`.

#### `src/app/middleware/error_handler.py`
Centralized FastAPI exception mapping.

- `L1–L13`: Imports logging, FastAPI `RequestValidationError`, Starlette `HTTPException`, `AppException`, and `error_response`.
- `L16–L29`: `_sanitize_validation_errors` extracts only `loc`, `message`, and `type` from Pydantic validation errors—never echoing raw `input` values (such as submitted passwords).
- `L32–L43`: Maps all `AppException` subclasses cleanly to their `status_code`, `code`, `message`, and `headers`.
- `L45–L54`: Overrides FastAPI's default `422` `RequestValidationError` response to return **HTTP `400 Bad Request`** with sanitized details.
- `L56–L63`: Maps Starlette `HTTPException` (e.g., 404/405) to the unified JSON schema.
- `L65–L77`: Logs unexpected exceptions server-side and returns a generic `500` `"Internal server error"` JSON response without leaking stack traces.

#### `src/app/middleware/rate_limiter.py`
Atomic Redis Lua-scripted brute-force protection for `POST /api/auth/login` and `POST /api/auth/register`.

- `L1–L16`: Imports `time`, `BaseHTTPMiddleware`, Redis async/errors, settings, and `error_response`.
- `L19–L44`: `_RESERVE_SCRIPT` (Lua): atomically reads current failure count; if `>= limit`, returns `{0, current, ttl}` without incrementing; otherwise increments (`INCR`), sets `EXPIRE` when count becomes `1` (or TTL missing), and returns `{1, updated, ttl}`.
- `L47–L63`: `_RELEASE_SCRIPT` (Lua): atomically deletes the key if count `<= 1` or decrements (`DECR`) when a request succeeds (`status_code < 400`), ensuring valid logins never consume failure quota.
- `L65–L68`: `_PROTECTED_AUTH_PATHS` maps `/api/auth/login` -> `"login"` and `/api/auth/register` -> `"register"`.
- `L71–L82`: `RateLimiterMiddleware.dispatch` normalizes trailing slashes and passes non-protected routes straight through.
- `L84–L105`: Extracts client IP (`_extract_client_ip`, ignoring spoofable `X-Forwarded-For` unless `TRUST_PROXY_HEADERS=True`), resolves Redis, and executes `_RESERVE_SCRIPT` (returning `503` if Redis is down).
- `L107–L122`: If `allowed == 0`, immediately blocks with **HTTP `429`** and `X-RateLimit-Limit`, `X-RateLimit-Remaining: 0`, `X-RateLimit-Reset`, and `Retry-After` headers.
- `L124–L146`: Calls the endpoint (`call_next`); if `response.status_code < 400`, executes `_RELEASE_SCRIPT`; attaches accurate `X-RateLimit-Limit`, `X-RateLimit-Remaining`, and `X-RateLimit-Reset` headers to the response.
- `L148–L165`: `_resolve_redis` checks `request.app.state.redis` first; `_extract_client_ip` resolves the requester IP safely.

---

### 2.9 API Dependencies & Routers (`src/app/api/`)

#### `src/app/api/__init__.py`
- `L1–L6`: Re-exports `auth_router` and `users_router`.

#### `src/app/api/dependencies.py`
FastAPI dependency injection wiring, JWT authentication, and server-side RBAC enforcement.

- `L1–L28`: Imports FastAPI `Depends`, `HTTPBearer`, Redis, SQLAlchemy `AsyncSession`, security/config/exceptions, models, repositories, and services.
- `L30`: `bearer_scheme = HTTPBearer(auto_error=False)` disables FastAPI's default `403` behavior on missing headers so `get_current_user` returns **HTTP `401`** consistently.
- `L33–L94`: Provider factories (`get_user_repository`, `get_auth_repository`, `get_token_service`, `get_auth_service`, `get_oauth_providers`, `get_oauth_service`, `get_user_service`) enabling clean dependency overrides in tests.
- `L97–L119`: `get_current_user` validates the `Bearer` scheme, decodes the access token with `JWT_SECRET`, parses `sub` as UUID, and loads the user directly from PostgreSQL (`user_repo.get_by_id`), raising `401` on any failure.
- `L122–L130`: `get_optional_current_user` returns `None` when no `Authorization` header is sent, or validates via `get_current_user` if one is present.
- `L133–L145`: `require_roles(*allowed_roles)` factory checks `current_user.role` fetched from PostgreSQL and raises `ForbiddenError` (`403`) if unauthorized.
- `L148`: `require_admin = require_roles("admin")` reusable admin dependency.

#### `src/app/api/auth.py`
Authentication and OAuth 2.0 HTTP endpoints under `/api/auth`.

- `L1–L27`: Imports and `router = APIRouter(prefix="/api/auth", tags=["Authentication"])`.
- `L30–L43`: `_set_refresh_cookie` attaches `refresh_token` as an `HttpOnly`, `SameSite=lax` cookie scoped to `/api/auth` (with `Secure=True` in production).
- `L46–L76`: `_initiate_oauth_flow` enforces Bearer authentication when `link=True`, creates CSRF `state`, sets `oauth_state` cookie (`HttpOnly`, `SameSite=lax`), and returns `RedirectResponse(..., status_code=302)`.
- `L79–L104`: `_process_oauth_callback` handles provider `?error=...` cleanly, calls `oauth_service.handle_callback`, deletes the temporary `oauth_state` cookie, sets the `refresh_token` cookie, and returns `200` JSON.
- `L107–L117`: `POST /api/auth/register` (`201 Created`) delegates to `auth_service.register`.
- `L120–L134`: `POST /api/auth/login` (`200 OK`) delegates to `auth_service.login`, sets `refresh_token` cookie, and returns `TokenPairResponse`.
- `L137–L156`: `POST /api/auth/refresh` (`200 OK`) reads `refreshToken` from body or `refresh_token` cookie fallback, rotates via `auth_service.refresh`, updates the `refresh_token` cookie, and returns `TokenPairResponse`.
- `L159–L198`: `GET /api/auth/google` and `GET /api/auth/github` (`302 Found`) call `_initiate_oauth_flow`.
- `L201–L248`: `GET /api/auth/google/callback` and `GET /api/auth/github/callback` (`200 OK`) call `_process_oauth_callback`.

#### `src/app/api/users.py`
User profile and admin listing endpoints under `/api/users`.

- `L1–L12`: Imports and `router = APIRouter(prefix="/api/users", tags=["Users"])`.
- `L15–L25`: `GET /api/users/me` (`200 OK`) protected by `get_current_user`, returning the authenticated user's profile.
- `L28–L39`: `PATCH /api/users/me` (`200 OK`) protected by `get_current_user`, updating only `name` via `UserUpdateRequest`.
- `L42–L52`: `GET /api/users` (`200 OK`) protected by `require_admin`, returning all users as `list[UserResponse]`.

---

### 2.10 Automated Test Suite (`tests/`) & Documentation

#### `tests/conftest.py`
Pytest async harness setting up isolated DB, Redis (`FakeRedis` + Lua), mock OAuth providers, and HTTPX client.

- `L1–L23`: Sets deterministic test environment variables (`sqlite+aiosqlite:///:memory:`, distinct JWT test secrets, test Google/GitHub client credentials) before importing application modules.
- `L25–L44`: Imports `fakeredis.aioredis`, `ASGITransport`/`AsyncClient`, SQLAlchemy async helpers, `create_app`, ORM models, and OAuth provider classes.
- `L47–L67`: `MockOAuthProvider(OAuthProviderClient)` delegates real URL generation to Authlib (`GoogleOAuthProvider` / `GitHubOAuthProvider`) while returning configurable `next_user` profiles from `fetch_user_info`.
- `L70–L77`: `fake_redis` fixture creates an isolated `FakeRedis(decode_responses=True)` per test and flushes/closes it afterward.
- `L80–L81`: Precomputes bcrypt hashes for the two seeded test users once at import time so per-test DB setup stays fast while API calls still run full cost-12 bcrypt.
- `L84–L119`: `db_session_factory` builds a fresh in-memory SQLite schema and seeds `admin@example.com` and `user@example.com` per test, disposing the engine at teardown.
- `L122–L127`: `db_session` yields an `AsyncSession` for direct DB assertions inside tests.
- `L130–L156`: `mock_oauth_providers` provides configurable mock Google and GitHub provider instances.
- `L159–L186`: `test_app` clears settings cache, instantiates `create_app()`, sets `app.state.redis = fake_redis`, and overrides `get_db_session`, `get_redis`, and `get_oauth_providers`.
- `L189–L193`: `client` fixture yields an `httpx.AsyncClient` wired directly to `test_app` via `ASGITransport`.

#### `tests/test_auth.py`
Covers local registration, password hashing, seed credentials, login, JWT claims, and refresh rotation.

- `L1–L16`: Imports datetime/JSON/UUID/bcrypt/PyJWT/SQLAlchemy helpers and token decoders.
- `L19–L45`: `test_register_success_and_password_hashed` verifies `201`, response JSON fields (`role == "user"`, no password fields), and checks the stored DB `password_hash` starts with `$2b$` and validates via `bcrypt.checkpw`.
- `L48–L65`: `test_register_duplicate_email_returns_409` verifies duplicate (and case-insensitive duplicate `DUP@example.com`) returns `409 Conflict`.
- `L68–L93`: `test_register_invalid_input_returns_400` tests invalid email, short password (`<8`), and missing fields all return `400 Bad Request`.
- `L96–L121`: `test_seeded_submission_credentials_login_and_seed_sql_hashes` logs in with both accounts in `submission.json`, checks `seeds/01_init.sql` contains no plaintext passwords, and verifies both SQL bcrypt hashes directly against the seed passwords.
- `L124–L150`: `test_login_success_and_token_claims` asserts `200`, verifies `accessToken` and `refreshToken` claims/types/UUIDs, and confirms `HttpOnly`/`SameSite=lax` on `refresh_token` cookie.
- `L153–L166`: `test_login_incorrect_password_and_unknown_email_return_401` asserts `401` for wrong password and unknown email.
- `L169–L207`: `test_refresh_token_rotation_and_reuse_detection` performs rotation (`tokens_1` -> `tokens_2`), verifies the new access token works, replays `tokens_1["refreshToken"]` (`401`), and confirms reuse detection revoked `tokens_2["refreshToken"]` too (`401`).
- `L210–L257`: `test_refresh_rejects_missing_invalid_expired_and_wrong_type_tokens` verifies missing (`{}`), malformed, access-used-as-refresh, and expired refresh tokens all return `401`.
- `L260–L302`: `test_access_token_rejects_expired_and_wrong_secret_tokens` verifies access tokens signed with `JWT_REFRESH_SECRET` or expired timestamps return `401` on `/api/users/me`.

#### `tests/test_oauth.py`
Covers Google/GitHub redirects, OAuth callbacks, multi-provider linking, security defenses, and Authlib HTTP transport.

- `L1–L19`: Imports URL parsing, `httpx`, SQLAlchemy models, real Authlib providers, and `MockOAuthProvider`.
- `L22–L34`: `test_google_oauth_initiation_redirects_with_state` verifies `302`, Google OAuth v2 URL, `response_type=code`, `client_id`, `redirect_uri`, `state`, and `oauth_state` cookie.
- `L37–L47`: `test_github_oauth_initiation_redirects_with_state` verifies `302`, GitHub authorize URL, query params, and `state`.
- `L50–L109`: `test_oauth_callback_creates_new_user_and_reuses_on_repeat_login` tests first-time OAuth signup (1 `users` row with `password_hash=None` + 1 `auth_providers` row) and repeat login (no duplicate rows).
- `L112–L160`: `test_multiple_oauth_providers_linked_to_single_user` logs in with Google then GitHub using the same verified email and confirms 1 internal user owns 2 linked `auth_providers` rows (`google` and `github`).
- `L163–L246`: `test_oauth_csrf_state_and_account_takeover_protections` tests forged state (`400`), cross-provider state mismatch (`400`), unverified email rejection (`401`), unauthenticated local-account takeover block (`409`), and authenticated explicit linking via `?link=true` (`200`).
- `L249–L309`: `test_real_authlib_providers_with_mock_http_transport` exercises the real `GoogleOAuthProvider` and `GitHubOAuthProvider` Authlib code-exchange and profile/emails parsing using `httpx.MockTransport`.

#### `tests/test_users.py`
Covers `GET /api/users/me` and `PATCH /api/users/me`.

- `L1–L7`: Imports HTTPX/SQLAlchemy and `User`.
- `L10–L26`: `test_get_current_user_profile` logs in and asserts `GET /api/users/me` returns `200` with user details and excludes `password_hash`.
- `L29–L50`: `test_get_current_user_missing_or_invalid_auth_returns_401` checks missing header, invalid JWT, and refresh token passed as Bearer all yield `401`.
- `L53–L84`: `test_update_current_user_profile_persists_and_blocks_role_escalation` confirms `PATCH /api/users/me` updates `name` in PostgreSQL/DB while ignoring `"role": "admin"`, and rejects `{"role": "admin"}` without `name` with `400`.

#### `tests/test_rbac.py`
Covers role-based access control on `GET /api/users`.

- `L1–L8`: Imports `create_access_token` and `User`.
- `L11–L28`: `test_admin_can_list_all_users` verifies `admin@example.com` gets `200` with all users and no `password_hash`.
- `L31–L44`: `test_regular_user_denied_admin_endpoint_returns_403` verifies `user@example.com` receives `403 Forbidden`.
- `L47–L49`: `test_rbac_missing_auth_returns_401` verifies unauthenticated access returns `401`.
- `L52–L71`: `test_rbac_derives_role_from_database_not_token_claim` creates a JWT for the regular user carrying `"role": "admin"` and proves `require_admin` still returns `403` because it trusts the database row, not the token claim.

#### `tests/test_rate_limit.py`
Covers Redis rate limiting, `/health`, and Docker/environment configuration files.

- `L1–L6`: Imports `Path`, `AsyncClient`, and `yaml`.
- `L9–L30`: `test_login_rate_limiting_blocks_after_10_failed_attempts` sends 10 failed logins (`401`, `X-RateLimit-Remaining` 9 -> 0) and confirms the 11th returns `429` with `X-RateLimit-*` and `Retry-After` headers.
- `L33–L43`: `test_successful_logins_do_not_count_toward_rate_limit` sends 12 valid logins in a row and verifies all return `200` with `X-RateLimit-Remaining: 10`.
- `L46–L63`: `test_register_rate_limiting_blocks_after_10_failed_attempts` triggers 10 failed registrations (`400`) and confirms the 11th is blocked with `429`.
- `L66–L126`: `test_health_endpoint_and_docker_compose_config` tests `GET /health` (`200` healthy vs `503` disconnected DB) and validates `docker-compose.yml` (`app`, `db`, `cache`, healthchecks, `service_healthy` dependencies, `/docker-entrypoint-initdb.d` mount), `Dockerfile`, `submission.json`, and all mandatory keys in `.env.example`.

#### `README.md`
Project documentation for developers and evaluators.

- `L1–L30`: Overview, layered architecture summary, and technology stack.
- `L32–L85`: Complete folder structure tree.
- `L89–L138`: Prerequisites, `.env` setup instructions, and `docker-compose up --build` startup/health verification guide.
- `L141–L243`: `curl` examples and JSON payloads for `/health`, `/api/auth/*`, and `/api/users/*`.
- `L246–L262`: Step-by-step Google Cloud Console and GitHub Developer Settings OAuth setup instructions.
- `L265–L305`: `pytest` execution commands, seeded test credentials table, and summary of implemented security controls.
