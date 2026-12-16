# Multi-Provider OAuth 2.0 Authentication Service with JWT and RBAC

A production-oriented REST API authentication and authorization service built with **FastAPI**, **PostgreSQL**, **SQLAlchemy 2.0**, **Redis**, **PyJWT**, **bcrypt**, and **Authlib**. It supports local email/password authentication, Google and GitHub OAuth 2.0 social login with CSRF state validation and secure account linking, single-use refresh token rotation with reuse detection, Role-Based Access Control (RBAC), and atomic Redis-backed distributed rate limiting.

---

## Architecture

The service follows a layered modular architecture separating HTTP routing, middleware, business logic, data access, and cryptographic utilities:

- **API Layer (`src/app/api/`)**: FastAPI routers (`auth.py`, `users.py`) and reusable authentication/RBAC dependencies (`dependencies.py`).
- **Middleware Layer (`src/app/middleware/`)**: Distributed Redis rate limiter (`rate_limiter.py`) and centralized JSON exception handling (`error_handler.py`).
- **Service Layer (`src/app/services/`)**: Domain orchestration for local authentication (`auth_service.py`), Google/GitHub OAuth 2.0 (`oauth_service.py`), JWT + Redis session rotation (`token_service.py`), and user profile/listing operations (`user_service.py`).
- **Repository Layer (`src/app/repositories/`)**: Parameterized async SQLAlchemy 2.0 data access (`user_repository.py`, `auth_repository.py`).
- **Core & Models (`src/app/core/`, `src/app/models/`, `src/app/schemas/`)**: Environment configuration, bcrypt & JWT primitives, async DB/Redis management, ORM models (`users`, `auth_providers`), and Pydantic v2 validation schemas.

---

## Technology Stack

- **Language & Runtime**: Python 3.12+
- **Web Framework**: FastAPI + Uvicorn (ASGI)
- **Database**: PostgreSQL 15 + SQLAlchemy 2.0 (`asyncpg`)
- **Cache & Session Store**: Redis 7 (`redis.asyncio`)
- **Validation**: Pydantic v2 + `pydantic-settings` + `email-validator`
- **Authentication & Cryptography**: PyJWT, `bcrypt`, Authlib (`AsyncOAuth2Client`)
- **Containerization**: Docker & Docker Compose
- **Testing**: `pytest`, `pytest-asyncio`, `httpx`

---

## Folder Structure

```text
.
├── src/
│   └── app/
│       ├── main.py
│       ├── core/
│       │   ├── config.py
│       │   ├── database.py
│       │   ├── exceptions.py
│       │   ├── redis.py
│       │   └── security.py
│       ├── models/
│       │   ├── auth_provider.py
│       │   └── user.py
│       ├── schemas/
│       │   ├── auth.py
│       │   └── user.py
│       ├── repositories/
│       │   ├── auth_repository.py
│       │   └── user_repository.py
│       ├── services/
│       │   ├── auth_service.py
│       │   ├── oauth_service.py
│       │   ├── token_service.py
│       │   └── user_service.py
│       ├── api/
│       │   ├── auth.py
│       │   ├── dependencies.py
│       │   └── users.py
│       ├── middleware/
│       │   ├── error_handler.py
│       │   └── rate_limiter.py
│       └── utils/
│           └── responses.py
├── seeds/
│   └── 01_init.sql
├── tests/
│   ├── conftest.py
│   ├── test_auth.py
│   ├── test_oauth.py
│   ├── test_rate_limit.py
│   ├── test_rbac.py
│   └── test_users.py
├── Dockerfile
├── docker-compose.yml
├── pyproject.toml
├── requirements.txt
├── .env.example
├── .gitignore
├── submission.json
└── README.md
```

---

## Prerequisites

- Docker & Docker Compose (for containerized execution)
- Python 3.12+ (for local development and running tests directly)

---

## Environment Setup

1. Copy `.env.example` to `.env`:

   ```bash
   cp .env.example .env
   ```

2. Update the secrets and OAuth credentials in `.env`:
   - `JWT_SECRET` and `JWT_REFRESH_SECRET`: Strong, independent random secrets (e.g., generated via `python -c "import secrets; print(secrets.token_urlsafe(48))"`).
   - `DB_PASSWORD` and `DATABASE_URL`: Database credentials matching your PostgreSQL configuration.
   - `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `GOOGLE_REDIRECT_URI`
   - `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET`, `GITHUB_REDIRECT_URI`

> Never commit `.env` or real production secrets to version control.

---

## Docker Startup Instructions

Start the full stack (`app`, `db`, and `cache`):

```bash
docker-compose up --build
```

What happens on startup:
1. PostgreSQL (`db`) initializes and mounts `./seeds` to `/docker-entrypoint-initdb.d`, creating the `users` and `auth_providers` tables and idempotently seeding the admin and regular user accounts.
2. Redis (`cache`) starts and passes its `redis-cli ping` health check.
3. The FastAPI service (`app`) waits until both `db` and `cache` report `service_healthy`, exposes port `${API_PORT:-8080}`, and serves `GET /health`.

Verify service health:

```bash
curl http://localhost:8080/health
```

Stop containers (add `-v` to wipe the named PostgreSQL volume):

```bash
docker-compose down
```

---

## API Endpoints & Examples

### Health Check

- **GET `/health`**: Checks application availability and PostgreSQL/Redis connectivity (`200 OK` or `503 Service Unavailable`).

### Local Authentication

#### Register User (`POST /api/auth/register`)

```bash
curl -X POST http://localhost:8080/api/auth/register \
  -H "Content-Type: application/json" \
  -d '{
    "name": "Test User",
    "email": "test@example.com",
    "password": "Password123!"
  }'
```

Response (`201 Created`):

```json
{
  "id": "550e8400-e29b-41d4-a716-446655440000",
  "name": "Test User",
  "email": "test@example.com",
  "role": "user"
}
```

#### Login (`POST /api/auth/login`)

```bash
curl -X POST http://localhost:8080/api/auth/login \
  -H "Content-Type: application/json" \
  -d '{
    "email": "user@example.com",
    "password": "UserPassword123!"
  }'
```

Response (`200 OK`):

```json
{
  "accessToken": "<jwt_access_token>",
  "refreshToken": "<jwt_refresh_token>"
}
```

#### Refresh Access Token (`POST /api/auth/refresh`)

```bash
curl -X POST http://localhost:8080/api/auth/refresh \
  -H "Content-Type: application/json" \
  -d '{
    "refreshToken": "<jwt_refresh_token>"
  }'
```

Response (`200 OK`):

```json
{
  "accessToken": "<new_jwt_access_token>",
  "refreshToken": "<rotated_jwt_refresh_token>"
}
```

### OAuth 2.0 Endpoints

- **GET `/api/auth/google`**: Redirects (`302 Found`) to Google's authorization endpoint with CSRF `state`.
- **GET `/api/auth/google/callback?code=...&state=...`**: Validates `state`, exchanges code for token, fetches Google user profile, creates/links internal user, and returns `accessToken` + `refreshToken`.
- **GET `/api/auth/github`**: Redirects (`302 Found`) to GitHub's authorization endpoint with CSRF `state`.
- **GET `/api/auth/github/callback?code=...&state=...`**: Validates `state`, exchanges code for token, fetches GitHub profile & verified emails, creates/links internal user, and returns `accessToken` + `refreshToken`.
- **Authenticated Linking (`?link=true`)**: Passing `?link=true` with a valid `Authorization: Bearer <accessToken>` header on `/api/auth/google` or `/api/auth/github` binds the OAuth link operation to the verified logged-in account.

### User Profile & RBAC

#### Get Current Profile (`GET /api/users/me`)

```bash
curl http://localhost:8080/api/users/me \
  -H "Authorization: Bearer <accessToken>"
```

#### Update Current Profile (`PATCH /api/users/me`)

```bash
curl -X PATCH http://localhost:8080/api/users/me \
  -H "Authorization: Bearer <accessToken>" \
  -H "Content-Type: application/json" \
  -d '{"name": "Updated User"}'
```

#### List All Users - Admin Only (`GET /api/users`)

```bash
curl http://localhost:8080/api/users \
  -H "Authorization: Bearer <adminAccessToken>"
```

---

## OAuth Provider Configuration

### Google OAuth Configuration

1. Open the [Google Cloud Console](https://console.cloud.google.com/) and create/select a project.
2. Navigate to **APIs & Services -> OAuth consent screen** and configure app details and scopes (`openid`, `email`, `profile`).
3. Navigate to **Credentials -> Create Credentials -> OAuth client ID** (Web application).
4. Add authorized redirect URI: `http://localhost:8080/api/auth/google/callback`.
5. Copy Client ID and Client Secret into `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET`.

### GitHub OAuth Configuration

1. Open **GitHub Settings -> Developer settings -> OAuth Apps -> New OAuth App**.
2. Set Homepage URL to `http://localhost:8080`.
3. Set Authorization callback URL to `http://localhost:8080/api/auth/github/callback`.
4. Copy Client ID and generated Client Secret into `GITHUB_CLIENT_ID` and `GITHUB_CLIENT_SECRET`.

---

## Test Execution Commands

Install dependencies and execute the full `pytest` suite:

```bash
pip install -r requirements.txt
python -m pytest -v
```

To run individual test modules:

```bash
python -m pytest tests/test_auth.py -v
python -m pytest tests/test_oauth.py -v
python -m pytest tests/test_users.py -v
python -m pytest tests/test_rbac.py -v
python -m pytest tests/test_rate_limit.py -v
```

---

## Test Credentials

Seeded automatically on database initialization (`seeds/01_init.sql` and `submission.json`):

| Role | Email | Password |
| :--- | :--- | :--- |
| `admin` | `admin@example.com` | `AdminPassword123!` |
| `user` | `user@example.com` | `UserPassword123!` |

---

## Security Features

- **Bcrypt Password Hashing**: Salted adaptive hashing (`bcrypt`, cost factor 12) offloaded to worker threads, with timing-equalized verification for unknown/OAuth-only users.
- **Dual-Secret JWT Separation**: Distinct signing secrets (`JWT_SECRET` vs `JWT_REFRESH_SECRET`), strict `type` claim enforcement (`access` vs `refresh`), and unique `jti` identifiers.
- **Refresh Token Rotation & Reuse Detection**: Single-use atomic consumption via Redis `GETDEL`; replaying any rotated refresh token revokes the entire token family immediately.
- **OAuth 2.0 CSRF & Account Takeover Protection**: Single-use Redis `state` validation with `oauth_state` cookie binding, verified email requirement, prevention of unauthenticated linking onto local password accounts, and duplicate-provider prevention.
- **Server-Side RBAC**: Authorization derives user roles directly from PostgreSQL (`users.role`), preventing client-side role tampering or privilege escalation via `PATCH /api/users/me`.
- **Atomic Redis Rate Limiting**: Lua-scripted per-IP brute-force protection on `/api/auth/login` and `/api/auth/register` (10 failed requests per 60s window, `429 Too Many Requests`, `X-RateLimit-*` headers, successful logins excluded).
- **Hardened Cookies & Error Handling**: `HttpOnly`, `SameSite=Lax` refresh cookies (`Secure` in production), sanitized centralized error JSON responses, and strict parameterized SQLAlchemy queries.
