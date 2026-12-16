"""Tests for Redis rate limiting, health endpoint, and infrastructure configuration."""

from pathlib import Path

from httpx import AsyncClient
import yaml


async def test_login_rate_limiting_blocks_after_10_failed_attempts(
    client: AsyncClient,
) -> None:
    for attempt in range(1, 11):
        resp = await client.post(
            "/api/auth/login",
            json={"email": "user@example.com", "password": "WrongPassword!"},
        )
        assert resp.status_code == 401
        assert resp.headers["X-RateLimit-Limit"] == "10"
        assert resp.headers["X-RateLimit-Remaining"] == str(10 - attempt)
        assert int(resp.headers["X-RateLimit-Reset"]) > 0

    blocked = await client.post(
        "/api/auth/login",
        json={"email": "user@example.com", "password": "WrongPassword!"},
    )
    assert blocked.status_code == 429
    assert blocked.headers["X-RateLimit-Limit"] == "10"
    assert blocked.headers["X-RateLimit-Remaining"] == "0"
    assert int(blocked.headers["X-RateLimit-Reset"]) > 0
    assert int(blocked.headers["Retry-After"]) >= 1


async def test_successful_logins_do_not_count_toward_rate_limit(
    client: AsyncClient,
) -> None:
    for _ in range(12):
        resp = await client.post(
            "/api/auth/login",
            json={"email": "user@example.com", "password": "UserPassword123!"},
        )
        assert resp.status_code == 200
        assert resp.headers["X-RateLimit-Limit"] == "10"
        assert resp.headers["X-RateLimit-Remaining"] == "10"


async def test_register_rate_limiting_blocks_after_10_failed_attempts(
    client: AsyncClient,
) -> None:
    for attempt in range(1, 11):
        resp = await client.post(
            "/api/auth/register",
            json={"name": "Bad", "email": "not-valid", "password": "Password123!"},
        )
        assert resp.status_code == 400
        assert resp.headers["X-RateLimit-Limit"] == "10"
        assert resp.headers["X-RateLimit-Remaining"] == str(10 - attempt)

    blocked = await client.post(
        "/api/auth/register",
        json={"name": "Valid", "email": "fresh@example.com", "password": "Password123!"},
    )
    assert blocked.status_code == 429
    assert blocked.headers["X-RateLimit-Remaining"] == "0"


async def test_health_endpoint_and_docker_compose_config(
    client: AsyncClient,
    monkeypatch,
) -> None:
    # Patch check_db_health so /health verifies against our test SQLite + FakeRedis
    from app import main as main_module

    async def healthy_db() -> bool:
        return True

    monkeypatch.setattr(main_module, "check_db_health", healthy_db)
    resp = await client.get("/health")
    assert resp.status_code == 200
    assert resp.json() == {
        "status": "healthy",
        "database": "connected",
        "redis": "connected",
    }

    async def unhealthy_db() -> bool:
        return False

    monkeypatch.setattr(main_module, "check_db_health", unhealthy_db)
    degraded = await client.get("/health")
    assert degraded.status_code == 503
    assert degraded.json()["status"] == "unhealthy"
    assert degraded.json()["database"] == "disconnected"

    root_dir = Path(__file__).resolve().parent.parent
    compose = yaml.safe_load((root_dir / "docker-compose.yml").read_text(encoding="utf-8"))
    services = compose["services"]
    assert set(services.keys()) == {"app", "db", "cache"}
    for name, svc in services.items():
        assert "healthcheck" in svc, f"Missing healthcheck for {name}"
    assert services["app"]["depends_on"]["db"]["condition"] == "service_healthy"
    assert services["app"]["depends_on"]["cache"]["condition"] == "service_healthy"
    assert any(
        "/docker-entrypoint-initdb.d" in vol for vol in services["db"]["volumes"]
    )
    assert (root_dir / "Dockerfile").exists()
    assert (root_dir / ".env.example").exists()
    assert (root_dir / "submission.json").exists()

    env_lines = [
        line.strip()
        for line in (root_dir / ".env.example").read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    env_keys = {line.split("=", 1)[0] for line in env_lines if "=" in line}
    required_env_keys = {
        "API_PORT",
        "DATABASE_URL",
        "REDIS_URL",
        "JWT_SECRET",
        "JWT_REFRESH_SECRET",
        "GOOGLE_CLIENT_ID",
        "GOOGLE_CLIENT_SECRET", 
        "GITHUB_CLIENT_ID",
        "GITHUB_CLIENT_SECRET",
    }
    assert required_env_keys.issubset(env_keys)
