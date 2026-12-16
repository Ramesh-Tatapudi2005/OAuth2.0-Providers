"""FastAPI application factory, lifespan wiring, health check, and middleware."""

from contextlib import asynccontextmanager
import logging

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.api.auth import router as auth_router
from app.api.users import router as users_router
from app.core.config import get_settings
from app.core.database import check_db_health, close_db, init_db
from app.core.redis import check_redis_health, close_redis, init_redis
from app.middleware.error_handler import register_exception_handlers
from app.middleware.rate_limiter import RateLimiterMiddleware

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
)
logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Initialize PostgreSQL schema/seeds and Redis on startup; clean up on exit."""
    await init_db()
    app.state.redis = await init_redis()
    logger.info("Authentication service initialized")
    try:
        yield
    finally:
        await close_redis()
        await close_db()
        logger.info("Authentication service shut down cleanly")


def create_app() -> FastAPI:
    """Create and configure the FastAPI application."""
    settings = get_settings()
    app = FastAPI(
        title=settings.APP_NAME,
        version=settings.APP_VERSION,
        lifespan=lifespan,
    )

    app.add_middleware(RateLimiterMiddleware)
    if settings.cors_origins_list:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=settings.cors_origins_list,
            allow_credentials=True,
            allow_methods=["GET", "POST", "PATCH", "OPTIONS"],
            allow_headers=["Authorization", "Content-Type"],
        )

    register_exception_handlers(app)

    app.include_router(auth_router)
    app.include_router(users_router)

    @app.get("/health", tags=["Health"])
    async def health_check(request: Request) -> JSONResponse:
        db_ok = await check_db_health()
        redis_ok = await check_redis_health(getattr(request.app.state, "redis", None))
        is_healthy = db_ok and redis_ok
        status_code = 200 if is_healthy else 503
        return JSONResponse(
            status_code=status_code,
            content={
                "status": "healthy" if is_healthy else "unhealthy",
                "database": "connected" if db_ok else "disconnected",
                "redis": "connected" if redis_ok else "disconnected",
            },
        )

    return app


app = create_app()
