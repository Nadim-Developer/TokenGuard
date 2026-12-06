"""TokenGuard main FastAPI application."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from tokenguard.config.settings import get_settings
from tokenguard.core.logging import get_logger, setup_logging
from tokenguard.proxy.middleware import (
    ConcurrencyLimitMiddleware,
    CorrelationIdMiddleware,
    RateLimitMiddleware,
    RequestLoggingMiddleware,
    RequestSizeLimitMiddleware,
    SecurityHeadersMiddleware,
)
from tokenguard.storage.database import close_database, init_database

logger = get_logger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """Application lifespan handler."""
    # Startup
    setup_logging()
    settings = get_settings()

    logger.info(
        "Starting TokenGuard",
        version=settings.app_version,
        environment=settings.environment,
        proxy_host=settings.proxy.host,
        proxy_port=settings.proxy.port,
    )

    await init_database()
    logger.info("Database initialized")

    yield

    # Shutdown
    logger.info("Shutting down TokenGuard")
    await close_database()
    logger.info("Database connections closed")


def create_app() -> FastAPI:
    """Create and configure the FastAPI application."""
    settings = get_settings()

    app = FastAPI(
        title="TokenGuard",
        description="AI Agent Optimization & Protection Platform",
        version=settings.app_version,
        lifespan=lifespan,
        docs_url="/docs" if settings.environment != "production" else None,
        redoc_url="/redoc" if settings.environment != "production" else None,
    )

    # CORS (never allow credentials with wildcard origins)
    if settings.proxy.enable_cors:
        allow_creds = "*" not in settings.proxy.cors_origins
        app.add_middleware(
            CORSMiddleware,
            allow_origins=settings.proxy.cors_origins,
            allow_credentials=allow_creds,
            allow_methods=["*"],
            allow_headers=["*"],
        )

    # Middleware (order matters: last added is outermost)
    app.add_middleware(SecurityHeadersMiddleware)
    app.add_middleware(RequestLoggingMiddleware)
    app.add_middleware(CorrelationIdMiddleware, header_name=settings.proxy.correlation_header)
    app.add_middleware(RequestSizeLimitMiddleware, max_size_mb=settings.proxy.max_request_size_mb)
    if settings.proxy.rate_limit_per_minute > 0:
        app.add_middleware(RateLimitMiddleware, requests_per_minute=settings.proxy.rate_limit_per_minute)
    app.add_middleware(ConcurrencyLimitMiddleware, max_concurrent=settings.proxy.max_concurrent_requests)

    # Health check
    @app.get("/health")
    async def health_check() -> dict[str, Any]:
        return {
            "status": "healthy",
            "service": "tokenguard",
            "version": settings.app_version,
        }

    @app.get("/health/ready")
    async def readiness_check() -> dict[str, Any]:
        # TODO: Check database, provider connections
        return {"status": "ready"}

    @app.get("/health/live")
    async def liveness_check() -> dict[str, Any]:
        return {"status": "alive"}

    # Global exception handler
    @app.exception_handler(Exception)
    async def global_exception_handler(request: Request, exc: Exception) -> JSONResponse:
        logger.exception("Unhandled exception", path=request.url.path, error=str(exc))
        return JSONResponse(
            status_code=500,
            content={
                "error": "Internal server error",
                "message": "An unexpected error occurred",
                "correlation_id": getattr(request.state, "correlation_id", None),
            },
        )

    # Include routers (specific prefixes before catch-all proxy router)
    from tokenguard.api.router import router as api_router
    from tokenguard.dashboard.router import router as dashboard_router
    from tokenguard.proxy.router import router as proxy_router

    app.include_router(dashboard_router, prefix="/dashboard")
    app.include_router(api_router, prefix="/api/v1")
    app.include_router(proxy_router)

    return app


app = create_app()
