"""TokenGuard main FastAPI application."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

from fastapi import Depends, FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from tokenguard.config.settings import get_settings
from tokenguard.core.logging import get_logger, setup_logging
from tokenguard.core.observability import metrics_registry
from tokenguard.core.security import get_current_principal, require_admin, require_role
from tokenguard.core.virtual_keys import virtual_key_manager
from tokenguard.hitl.manager import hitl_manager
from tokenguard.protection.engine import protection_engine
from tokenguard.providers.base import circuit_breaker
from tokenguard.proxy.middleware import (
    ConcurrencyLimitMiddleware,
    CorrelationIdMiddleware,
    RateLimitMiddleware,
    RequestLoggingMiddleware,
    RequestSizeLimitMiddleware,
    SecurityHeadersMiddleware,
)
from tokenguard.storage.database import close_database, get_db, get_engine, init_database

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
    hitl_manager.reset_waiters()
    protection_engine.reset_runtime_state()
    virtual_key_manager.reset_runtime_state()
    circuit_breaker.reset()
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
    async def readiness_check() -> JSONResponse:
        try:
            async with get_engine().connect() as conn:
                await conn.execute(text("SELECT 1"))
        except Exception as exc:
            logger.warning("Readiness check failed", error=str(exc))
            return JSONResponse(status_code=503, content={"status": "unready", "database": "error"})
        return JSONResponse(status_code=200, content={"status": "ready", "database": "ok"})

    @app.get("/health/live")
    async def liveness_check() -> dict[str, Any]:
        return {"status": "alive"}

    @app.get("/metrics")
    async def prometheus_metrics(request: Request) -> Response:
        if not settings.observability.metrics_enabled:
            return Response(status_code=404, content="Metrics disabled")
        if settings.observability.metrics_auth_required:
            await require_admin(request)
        return Response(
            content=metrics_registry.render_prometheus(),
            media_type="text/plain; version=0.0.4; charset=utf-8",
        )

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

    # Unified MCP JSON-RPC 2.0 Aggregator Gateway endpoint (Cursor / Claude Code)
    _mcp_op_deps = [Depends(require_role("operator"))]

    @app.post("/mcp", dependencies=_mcp_op_deps)
    async def unified_mcp_gateway(
        request: Request,
        session: AsyncSession = Depends(get_db),
    ) -> JSONResponse:
        from tokenguard.mcp.gateway import handle_unified_mcp_jsonrpc

        try:
            payload = await request.json()
        except Exception:
            return JSONResponse(status_code=400, content={"error": {"code": -32700, "message": "Invalid JSON"}})
        if not isinstance(payload, dict):
            return JSONResponse(status_code=400, content={"error": {"code": -32600, "message": "Invalid Request"}})
        principal = get_current_principal(request)
        res = await handle_unified_mcp_jsonrpc(
            session,
            payload,
            actor_subject=principal.subject,
            session_tag=getattr(request.state, "session_tag", None),
            tenant_id=principal.tenant_id,
        )
        await session.commit()
        return JSONResponse(content=res)

    # Include routers (specific prefixes before catch-all proxy router)
    from tokenguard.api.router import router as api_router
    from tokenguard.dashboard.router import router as dashboard_router
    from tokenguard.proxy.router import router as proxy_router

    app.include_router(dashboard_router, prefix="/dashboard")
    app.include_router(api_router, prefix="/api/v1")
    app.include_router(proxy_router)

    return app


app = create_app()
