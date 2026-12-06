"""TokenGuard FastAPI middleware for request processing."""

from __future__ import annotations

import time
import uuid
from typing import Callable

from fastapi import Request, Response
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.types import ASGIApp

from tokenguard.config.settings import get_settings
from tokenguard.core.context import RequestContext, create_request_context, get_request_context, reset_request_context, set_request_context
from tokenguard.core.logging import get_logger


logger = get_logger(__name__)


class CorrelationIdMiddleware(BaseHTTPMiddleware):
    """Add correlation ID to requests and responses."""

    def __init__(self, app: ASGIApp, header_name: str = "x-request-id") -> None:
        super().__init__(app)
        self.header_name = header_name.lower()

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        # Get or generate correlation ID
        correlation_id = request.headers.get(self.header_name) or str(uuid.uuid4())[:16]

        # Extract session/agent tags
        session_tag = request.headers.get("x-session-tag")
        agent_tag = request.headers.get("x-agent-tag")

        # Create request context
        ctx = create_request_context(
            correlation_id=correlation_id,
            session_tag=session_tag,
            agent_tag=agent_tag,
        )
        ctx.method = request.method
        ctx.path = request.url.path
        ctx.client_ip = request.client.host if request.client else None
        ctx.user_agent = request.headers.get("user-agent")

        # Set context
        token = set_request_context(ctx)

        # Add correlation ID to request state for access in handlers
        request.state.correlation_id = correlation_id
        request.state.session_tag = session_tag
        request.state.agent_tag = agent_tag

        start_time = time.perf_counter()

        try:
            response = await call_next(request)
            ctx.latency_ms = int((time.perf_counter() - start_time) * 1000)
            ctx.response_status_code = response.status_code
            ctx.status = "completed" if response.status_code < 400 else "failed"

            # Add correlation ID to response headers
            response.headers[self.header_name] = correlation_id

            return response
        except Exception as e:
            ctx.latency_ms = int((time.perf_counter() - start_time) * 1000)
            ctx.status = "failed"
            ctx.error_code = type(e).__name__
            ctx.error_message = str(e)
            logger.error("Request failed", error=str(e), correlation_id=correlation_id)
            raise
        finally:
            reset_request_context(token)


class RequestLoggingMiddleware(BaseHTTPMiddleware):
    """Log request/response details."""

    def __init__(self, app: ASGIApp, max_body_chars: int = 2000) -> None:
        super().__init__(app)
        self.max_body_chars = max_body_chars

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        ctx = get_request_context()
        if not ctx:
            return await call_next(request)

        # Log request
        logger.info(
            "Request received",
            method=request.method,
            path=request.url.path,
            query_params=dict(request.query_params),
            client_ip=ctx.client_ip,
        )

        response = await call_next(request)

        # Log response
        logger.info(
            "Request completed",
            status_code=response.status_code,
            latency_ms=ctx.latency_ms,
        )

        return response


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Add security headers to responses."""

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        response = await call_next(request)

        # Security headers
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-XSS-Protection"] = "1; mode=block"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"

        # Remove server header
        if "server" in response.headers:
            del response.headers["server"]

        return response


class RequestSizeLimitMiddleware(BaseHTTPMiddleware):
    """Limit request body size."""

    def __init__(self, app: ASGIApp, max_size_mb: int = 50) -> None:
        super().__init__(app)
        self.max_size_bytes = max_size_mb * 1024 * 1024

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        content_length = request.headers.get("content-length")
        if content_length and int(content_length) > self.max_size_bytes:
            from fastapi.responses import JSONResponse
            return JSONResponse(
                status_code=413,
                content={"error": "Request body too large", "max_size_mb": self.max_size_bytes // (1024 * 1024)},
            )
        return await call_next(request)