"""TokenGuard FastAPI middleware for request processing."""

from __future__ import annotations

import asyncio
import json
import secrets
import time
import uuid
from collections import defaultdict, deque
from collections.abc import Callable

from fastapi import Request, Response
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from tokenguard.core.context import (
    create_request_context,
    get_request_context,
    reset_request_context,
    set_request_context,
)
from tokenguard.core.logging import get_logger
from tokenguard.core.security import redact_secret_text, sanitize_log_text

logger = get_logger(__name__)


_HTTP_BAD_REQUEST = 400
_WINDOW_SECONDS = 60.0


class CorrelationIdMiddleware(BaseHTTPMiddleware):
    """Add correlation ID to requests and responses."""

    def __init__(self, app: ASGIApp, header_name: str = "x-request-id") -> None:
        super().__init__(app)
        self.header_name = header_name.lower()

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        # Sanitize and bound caller-controlled identifiers to block log injection / oversized DB fields
        raw_corr = request.headers.get(self.header_name)
        correlation_id = sanitize_log_text(raw_corr, max_len=64) or str(uuid.uuid4())[:16]

        session_tag = sanitize_log_text(request.headers.get("x-session-tag"), max_len=100)
        agent_tag = sanitize_log_text(request.headers.get("x-agent-tag"), max_len=100)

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
        except Exception as e:
            ctx.latency_ms = int((time.perf_counter() - start_time) * 1000)
            ctx.status = "failed"
            ctx.error_code = type(e).__name__
            ctx.error_message = str(e)
            logger.exception("Request failed", error=str(e), correlation_id=correlation_id)
            raise
        else:
            ctx.latency_ms = int((time.perf_counter() - start_time) * 1000)
            ctx.response_status_code = response.status_code
            ctx.status = "completed" if response.status_code < _HTTP_BAD_REQUEST else "failed"
            response.headers[self.header_name] = correlation_id
            return response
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

        # Log request (with sanitized/redacted query parameters)
        safe_query = {
            sanitize_log_text(k, max_len=64) or "": sanitize_log_text(redact_secret_text(v), max_len=128) or ""
            for k, v in request.query_params.items()
        }
        logger.info(
            "Request received",
            method=request.method,
            path=sanitize_log_text(request.url.path, max_len=200),
            query_params=safe_query,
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
    """Add modern browser and API security headers (CSP, frame, referrer, permissions)."""

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        nonce = secrets.token_urlsafe(16)
        request.state.csp_nonce = nonce
        response = await call_next(request)

        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"

        content_type = response.headers.get("content-type", "")
        if "text/html" in content_type.lower():
            response.headers["Content-Security-Policy"] = (
                f"default-src 'self'; "
                f"script-src 'self' 'nonce-{nonce}' https://cdn.tailwindcss.com https://cdn.jsdelivr.net; "
                "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
                "img-src 'self' data:; "
                "font-src 'self' https://cdn.jsdelivr.net data:; "
                "connect-src 'self'; "
                "frame-ancestors 'none'; "
                "base-uri 'self'"
            )
        else:
            response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"

        if "server" in response.headers:
            del response.headers["server"]

        return response


class RequestSizeLimitMiddleware:
    """ASGI middleware limiting request body size for both Content-Length and chunked streams."""

    def __init__(self, app: ASGIApp, max_size_mb: int = 50) -> None:
        self.app = app
        self.max_size_bytes = max_size_mb * 1024 * 1024

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        headers = {k.lower(): v for k, v in scope.get("headers", [])}
        content_length = headers.get(b"content-length")
        if content_length is not None:
            try:
                parsed_len = int(content_length)
            except ValueError:
                parsed_len = -1
            if parsed_len < 0:
                await self._send_json_error(send, 400, {"error": "Invalid Content-Length header"})
                return
            if parsed_len > self.max_size_bytes:
                await self._send_413(send)
                return

        method = scope.get("method", "GET").upper()
        if method in ("POST", "PUT", "PATCH"):
            chunks: list[bytes] = []
            total_bytes = 0
            while True:
                message = await receive()
                if message["type"] == "http.request":
                    chunk = message.get("body", b"")
                    total_bytes += len(chunk)
                    if total_bytes > self.max_size_bytes:
                        await self._send_413(send)
                        return
                    chunks.append(chunk)
                    if not message.get("more_body", False):
                        break
                elif message["type"] == "http.disconnect":
                    break

            buffered = b"".join(chunks)
            sent_body = False

            async def replay_receive() -> Message:
                nonlocal sent_body
                if not sent_body:
                    sent_body = True
                    return {"type": "http.request", "body": buffered, "more_body": False}
                return await receive()

            await self.app(scope, replay_receive, send)
            return

        await self.app(scope, receive, send)

    async def _send_json_error(self, send: Send, status: int, payload: dict[str, object]) -> None:
        body = json.dumps(payload).encode("utf-8")
        await send(
            {
                "type": "http.response.start",
                "status": status,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode("ascii")),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body, "more_body": False})

    async def _send_413(self, send: Send) -> None:
        await self._send_json_error(
            send,
            413,
            {
                "error": "Request body too large",
                "max_size_mb": max(1, self.max_size_bytes // (1024 * 1024)),
            },
        )


class ConcurrencyLimitMiddleware:
    """ASGI middleware enforcing bounded concurrent request execution."""

    def __init__(self, app: ASGIApp, max_concurrent: int = 64) -> None:
        self.app = app
        self.max_concurrent = max(1, max_concurrent)
        self._active = 0
        self._lock = asyncio.Lock()

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async with self._lock:
            if self._active >= self.max_concurrent:
                body = json.dumps(
                    {
                        "error": "Too many concurrent requests",
                        "max_concurrent_requests": self.max_concurrent,
                    }
                ).encode("utf-8")
                await send(
                    {
                        "type": "http.response.start",
                        "status": 429,
                        "headers": [
                            (b"content-type", b"application/json"),
                            (b"retry-after", b"1"),
                            (b"content-length", str(len(body)).encode("ascii")),
                        ],
                    }
                )
                await send({"type": "http.response.body", "body": body})
                return
            self._active += 1

        try:
            await self.app(scope, receive, send)
        finally:
            async with self._lock:
                self._active -= 1


class RateLimitMiddleware:
    """ASGI sliding-window per-client IP rate limiter for proxy endpoints."""

    def __init__(self, app: ASGIApp, requests_per_minute: int = 120) -> None:
        self.app = app
        self.requests_per_minute = max(0, requests_per_minute)
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = asyncio.Lock()

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or self.requests_per_minute <= 0:
            await self.app(scope, receive, send)
            return

        path = scope.get("path", "")
        if not path.startswith("/v1/"):
            await self.app(scope, receive, send)
            return

        client = scope.get("client")
        client_ip = client[0] if client else "unknown"
        now = time.monotonic()

        async with self._lock:
            dq = self._hits[client_ip]
            while dq and (now - dq[0]) > _WINDOW_SECONDS:
                dq.popleft()
            if len(dq) >= self.requests_per_minute:
                body = json.dumps(
                    {
                        "error": "Rate limit exceeded",
                        "requests_per_minute": self.requests_per_minute,
                    }
                ).encode("utf-8")
                await send(
                    {
                        "type": "http.response.start",
                        "status": 429,
                        "headers": [
                            (b"content-type", b"application/json"),
                            (b"retry-after", b"60"),
                            (b"content-length", str(len(body)).encode("ascii")),
                        ],
                    }
                )
                await send({"type": "http.response.body", "body": body, "more_body": False})
                return
            dq.append(now)

        await self.app(scope, receive, send)
