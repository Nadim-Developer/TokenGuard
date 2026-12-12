"""TokenGuard provider adapter interfaces with bounded retries and circuit breaker."""

from __future__ import annotations

import asyncio
import random
import threading
import time
from abc import ABC, abstractmethod
from collections.abc import AsyncIterator, Iterable
from dataclasses import dataclass
from typing import Any

import httpcore
import httpx

from tokenguard.config.settings import get_settings
from tokenguard.core.security import (
    get_vault,
    redact_secret_text,
    resolve_and_validate_host,
    validate_provider_url,
)
from tokenguard.storage.models import Model, Provider


@dataclass
class ProviderRequest:
    """Normalized request for provider adapters."""

    method: str
    path: str
    headers: dict[str, str]
    body: dict[str, Any] | None
    model: str | None
    stream: bool = False


@dataclass
class ProviderResponse:
    """Normalized response from provider adapters."""

    status_code: int
    headers: dict[str, str]
    body: dict[str, Any] | None
    stream: AsyncIterator[bytes] | None = None
    prompt_tokens: int | None = None
    completion_tokens: int | None = None
    total_tokens: int | None = None
    cached_tokens: int | None = None
    latency_ms: int | None = None
    upstream_latency_ms: int | None = None


class ProviderCircuitOpenError(RuntimeError):
    """Raised when a provider circuit breaker is open."""


class UpstreamInvalidResponseError(RuntimeError):
    """Raised when a 2xx/3xx upstream provider returns malformed or non-JSON payload."""


class UnsupportedProviderTransformError(ValueError):
    """Raised when an OpenAI-format parameter cannot be translated safely for the target provider."""


class ProviderCircuitBreaker:
    """Thread-safe per-provider failure circuit breaker with cooldown recovery."""

    def __init__(self, failure_threshold: int = 5, cooldown_seconds: float = 30.0) -> None:
        self.failure_threshold = failure_threshold
        self.cooldown_seconds = cooldown_seconds
        self._failures: dict[str, int] = {}
        self._opened_until: dict[str, float] = {}
        self._lock = threading.Lock()

    def is_open(self, provider_id: str) -> bool:
        with self._lock:
            until = self._opened_until.get(provider_id)
            if until is None:
                return False
            if time.monotonic() >= until:
                self._opened_until.pop(provider_id, None)
                self._failures[provider_id] = max(0, self.failure_threshold - 1)
                return False
            return True

    def record_success(self, provider_id: str) -> None:
        with self._lock:
            self._failures.pop(provider_id, None)
            self._opened_until.pop(provider_id, None)

    def record_failure(self, provider_id: str) -> None:
        with self._lock:
            count = self._failures.get(provider_id, 0) + 1
            self._failures[provider_id] = count
            if count >= self.failure_threshold:
                self._opened_until[provider_id] = time.monotonic() + self.cooldown_seconds

    def reset(self, provider_id: str | None = None) -> None:
        with self._lock:
            if provider_id is None:
                self._failures.clear()
                self._opened_until.clear()
            else:
                self._failures.pop(provider_id, None)
                self._opened_until.pop(provider_id, None)


circuit_breaker = ProviderCircuitBreaker()


class SafeNetworkBackend(httpcore.AsyncNetworkBackend):
    """Connection-time SSRF & DNS-rebinding guard preserving TLS hostname verification."""

    def __init__(
        self,
        allow_private: bool,
        allow_loopback: bool = False,
        inner: httpcore.AsyncNetworkBackend | None = None,
    ) -> None:
        self._allow_private = allow_private
        self._allow_loopback = allow_loopback
        self._inner = inner or httpcore.AnyIOBackend()

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Iterable[Any] | None = None,
    ) -> httpcore.AsyncNetworkStream:
        try:
            validated_ips = resolve_and_validate_host(
                host,
                port=port,
                allow_private=self._allow_private,
                allow_loopback=self._allow_loopback,
            )
        except ValueError as exc:
            raise httpcore.ConnectError(str(exc)) from exc

        last_exc: Exception | None = None
        for ip_addr in validated_ips:
            try:
                return await self._inner.connect_tcp(
                    ip_addr,
                    port,
                    timeout=timeout,
                    local_address=local_address,
                    socket_options=socket_options,
                )
            except Exception as exc:
                last_exc = exc
        raise httpcore.ConnectError(str(last_exc or f"Failed connecting to validated host {host}"))

    async def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,
        socket_options: Iterable[Any] | None = None,
    ) -> httpcore.AsyncNetworkStream:
        raise httpcore.ConnectError("Unix sockets are blocked for provider connections")

    async def sleep(self, seconds: float) -> None:
        await self._inner.sleep(seconds)


class SafeHTTPTransport(httpx.AsyncHTTPTransport):
    """HTTPX AsyncHTTPTransport wired with SafeNetworkBackend to prevent DNS rebinding."""

    def __init__(
        self,
        allow_private: bool,
        limits: httpx.Limits,
        allow_loopback: bool = False,
        ssl_context: Any | None = None,
    ) -> None:
        super().__init__(limits=limits, trust_env=False)
        ssl_ctx = ssl_context or httpx.create_ssl_context(verify=True, trust_env=False)
        self._pool = httpcore.AsyncConnectionPool(
            ssl_context=ssl_ctx,
            max_connections=limits.max_connections,
            max_keepalive_connections=limits.max_keepalive_connections,
            keepalive_expiry=limits.keepalive_expiry,
            network_backend=SafeNetworkBackend(allow_private=allow_private, allow_loopback=allow_loopback),
        )


_HTTP_OK = 200
_HTTP_REDIRECT_MIN = 300
_HTTP_REDIRECT_MAX = 399
_HTTP_SERVER_ERROR = 500


class ProviderAdapter(ABC):
    """Abstract base class for provider adapters."""

    def __init__(
        self,
        provider: Provider,
        model: Model | None = None,
        api_key: str | None = None,
    ) -> None:
        self.provider = provider
        self.model = model
        self.api_key = api_key
        self._client: httpx.AsyncClient | None = None

    @property
    @abstractmethod
    def provider_type(self) -> str:
        """Provider type identifier."""

    @property
    @abstractmethod
    def default_base_url(self) -> str:
        """Default base URL for this provider."""

    @abstractmethod
    def prepare_request(self, request: ProviderRequest) -> httpx.Request:
        """Convert normalized request to provider-specific request."""

    @abstractmethod
    def parse_response(self, response: httpx.Response) -> ProviderResponse:
        """Parse provider response to normalized format."""

    @abstractmethod
    def parse_streaming_response(self, response: httpx.Response) -> AsyncIterator[bytes]:
        """Parse streaming response."""

    @abstractmethod
    def get_models_endpoint(self) -> str:
        """Get endpoint for listing models."""

    @abstractmethod
    def parse_models_response(self, response: httpx.Response) -> list[dict[str, Any]]:
        """Parse models list response."""

    async def get_client(self) -> httpx.AsyncClient:
        """Get or create HTTP client."""
        if self._client is None or self._client.is_closed:
            settings = get_settings()
            effective_timeout = min(
                max(1, self.provider.timeout_seconds or settings.provider.default_timeout_seconds),
                settings.proxy.request_timeout_seconds,
            )
            timeout = httpx.Timeout(effective_timeout)
            limits = httpx.Limits(max_connections=10, max_keepalive_connections=5)
            target_url = validate_provider_url(self.provider.base_url or self.default_base_url)
            transport = SafeHTTPTransport(
                allow_private=settings.security.allow_private_network_providers,
                allow_loopback=settings.security.allow_loopback_providers,
                limits=limits,
            )
            self._client = httpx.AsyncClient(
                base_url=target_url,
                timeout=timeout,
                transport=transport,
                trust_env=False,
                follow_redirects=False,
                headers=self._get_default_headers(),
            )
        return self._client

    @abstractmethod
    def _get_default_headers(self) -> dict[str, str]:
        """Get default headers for this provider."""

    async def close(self) -> None:
        """Close HTTP client."""
        if self._client and not self._client.is_closed:
            await self._client.aclose()
            self._client = None

    async def health_check(self) -> tuple[bool, str | None]:
        """Check provider health."""
        try:
            client = await self.get_client()
            response = await client.get(self.get_models_endpoint())
        except Exception as e:
            return False, redact_secret_text(str(e))
        else:
            if _HTTP_REDIRECT_MIN <= response.status_code <= _HTTP_REDIRECT_MAX:
                return False, f"Blocked redirect HTTP {response.status_code}"
            if response.status_code == _HTTP_OK:
                circuit_breaker.record_success(self.provider.id)
                return True, None
            return False, f"HTTP {response.status_code}"

    async def fetch_models(self) -> list[dict[str, Any]]:
        """Discover models from provider /models endpoint, gracefully returning [] if unsupported."""
        try:
            client = await self.get_client()
            response = await client.get(self.get_models_endpoint())
            if response.status_code != _HTTP_OK:
                return []
            return self.parse_models_response(response)
        except Exception:
            return []

    @staticmethod
    def _is_retry_safe(
        http_request: httpx.Request,
        provider: Provider,
        status_code: int | None = None,
        exc: Exception | None = None,
    ) -> bool:
        method = http_request.method.upper()
        if method in ("GET", "HEAD", "OPTIONS", "PUT", "DELETE"):
            return True
        if any(
            k.lower() in ("idempotency-key", "x-idempotency-key", "x-tokenguard-retry-safe")
            for k in http_request.headers
        ):
            return True
        if isinstance(provider.config, dict) and provider.config.get("allow_post_retries") is True:
            return True
        if isinstance(exc, (httpx.ConnectError, httpx.ConnectTimeout)):
            return True
        return status_code in (429, 503)

    @staticmethod
    def _retry_delay_seconds(attempt: int, backoff: float, response: httpx.Response | None = None) -> float:
        if response is not None:
            retry_after = response.headers.get("retry-after")
            if retry_after:
                try:
                    return max(0.05, min(5.0, float(retry_after)))
                except ValueError:
                    pass
        base = min(4.0, 0.25 * (backoff**attempt))
        jitter = random.uniform(0.8, 1.2)
        return base * jitter

    async def forward_request(self, request: ProviderRequest) -> ProviderResponse:
        """Forward request to provider with request-time SSRF validation, bounded retries, jitter, and size caps."""
        if circuit_breaker.is_open(self.provider.id):
            raise ProviderCircuitOpenError(f"Circuit breaker open for provider '{self.provider.name}'")

        settings = get_settings()
        max_retries = min(max(0, self.provider.max_retries or 0), 3)
        retry_statuses = set(settings.provider.retry_on_status)
        backoff = max(0.1, settings.provider.retry_backoff_factor)
        max_response_bytes = max(1024, settings.provider.max_response_bytes)
        client = await self.get_client()
        is_mock_transport = isinstance(getattr(client, "_transport", None), httpx.MockTransport)

        last_exc: Exception | None = None
        for attempt in range(max_retries + 1):
            start_ts = time.perf_counter()
            http_request = self.prepare_request(request)
            if not is_mock_transport:
                validate_provider_url(str(http_request.url))
            try:
                if request.stream:
                    response = await client.send(http_request, stream=True)
                    upstream_ms = int((time.perf_counter() - start_ts) * 1000)
                    if _HTTP_REDIRECT_MIN <= response.status_code <= _HTTP_REDIRECT_MAX:
                        await response.aclose()
                        raise RuntimeError(f"Blocked upstream redirect HTTP {response.status_code}")
                    if (
                        response.status_code in retry_statuses
                        and attempt < max_retries
                        and self._is_retry_safe(http_request, self.provider, status_code=response.status_code)
                    ):
                        delay = self._retry_delay_seconds(attempt, backoff, response)
                        await response.aclose()
                        await asyncio.sleep(delay)
                        continue
                    if response.status_code >= _HTTP_SERVER_ERROR:
                        circuit_breaker.record_failure(self.provider.id)
                    else:
                        circuit_breaker.record_success(self.provider.id)
                    return ProviderResponse(
                        status_code=response.status_code,
                        headers=self._sanitize_response_headers(dict(response.headers)),
                        body=None,
                        stream=self._closing_stream(response, max_response_bytes=max_response_bytes),
                        upstream_latency_ms=upstream_ms,
                    )

                raw_response = await client.send(http_request, stream=True)
                try:
                    if _HTTP_REDIRECT_MIN <= raw_response.status_code <= _HTTP_REDIRECT_MAX:
                        raise RuntimeError(f"Blocked upstream redirect HTTP {raw_response.status_code}")
                    content_length_hdr = raw_response.headers.get("content-length")
                    if content_length_hdr:
                        try:
                            if int(content_length_hdr) > max_response_bytes:
                                raise RuntimeError(
                                    f"Upstream response exceeded max_response_bytes ({max_response_bytes})"
                                )
                        except ValueError:
                            pass
                    buf = bytearray()
                    async for chunk in raw_response.aiter_bytes():
                        if len(buf) + len(chunk) > max_response_bytes:
                            raise RuntimeError(f"Upstream response exceeded max_response_bytes ({max_response_bytes})")
                        buf.extend(chunk)
                    upstream_ms = int((time.perf_counter() - start_ts) * 1000)
                    response = httpx.Response(
                        status_code=raw_response.status_code,
                        headers=raw_response.headers,
                        content=bytes(buf),
                        request=http_request,
                    )
                finally:
                    await raw_response.aclose()
                if (
                    response.status_code in retry_statuses
                    and attempt < max_retries
                    and self._is_retry_safe(http_request, self.provider, status_code=response.status_code)
                ):
                    await asyncio.sleep(self._retry_delay_seconds(attempt, backoff, response))
                    continue
                if response.status_code >= _HTTP_SERVER_ERROR:
                    circuit_breaker.record_failure(self.provider.id)
                else:
                    circuit_breaker.record_success(self.provider.id)
                parsed = self.parse_response(response)
                parsed.headers = self._sanitize_response_headers(parsed.headers)
                parsed.upstream_latency_ms = upstream_ms
            except httpx.TransportError as exc:
                last_exc = exc
                circuit_breaker.record_failure(self.provider.id)
                if attempt < max_retries and self._is_retry_safe(http_request, self.provider, exc=exc):
                    await asyncio.sleep(self._retry_delay_seconds(attempt, backoff))
                    continue
                raise RuntimeError(redact_secret_text(str(exc))) from exc
            else:
                return parsed

        if last_exc:
            raise RuntimeError(redact_secret_text(str(last_exc))) from last_exc
        raise RuntimeError("Upstream request failed after bounded retries")

    async def _closing_stream(
        self, response: httpx.Response, max_response_bytes: int | None = None
    ) -> AsyncIterator[bytes]:
        total_bytes = 0
        try:
            async for chunk in self.parse_streaming_response(response):
                total_bytes += len(chunk)
                if max_response_bytes is not None and total_bytes > max_response_bytes:
                    raise RuntimeError(f"Upstream stream exceeded max_response_bytes ({max_response_bytes})")
                yield chunk
        finally:
            await response.aclose()

    @staticmethod
    def _sanitize_response_headers(headers: dict[str, str]) -> dict[str, str]:
        """Strip hop-by-hop headers before returning upstream responses."""
        hop_by_hop = {
            "connection",
            "keep-alive",
            "proxy-authenticate",
            "proxy-authorization",
            "te",
            "trailers",
            "transfer-encoding",
            "upgrade",
            "content-length",
            "content-encoding",
        }
        return {k: v for k, v in headers.items() if k.lower() not in hop_by_hop}


class ProviderAdapterRegistry:
    """Registry for provider adapters."""

    def __init__(self) -> None:
        self._adapters: dict[str, type[ProviderAdapter]] = {}

    def register(self, provider_type: str, adapter_class: type[ProviderAdapter]) -> None:
        """Register a provider adapter."""
        self._adapters[provider_type] = adapter_class

    def get_adapter(self, provider_type: str) -> type[ProviderAdapter] | None:
        """Get adapter class by provider type."""
        return self._adapters.get(provider_type)

    def create_adapter(
        self,
        provider: Provider,
        model: Model | None = None,
        api_key: str | None = None,
    ) -> ProviderAdapter | None:
        """Create adapter instance for provider, resolving encrypted API key if configured."""
        ptype = provider.type.value if hasattr(provider.type, "value") else str(provider.type)
        adapter_class = self.get_adapter(ptype)
        if not adapter_class:
            return None
        resolved_key = api_key
        if resolved_key is None and provider.auth_ref:
            resolved_key = get_vault().get_secret(provider.auth_ref)
        return adapter_class(provider, model, api_key=resolved_key)


# Global registry
adapter_registry = ProviderAdapterRegistry()
