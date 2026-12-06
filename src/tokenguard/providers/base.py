"""TokenGuard provider adapter interfaces with bounded retries and circuit breaker."""

from __future__ import annotations

import asyncio
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any, AsyncIterator

import httpx

from tokenguard.config.settings import get_settings
from tokenguard.core.security import get_vault, redact_secret_text, validate_provider_url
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


class ProviderCircuitBreaker:
    """Simple per-provider failure circuit breaker to prevent retry storms."""

    def __init__(self, failure_threshold: int = 5, cooldown_seconds: float = 30.0) -> None:
        self.failure_threshold = failure_threshold
        self.cooldown_seconds = cooldown_seconds
        self._failures: dict[str, int] = {}
        self._opened_until: dict[str, float] = {}

    def is_open(self, provider_id: str) -> bool:
        until = self._opened_until.get(provider_id)
        if until is None:
            return False
        if time.monotonic() >= until:
            self._opened_until.pop(provider_id, None)
            self._failures[provider_id] = 0
            return False
        return True

    def record_success(self, provider_id: str) -> None:
        self._failures.pop(provider_id, None)
        self._opened_until.pop(provider_id, None)

    def record_failure(self, provider_id: str) -> None:
        count = self._failures.get(provider_id, 0) + 1
        self._failures[provider_id] = count
        if count >= self.failure_threshold:
            self._opened_until[provider_id] = time.monotonic() + self.cooldown_seconds

    def reset(self, provider_id: str | None = None) -> None:
        if provider_id is None:
            self._failures.clear()
            self._opened_until.clear()
        else:
            self._failures.pop(provider_id, None)
            self._opened_until.pop(provider_id, None)


circuit_breaker = ProviderCircuitBreaker()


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
            self._client = httpx.AsyncClient(
                base_url=target_url,
                timeout=timeout,
                limits=limits,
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
            if response.status_code == 200:
                circuit_breaker.record_success(self.provider.id)
                return True, None
            return False, f"HTTP {response.status_code}"
        except Exception as e:
            return False, redact_secret_text(str(e))

    async def forward_request(self, request: ProviderRequest) -> ProviderResponse:
        """Forward request to provider with bounded retries and circuit breaker."""
        if circuit_breaker.is_open(self.provider.id):
            raise ProviderCircuitOpenError(f"Circuit breaker open for provider '{self.provider.name}'")

        settings = get_settings()
        max_retries = min(max(0, self.provider.max_retries), 3)
        retry_statuses = set(settings.provider.retry_on_status)
        backoff = max(0.1, settings.provider.retry_backoff_factor)
        client = await self.get_client()

        last_exc: Exception | None = None
        for attempt in range(max_retries + 1):
            start_ts = time.perf_counter()
            http_request = self.prepare_request(request)
            try:
                if request.stream:
                    response = await client.send(http_request, stream=True)
                    upstream_ms = int((time.perf_counter() - start_ts) * 1000)
                    if response.status_code in retry_statuses and attempt < max_retries:
                        await response.aclose()
                        await asyncio.sleep(min(2.0, 0.25 * (backoff**attempt)))
                        continue
                    if response.status_code >= 500:
                        circuit_breaker.record_failure(self.provider.id)
                    else:
                        circuit_breaker.record_success(self.provider.id)
                    return ProviderResponse(
                        status_code=response.status_code,
                        headers=self._sanitize_response_headers(dict(response.headers)),
                        body=None,
                        stream=self._closing_stream(response),
                        upstream_latency_ms=upstream_ms,
                    )

                response = await client.send(http_request)
                upstream_ms = int((time.perf_counter() - start_ts) * 1000)
                if response.status_code in retry_statuses and attempt < max_retries:
                    await asyncio.sleep(min(2.0, 0.25 * (backoff**attempt)))
                    continue
                if response.status_code >= 500:
                    circuit_breaker.record_failure(self.provider.id)
                else:
                    circuit_breaker.record_success(self.provider.id)
                parsed = self.parse_response(response)
                parsed.headers = self._sanitize_response_headers(parsed.headers)
                parsed.upstream_latency_ms = upstream_ms
                return parsed
            except httpx.TransportError as exc:
                last_exc = exc
                circuit_breaker.record_failure(self.provider.id)
                if attempt < max_retries:
                    await asyncio.sleep(min(2.0, 0.25 * (backoff**attempt)))
                    continue
                raise RuntimeError(redact_secret_text(str(exc))) from exc

        if last_exc:
            raise RuntimeError(redact_secret_text(str(last_exc))) from last_exc
        raise RuntimeError("Upstream request failed after bounded retries")

    async def _closing_stream(self, response: httpx.Response) -> AsyncIterator[bytes]:
        try:
            async for chunk in self.parse_streaming_response(response):
                yield chunk
        finally:
            await response.aclose()

    @staticmethod
    def _sanitize_response_headers(headers: dict[str, str]) -> dict[str, str]:
        """Strip hop-by-hop headers before returning upstream responses."""
        hop_by_hop = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailers", "transfer-encoding", "upgrade", "content-length", "content-encoding"}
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
