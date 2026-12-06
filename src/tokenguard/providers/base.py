"""TokenGuard provider adapter interfaces."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any, AsyncIterator

import httpx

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


class ProviderAdapter(ABC):
    """Abstract base class for provider adapters."""

    def __init__(self, provider: Provider, model: Model | None = None) -> None:
        self.provider = provider
        self.model = model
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
            timeout = httpx.Timeout(self.provider.timeout_seconds)
            limits = httpx.Limits(max_connections=10, max_keepalive_connections=5)
            self._client = httpx.AsyncClient(
                base_url=self.provider.base_url or self.default_base_url,
                timeout=timeout,
                limits=limits,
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
                return True, None
            return False, f"HTTP {response.status_code}"
        except Exception as e:
            return False, str(e)

    async def forward_request(self, request: ProviderRequest) -> ProviderResponse:
        """Forward request to provider."""
        client = await self.get_client()
        http_request = self.prepare_request(request)

        if request.stream:
            response = await client.send(http_request, stream=True)
            return ProviderResponse(
                status_code=response.status_code,
                headers=dict(response.headers),
                body=None,
                stream=self.parse_streaming_response(response),
            )
        else:
            response = await client.send(http_request)
            return self.parse_response(response)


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

    def create_adapter(self, provider: Provider, model: Model | None = None) -> ProviderAdapter | None:
        """Create adapter instance for provider."""
        adapter_class = self.get_adapter(provider.type.value)
        if adapter_class:
            return adapter_class(provider, model)
        return None


# Global registry
adapter_registry = ProviderAdapterRegistry()