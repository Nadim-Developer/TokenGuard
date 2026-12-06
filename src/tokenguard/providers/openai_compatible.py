"""OpenAI-compatible provider adapter."""

from __future__ import annotations

import json
from typing import Any, AsyncIterator

import httpx

from tokenguard.providers.base import ProviderAdapter, ProviderRequest, ProviderResponse
from tokenguard.storage.models import Model, Provider


class OpenAICompatibleAdapter(ProviderAdapter):
    """Adapter for OpenAI-compatible APIs."""

    @property
    def provider_type(self) -> str:
        return "openai"

    @property
    def default_base_url(self) -> str:
        return "https://api.openai.com/v1"

    def _get_default_headers(self) -> dict[str, str]:
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        # API key will be added per-request from secure storage
        return headers

    def prepare_request(self, request: ProviderRequest) -> httpx.Request:
        # Build headers with auth
        headers = dict(request.headers)
        auth_header = headers.pop("authorization", None)
        if auth_header:
            headers["Authorization"] = auth_header

        # Determine model
        model = request.model or (self.model.model_name if self.model else None)

        # Prepare body
        body = dict(request.body) if request.body else {}
        if model and "model" not in body:
            body["model"] = model

        # Handle streaming
        if request.stream:
            body["stream"] = True
            headers["Accept"] = "text/event-stream"

        return httpx.Request(
            method=request.method,
            url=request.path,
            headers=headers,
            json=body if body else None,
        )

    def parse_response(self, response: httpx.Response) -> ProviderResponse:
        data = response.json() if response.content else None

        # Extract token usage
        prompt_tokens = None
        completion_tokens = None
        total_tokens = None
        cached_tokens = None

        if data and "usage" in data:
            usage = data["usage"]
            prompt_tokens = usage.get("prompt_tokens")
            completion_tokens = usage.get("completion_tokens")
            total_tokens = usage.get("total_tokens")
            cached_tokens = usage.get("prompt_tokens_details", {}).get("cached_tokens")

        return ProviderResponse(
            status_code=response.status_code,
            headers=dict(response.headers),
            body=data,
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            total_tokens=total_tokens,
            cached_tokens=cached_tokens,
        )

    async def parse_streaming_response(self, response: httpx.Response) -> AsyncIterator[bytes]:
        async for chunk in response.aiter_bytes():
            yield chunk

    def get_models_endpoint(self) -> str:
        return "/models"

    def parse_models_response(self, response: httpx.Response) -> list[dict[str, Any]]:
        data = response.json()
        return data.get("data", [])


class AnthropicAdapter(ProviderAdapter):
    """Adapter for Anthropic API."""

    @property
    def provider_type(self) -> str:
        return "anthropic"

    @property
    def default_base_url(self) -> str:
        return "https://api.anthropic.com/v1"

    def _get_default_headers(self) -> dict[str, str]:
        return {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "anthropic-version": "2023-06-01",
        }

    def prepare_request(self, request: ProviderRequest) -> httpx.Request:
        headers = dict(request.headers)
        auth_header = headers.pop("authorization", None)
        if auth_header:
            headers["x-api-key"] = auth_header.replace("Bearer ", "")

        model = request.model or (self.model.model_name if self.model else None)
        body = dict(request.body) if request.body else {}

        if model and "model" not in body:
            body["model"] = model

        # Convert OpenAI-style messages to Anthropic format
        if "messages" in body:
            body["messages"] = self._convert_messages(body["messages"])

        if request.stream:
            body["stream"] = True
            headers["Accept"] = "text/event-stream"

        return httpx.Request(
            method=request.method,
            url=request.path,
            headers=headers,
            json=body if body else None,
        )

    def _convert_messages(self, messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Convert OpenAI messages to Anthropic format."""
        converted = []
        system_content = None

        for msg in messages:
            role = msg.get("role")
            content = msg.get("content")

            if role == "system":
                system_content = content
            elif role == "user":
                converted.append({"role": "user", "content": content})
            elif role == "assistant":
                converted.append({"role": "assistant", "content": content})
            elif role == "tool":
                # Tool results need special handling
                converted.append({"role": "user", "content": f"Tool result: {content}"})

        # Anthropic puts system in top-level
        if system_content:
            # We'll handle this in the actual request preparation
            pass

        return converted

    def parse_response(self, response: httpx.Response) -> ProviderResponse:
        data = response.json() if response.content else None

        prompt_tokens = None
        completion_tokens = None
        total_tokens = None

        if data and "usage" in data:
            usage = data["usage"]
            prompt_tokens = usage.get("input_tokens")
            completion_tokens = usage.get("output_tokens")
            total_tokens = (prompt_tokens or 0) + (completion_tokens or 0)

        return ProviderResponse(
            status_code=response.status_code,
            headers=dict(response.headers),
            body=data,
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            total_tokens=total_tokens,
        )

    async def parse_streaming_response(self, response: httpx.Response) -> AsyncIterator[bytes]:
        async for chunk in response.aiter_bytes():
            yield chunk

    def get_models_endpoint(self) -> str:
        return "/models"

    def parse_models_response(self, response: httpx.Response) -> list[dict[str, Any]]:
        data = response.json()
        return data.get("data", [])


class AzureOpenAIAdapter(OpenAICompatibleAdapter):
    """Adapter for Azure OpenAI."""

    @property
    def provider_type(self) -> str:
        return "azure_openai"

    @property
    def default_base_url(self) -> str:
        return "https://{resource}.openai.azure.com"

    def _get_default_headers(self) -> dict[str, str]:
        headers = super()._get_default_headers()
        headers["api-key"] = headers.pop("Authorization", "").replace("Bearer ", "")
        del headers["Authorization"]
        return headers

    def prepare_request(self, request: ProviderRequest) -> httpx.Request:
        # Azure uses deployment name in URL path
        http_request = super().prepare_request(request)

        # Add api-version query parameter
        url = str(http_request.url)
        if "api-version" not in url:
            separator = "&" if "?" in url else "?"
            url = f"{url}{separator}api-version=2024-02-15-preview"

        return httpx.Request(
            method=http_request.method,
            url=url,
            headers=http_request.headers,
            content=http_request.content,
        )


class OpenRouterAdapter(OpenAICompatibleAdapter):
    """Adapter for OpenRouter."""

    @property
    def provider_type(self) -> str:
        return "openrouter"

    @property
    def default_base_url(self) -> str:
        return "https://openrouter.ai/api/v1"

    def _get_default_headers(self) -> dict[str, str]:
        headers = super()._get_default_headers()
        headers["HTTP-Referer"] = "https://tokenguard.dev"
        headers["X-Title"] = "TokenGuard"
        return headers


# Register adapters
from tokenguard.providers.base import adapter_registry

adapter_registry.register("openai", OpenAICompatibleAdapter)
adapter_registry.register("anthropic", AnthropicAdapter)
adapter_registry.register("azure_openai", AzureOpenAIAdapter)
adapter_registry.register("openrouter", OpenRouterAdapter)