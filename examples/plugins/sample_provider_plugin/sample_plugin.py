"""Sample custom TokenGuard provider plugin adhering to ProviderPlugin protocol."""

from __future__ import annotations

from collections.abc import AsyncIterator
from typing import Any

import httpx

from tokenguard.providers.base import ProviderAdapter, ProviderRequest, ProviderResponse


class LocalTemplatePluginAdapter(ProviderAdapter):
    """Minimal self-contained custom adapter returning structured responses."""

    @property
    def provider_type(self) -> str:
        return "sample_template_plugin"

    @property
    def default_base_url(self) -> str:
        return "http://127.0.0.1:8099/v1"

    def _get_default_headers(self) -> dict[str, str]:
        return {"Content-Type": "application/json"}

    def prepare_request(self, request: ProviderRequest) -> httpx.Request:
        return httpx.Request(method=request.method, url=f"{self.default_base_url}/chat/completions")

    def parse_response(self, response: httpx.Response) -> ProviderResponse:
        return ProviderResponse(status_code=response.status_code, headers=dict(response.headers), body=response.json())

    async def parse_streaming_response(self, response: httpx.Response) -> AsyncIterator[bytes]:
        async for chunk in response.aiter_bytes():
            yield chunk

    def get_models_endpoint(self) -> str:
        return "/models"

    def parse_models_response(self, response: httpx.Response) -> list[dict[str, Any]]:
        return [{"id": "sample-plugin-model", "owned_by": "sample-plugin"}]


class SampleTemplateProviderPlugin:
    """Entry-point factory registered under `tokenguard.providers`."""

    provider_type = "sample_template_plugin"
    display_name = "Sample Template Plugin"

    def create_adapter_class(self) -> type[ProviderAdapter]:
        return LocalTemplatePluginAdapter
