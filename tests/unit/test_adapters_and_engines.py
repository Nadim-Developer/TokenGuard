"""Unit tests for provider adapters, bounded retries, circuit breaker, and optimization engine."""

from __future__ import annotations

import json

import httpx
import pytest

from tokenguard.config.settings import reset_settings
from tokenguard.optimization.engine import optimization_engine
from tokenguard.providers.base import ProviderCircuitOpenError, ProviderRequest, circuit_breaker
from tokenguard.providers.openai_compatible import (
    AnthropicAdapter,
    AzureOpenAIAdapter,
    OpenAICompatibleAdapter,
    _resolve_upstream_path,
)
from tokenguard.storage.models import Provider, ProviderStatus, ProviderType


def test_resolve_upstream_path_avoids_duplicate_v1() -> None:
    assert _resolve_upstream_path("https://api.openai.com/v1/", "/v1/chat/completions") == "chat/completions"
    assert _resolve_upstream_path("https://example.com/", "/v1/chat/completions") == "v1/chat/completions"


def test_openai_adapter_uses_vault_key_and_preserves_tools() -> None:
    prov = Provider(
        id="p1",
        name="openai",
        type=ProviderType.OPENAI,
        base_url="https://api.openai.com/v1",
        enabled=True,
        status=ProviderStatus.ACTIVE,
    )
    adapter = OpenAICompatibleAdapter(prov, api_key="sk-stored-key")
    req = ProviderRequest(
        method="POST",
        path="/v1/chat/completions",
        headers={"authorization": "Bearer sk-caller-key", "host": "127.0.0.1:8080"},
        body={
            "model": "gpt-4o-mini",
            "messages": [{"role": "user", "content": "hi"}],
            "tools": [{"type": "function", "function": {"name": "get_weather"}}],
            "tool_choice": "auto",
        },
        model="gpt-4o-mini",
    )
    http_req = adapter.prepare_request(req)
    assert http_req.headers["authorization"] == "Bearer sk-stored-key"
    assert "host" not in {k.lower() for k in http_req.headers if http_req.headers[k] == "127.0.0.1:8080"}
    sent = json.loads(http_req.content.decode("utf-8"))
    assert sent["tools"][0]["function"]["name"] == "get_weather"
    assert sent["tool_choice"] == "auto"


def test_anthropic_adapter_preserves_system_and_tools() -> None:
    prov = Provider(
        id="p2",
        name="anthropic",
        type=ProviderType.ANTHROPIC,
        base_url="https://api.anthropic.com/v1",
        enabled=True,
        status=ProviderStatus.ACTIVE,
    )
    adapter = AnthropicAdapter(prov, api_key="sk-ant-test")
    req = ProviderRequest(
        method="POST",
        path="/v1/chat/completions",
        headers={},
        body={
            "model": "claude-3-5-sonnet",
            "messages": [
                {"role": "system", "content": "Be concise."},
                {"role": "user", "content": "Hello"},
                {"role": "tool", "tool_call_id": "call_1", "content": "42"},
            ],
        },
        model="claude-3-5-sonnet",
    )
    http_req = adapter.prepare_request(req)
    assert http_req.headers["x-api-key"] == "sk-ant-test"
    assert str(http_req.url).endswith("messages")
    sent = json.loads(http_req.content.decode("utf-8"))
    assert sent["system"] == "Be concise."
    assert sent["messages"][0] == {"role": "user", "content": "Hello"}
    assert sent["messages"][1]["content"][0]["type"] == "tool_result"


def test_azure_adapter_headers_do_not_crash() -> None:
    prov = Provider(
        id="p3",
        name="azure",
        type=ProviderType.AZURE_OPENAI,
        base_url="https://demo.openai.azure.com/openai/deployments/gpt4o",
        enabled=True,
        status=ProviderStatus.ACTIVE,
    )
    adapter = AzureOpenAIAdapter(prov, api_key="az-key")
    headers = adapter._get_default_headers()
    assert headers["api-key"] == "az-key"
    http_req = adapter.prepare_request(
        ProviderRequest(method="POST", path="/chat/completions", headers={}, body={"messages": []}, model="gpt4o")
    )
    assert "api-version=" in str(http_req.url)
    assert http_req.headers["api-key"] == "az-key"


@pytest.mark.asyncio
async def test_bounded_retry_and_circuit_breaker(monkeypatch: pytest.MonkeyPatch) -> None:
    circuit_breaker.reset()
    attempts = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        return httpx.Response(503, json={"error": "unavailable"})

    prov = Provider(
        id="p-retry",
        name="flaky",
        type=ProviderType.OPENAI,
        base_url="https://api.openai.com/v1",
        max_retries=2,
        timeout_seconds=10,
        enabled=True,
        status=ProviderStatus.ACTIVE,
    )
    adapter = OpenAICompatibleAdapter(prov, api_key="sk-test")
    adapter._client = httpx.AsyncClient(
        base_url=prov.base_url,
        transport=httpx.MockTransport(handler),
    )

    req = ProviderRequest(method="POST", path="/v1/chat/completions", headers={}, body={"messages": []}, model="gpt-4o")
    resp = await adapter.forward_request(req)
    assert resp.status_code == 503
    assert attempts == 3  # 1 initial + 2 retries

    # Trip circuit breaker (threshold=5)
    prov2 = Provider(
        id="p-cb",
        name="cb",
        type=ProviderType.OPENAI,
        base_url="https://api.openai.com/v1",
        max_retries=0,
        timeout_seconds=10,
        enabled=True,
        status=ProviderStatus.ACTIVE,
    )
    adapter2 = OpenAICompatibleAdapter(prov2, api_key="sk-test")
    adapter2._client = httpx.AsyncClient(
        base_url=prov2.base_url,
        transport=httpx.MockTransport(lambda r: httpx.Response(500, json={"error": "down"})),
    )
    for _ in range(5):
        await adapter2.forward_request(req)
    with pytest.raises(ProviderCircuitOpenError):
        await adapter2.forward_request(req)

    await adapter.close()
    await adapter2.close()
    circuit_breaker.reset()


def test_optimization_engine_opt_in_and_code_block_safe(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TG_PROXY_PASS_THROUGH_MODE", "true")
    reset_settings()

    body = {
        "model": "gpt-4o-mini",
        "messages": [{"role": "user", "content": "Hello\n\n\n\nWorld\n```py\nx  \n\n\ny\n```"}],
    }
    out, applied, _ = optimization_engine.optimize(body, headers={})
    assert applied is False
    assert out == body

    out_opt, applied_opt, details = optimization_engine.optimize(
        body, headers={"x-tokenguard-optimize": "true"}, model="gpt-4o-mini"
    )
    assert applied_opt is True
    assert "```py\nx  \n\n\ny\n```" in out_opt["messages"][0]["content"]
    assert "Hello\n\nWorld" in out_opt["messages"][0]["content"]
    assert details["strategy"] == "whitespace_normalization"
    reset_settings()
