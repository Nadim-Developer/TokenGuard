"""Opt-in integration tests for real external LLM endpoints (skipped by default in CI)."""

from __future__ import annotations

import os

import httpx
import pytest

_OPENAI_KEY = os.environ.get("TG_LIVE_OPENAI_API_KEY", "").strip()
_OLLAMA_URL = os.environ.get("TG_LIVE_OLLAMA_URL", "").strip()


@pytest.mark.live_provider
@pytest.mark.skipif(not _OPENAI_KEY, reason="Set TG_LIVE_OPENAI_API_KEY to run opt-in OpenAI live test")
@pytest.mark.asyncio
async def test_live_openai_models_endpoint() -> None:
    async with httpx.AsyncClient(timeout=15.0) as client:
        resp = await client.get(
            "https://api.openai.com/v1/models",
            headers={"Authorization": f"Bearer {_OPENAI_KEY}"},
        )
        assert resp.status_code == 200
        assert isinstance(resp.json().get("data"), list)


@pytest.mark.live_provider
@pytest.mark.skipif(not _OLLAMA_URL, reason="Set TG_LIVE_OLLAMA_URL to run opt-in local Ollama live test")
@pytest.mark.asyncio
async def test_live_ollama_models_endpoint() -> None:
    async with httpx.AsyncClient(timeout=10.0) as client:
        resp = await client.get(f"{_OLLAMA_URL.rstrip('/')}/models")
        assert resp.status_code == 200
