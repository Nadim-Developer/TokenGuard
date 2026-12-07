"""Phase 4 roadmap tests: provider edit UI, model discovery sync, opt-in semantic cache, live markers."""

from __future__ import annotations

from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from tokenguard.cache.semantic import semantic_cache
from tokenguard.config.settings import reset_settings
from tokenguard.main import create_app
from tokenguard.providers.base import ProviderAdapter, circuit_breaker
from tokenguard.storage.database import close_database


@pytest.mark.asyncio
async def test_model_discovery_sync_preserves_manual_models_and_handles_missing_endpoint(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_file = tmp_path / "phase4_models.db"
    monkeypatch.setenv("TG_DB_URL", f"sqlite+aiosqlite:///{db_file.as_posix()}")
    monkeypatch.setenv("TG_STORAGE_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("TG_STORAGE_CACHE_DIR", str(tmp_path / "cache"))
    monkeypatch.setenv("TG_STORAGE_LOGS_DIR", str(tmp_path / "logs"))
    monkeypatch.setenv("TG_STORAGE_EXPORTS_DIR", str(tmp_path / "exports"))
    monkeypatch.setenv("TG_SECURITY_ADMIN_TOKEN", "p4-admin")

    await close_database()
    reset_settings()
    circuit_breaker.reset()

    discover_supported = True

    async def fake_get_client(self: ProviderAdapter) -> httpx.AsyncClient:
        if self._client is None or self._client.is_closed:

            def handler(request: httpx.Request) -> httpx.Response:
                if request.url.path.endswith("/models"):
                    if not discover_supported:
                        return httpx.Response(404, json={"error": "not implemented"})
                    return httpx.Response(
                        200,
                        json={
                            "object": "list",
                            "data": [
                                {"id": "manual-model", "context_length": 4096},
                                {
                                    "id": "discovered-gpt-mini",
                                    "context_length": 128000,
                                    "pricing": {"prompt": "0.00000015", "completion": "0.00000060"},
                                    "capabilities": {"tools": True, "vision": True, "streaming": True},
                                },
                            ],
                        },
                    )
                return httpx.Response(200, json={"ok": True})

            self._client = httpx.AsyncClient(
                base_url="http://127.0.0.1:11434/v1", transport=httpx.MockTransport(handler)
            )
        return self._client

    monkeypatch.setattr(ProviderAdapter, "get_client", fake_get_client)
    app = create_app()
    hdrs = {"Authorization": "Bearer p4-admin"}

    with TestClient(app) as client:
        # Provider edit modal JS is wired without placeholder TODO
        prov_html = client.get("/dashboard/providers").text
        assert "edit-provider-form" in prov_html
        assert "Edit not implemented yet" not in prov_html

        p = client.post(
            "/api/v1/providers",
            json={
                "name": "ollama-disc",
                "type": "custom",
                "base_url": "http://127.0.0.1:11434/v1",
                "api_key": "sk-keep-secret",
            },
            headers=hdrs,
        ).json()
        pid = p["id"]

        # Manually update/preserve a model before discovery
        test_res = client.post(f"/api/v1/providers/{pid}/test", headers=hdrs).json()
        assert test_res["healthy"] is True
        assert test_res["discovered_models"] == 2

        models = client.get(f"/api/v1/models?provider_id={pid}", headers=hdrs).json()
        manual = next(m for m in models if m["model_name"] == "manual-model")
        client.patch(
            f"/api/v1/models/{manual['id']}",
            json={"pricing": {"input_per_million": 9.9, "output_per_million": 19.9}},
            headers=hdrs,
        )

        # Second discovery preserves manual pricing on manual-model
        disc2 = client.post(f"/api/v1/providers/{pid}/discover-models", headers=hdrs).json()
        assert disc2["discovered_models"] == 0
        models2 = client.get(f"/api/v1/models?provider_id={pid}", headers=hdrs).json()
        manual2 = next(m for m in models2 if m["model_name"] == "manual-model")
        assert manual2["pricing"]["input_per_million"] == 9.9

        # Unsupported /models discovery gracefully returns 0 without crashing
        discover_supported = False
        disc3 = client.post(f"/api/v1/providers/{pid}/discover-models", headers=hdrs).json()
        assert disc3["discovered_models"] == 0

        # Provider PATCH never echoes stored encrypted secret
        patched = client.patch(f"/api/v1/providers/{pid}", json={"priority": 42}, headers=hdrs)
        assert patched.status_code == 200 and patched.json()["priority"] == 42
        assert "sk-keep-secret" not in patched.text

    await close_database()
    reset_settings()
    circuit_breaker.reset()


@pytest.mark.asyncio
async def test_opt_in_semantic_cache_isolation_threshold_and_disable_switch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_file = tmp_path / "phase4_sem.db"
    monkeypatch.setenv("TG_DB_URL", f"sqlite+aiosqlite:///{db_file.as_posix()}")
    monkeypatch.setenv("TG_STORAGE_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("TG_STORAGE_CACHE_DIR", str(tmp_path / "cache"))
    monkeypatch.setenv("TG_STORAGE_LOGS_DIR", str(tmp_path / "logs"))
    monkeypatch.setenv("TG_STORAGE_EXPORTS_DIR", str(tmp_path / "exports"))
    monkeypatch.setenv("TG_SECURITY_ADMIN_TOKEN", "p4-sem-admin")
    monkeypatch.setenv("TG_CACHE_SEMANTIC_ENABLED", "true")
    monkeypatch.setenv("TG_CACHE_SEMANTIC_SIMILARITY_THRESHOLD", "0.80")

    await close_database()
    reset_settings()
    semantic_cache.clear()
    circuit_breaker.reset()

    upstream_calls = 0

    async def fake_get_client(self: ProviderAdapter) -> httpx.AsyncClient:
        if self._client is None or self._client.is_closed:

            def handler(request: httpx.Request) -> httpx.Response:
                nonlocal upstream_calls
                upstream_calls += 1
                return httpx.Response(
                    200,
                    json={
                        "id": f"chatcmpl-sem-{upstream_calls}",
                        "object": "chat.completion",
                        "model": "gpt-4o-mini",
                        "choices": [{"index": 0, "message": {"role": "assistant", "content": "paris"}}],
                        "usage": {"prompt_tokens": 10, "completion_tokens": 2, "total_tokens": 12},
                    },
                )

            self._client = httpx.AsyncClient(
                base_url="http://127.0.0.1:11434/v1", transport=httpx.MockTransport(handler)
            )
        return self._client

    monkeypatch.setattr(ProviderAdapter, "get_client", fake_get_client)
    app = create_app()
    hdrs = {"Authorization": "Bearer p4-sem-admin"}

    with TestClient(app) as client:
        client.post(
            "/api/v1/providers",
            json={"name": "local-sem", "type": "custom", "base_url": "http://127.0.0.1:11434/v1"},
            headers=hdrs,
        )

        # First call stores both exact and semantic cache entry for tenant A
        r1 = client.post(
            "/v1/chat/completions",
            json={
                "model": "gpt-4o-mini",
                "temperature": 0,
                "messages": [{"role": "user", "content": "What is the capital city of France right now?"}],
            },
            headers={"Authorization": "Bearer caller-A", "x-session-tag": "sem-s1"},
        )
        assert r1.status_code == 200 and r1.headers.get("X-TokenGuard-Cache") == "MISS"

        # Near-duplicate prompt from same tenant hits semantic cache
        r2 = client.post(
            "/v1/chat/completions",
            json={
                "model": "gpt-4o-mini",
                "temperature": 0,
                "messages": [{"role": "user", "content": "What is the capital city of France please?"}],
            },
            headers={"Authorization": "Bearer caller-A", "x-session-tag": "sem-s1"},
        )
        assert r2.status_code == 200 and r2.headers.get("X-TokenGuard-Cache") == "SEMANTIC-HIT"
        assert upstream_calls == 1

        # Unrelated prompt below threshold -> MISS
        r_unrel = client.post(
            "/v1/chat/completions",
            json={
                "model": "gpt-4o-mini",
                "temperature": 0,
                "messages": [{"role": "user", "content": "Explain quantum entanglement in superconductors"}],
            },
            headers={"Authorization": "Bearer caller-A", "x-session-tag": "sem-s1"},
        )
        assert r_unrel.status_code == 200 and r_unrel.headers.get("X-TokenGuard-Cache") == "MISS"
        assert upstream_calls == 2

        # Different tenant is isolated -> MISS
        r3 = client.post(
            "/v1/chat/completions",
            json={
                "model": "gpt-4o-mini",
                "temperature": 0,
                "messages": [{"role": "user", "content": "What is the capital city of France please?"}],
            },
            headers={"Authorization": "Bearer caller-B", "x-session-tag": "sem-s1"},
        )
        assert r3.status_code == 200 and r3.headers.get("X-TokenGuard-Cache") == "MISS"
        assert upstream_calls == 3

        # Explicit disable header bypasses semantic cache even for same tenant
        r4 = client.post(
            "/v1/chat/completions",
            json={
                "model": "gpt-4o-mini",
                "temperature": 0,
                "messages": [{"role": "user", "content": "What is the capital city of France please?"}],
            },
            headers={
                "Authorization": "Bearer caller-A",
                "x-session-tag": "sem-s1",
                "x-tokenguard-semantic-cache": "false",
            },
        )
        assert r4.status_code == 200 and r4.headers.get("X-TokenGuard-Cache") == "MISS"
        assert upstream_calls == 4

        # Clear invalidates both exact & semantic entries
        cleared = client.post("/api/v1/cache/clear", headers=hdrs).json()
        assert cleared["semantic_cleared"] >= 1

    await close_database()
    reset_settings()
    circuit_breaker.reset()
