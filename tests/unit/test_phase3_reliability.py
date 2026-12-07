"""Phase 3 tests: Anthropic normalization, 502 JSON, retries, HITL wait, backup/restore, Alembic."""

from __future__ import annotations

import asyncio
import json
import os
import sqlite3
import subprocess
import sys
import uuid
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from tokenguard.analytics.engine import analytics_engine
from tokenguard.cache.engine import cache_engine
from tokenguard.config.settings import reset_settings
from tokenguard.hitl.manager import hitl_manager
from tokenguard.main import create_app
from tokenguard.protection.engine import protection_engine
from tokenguard.providers.base import ProviderAdapter, ProviderRequest, UpstreamInvalidResponseError, circuit_breaker
from tokenguard.providers.openai_compatible import AnthropicAdapter, OpenAICompatibleAdapter
from tokenguard.routing.engine import routing_engine
from tokenguard.storage.database import (
    backup_database,
    close_database,
    get_session,
    init_database,
    restore_database,
    verify_database_integrity,
)
from tokenguard.storage.models import (
    AgentSession,
    Provider,
    ProviderStatus,
    ProviderType,
    RequestRecord,
    RoutingDecision,
)


def test_anthropic_non_streaming_response_normalizes_to_openai_format() -> None:
    prov = Provider(
        id="p-ant-norm",
        name="anthropic",
        type=ProviderType.ANTHROPIC,
        base_url="https://api.anthropic.com/v1",
        enabled=True,
        status=ProviderStatus.ACTIVE,
    )
    adapter = AnthropicAdapter(prov, api_key="sk-ant-test")
    raw = httpx.Response(
        200,
        json={
            "id": "msg_01ABC",
            "type": "message",
            "role": "assistant",
            "model": "claude-3-5-sonnet",
            "content": [
                {"type": "text", "text": "Calling weather tool."},
                {"type": "tool_use", "id": "toolu_1", "name": "get_weather", "input": {"city": "NYC"}},
            ],
            "stop_reason": "tool_use",
            "usage": {"input_tokens": 25, "output_tokens": 14},
        },
    )
    parsed = adapter.parse_response(raw)
    assert parsed.body is not None
    assert parsed.body["object"] == "chat.completion"
    assert parsed.body["choices"][0]["finish_reason"] == "tool_calls"
    msg = parsed.body["choices"][0]["message"]
    assert msg["role"] == "assistant"
    assert msg["content"] == "Calling weather tool."
    assert msg["tool_calls"][0]["function"]["name"] == "get_weather"
    assert json.loads(msg["tool_calls"][0]["function"]["arguments"]) == {"city": "NYC"}
    assert parsed.prompt_tokens == 25 and parsed.completion_tokens == 14 and parsed.total_tokens == 39


@pytest.mark.asyncio
async def test_malformed_upstream_json_raises_and_idempotent_retry_behavior(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    circuit_breaker.reset()
    prov = Provider(
        id="p-malformed",
        name="bad-json",
        type=ProviderType.OPENAI,
        base_url="https://api.openai.com/v1",
        max_retries=2,
        enabled=True,
        status=ProviderStatus.ACTIVE,
    )
    adapter = OpenAICompatibleAdapter(prov, api_key="sk-test")

    # 200 OK with corrupt HTML raises UpstreamInvalidResponseError rather than returning fake 200
    bad_resp = httpx.Response(200, content=b"<html>not-json</html>")
    with pytest.raises(UpstreamInvalidResponseError):
        adapter.parse_response(bad_resp)

    # Non-idempotent POST on 500 is NOT retried without Idempotency-Key
    post_attempts = 0

    def post_handler(request: httpx.Request) -> httpx.Response:
        nonlocal post_attempts
        post_attempts += 1
        return httpx.Response(500, json={"error": "server error"})

    adapter._client = httpx.AsyncClient(base_url=prov.base_url, transport=httpx.MockTransport(post_handler))
    req_no_idem = ProviderRequest(
        method="POST", path="/v1/chat/completions", headers={}, body={"messages": []}, model="gpt-4o"
    )
    resp1 = await adapter.forward_request(req_no_idem)
    assert resp1.status_code == 500
    assert post_attempts == 1

    # With Idempotency-Key, retries up to max_retries + honors Retry-After
    post_attempts = 0

    def retry_handler(request: httpx.Request) -> httpx.Response:
        nonlocal post_attempts
        post_attempts += 1
        return httpx.Response(500, headers={"Retry-After": "0.05"}, json={"error": "retry me"})

    adapter._client = httpx.AsyncClient(base_url=prov.base_url, transport=httpx.MockTransport(retry_handler))
    req_idem = ProviderRequest(
        method="POST",
        path="/v1/chat/completions",
        headers={"Idempotency-Key": "idem-123"},
        body={"messages": []},
        model="gpt-4o",
    )
    resp2 = await adapter.forward_request(req_idem)
    assert resp2.status_code == 500
    assert post_attempts == 3

    await adapter.close()
    circuit_breaker.reset()


@pytest.mark.asyncio
async def test_proxy_malformed_json_returns_502_readiness_hitl_pause_and_cache_invalidation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_file = tmp_path / "phase3_proxy.db"
    monkeypatch.setenv("TG_DB_URL", f"sqlite+aiosqlite:///{db_file.as_posix()}")
    monkeypatch.setenv("TG_STORAGE_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("TG_STORAGE_CACHE_DIR", str(tmp_path / "cache"))
    monkeypatch.setenv("TG_STORAGE_LOGS_DIR", str(tmp_path / "logs"))
    monkeypatch.setenv("TG_STORAGE_EXPORTS_DIR", str(tmp_path / "exports"))
    monkeypatch.setenv("TG_SECURITY_ADMIN_TOKEN", "p3-admin")

    await close_database()
    reset_settings()
    protection_engine.reset_runtime_state()
    hitl_manager.reset_waiters()
    circuit_breaker.reset()

    mode = "malformed"

    async def fake_get_client(self: ProviderAdapter) -> httpx.AsyncClient:
        if self._client is None or self._client.is_closed:

            def handler(request: httpx.Request) -> httpx.Response:
                if mode == "malformed":
                    return httpx.Response(200, content=b"{not-valid-json")
                return httpx.Response(
                    200,
                    json={
                        "id": "chatcmpl-p3",
                        "object": "chat.completion",
                        "model": "gpt-4o-mini",
                        "choices": [{"index": 0, "message": {"role": "assistant", "content": "approved-ok"}}],
                        "usage": {"prompt_tokens": 5, "completion_tokens": 4, "total_tokens": 9},
                    },
                )

            self._client = httpx.AsyncClient(
                base_url="http://127.0.0.1:11434/v1", transport=httpx.MockTransport(handler)
            )
        return self._client

    monkeypatch.setattr(ProviderAdapter, "get_client", fake_get_client)
    app = create_app()
    admin_hdrs = {"Authorization": "Bearer p3-admin"}

    with TestClient(app) as client:
        assert client.get("/health/ready").status_code == 200

        # Create loopback Ollama-style provider (no external DNS required)
        p_res = client.post(
            "/api/v1/providers",
            json={
                "name": "local-mock",
                "type": "openai",
                "base_url": "http://127.0.0.1:11434/v1",
                "priority": 10,
                "max_retries": 0,
            },
            headers=admin_hdrs,
        )
        assert p_res.status_code == 201
        prov_id = p_res.json()["id"]

        # Malformed upstream 200 JSON becomes controlled 502 Bad Gateway
        bad_proxy = client.post(
            "/v1/chat/completions",
            json={"model": "gpt-4o-mini", "temperature": 0, "messages": [{"role": "user", "content": "hi"}]},
        )
        assert bad_proxy.status_code == 502

        # Switch to good response and verify caching + auto-invalidation on provider update
        mode = "ok"
        r1 = client.post(
            "/v1/chat/completions",
            json={"model": "gpt-4o-mini", "temperature": 0, "messages": [{"role": "user", "content": "cache-me"}]},
        )
        assert r1.status_code == 200 and r1.headers.get("X-TokenGuard-Cache") == "MISS"
        r2 = client.post(
            "/v1/chat/completions",
            json={"model": "gpt-4o-mini", "temperature": 0, "messages": [{"role": "user", "content": "cache-me"}]},
        )
        assert r2.status_code == 200 and r2.headers.get("X-TokenGuard-Cache") == "HIT"

        assert (
            client.patch(f"/api/v1/providers/{prov_id}", json={"priority": 20}, headers=admin_hdrs).status_code == 200
        )
        r3 = client.post(
            "/v1/chat/completions",
            json={"model": "gpt-4o-mini", "temperature": 0, "messages": [{"role": "user", "content": "cache-me"}]},
        )
        assert r3.status_code == 200 and r3.headers.get("X-TokenGuard-Cache") == "MISS"

    # True async HITL pause-and-resume tested via ASGI AsyncClient
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8080") as ac:
        await ac.post(
            "/api/v1/protection/rules",
            json={"name": "pause-loop", "signal_type": "loop", "threshold": 2, "action": "pause"},
            headers=admin_hdrs,
        )
        payload = {"model": "gpt-4o-mini", "messages": [{"role": "user", "content": "pause-test"}]}
        first = await ac.post("/v1/chat/completions", json=payload, headers={"x-session-tag": "hitl-wait-sess"})
        assert first.status_code == 200

        async def approve_when_pending() -> None:
            for _ in range(30):
                await asyncio.sleep(0.05)
                pend = (await ac.get("/api/v1/protection/pending", headers=admin_hdrs)).json()
                matching = [e for e in pend if e.get("session_tag") == "hitl-wait-sess"]
                if matching:
                    res = await ac.post(
                        f"/api/v1/protection/events/{matching[0]['id']}/resolve",
                        json={"decision": "approved", "resolved_by": "async-reviewer"},
                        headers=admin_hdrs,
                    )
                    assert res.status_code == 200
                    return

        paused_task = asyncio.create_task(
            ac.post(
                "/v1/chat/completions",
                json=payload,
                headers={"x-session-tag": "hitl-wait-sess", "x-tokenguard-hitl-wait": "true"},
            )
        )
        approver_task = asyncio.create_task(approve_when_pending())
        resumed, _ = await asyncio.gather(paused_task, approver_task)
        assert resumed.status_code == 200
        assert resumed.json()["choices"][0]["message"]["content"] == "approved-ok"

    await close_database()
    reset_settings()
    hitl_manager.reset_waiters()
    protection_engine.reset_runtime_state()
    circuit_breaker.reset()


@pytest.mark.asyncio
async def test_concurrent_agent_session_and_cache_routing_and_backup_restore_and_alembic_downgrade(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_file = tmp_path / "p3_db.db"
    monkeypatch.setenv("TG_DB_URL", f"sqlite+aiosqlite:///{db_file.as_posix()}")
    monkeypatch.setenv("TG_STORAGE_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("TG_STORAGE_CACHE_DIR", str(tmp_path / "cache"))
    monkeypatch.setenv("TG_STORAGE_LOGS_DIR", str(tmp_path / "logs"))
    monkeypatch.setenv("TG_STORAGE_EXPORTS_DIR", str(tmp_path / "exports"))

    await close_database()
    reset_settings()
    circuit_breaker.reset()
    await init_database()

    # Circuit-open provider must NOT be routed in a loop when no healthy provider remains
    async with get_session() as session:
        p = Provider(
            id="p-open-cb",
            name="tripped",
            type=ProviderType.OPENAI,
            base_url="http://127.0.0.1:11434/v1",
            enabled=True,
            status=ProviderStatus.ACTIVE,
        )
        session.add(p)
        await session.flush()
        for _ in range(5):
            circuit_breaker.record_failure(p.id)
        cands, dec = await routing_engine.select_candidates(session, "gpt-4o-mini")
        assert cands == [] and dec == RoutingDecision.ERROR
    circuit_breaker.reset()

    # Concurrent AgentSession + CacheEngine identical key store without IntegrityError
    async def write_worker(idx: int) -> None:
        async with get_session() as session:
            req_id = str(uuid.uuid4())
            session.add(
                RequestRecord(
                    id=req_id,
                    correlation_id=f"p3-conc-{idx}",
                    session_tag="shared-concurrent-sess",
                    request_path="/v1/chat/completions",
                    request_method="POST",
                )
            )
            await session.flush()
            await analytics_engine.record_usage(
                session=session,
                request_id=req_id,
                provider_id=None,
                model_name="gpt-4o-mini",
                prompt_tokens=10,
                completion_tokens=5,
                session_tag="shared-concurrent-sess",
            )
            await cache_engine.store(
                session=session,
                scope="auth:shared",
                method="POST",
                path="/v1/chat/completions",
                model="gpt-4o-mini",
                model_id=None,
                body={"model": "gpt-4o-mini", "temperature": 0},
                status_code=200,
                response_body={"ok": True},
            )

    await asyncio.gather(*(write_worker(i) for i in range(6)))

    async with get_session() as session:
        from sqlalchemy import select

        sess = (
            await session.execute(select(AgentSession).where(AgentSession.session_tag == "shared-concurrent-sess"))
        ).scalar_one()
        assert sess.total_requests >= 1

    # Backup, integrity verification, and restore round-trip
    bak = await backup_database(tmp_path / "backups")
    ok, msg = await verify_database_integrity(bak)
    assert ok is True and msg == "ok"
    restored = await restore_database(bak)
    assert restored.exists()
    await close_database()

    # Fresh Alembic upgrade head -> downgrade base -> upgrade head
    alembic_db = tmp_path / "alembic_cycle.db"
    env = os.environ.copy()
    env["TG_DB_URL"] = f"sqlite+aiosqlite:///{alembic_db.as_posix()}"
    env["TG_STORAGE_DATA_DIR"] = str(tmp_path / "data_alembic")
    for args in (["upgrade", "head"], ["downgrade", "base"], ["upgrade", "head"]):
        res = subprocess.run(
            [sys.executable, "-m", "alembic", *args], env=env, capture_output=True, text=True, check=False
        )
        assert res.returncode == 0, res.stderr

    conn = sqlite3.connect(str(alembic_db))
    tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    conn.close()
    assert {"providers", "models", "request_records", "alembic_version"}.issubset(tables)
    reset_settings()
