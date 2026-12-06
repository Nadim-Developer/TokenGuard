"""Integration tests for proxy, routing, caching, streaming analytics, protection, and HITL."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from tokenguard.config.settings import reset_settings
from tokenguard.main import create_app
from tokenguard.protection.engine import protection_engine
from tokenguard.providers.base import ProviderAdapter, circuit_breaker
from tokenguard.storage.database import close_database


@pytest.mark.asyncio
async def test_end_to_end_proxy_cache_isolation_routing_streaming_and_hitl(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db_file = tmp_path / "integ.db"
    monkeypatch.setenv("TG_DB_URL", f"sqlite+aiosqlite:///{db_file.as_posix()}")
    monkeypatch.setenv("TG_STORAGE_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("TG_STORAGE_CACHE_DIR", str(tmp_path / "cache"))
    monkeypatch.setenv("TG_STORAGE_LOGS_DIR", str(tmp_path / "logs"))
    monkeypatch.setenv("TG_STORAGE_EXPORTS_DIR", str(tmp_path / "exports"))
    monkeypatch.setenv("TG_SECURITY_ADMIN_TOKEN", "integ-admin-token")

    await close_database()
    reset_settings()
    protection_engine.reset_runtime_state()
    circuit_breaker.reset()

    upstream_calls: list[dict] = []

    async def fake_get_client(self: ProviderAdapter) -> httpx.AsyncClient:
        if self._client is None or self._client.is_closed:
            provider_name = self.provider.name

            def handler(request: httpx.Request) -> httpx.Response:
                body = json.loads(request.content.decode("utf-8")) if request.content else {}
                upstream_calls.append({"provider": provider_name, "url": str(request.url), "body": body})

                if provider_name == "primary-down":
                    return httpx.Response(502, json={"error": "bad gateway"})

                if body.get("stream"):
                    if body.get("messages", [{}])[-1].get("content") == "FAIL_MID_STREAM":

                        class FailingAsyncStream(httpx.AsyncByteStream):
                            async def __aiter__(self):
                                yield b'data: {"choices":[{"delta":{"content":"Partial"}}]}\n\n'
                                raise httpx.ReadTimeout("upstream stalled mid-stream")

                        return httpx.Response(
                            200,
                            stream=FailingAsyncStream(),
                            headers={"content-type": "text/event-stream"},
                        )

                    if body.get("messages", [{}])[-1].get("content") == "STREAM_WITH_USAGE":
                        sse = (
                            b'data: {"id":"chatcmpl-u","choices":[{"delta":{"content":"Observed"}}]}\n\n'
                            b'data: {"id":"chatcmpl-u","choices":[],"usage":'
                            b'{"prompt_tokens":15,"completion_tokens":5,"total_tokens":20}}\n\n'
                            b"data: [DONE]\n\n"
                        )
                    else:
                        sse = (
                            b'data: {"id":"chatcmpl-1","choices":[{"delta":{"content":"Hi"}}]}\n\n'
                            b'data: {"id":"chatcmpl-1","choices":[{"delta":{"content":"!"}}]}\n\n'
                            b"data: [DONE]\n\n"
                        )
                    return httpx.Response(200, content=sse, headers={"content-type": "text/event-stream"})

                return httpx.Response(
                    200,
                    json={
                        "id": "chatcmpl-123",
                        "object": "chat.completion",
                        "model": body.get("model", "gpt-4o-mini"),
                        "choices": [
                            {
                                "index": 0,
                                "message": {
                                    "role": "assistant",
                                    "content": None,
                                    "tool_calls": [
                                        {
                                            "id": "call_1",
                                            "type": "function",
                                            "function": {"name": "ping", "arguments": "{}"},
                                        }
                                    ],
                                },
                                "finish_reason": "tool_calls",
                            }
                        ],
                        "usage": {"prompt_tokens": 12, "completion_tokens": 8, "total_tokens": 20},
                    },
                )

            self._client = httpx.AsyncClient(
                base_url=self.provider.base_url,
                transport=httpx.MockTransport(handler),
            )
        return self._client

    monkeypatch.setattr(ProviderAdapter, "get_client", fake_get_client)

    app = create_app()
    admin_hdrs = {"Authorization": "Bearer integ-admin-token"}

    with TestClient(app) as client:
        # 1. Create two providers: primary-down (priority 10) and backup-up (priority 5)
        p_down = client.post(
            "/api/v1/providers",
            json={
                "name": "primary-down",
                "type": "openai",
                "base_url": "https://api.openai.com/v1",
                "api_key": "sk-down",
                "priority": 10,
                "max_retries": 0,
            },
            headers=admin_hdrs,
        ).json()
        p_up = client.post(
            "/api/v1/providers",
            json={
                "name": "backup-up",
                "type": "openai",
                "base_url": "https://api.openai.com/v1",
                "api_key": "sk-up",
                "priority": 5,
                "max_retries": 0,
            },
            headers=admin_hdrs,
        ).json()
        assert p_down["has_api_key"] is True
        assert p_up["has_api_key"] is True

        pol = client.post(
            "/api/v1/routing-policies",
            json={
                "name": "default-chat",
                "conditions": {"model_prefix": "gpt-"},
                "candidates": [{"provider": "primary-down"}, {"provider": "backup-up"}],
                "fallback_rules": {"allow_default_fallback": True},
                "priority": 10,
            },
            headers=admin_hdrs,
        )
        assert pol.status_code == 201

        # 2. Non-streaming tool-call request triggers fallback from primary-down -> backup-up & caches result
        chat_payload = {
            "model": "gpt-4o-mini",
            "temperature": 0,
            "messages": [{"role": "user", "content": "Run ping"}],
            "tools": [{"type": "function", "function": {"name": "ping"}}],
        }
        r1 = client.post(
            "/v1/chat/completions",
            json=chat_payload,
            headers={"Authorization": "Bearer caller-A", "x-session-tag": "sess-1", "x-agent-tag": "agent-1"},
        )
        assert r1.status_code == 200
        assert r1.headers.get("X-TokenGuard-Cache") == "MISS"
        assert r1.json()["choices"][0]["message"]["tool_calls"][0]["function"]["name"] == "ping"
        assert [c["provider"] for c in upstream_calls] == ["primary-down", "backup-up"]

        # 3. Same caller gets Cache HIT (zero new upstream calls)
        r2 = client.post(
            "/v1/chat/completions",
            json=chat_payload,
            headers={"Authorization": "Bearer caller-A", "x-session-tag": "sess-1", "x-agent-tag": "agent-1"},
        )
        assert r2.status_code == 200
        assert r2.headers.get("X-TokenGuard-Cache") == "HIT"
        assert len(upstream_calls) == 2

        # 4. Different caller gets Cache MISS (cache isolation!)
        r3 = client.post(
            "/v1/chat/completions",
            json=chat_payload,
            headers={"Authorization": "Bearer caller-B", "x-session-tag": "sess-1", "x-agent-tag": "agent-1"},
        )
        assert r3.status_code == 200
        assert r3.headers.get("X-TokenGuard-Cache") == "MISS"
        assert len(upstream_calls) == 4

        # 5a. Streaming without provider usage -> estimated completion tokens & completed status
        r_stream_est = client.post(
            "/v1/chat/completions",
            json={"model": "gpt-4o-mini", "stream": True, "messages": [{"role": "user", "content": "Stream hello"}]},
            headers={"Authorization": "Bearer caller-A", "x-session-tag": "sess-1"},
        )
        assert r_stream_est.status_code == 200
        assert "Hi" in r_stream_est.text and "[DONE]" in r_stream_est.text

        # 5b. Streaming WITH provider usage -> observed tokens recorded
        r_stream_obs = client.post(
            "/v1/chat/completions",
            json={
                "model": "gpt-4o-mini",
                "stream": True,
                "messages": [{"role": "user", "content": "STREAM_WITH_USAGE"}],
            },
            headers={"Authorization": "Bearer caller-A", "x-session-tag": "sess-stream-obs"},
        )
        assert r_stream_obs.status_code == 200
        obs_rows = client.get("/api/v1/requests?session_tag=sess-stream-obs", headers=admin_hdrs).json()
        assert obs_rows[0]["status"] == "completed"
        assert obs_rows[0]["prompt_tokens"] == 15
        assert obs_rows[0]["completion_tokens"] == 5
        assert obs_rows[0]["total_tokens"] == 20
        assert obs_rows[0]["estimated_cost_usd"] > 0

        # 5c. Partial streaming failure -> emits stream_error SSE and records status=failed (never completed!)
        r_stream_fail = client.post(
            "/v1/chat/completions",
            json={"model": "gpt-4o-mini", "stream": True, "messages": [{"role": "user", "content": "FAIL_MID_STREAM"}]},
            headers={"Authorization": "Bearer caller-A", "x-session-tag": "sess-stream-fail"},
        )
        assert "Partial" in r_stream_fail.text
        assert "stream_error" in r_stream_fail.text
        fail_rows = client.get("/api/v1/requests?session_tag=sess-stream-fail", headers=admin_hdrs).json()
        assert fail_rows[0]["status"] == "failed"
        assert fail_rows[0]["error_code"] == "STREAM_ERROR"

        # 6. Correlation ID lookup works for specific requests
        corr_id = obs_rows[0]["correlation_id"]
        corr_lookup = client.get(f"/api/v1/requests?correlation_id={corr_id}", headers=admin_hdrs).json()
        assert len(corr_lookup) == 1 and corr_lookup[0]["correlation_id"] == corr_id

        # 7. Analytics & Cache stats reflect real counts
        summary = client.get("/api/v1/analytics/summary", headers=admin_hdrs).json()
        assert summary["total_requests"] == 6
        assert summary["cache_hits"] == 1
        assert summary["status_counts"]["failed"] == 1
        assert len(summary["time_series"]) >= 1

        cache_stats = client.get("/api/v1/cache/stats", headers=admin_hdrs).json()
        assert cache_stats["total_entries"] == 2
        assert cache_stats["total_hits"] == 1

        # 8. Protection loop rule + HITL resolution + duplicate resolution returns 409 Conflict
        rule = client.post(
            "/api/v1/protection/rules",
            json={"name": "stop-loops", "signal_type": "loop", "threshold": 2, "action": "pause"},
            headers=admin_hdrs,
        )
        assert rule.status_code == 201
        loop_req = {"model": "gpt-4o-mini", "messages": [{"role": "user", "content": "repeat me"}]}
        client.post("/v1/chat/completions", json=loop_req, headers={"x-session-tag": "loop-sess"})
        blocked = client.post("/v1/chat/completions", json=loop_req, headers={"x-session-tag": "loop-sess"})
        assert blocked.status_code == 429
        event_id = blocked.json()["error"]["event_id"]

        assert len(client.get("/api/v1/protection/pending", headers=admin_hdrs).json()) >= 1
        resolved = client.post(
            f"/api/v1/protection/events/{event_id}/resolve",
            json={"decision": "approved", "resolved_by": "nadim"},
            headers=admin_hdrs,
        )
        assert resolved.status_code == 200
        assert resolved.json()["resolved"] is True
        dup = client.post(
            f"/api/v1/protection/events/{event_id}/resolve",
            json={"decision": "approved", "resolved_by": "nadim"},
            headers=admin_hdrs,
        )
        assert dup.status_code == 409

        # 9. Emergency stop blocks traffic, emergency resume restores it
        assert client.post("/api/v1/protection/emergency-stop", headers=admin_hdrs).status_code == 200
        stopped = client.post("/v1/chat/completions", json=loop_req, headers={"x-session-tag": "other-sess"})
        assert stopped.status_code == 403
        assert client.post("/api/v1/protection/emergency-resume", headers=admin_hdrs).status_code == 200

        # 10. Diagnostics, logs, cache clear, export, backup
        assert client.get("/api/v1/diagnostics", headers=admin_hdrs).status_code == 200
        assert client.get("/api/v1/logs", headers=admin_hdrs).status_code == 200
        assert client.get("/api/v1/health/providers", headers=admin_hdrs).status_code == 200
        assert client.post("/api/v1/cache/clear", headers=admin_hdrs).status_code == 200
        assert client.post("/api/v1/admin/export", headers=admin_hdrs).json()["exported"] is True
        assert client.post("/api/v1/admin/backup", headers=admin_hdrs).json()["backed_up"] is True

    await close_database()
    reset_settings()
    protection_engine.reset_runtime_state()
    circuit_breaker.reset()
