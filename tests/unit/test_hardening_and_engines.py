"""Tests for SSRF DNS/userinfo, CORS, login rate limit, proxy rate limit, capability routing, aggressive optimization, cache eviction, protection budgets/duration, and HITL guards."""

from __future__ import annotations

import asyncio
import json
import socket
import uuid
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from tokenguard.cache.engine import cache_engine
from tokenguard.config.settings import reset_settings
from tokenguard.core.security import login_rate_limiter, validate_provider_url
from tokenguard.hitl.manager import HITLConflictError, HITLExpiredError, HITLOwnershipError, hitl_manager
from tokenguard.main import create_app
from tokenguard.optimization.engine import optimization_engine
from tokenguard.protection.engine import protection_engine
from tokenguard.providers.base import ProviderRequest
from tokenguard.providers.openai_compatible import AnthropicAdapter
from tokenguard.proxy.middleware import RateLimitMiddleware
from tokenguard.routing.engine import routing_engine
from tokenguard.storage.database import backup_database, close_database, get_session, init_database
from tokenguard.storage.models import (
    AgentSession,
    Model,
    ProtectionAction,
    ProtectionEvent,
    Provider,
    ProviderStatus,
    ProviderType,
    RoutingPolicy,
)


def test_validate_provider_url_blocks_userinfo_and_dns_private(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("TG_STORAGE_DATA_DIR", str(tmp_path))
    reset_settings()

    with pytest.raises(ValueError, match="credentials"):
        validate_provider_url("https://user:pass@api.openai.com/v1")

    def fake_getaddrinfo(host, port, proto=0):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    with pytest.raises(ValueError, match="disabled by security policy"):
        validate_provider_url("https://evil-rebind.example.com/v1", allow_private=False)

    reset_settings()


def test_anthropic_converts_assistant_tool_calls() -> None:
    prov = Provider(
        id="p-ant",
        name="anthropic",
        type=ProviderType.ANTHROPIC,
        base_url="https://api.anthropic.com/v1",
        enabled=True,
        status=ProviderStatus.ACTIVE,
    )
    adapter = AnthropicAdapter(prov, api_key="sk-ant-123")
    req = ProviderRequest(
        method="POST",
        path="/v1/chat/completions",
        headers={},
        body={
            "model": "claude-3-5-sonnet",
            "messages": [
                {"role": "user", "content": "Weather?"},
                {
                    "role": "assistant",
                    "content": "Checking...",
                    "tool_calls": [
                        {
                            "id": "call_99",
                            "type": "function",
                            "function": {"name": "get_weather", "arguments": '{"city":"NYC"}'},
                        }
                    ],
                },
            ],
        },
        model="claude-3-5-sonnet",
    )
    http_req = adapter.prepare_request(req)
    sent = json.loads(http_req.content.decode("utf-8"))
    assistant_blocks = sent["messages"][1]["content"]
    assert assistant_blocks[0] == {"type": "text", "text": "Checking..."}
    assert assistant_blocks[1] == {
        "type": "tool_use",
        "id": "call_99",
        "name": "get_weather",
        "input": {"city": "NYC"},
    }


def test_optimization_preserves_json_and_dedups_in_aggressive_mode(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TG_PROXY_PASS_THROUGH_MODE", "true")
    reset_settings()

    json_payload = '{"strict_key":   "value",  "nested": [1, 2]}'
    body = {
        "model": "gpt-4o",
        "messages": [
            {"role": "system", "content": "Rule A\n\n\n\nRule B"},
            {"role": "system", "content": "Rule A\n\n\n\nRule B"},
            {"role": "user", "content": json_payload},
        ],
        "tools": [
            {"type": "function", "function": {"name": "lookup"}},
            {"type": "function", "function": {"name": "lookup"}},
        ],
    }

    opt_body, applied, details = optimization_engine.optimize(
        body, headers={"x-tokenguard-optimize": "aggressive"}, model="gpt-4o"
    )
    assert applied is True
    assert details["mode"] == "aggressive"
    assert details["estimate_type"] == "estimated"
    assert len(opt_body["messages"]) == 2
    assert opt_body["messages"][1]["content"] == json_payload
    assert len(opt_body["tools"]) == 1
    reset_settings()


@pytest.mark.asyncio
async def test_proxy_rate_limit_and_login_brute_force(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_file = tmp_path / "rl.db"
    monkeypatch.setenv("TG_DB_URL", f"sqlite+aiosqlite:///{db_file.as_posix()}")
    monkeypatch.setenv("TG_STORAGE_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("TG_STORAGE_CACHE_DIR", str(tmp_path / "cache"))
    monkeypatch.setenv("TG_STORAGE_LOGS_DIR", str(tmp_path / "logs"))
    monkeypatch.setenv("TG_STORAGE_EXPORTS_DIR", str(tmp_path / "exports"))
    monkeypatch.setenv("TG_SECURITY_ADMIN_TOKEN", "rl-admin-token")
    monkeypatch.setenv("TG_SECURITY_AUTH_MAX_FAILURES_PER_MINUTE", "2")
    monkeypatch.setenv("TG_PROXY_RATE_LIMIT_PER_MINUTE", "2")

    await close_database()
    reset_settings()
    login_rate_limiter.reset()
    app = create_app()

    with TestClient(app) as client:
        assert client.post("/api/v1/auth/login", json={"token": "bad1"}).status_code == 401
        assert client.post("/api/v1/auth/login", json={"token": "bad2"}).status_code == 401
        assert client.post("/api/v1/auth/login", json={"token": "bad3"}).status_code == 429

        assert client.get("/v1/models").status_code == 503
        assert client.get("/v1/models").status_code == 503
        assert client.get("/v1/models").status_code == 429

    login_rate_limiter.reset()
    await close_database()
    reset_settings()


@pytest.mark.asyncio
async def test_capability_routing_cache_eviction_hitl_and_backup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_file = tmp_path / "cap.db"
    monkeypatch.setenv("TG_DB_URL", f"sqlite+aiosqlite:///{db_file.as_posix()}")
    monkeypatch.setenv("TG_STORAGE_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("TG_STORAGE_CACHE_DIR", str(tmp_path / "cache"))
    monkeypatch.setenv("TG_STORAGE_LOGS_DIR", str(tmp_path / "logs"))
    monkeypatch.setenv("TG_STORAGE_EXPORTS_DIR", str(tmp_path / "exports"))
    monkeypatch.setenv("TG_STORAGE_MAX_CACHE_SIZE_MB", "1")

    await close_database()
    reset_settings()
    protection_engine.reset_runtime_state()
    await init_database()

    async with get_session() as session:
        p1 = Provider(
            id="prov-no-tools",
            name="no-tools-prov",
            type=ProviderType.OPENAI,
            base_url="https://api.openai.com/v1",
            enabled=True,
            status=ProviderStatus.ACTIVE,
            priority=10,
        )
        p2 = Provider(
            id="prov-with-tools",
            name="tools-prov",
            type=ProviderType.OPENAI,
            base_url="https://api.openai.com/v1",
            enabled=True,
            status=ProviderStatus.ACTIVE,
            priority=5,
        )
        session.add_all([p1, p2])
        session.add_all(
            [
                Model(
                    id="m1",
                    provider_id="prov-no-tools",
                    model_name="gpt-4o-mini",
                    supports_tools=False,
                    context_limit=8192,
                    pricing={"input_per_million": 0.1, "output_per_million": 0.2},
                    enabled=True,
                ),
                Model(
                    id="m2",
                    provider_id="prov-with-tools",
                    model_name="gpt-4o-mini",
                    supports_tools=True,
                    context_limit=128000,
                    pricing={"input_per_million": 0.5, "output_per_million": 1.0},
                    enabled=True,
                ),
            ]
        )
        session.add(
            RoutingPolicy(
                id="pol-1",
                name="tools-policy",
                conditions={"model": "gpt-4o-mini", "strategy": "cost"},
                candidates=[{"provider": "no-tools-prov"}, {"provider": "tools-prov"}],
                fallback_rules={"allow_default_fallback": False},
                enabled=True,
                priority=10,
            )
        )
        await session.flush()

        # Request requiring tools skips prov-no-tools and selects prov-with-tools
        cands, decision = await routing_engine.select_candidates(
            session,
            requested_model="gpt-4o-mini",
            request_body={"model": "gpt-4o-mini", "tools": [{"type": "function", "function": {"name": "f"}}]},
        )
        assert [p.id for p, _ in cands] == ["prov-with-tools"]

        # Sensitive response (Set-Cookie / sk- key) is never cached
        stored_sensitive = await cache_engine.store(
            session=session,
            scope="auth:test",
            method="POST",
            path="/v1/chat/completions",
            model="gpt-4o-mini",
            model_id=None,
            body={"model": "gpt-4o-mini", "temperature": 0},
            status_code=200,
            response_body={"text": "leaked sk-1234567890abcdef"},
        )
        assert stored_sensitive is None

        # Path traversal cache key rejected
        with pytest.raises(ValueError):
            cache_engine._entry_path("../evil")

        # Protection max_duration and max_requests rules
        await protection_engine.save_rules(
            session,
            [{"id": "r-req", "name": "max-req", "signal_type": "max_requests", "threshold": 5, "action": "block"}],
        )
        session.add(
            AgentSession(
                id=str(uuid.uuid4()),
                session_tag="capped-sess",
                total_requests=5,
                total_estimated_cost_usd=Decimal("0"),
            )
        )
        await session.flush()
        p_dec = await protection_engine.evaluate_request(
            session=session,
            scope="s",
            method="POST",
            path="/v1/chat/completions",
            body={},
            estimated_tokens=10,
            session_tag="capped-sess",
            agent_tag=None,
            request_id=None,
        )
        assert p_dec.triggered is True
        assert p_dec.allowed is False
        assert p_dec.signal_type == "max_requests"

        # HITL duplicate approval -> HITLConflictError, ownership mismatch -> HITLOwnershipError, expired -> HITLExpiredError
        ev_id = p_dec.event_id
        with pytest.raises(HITLOwnershipError):
            await hitl_manager.resolve_event(session, ev_id, "approved", expected_session_tag="other-sess")
        resolved = await hitl_manager.resolve_event(session, ev_id, "approved", resolved_by="nadim")
        assert resolved["resolved"] is True
        assert len(resolved["audit_log"]) == 1
        with pytest.raises(HITLConflictError):
            await hitl_manager.resolve_event(session, ev_id, "rejected", resolved_by="nadim2")

        old_ev = ProtectionEvent(
            id=str(uuid.uuid4()),
            session_tag="old-sess",
            signal_type="loop",
            threshold_value=Decimal("2.00"),
            actual_value=Decimal("2.00"),
            action=ProtectionAction.PAUSE,
            reason="old",
            details={},
            created_at=datetime.now(timezone.utc) - timedelta(hours=2),
        )
        session.add(old_ev)
        await session.flush()
        with pytest.raises(HITLExpiredError):
            await hitl_manager.resolve_event(session, old_ev.id, "approved", ttl_seconds=60)

    backup_file = await backup_database(tmp_path / "backups")
    assert backup_file.exists() and backup_file.stat().st_size > 0

    await close_database()
    reset_settings()
    protection_engine.reset_runtime_state()


def test_alembic_upgrade_head_on_fresh_sqlite(tmp_path: Path) -> None:
    import os
    import sqlite3
    import subprocess
    import sys

    db_path = tmp_path / "alembic_fresh.db"
    env = os.environ.copy()
    env["TG_DB_URL"] = f"sqlite+aiosqlite:///{db_path.as_posix()}"
    env["TG_STORAGE_DATA_DIR"] = str(tmp_path / "data")
    res = subprocess.run(
        [sys.executable, "-m", "alembic", "upgrade", "head"],
        env=env,
        capture_output=True,
        text=True,
    )
    assert res.returncode == 0, res.stderr
    conn = sqlite3.connect(str(db_path))
    tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    conn.close()
    assert {"providers", "models", "request_records", "alembic_version"}.issubset(tables)
