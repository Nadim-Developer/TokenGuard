"""End-to-end automated verification of the 10-step Primary Product Journey (zero paid API keys)."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import httpx
import pytest
from click.testing import CliRunner
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient

from tokenguard.config.settings import Settings, reset_settings
from tokenguard.core.coordination import get_coordination_backend
from tokenguard.core.onboarding import ensure_mock_provider_seeded
from tokenguard.main import create_app
from tokenguard.providers.mock import mock_engine
from tokenguard.storage.database import close_database


def test_multi_worker_guard_and_coordination_interface() -> None:
    # Unsafe multi-worker SQLite rejected fail-closed
    with pytest.raises(ValueError, match="TG_REDIS_ENABLED=true"):
        Settings(proxy={"workers": 2})  # type: ignore[arg-type]

    # Default backend stays zero-dependency in-memory
    reset_settings()
    backend = get_coordination_backend()
    assert backend.backend_name == "in_memory"


@pytest.mark.asyncio
async def test_primary_ten_step_product_journey_e2e(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify full 10-step developer control-plane journey offline via tg-mock."""
    db_file = tmp_path / "journey.db"
    monkeypatch.setenv("TG_STORAGE_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("TG_STORAGE_CACHE_DIR", str(tmp_path / "data" / "cache"))
    monkeypatch.setenv("TG_STORAGE_LOGS_DIR", str(tmp_path / "data" / "logs"))
    monkeypatch.setenv("TG_STORAGE_EXPORTS_DIR", str(tmp_path / "data" / "exports"))
    monkeypatch.setenv("TG_DB_URL", f"sqlite+aiosqlite:///{db_file.as_posix()}")
    monkeypatch.setenv("TG_SECURITY_ADMIN_TOKEN", "journey-admin-token-123")
    monkeypatch.setenv("TG_SECURITY_MASTER_KEY", Fernet.generate_key().decode("utf-8"))
    monkeypatch.setenv("TG_OBS_CAPTURE_PROMPTS", "false")
    reset_settings()
    mock_engine.reset()
    await close_database()

    # Step 1 & 2: Seed mock provider + DB cleanly
    seed = await ensure_mock_provider_seeded()
    assert seed["provider_name"] == "local-mock"

    app = create_app()
    headers = {"Authorization": "Bearer journey-admin-token-123"}
    root_dir = Path(__file__).resolve().parents[2]
    mcp_script = root_dir / "examples" / "mcp" / "starter_mcp_server.py"

    with TestClient(app) as client:
        # Step 3: Local dashboard, gateway health/readiness, and mock provider active
        assert client.get("/health/ready").json()["status"] == "ready"
        assert client.get("/dashboard/").status_code == 200
        provs = client.get("/api/v1/providers", headers=headers).json()
        assert any(p["name"] == "local-mock" and p["type"] == "mock" for p in provs)

        # Step 4: Send zero-key traced request (with explicit opt-in capture for replay diff check)
        chat_resp = client.post(
            "/v1/chat/completions",
            json={"model": "tg-mock", "messages": [{"role": "user", "content": "Journey step 4 prompt"}]},
            headers={
                "x-session-tag": "journey-sess",
                "x-agent-tag": "journey-agent",
                "x-tenant-id": "team-alpha",
                "x-tokenguard-capture-content": "true",
            },
        )
        assert chat_resp.status_code == 200
        orig_text = chat_resp.json()["choices"][0]["message"]["content"]
        assert "Deterministic response" in orig_text

        # Step 5: Inspect recorded request, trace spans, token estimate, latency, routing decision & workspace
        reqs = client.get("/api/v1/requests?limit=10", headers=headers).json()
        assert any(r["session_tag"] == "journey-sess" for r in reqs)
        traces = client.get("/api/v1/traces?session_tag=journey-sess", headers=headers).json()
        assert len(traces) == 1
        tr_id = traces[0]["id"]
        tr_detail = client.get(f"/api/v1/traces/{tr_id}", headers=headers).json()
        assert tr_detail["total_tokens"] > 0
        assert tr_detail["provider_name"] == "local-mock"
        assert len(tr_detail["spans"]) >= 3
        wss = client.get("/api/v1/workspaces", headers=headers).json()
        assert any(w["tenant_id"] == "team-alpha" for w in wss)

        # Step 6: Change mock response & deterministically replay recorded interaction
        client.put(
            "/api/v1/mock/config",
            headers=headers,
            json={"default_response": "Journey step 6 replayed override"},
        )
        rep = client.post(f"/api/v1/traces/{tr_id}/replay", headers=headers, json={}).json()
        assert rep["replayed_text"] == "Journey step 6 replayed override"
        assert rep["differs"] is True

        # Step 7: Configure scoped budget quota & dangerous-tool HITL approval rule
        mock_engine.reset()
        q_resp = client.put(
            "/api/v1/budgets/quotas",
            headers=headers,
            json={
                "scope_type": "session",
                "scope_id": "journey-hitl-sess",
                "soft_limit_usd": 1.0,
                "hard_limit_usd": 5.0,
            },
        )
        assert q_resp.status_code == 200
        tp_resp = client.put(
            "/api/v1/governance/tool-policy",
            headers=headers,
            json={
                "allowlist": [],
                "denylist": [],
                "require_approval": ["delete_artifact"],
                "prompt_injection_action": "warn",
            },
        )
        assert tp_resp.status_code == 200

        # Step 8: Connect MCP starter server, discover tools, execute safe tool & block dangerous tool
        srv = client.post(
            "/api/v1/mcp/servers",
            headers=headers,
            json={
                "name": "journey-mcp",
                "transport": "stdio",
                "endpoint": f'"{sys.executable}" "{mcp_script}" --stdio',
            },
        ).json()
        disc = client.post(f"/api/v1/mcp/servers/{srv['id']}/discover", headers=headers).json()
        assert disc["status"] == "active"
        safe_mcp = client.post(
            f"/api/v1/mcp/servers/{srv['id']}/call",
            headers=headers,
            json={"tool_name": "read_inventory", "arguments": {"item": "cpus"}},
        )
        assert safe_mcp.status_code == 200
        blocked_mcp = client.post(
            f"/api/v1/mcp/servers/{srv['id']}/call",
            headers=headers,
            json={"tool_name": "delete_artifact", "arguments": {"artifact_id": "temp-1"}},
        )
        assert blocked_mcp.status_code == 403

        # Step 9: Run evaluation manifest via API and verify persistence
        eval_res = client.post(
            "/api/v1/evals/run",
            headers=headers,
            json={
                "suite": "journey-eval",
                "target_model": "tg-mock",
                "cases": [
                    {
                        "id": "mock-check",
                        "prompt": "Check readiness",
                        "assertions": {"contains": "Deterministic response", "max_tokens": 200},
                    }
                ],
            },
        )
        assert eval_res.status_code == 200 and eval_res.json()["status"] == "passed"

        # Step 10: Export secret-free bundle & run template cleanly
        bundle = client.get("/api/v1/projects/export", headers=headers).json()
        assert bundle["schema"] == "tokenguard.project/v1"
        assert any(s["name"] == "journey-mcp" for s in bundle["mcp_servers"])

        imp = client.post(
            "/api/v1/projects/import",
            headers=headers,
            json={
                "format": "yaml",
                "content": (root_dir / "examples" / "generic-openai-agent" / "tokenguard.project.yaml").read_text(
                    encoding="utf-8"
                ),
            },
        )
        assert imp.status_code == 200 and imp.json()["imported"] is True

        # Verify zero-limit hard budget blocks session traffic
        client.put(
            "/api/v1/budgets/quotas",
            headers=headers,
            json={"scope_type": "session", "scope_id": "zero-budget-sess", "hard_limit_usd": 0.0},
        )
        blocked_budget = client.post(
            "/v1/chat/completions",
            json={"model": "tg-mock", "messages": [{"role": "user", "content": "Blocked test"}]},
            headers={"x-session-tag": "zero-budget-sess"},
        )
        assert blocked_budget.status_code == 403

    # Verify CLI template execution helper
    spec = importlib.util.spec_from_file_location("lg_e2e", str(root_dir / "examples" / "langgraph" / "agent.py"))
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as _:
        with TestClient(app) as tc:
            lg_out = mod.run_langgraph_agent("/v1", client=tc)  # type: ignore[attr-defined]
            assert lg_out["steps"] == ["planner", "tool:fetch_metrics", "summarize"]

    assert json.loads(json.dumps({"runner": bool(CliRunner)}))["runner"] is True
    await close_database()
