"""Phase 7 tests: Competitor-inspired features (Virtual Keys, Weighted Routing, DLP, Prompts,
Trace Scores & Datasets, Unified /mcp Gateway) plus CSP/Middleware/Router bug regressions."""

from __future__ import annotations

import asyncio
import json
import re
import sys
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient

from tokenguard.cli.main import cli
from tokenguard.config.settings import reset_settings
from tokenguard.core.onboarding import ensure_mock_provider_seeded
from tokenguard.core.virtual_keys import virtual_key_manager
from tokenguard.main import create_app
from tokenguard.protection.dlp import sanitize_mcp_payload
from tokenguard.providers.mock import mock_engine
from tokenguard.proxy.middleware import RequestSizeLimitMiddleware
from tokenguard.routing.engine import routing_engine
from tokenguard.storage.database import close_database
from tokenguard.storage.models import Provider, ProviderType


def _configure_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str = "phase7") -> dict[str, str]:
    db_file = tmp_path / f"{name}.db"
    monkeypatch.setenv("TG_STORAGE_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("TG_STORAGE_CACHE_DIR", str(tmp_path / "data" / "cache"))
    monkeypatch.setenv("TG_STORAGE_LOGS_DIR", str(tmp_path / "data" / "logs"))
    monkeypatch.setenv("TG_STORAGE_EXPORTS_DIR", str(tmp_path / "data" / "exports"))
    monkeypatch.setenv("TG_DB_URL", f"sqlite+aiosqlite:///{db_file.as_posix()}")
    monkeypatch.setenv("TG_SECURITY_ADMIN_TOKEN", "phase7-admin-token")
    monkeypatch.setenv("TG_SECURITY_MASTER_KEY", Fernet.generate_key().decode("utf-8"))
    reset_settings()
    mock_engine.reset()
    virtual_key_manager.reset_runtime_state()
    return {"Authorization": "Bearer phase7-admin-token"}


@pytest.mark.asyncio
async def test_phase7_middleware_and_router_bug_regressions(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify BUG-1 (CSP nonces + zero inline handlers), BUG-2 (Content-Length), BUG-3 (messages/tools type)."""
    headers = _configure_env(tmp_path, monkeypatch, "phase7_bugs")
    await close_database()
    await ensure_mock_provider_seeded()

    # BUG-2: Invalid or negative Content-Length fails closed with 400
    async def _dummy_app(scope: Any, receive: Any, send: Any) -> None:  # pragma: no cover
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    mw = RequestSizeLimitMiddleware(_dummy_app, max_size_mb=1)
    for bad_len in (b"not-a-number", b"-15"):
        sent: list[dict[str, Any]] = []

        async def _recv() -> dict[str, Any]:
            return {"type": "http.request", "body": b"", "more_body": False}

        async def _send(msg: dict[str, Any], out: list[dict[str, Any]] = sent) -> None:
            out.append(msg)

        await mw(
            {
                "type": "http",
                "method": "POST",
                "path": "/v1/chat/completions",
                "headers": [(b"content-length", bad_len)],
            },
            _recv,
            _send,
        )
        assert sent[0]["status"] == 400
        assert b"Invalid Content-Length header" in sent[1]["body"]

    # BUG-1 + BUG-3 via TestClient
    app = create_app()
    dashboard_paths = [
        "/dashboard/",
        "/dashboard/providers",
        "/dashboard/models",
        "/dashboard/routing",
        "/dashboard/requests",
        "/dashboard/analytics",
        "/dashboard/protection",
        "/dashboard/cache",
        "/dashboard/settings",
        "/dashboard/logs",
        "/dashboard/traces",
        "/dashboard/evals",
        "/dashboard/policies",
        "/dashboard/mcp",
        "/dashboard/projects",
        "/dashboard/keys",
        "/dashboard/prompts",
    ]
    with TestClient(app) as client:
        for path in dashboard_paths:
            resp = client.get(path)
            assert resp.status_code == 200, f"{path} returned {resp.status_code}"
            csp = resp.headers.get("content-security-policy", "")
            m = re.search(r"'nonce-([^']+)'", csp)
            assert m, f"Missing nonce in CSP for {path}: {csp}"
            nonce = m.group(1)

            # No inline JS event handlers in rendered HTML
            assert not re.search(r"\bon(?:click|change|input|submit)=", resp.text, re.IGNORECASE), (
                f"Inline event handler found in {path}"
            )
            # Every inline <script> without src must include the matching CSP nonce
            for attrs in re.findall(r"<script([^>]*)>", resp.text, re.IGNORECASE):
                if "src=" in attrs:
                    continue
                assert f'nonce="{nonce}"' in attrs, f"Missing/mismatched script nonce on {path}: <script{attrs}>"

        # BUG-3: Non-list messages / tools rejected cleanly with 400 (not 500 TypeError)
        bad_msgs = client.post(
            "/v1/chat/completions",
            headers=headers,
            json={"model": "tg-mock", "messages": "not-a-list"},
        )
        assert bad_msgs.status_code == 400
        bad_tools = client.post(
            "/v1/chat/completions",
            headers=headers,
            json={"model": "tg-mock", "messages": [{"role": "user", "content": "hi"}], "tools": "not-a-list"},
        )
        assert bad_tools.status_code == 400

    await close_database()


def test_phase7_virtual_keys_prompts_dlp_datasets_and_mcp(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    headers = _configure_env(tmp_path, monkeypatch, "phase7_all")
    asyncio.run(close_database())
    asyncio.run(ensure_mock_provider_seeded())
    root_dir = Path(__file__).resolve().parents[2]
    mcp_script = root_dir / "examples" / "mcp" / "starter_mcp_server.py"

    # CLI checks for keys & prompts
    runner = CliRunner()
    cli_key = runner.invoke(
        cli,
        ["keys", "create", "cli-dev", "--model", "tg-mock", "--budget", "0.0", "--fallback-model", "tg-mock"],
    )
    assert cli_key.exit_code == 0, cli_key.output
    cli_key_data = json.loads(cli_key.output)
    assert cli_key_data["key"].startswith("tg-vk-")
    assert cli_key_data["allowed_models"] == ["tg-mock"]

    cli_list = runner.invoke(cli, ["keys", "list"])
    assert cli_list.exit_code == 0
    assert cli_key_data["key"] not in cli_list.output  # Secret never re-shown

    cli_rev = runner.invoke(cli, ["keys", "revoke", cli_key_data["id"]])
    assert cli_rev.exit_code == 0

    cli_pr = runner.invoke(
        cli,
        ["prompts", "create", "cli-greet", "--template", "Hello {{user}}!", "--label", "production"],
    )
    assert cli_pr.exit_code == 0, cli_pr.output
    cli_render = runner.invoke(
        cli, ["prompts", "render", "cli-greet", "--label", "production", "--vars", '{"user":"Ada"}']
    )
    assert cli_render.exit_code == 0
    assert "Hello Ada!" in cli_render.output

    app = create_app()
    with TestClient(app) as client:
        # 1. Virtual Key scoping, RPM limit, model allowlist, budget fallback, revoke
        vk_resp = client.post(
            "/api/v1/virtual-keys",
            headers=headers,
            json={
                "name": "cursor-scoped",
                "tenant_id": "team-alpha",
                "allowed_models": ["tg-mock", "tg-mock-cheap"],
                "max_budget_usd": 10.0,
                "rpm_limit": 2,
            },
        )
        assert vk_resp.status_code == 201
        vk_secret = vk_resp.json()["key"]
        vk_id = vk_resp.json()["id"]
        vk_headers = {"Authorization": f"Bearer {vk_secret}"}

        # Model outside allowlist rejected with 403
        denied_model = client.post(
            "/v1/chat/completions",
            headers=vk_headers,
            json={"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}]},
        )
        assert denied_model.status_code == 403
        assert denied_model.json()["error"]["code"] == "VIRTUAL_KEY_MODEL_FORBIDDEN"

        # Two allowed calls succeed; 3rd within window hits RPM 429
        ok1 = client.post(
            "/v1/chat/completions",
            headers=vk_headers,
            json={"model": "tg-mock", "messages": [{"role": "user", "content": "first virtual key test"}]},
        )
        assert ok1.status_code == 200
        ok2 = client.post(
            "/v1/chat/completions",
            headers=vk_headers,
            json={"model": "tg-mock", "messages": [{"role": "user", "content": "second virtual key test"}]},
        )
        assert ok2.status_code == 200
        rpm_hit = client.post(
            "/v1/chat/completions",
            headers=vk_headers,
            json={"model": "tg-mock", "messages": [{"role": "user", "content": "third virtual key test"}]},
        )
        assert rpm_hit.status_code == 429
        assert rpm_hit.json()["error"]["code"] == "VIRTUAL_KEY_RPM_EXCEEDED"

        # Budget-capped key with fallback model auto-downgrades cleanly
        cap_vk = client.post(
            "/api/v1/virtual-keys",
            headers=headers,
            json={
                "name": "budget-cap",
                "max_budget_usd": 0.0,
                "budget_fallback_model": "tg-mock",
            },
        ).json()
        cap_res = client.post(
            "/v1/chat/completions",
            headers={"Authorization": f"Bearer {cap_vk['key']}"},
            json={"model": "expensive-model", "messages": [{"role": "user", "content": "budget downgrade"}]},
        )
        assert cap_res.status_code == 200
        assert cap_res.headers.get("x-tokenguard-budget-fallback") == "tg-mock"

        # Revoked key rejected 403
        assert client.post(f"/api/v1/virtual-keys/{vk_id}/revoke", headers=headers).status_code == 200
        rev_call = client.post(
            "/v1/chat/completions",
            headers=vk_headers,
            json={"model": "tg-mock", "messages": [{"role": "user", "content": "after revoke"}]},
        )
        assert rev_call.status_code == 403
        assert rev_call.json()["error"]["code"] == "VIRTUAL_KEY_REVOKED"

        # 2. Prompt Registry versioning & direct proxy prompt injection
        v1 = client.post(
            "/api/v1/prompts",
            headers=headers,
            json={
                "name": "support-triage",
                "system_text": "Be terse",
                "template_text": "Issue v1: {{topic}}",
                "label": "production",
            },
        )
        assert v1.status_code == 201 and v1.json()["version"] == 1
        v2 = client.post(
            "/api/v1/prompts",
            headers=headers,
            json={
                "name": "support-triage",
                "system_text": "Be clear",
                "template_text": "Issue v2 for {{topic}}",
                "label": "production",
            },
        )
        assert v2.status_code == 201 and v2.json()["version"] == 2

        prompt_proxy = client.post(
            "/v1/chat/completions",
            headers=headers,
            json={
                "model": "tg-mock",
                "tokenguard_prompt": {
                    "name": "support-triage",
                    "label": "production",
                    "variables": {"topic": "billing"},
                },
                "messages": [],
            },
        )
        assert prompt_proxy.status_code == 200
        assert prompt_proxy.headers.get("x-tokenguard-prompt-version") == "support-triage@v2"
        assert "billing" in prompt_proxy.json()["choices"][0]["message"]["content"]

        # 3. Pre-upstream DLP redaction & blocking + MCP payload sanitization
        client.put(
            "/api/v1/governance/tool-policy",
            headers=headers,
            json={"allowlist": [], "denylist": ["delete_artifact"], "require_approval": [], "pii_guard_mode": "redact"},
        )
        dlp_redacted = client.post(
            "/v1/chat/completions",
            headers=headers,
            json={
                "model": "tg-mock",
                "messages": [
                    {"role": "user", "content": "My email is alice@example.com and key is AKIA1234567890ABCDEF"}
                ],
            },
        )
        assert dlp_redacted.status_code == 200
        assert dlp_redacted.headers.get("x-tokenguard-dlp-redacted") == "true"
        echo_text = dlp_redacted.json()["choices"][0]["message"]["content"]
        assert "alice@example.com" not in echo_text
        assert "AKIA1234567890ABCDEF" not in echo_text

        client.put(
            "/api/v1/governance/tool-policy",
            headers=headers,
            json={"allowlist": [], "denylist": ["delete_artifact"], "require_approval": [], "pii_guard_mode": "block"},
        )
        dlp_blocked = client.post(
            "/v1/chat/completions",
            headers=headers,
            json={"model": "tg-mock", "messages": [{"role": "user", "content": "SSN 123-45-6789"}]},
        )
        assert dlp_blocked.status_code == 403
        assert dlp_blocked.json()["error"]["code"] == "dlp_blocked"

        clean_mcp, findings = sanitize_mcp_payload({"secret": "ghp_abcdefghijkl123456"})
        assert findings == ["github_token"]
        assert "[REDACTED_GH_TOKEN]" in clean_mcp["secret"]

        # Turn DLP off before dataset & trace tests
        client.put(
            "/api/v1/governance/tool-policy",
            headers=headers,
            json={"allowlist": [], "denylist": ["delete_artifact"], "require_approval": [], "pii_guard_mode": "off"},
        )

        # 4. Trace Feedback Scores & One-Click Golden Dataset Curation + Eval Run
        traces = client.get("/api/v1/traces?limit=10", headers=headers).json()
        assert len(traces) >= 1
        tid = traces[0]["id"]

        sc_resp = client.post(
            f"/api/v1/traces/{tid}/scores",
            headers=headers,
            json={"name": "accuracy", "value": 1.0, "label": "good", "comment": "Accurate mock echo"},
        )
        assert sc_resp.status_code == 201
        assert len(client.get(f"/api/v1/traces/{tid}/scores", headers=headers).json()) == 1

        ds_added = client.post(
            f"/api/v1/traces/{tid}/dataset",
            headers=headers,
            json={"dataset_name": "golden-regression", "assertions": {"status_code": 200}},
        )
        assert ds_added.status_code == 201
        ds_id = ds_added.json()["dataset_id"]

        ds_eval = client.post(f"/api/v1/datasets/{ds_id}/run", headers=headers, json={"target_model": "tg-mock"})
        assert ds_eval.status_code == 200
        assert ds_eval.json()["status"] == "passed"
        assert ds_eval.json()["passed_cases"] >= 1

        # 5. Unified MCP JSON-RPC Aggregator (POST /mcp) & .mcp.json Config
        srv = client.post(
            "/api/v1/mcp/servers",
            headers=headers,
            json={
                "name": "starter-mcp",
                "transport": "stdio",
                "endpoint": f'"{sys.executable}" "{mcp_script}" --stdio',
            },
        )
        assert srv.status_code == 201
        srv_id = srv.json()["id"]
        assert client.post(f"/api/v1/mcp/servers/{srv_id}/discover", headers=headers).status_code == 200

        assert client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).status_code == 401
        init_res = client.post("/mcp", headers=headers, json={"jsonrpc": "2.0", "id": 1, "method": "initialize"})
        assert init_res.status_code == 200
        assert init_res.json()["result"]["serverInfo"]["name"] == "tokenguard-mcp-gateway"

        tools_res = client.post("/mcp", headers=headers, json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        assert tools_res.status_code == 200
        tool_names = [t["name"] for t in tools_res.json()["result"]["tools"]]
        assert "starter-mcp__read_inventory" in tool_names
        assert "starter-mcp__delete_artifact" not in tool_names  # Filtered by denylist!

        call_res = client.post(
            "/mcp",
            headers=headers,
            json={
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "starter-mcp__read_inventory", "arguments": {"item": "h100-cluster"}},
            },
        )
        assert call_res.status_code == 200
        assert "inventory(h100-cluster): 42" in call_res.json()["result"]["content"][0]["text"]

        cfg_res = client.get("/api/v1/mcp/client-config", headers=headers)
        assert cfg_res.status_code == 200
        assert "tokenguard" in cfg_res.json()["mcpServers"]

        # 6. End-to-end Model Group alias & weighted routing policy
        pol_res = client.post(
            "/api/v1/routing-policies",
            headers=headers,
            json={
                "name": "smart-chat-group",
                "conditions": {"model_alias": "smart-chat", "strategy": "weighted"},
                "candidates": [
                    {"provider": "local-mock", "model": "tg-mock", "weight": 80},
                    {"provider": "local-mock", "model": "tg-mock-cheap", "weight": 20},
                ],
                "fallback_rules": {"on_error": "next_candidate"},
                "priority": 100,
                "enabled": True,
            },
        )
        assert pol_res.status_code == 201
        mg_call = client.post(
            "/v1/chat/completions",
            headers={**headers, "x-tokenguard-route-seed": "deterministic-seed-1"},
            json={"model": "smart-chat", "messages": [{"role": "user", "content": "model group test"}]},
        )
        assert mg_call.status_code == 200
        assert mg_call.json()["model"] in ("tg-mock", "tg-mock-cheap")

    asyncio.run(close_database())


def test_phase7_weighted_candidate_ordering() -> None:
    """Verify deterministic weighted routing distributes traffic by weight across route seeds."""
    p1 = Provider(id="p1", name="heavy", type=ProviderType.MOCK, base_url="http://127.0.0.1:8080")
    p2 = Provider(id="p2", name="light", type=ProviderType.MOCK, base_url="http://127.0.0.1:8080")
    cands: list[tuple[Provider, str | None]] = [(p1, "model-heavy"), (p2, "model-light")]
    weights = [90.0, 10.0]
    heavy_first = 0
    for i in range(100):
        ordered = routing_engine._weighted_order(cands, weights, seed_str=f"seed-{i}")
        if ordered[0][1] == "model-heavy":
            heavy_first += 1
    assert 75 <= heavy_first <= 99
    # Identical seed produces identical order deterministically
    assert routing_engine._weighted_order(cands, weights, seed_str="stable-key") == routing_engine._weighted_order(
        cands, weights, seed_str="stable-key"
    )
