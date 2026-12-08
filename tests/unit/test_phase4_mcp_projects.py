"""Phase 4 tests: MCP discovery, governed MCP calls, project import/export, and starter templates."""

from __future__ import annotations

import asyncio
import importlib.util
import json
import sys
from pathlib import Path

import pytest
from click.testing import CliRunner
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient

from tokenguard.cli.main import cli
from tokenguard.config.settings import reset_settings
from tokenguard.core.onboarding import ensure_mock_provider_seeded
from tokenguard.core.security import get_vault
from tokenguard.main import create_app
from tokenguard.providers.mock import mock_engine
from tokenguard.storage.database import close_database


def _load_module(path: Path, name: str) -> object:
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_phase4_cli_mcp_and_project_import_export(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db_file = tmp_path / "phase4_cli.db"
    monkeypatch.setenv("TG_STORAGE_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("TG_DB_URL", f"sqlite+aiosqlite:///{db_file.as_posix()}")
    monkeypatch.setenv("TG_SECURITY_ADMIN_TOKEN", "phase4-cli-admin")
    monkeypatch.setenv("TG_SECURITY_MASTER_KEY", Fernet.generate_key().decode("utf-8"))
    reset_settings()
    asyncio.run(close_database())

    root_dir = Path(__file__).resolve().parents[2]
    proj_yaml = root_dir / "examples" / "generic-openai-agent" / "tokenguard.project.yaml"

    runner = CliRunner()
    imp = runner.invoke(cli, ["project", "import", str(proj_yaml)])
    assert imp.exit_code == 0, imp.output
    imp_data = json.loads(imp.output)
    assert imp_data["imported"] is True

    mcp_script = root_dir / "examples" / "mcp" / "starter_mcp_server.py"
    cmd = f'"{sys.executable}" "{mcp_script}" --stdio'
    reg = runner.invoke(cli, ["add-mcp", "starter-stdio", "stdio", cmd, "--discover"])
    assert reg.exit_code == 0, reg.output
    reg_data = json.loads(reg.output)
    assert reg_data["status"] == "active"
    tool_names = [t["name"] for t in reg_data["discovered_tools"]]
    assert "read_inventory" in tool_names
    assert "delete_artifact" in tool_names

    out_file = tmp_path / "exported.project.yaml"
    exp = runner.invoke(cli, ["project", "export", "--out", str(out_file)])
    assert exp.exit_code == 0, exp.output
    assert out_file.exists()
    assert "starter-stdio" in out_file.read_text(encoding="utf-8")

    # Unsafe stdio metacharacters rejected fail-closed
    bad_reg = runner.invoke(cli, ["add-mcp", "bad-mcp", "stdio", "python a.py && whoami"])
    assert bad_reg.exit_code != 0
    asyncio.run(close_database())


@pytest.mark.asyncio
async def test_phase4_mcp_governed_execution_project_secrets_and_templates(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_file = tmp_path / "phase4_api.db"
    monkeypatch.setenv("TG_STORAGE_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("TG_STORAGE_CACHE_DIR", str(tmp_path / "data" / "cache"))
    monkeypatch.setenv("TG_STORAGE_LOGS_DIR", str(tmp_path / "data" / "logs"))
    monkeypatch.setenv("TG_STORAGE_EXPORTS_DIR", str(tmp_path / "data" / "exports"))
    monkeypatch.setenv("TG_DB_URL", f"sqlite+aiosqlite:///{db_file.as_posix()}")
    monkeypatch.setenv("TG_SECURITY_ADMIN_TOKEN", "phase4-admin-tok")
    monkeypatch.setenv("TG_SECURITY_MASTER_KEY", Fernet.generate_key().decode("utf-8"))
    reset_settings()
    mock_engine.reset()
    await close_database()
    await ensure_mock_provider_seeded()

    root_dir = Path(__file__).resolve().parents[2]
    mcp_script = root_dir / "examples" / "mcp" / "starter_mcp_server.py"
    headers = {"Authorization": "Bearer phase4-admin-tok"}

    app = create_app()
    with TestClient(app) as client:
        # 1. Create a provider with real secret and ensure project export never leaks plaintext key
        p_resp = client.post(
            "/api/v1/providers",
            headers=headers,
            json={
                "name": "vault-test-prov",
                "type": "custom",
                "base_url": "http://127.0.0.1:19991/v1",
                "api_key": "sk-super-secret-export-check-999",
            },
        )
        assert p_resp.status_code == 201
        exported = client.get("/api/v1/projects/export", headers=headers).json()
        assert "sk-super-secret-export-check-999" not in json.dumps(exported)
        assert any(p["name"] == "vault-test-prov" and p["secret_required"] for p in exported["providers"])
        assert get_vault().get_secret(f"prov:{p_resp.json()['id']}") == "sk-super-secret-export-check-999"

        # 2. Register and discover stdio starter MCP server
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
        disc = client.post(f"/api/v1/mcp/servers/{srv_id}/discover", headers=headers)
        assert disc.status_code == 200
        assert disc.json()["status"] == "active"

        # Set dangerous-tool approval policy for delete_artifact
        client.put(
            "/api/v1/governance/tool-policy",
            headers=headers,
            json={"require_approval": ["delete_artifact"], "denylist": [], "allowlist": []},
        )

        # Safe MCP call succeeds, records trace span + audit event
        call_ok = client.post(
            f"/api/v1/mcp/servers/{srv_id}/call",
            headers=headers,
            json={"tool_name": "read_inventory", "arguments": {"item": "gpu-nodes"}},
        )
        assert call_ok.status_code == 200
        assert "inventory(gpu-nodes): 42" in json.dumps(call_ok.json()["result"])

        # Dangerous MCP call blocked/paused without HITL approval
        call_block = client.post(
            f"/api/v1/mcp/servers/{srv_id}/call",
            headers=headers,
            json={"tool_name": "delete_artifact", "arguments": {"artifact_id": "art-1"}},
        )
        assert call_block.status_code == 403

        audits = client.get("/api/v1/audit-events?event_type=mcp_call", headers=headers).json()
        assert len(audits) >= 2
        traces = client.get("/api/v1/traces?limit=10", headers=headers).json()
        assert any(t["routing_decision"] == "mcp_call" for t in traces)

        # 3. Dashboard pages render cleanly
        assert client.get("/dashboard/mcp").status_code == 200
        assert client.get("/dashboard/projects").status_code == 200

        # 4. Run all three starter templates against TestClient proxy cleanly!
        lg_mod = _load_module(root_dir / "examples" / "langgraph" / "agent.py", "tpl_lg")
        lg_res = lg_mod.run_langgraph_agent("/v1", client=client)  # type: ignore[attr-defined]
        assert lg_res["steps"] == ["planner", "tool:fetch_metrics", "summarize"]

        crew_mod = _load_module(root_dir / "examples" / "crewai-or-autogen" / "crew_workflow.py", "tpl_crew")
        crew_res = crew_mod.run_multi_agent_crew("/v1", client=client)  # type: ignore[attr-defined]
        assert "Deterministic response" in crew_res["review"]

        gen_mod = _load_module(root_dir / "examples" / "generic-openai-agent" / "agent.py", "tpl_gen")
        gen_res = gen_mod.run_generic_agent("/v1", client=client)  # type: ignore[attr-defined]
        assert gen_res["model"] == "tg-mock"

    await close_database()
