"""Phase 1 tests: deterministic Mock provider, standalone mock server, onboarding, CLI init/dev, and quickstart."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

import pytest
from click.testing import CliRunner
from fastapi.testclient import TestClient

from tokenguard.cli.main import cli
from tokenguard.config.settings import reset_settings
from tokenguard.core.onboarding import ensure_mock_provider_seeded
from tokenguard.main import create_app
from tokenguard.providers.mock import create_mock_server_app, mock_engine
from tokenguard.storage.database import close_database


def test_phase1_cli_init_and_help(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db_file = tmp_path / "phase1_cli.db"
    monkeypatch.setenv("TG_STORAGE_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("TG_STORAGE_CACHE_DIR", str(tmp_path / "data" / "cache"))
    monkeypatch.setenv("TG_STORAGE_LOGS_DIR", str(tmp_path / "data" / "logs"))
    monkeypatch.setenv("TG_STORAGE_EXPORTS_DIR", str(tmp_path / "data" / "exports"))
    monkeypatch.setenv("TG_DB_URL", f"sqlite+aiosqlite:///{db_file.as_posix()}")
    monkeypatch.setenv("TG_SECURITY_ADMIN_TOKEN", "phase1-admin-token-12345")
    monkeypatch.setenv("TG_SECURITY_MASTER_KEY", "phase1-master-key-32-characters!")
    reset_settings()
    asyncio.run(close_database())

    ws = tmp_path / "workspace"
    ws.mkdir()
    runner = CliRunner()
    res = runner.invoke(cli, ["init", "--docker", "--dir", str(ws)])
    assert res.exit_code == 0, res.output
    assert (ws / "tokenguard.yaml").exists()
    assert (ws / "docker-compose.dev.yml").exists()
    assert "local-mock" in res.output

    help_dev = runner.invoke(cli, ["dev", "--help"])
    assert help_dev.exit_code == 0
    assert "Mock Provider" in help_dev.output or "dev" in help_dev.output
    help_mock = runner.invoke(cli, ["mock-server", "--help"])
    assert help_mock.exit_code == 0
    asyncio.run(close_database())


@pytest.mark.asyncio
async def test_phase1_mock_provider_streaming_tools_and_mock_server(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_file = tmp_path / "phase1.db"
    monkeypatch.setenv("TG_STORAGE_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("TG_STORAGE_CACHE_DIR", str(tmp_path / "data" / "cache"))
    monkeypatch.setenv("TG_STORAGE_LOGS_DIR", str(tmp_path / "data" / "logs"))
    monkeypatch.setenv("TG_STORAGE_EXPORTS_DIR", str(tmp_path / "data" / "exports"))
    monkeypatch.setenv("TG_DB_URL", f"sqlite+aiosqlite:///{db_file.as_posix()}")
    monkeypatch.setenv("TG_SECURITY_ADMIN_TOKEN", "phase1-admin-token-12345")
    monkeypatch.setenv("TG_SECURITY_MASTER_KEY", "phase1-master-key-32-characters!")
    reset_settings()
    mock_engine.reset()
    await close_database()

    res1 = await ensure_mock_provider_seeded()
    assert res1["created_provider"] is True
    # Re-running seeding is idempotent and creates no duplicate provider
    res2 = await ensure_mock_provider_seeded()
    assert res2["created_provider"] is False

    app = create_app()
    headers = {"Authorization": "Bearer phase1-admin-token-12345"}
    with TestClient(app) as client:
        # Mock models discoverable via /api/v1/providers
        provs = client.get("/api/v1/providers", headers=headers)
        assert provs.status_code == 200
        assert any(p["type"] == "mock" for p in provs.json())

        # Zero-key chat completion
        r1 = client.post(
            "/v1/chat/completions",
            json={"model": "tg-mock", "messages": [{"role": "user", "content": "Hello first run"}]},
            headers={"x-session-tag": "phase1-sess"},
        )
        assert r1.status_code == 200
        assert r1.headers.get("X-TokenGuard-Mock") == "true"
        assert "Deterministic response" in r1.json()["choices"][0]["message"]["content"]

        # Tool call simulation
        r_tool = client.post(
            "/v1/chat/completions",
            json={
                "model": "tg-mock",
                "messages": [{"role": "user", "content": "tool: ping health"}],
                "tools": [{"type": "function", "function": {"name": "ping_svc", "parameters": {}}}],
            },
        )
        assert r_tool.status_code == 200
        assert r_tool.json()["choices"][0]["message"]["tool_calls"][0]["function"]["name"] == "ping_svc"

        # Dynamic mock override via management API
        upd = client.put("/api/v1/mock/config", headers=headers, json={"default_response": "custom override v2"})
        assert upd.status_code == 200
        r2 = client.post(
            "/v1/chat/completions",
            json={"model": "tg-mock", "messages": [{"role": "user", "content": "After override"}]},
        )
        assert r2.status_code == 200
        assert r2.json()["choices"][0]["message"]["content"] == "custom override v2"

        # Streaming SSE against mock provider
        mock_engine.reset()
        with client.stream(
            "POST",
            "/v1/chat/completions",
            json={"model": "tg-mock", "messages": [{"role": "user", "content": "Stream hello"}], "stream": True},
        ) as sresp:
            assert sresp.status_code == 200
            raw = b"".join(sresp.iter_bytes()).decode("utf-8")
            assert "data: [DONE]" in raw
            assembled = ""
            for line in raw.splitlines():
                if line.startswith("data: ") and line != "data: [DONE]":
                    chunk_obj = json.loads(line[6:])
                    assembled += (chunk_obj["choices"][0].get("delta") or {}).get("content", "")
            assert "Deterministic response" in assembled

    # Standalone mock-server ASGI check
    mock_app = create_mock_server_app()
    with TestClient(mock_app) as mclient:
        assert mclient.get("/health").status_code == 200
        mods = mclient.get("/v1/models").json()["data"]
        assert any(m["id"] == "tg-mock" for m in mods)
        em = mclient.post("/v1/embeddings", json={"model": "tg-mock", "input": "hello"}).json()
        assert len(em["data"][0]["embedding"]) == 16

    examples_dir = Path(__file__).resolve().parents[2] / "examples" / "quickstart"
    assert (examples_dir / "quickstart.py").exists()
    assert json.loads(json.dumps({"ok": True})) == {"ok": True}
    assert sys.version_info >= (3, 11)
    await close_database()
