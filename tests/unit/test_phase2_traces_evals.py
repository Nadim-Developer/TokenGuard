"""Phase 2 tests: correlated traces/spans, default privacy redaction, deterministic replay, and evaluation runner."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest
from click.testing import CliRunner
from fastapi.testclient import TestClient

from tokenguard.cli.main import cli
from tokenguard.config.settings import reset_settings
from tokenguard.core.onboarding import ensure_mock_provider_seeded
from tokenguard.evals.runner import load_eval_manifest
from tokenguard.main import create_app
from tokenguard.providers.mock import mock_engine
from tokenguard.storage.database import close_database


def test_phase2_cli_eval_pass_and_fail(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db_file = tmp_path / "phase2_cli.db"
    monkeypatch.setenv("TG_STORAGE_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("TG_DB_URL", f"sqlite+aiosqlite:///{db_file.as_posix()}")
    reset_settings()
    mock_engine.reset()
    asyncio.run(close_database())

    runner = CliRunner()
    golden = Path(__file__).resolve().parents[2] / "examples" / "evaluation" / "tokenguard.eval.yaml"
    res = runner.invoke(cli, ["eval", str(golden), "--no-save", "--format", "json"])
    assert res.exit_code == 0, res.output
    data = json.loads(res.output)
    assert data["status"] == "passed"
    assert data["passed_cases"] == 3

    bad_manifest = tmp_path / "failing.eval.yaml"
    bad_manifest.write_text(
        """suite: fail-check
target_model: tg-mock
cases:
  - id: should-fail
    prompt: hello
    assertions:
      contains: "THIS_SUBSTRING_WILL_NEVER_APPEAR"
""",
        encoding="utf-8",
    )
    bad = runner.invoke(cli, ["eval", str(bad_manifest), "--no-save"])
    assert bad.exit_code == 1
    assert "FAIL" in bad.output


@pytest.mark.asyncio
async def test_phase2_trace_redaction_spans_replay_and_eval_api(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_file = tmp_path / "phase2.db"
    monkeypatch.setenv("TG_STORAGE_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("TG_STORAGE_CACHE_DIR", str(tmp_path / "data" / "cache"))
    monkeypatch.setenv("TG_STORAGE_LOGS_DIR", str(tmp_path / "data" / "logs"))
    monkeypatch.setenv("TG_STORAGE_EXPORTS_DIR", str(tmp_path / "data" / "exports"))
    monkeypatch.setenv("TG_DB_URL", f"sqlite+aiosqlite:///{db_file.as_posix()}")
    monkeypatch.setenv("TG_SECURITY_ADMIN_TOKEN", "phase2-admin-tok")
    monkeypatch.setenv("TG_SECURITY_MASTER_KEY", "phase2-master-key-32-chars-only!!")
    monkeypatch.setenv("TG_OBS_CAPTURE_PROMPTS", "false")
    reset_settings()
    mock_engine.reset()
    await close_database()
    await ensure_mock_provider_seeded()

    app = create_app()
    headers = {"Authorization": "Bearer phase2-admin-tok"}
    with TestClient(app) as client:
        # 1. Default privacy mode: raw prompt text NOT persisted in trace payload
        secret_prompt = "TOPSECRET_PROMPT_DO_NOT_CAPTURE"
        r_meta = client.post(
            "/v1/chat/completions",
            json={"model": "tg-mock", "messages": [{"role": "user", "content": secret_prompt}]},
            headers={"x-session-tag": "tr-sess-1"},
        )
        assert r_meta.status_code == 200

        traces = client.get("/api/v1/traces?session_tag=tr-sess-1", headers=headers).json()
        assert len(traces) == 1
        tr_detail = client.get(f"/api/v1/traces/{traces[0]['id']}", headers=headers).json()
        assert tr_detail["capture_mode"] == "redacted_metadata"
        assert secret_prompt not in json.dumps(tr_detail["redacted_request"])
        span_types = [s["span_type"] for s in tr_detail["spans"]]
        assert "ingress" in span_types and "routing" in span_types and "provider" in span_types

        # 2. Opt-in content capture redacts secrets & emails, records tool spans, and replays deterministically
        r_cap = client.post(
            "/v1/chat/completions",
            json={
                "model": "tg-mock",
                "messages": [
                    {
                        "role": "user",
                        "content": "tool: verify alice@example.com with sk-1234567890abcdefghijklmnop",
                    }
                ],
                "tools": [{"type": "function", "function": {"name": "audit_tool", "parameters": {}}}],
            },
            headers={"x-tokenguard-capture-content": "true", "x-session-tag": "tr-sess-2"},
        )
        assert r_cap.status_code == 200
        cap_list = client.get("/api/v1/traces?session_tag=tr-sess-2", headers=headers).json()
        assert len(cap_list) == 1
        cap_detail = client.get(f"/api/v1/traces/{cap_list[0]['id']}", headers=headers).json()
        assert cap_detail["capture_mode"] == "redacted_content"
        dumped_req = json.dumps(cap_detail["redacted_request"])
        assert "alice@example.com" not in dumped_req
        assert "sk-1234567890" not in dumped_req
        assert any(s["span_type"] == "tool" and s["name"] == "tool_call:audit_tool" for s in cap_detail["spans"])

        # Change mock response & replay captured request
        client.put("/api/v1/mock/config", headers=headers, json={"default_response": "replayed-v2-answer"})
        rep = client.post(
            f"/api/v1/traces/{cap_list[0]['id']}/replay",
            headers=headers,
            json={"override_body": {"model": "tg-mock", "messages": [{"role": "user", "content": "plain check"}]}},
        )
        assert rep.status_code == 200
        rep_json = rep.json()
        assert rep_json["replayed_text"] == "replayed-v2-answer"
        assert rep_json["differs"] is True
        replay_trace = client.get(f"/api/v1/traces/{rep_json['replay_trace_id']}", headers=headers).json()
        assert replay_trace["replay_source_trace_id"] == cap_list[0]["id"]

        # 3. API Eval run & persistence + Dashboard pages
        golden = Path(__file__).resolve().parents[2] / "examples" / "evaluation" / "tokenguard.eval.yaml"
        manifest = load_eval_manifest(golden)
        mock_engine.reset()
        eval_resp = client.post("/api/v1/evals/run", headers=headers, json=manifest)
        assert eval_resp.status_code == 200
        assert eval_resp.json()["status"] == "passed"
        assert len(client.get("/api/v1/evals", headers=headers).json()) >= 1

        assert client.get("/dashboard/traces").status_code == 200
        assert client.get("/dashboard/evals").status_code == 200

    await close_database()
