"""Security tests covering vault encryption, admin auth, host binding, size/concurrency limits, and log redaction."""

from __future__ import annotations

import asyncio
from pathlib import Path

import httpx
import pytest
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient

from tokenguard.config.settings import Settings, reset_settings
from tokenguard.core.logging import redact_secrets
from tokenguard.core.security import SecretVault, hash_auth_scope, validate_provider_url
from tokenguard.main import create_app
from tokenguard.proxy.middleware import ConcurrencyLimitMiddleware, RequestSizeLimitMiddleware
from tokenguard.storage.database import close_database


def test_secret_vault_encrypts_at_rest(tmp_path: Path) -> None:
    vault = SecretVault(tmp_path)
    secret_val = "sk-test-super-secret-1234567890"
    vault.store_secret("prov:abc", secret_val)

    raw_bytes = (tmp_path / ".secrets.enc").read_bytes()
    assert b"sk-test-super-secret" not in raw_bytes
    assert vault.get_secret("prov:abc") == secret_val

    vault.delete_secret("prov:abc")
    assert vault.get_secret("prov:abc") is None


def test_validate_provider_url_blocks_dangerous_targets(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TG_STORAGE_DATA_DIR", str(tmp_path))
    reset_settings()

    with pytest.raises(ValueError):
        validate_provider_url("file:///etc/passwd")
    with pytest.raises(ValueError):
        validate_provider_url("http://169.254.169.254/latest/meta-data")
    with pytest.raises(ValueError):
        validate_provider_url("http://0.0.0.0:8000")
    with pytest.raises(ValueError):
        validate_provider_url("http://10.0.0.5:8000", allow_private=False)

    assert validate_provider_url("https://api.openai.com/v1/") == "https://api.openai.com/v1"
    reset_settings()


def test_settings_blocks_public_bind_when_localhost_only(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TG_PROXY_HOST", "0.0.0.0")
    monkeypatch.setenv("TG_SECURITY_BIND_LOCALHOST_ONLY", "true")
    reset_settings()
    with pytest.raises(ValueError, match="loopback"):
        Settings()
    reset_settings()


def test_redact_secrets_masks_keys_and_bearer_tokens(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TG_STORAGE_DATA_DIR", str(tmp_path))
    reset_settings()

    event = {
        "api_key": "sk-1234567890abcdef",
        "request_headers": {"authorization": "Bearer sk-abcdef1234567890"},
        "error": "Upstream failed with Bearer sk-xyz1234567890abcdef and gho_1234567890abcdef",
    }
    redacted = redact_secrets(None, "info", event)
    assert redacted["api_key"] == "***REDACTED***"
    assert redacted["request_headers"]["authorization"] == "***REDACTED***"
    assert "sk-xyz1234567890abcdef" not in redacted["error"]
    assert "gho_1234567890abcdef" not in redacted["error"]
    reset_settings()


def test_hash_auth_scope_isolates_callers() -> None:
    s1 = hash_auth_scope("Bearer user-a-token", session_tag="s1")
    s2 = hash_auth_scope("Bearer user-b-token", session_tag="s1")
    assert s1 != s2
    assert "user-a-token" not in s1


@pytest.mark.asyncio
async def test_admin_auth_and_settings_guardrails(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db_file = tmp_path / "sec.db"
    monkeypatch.setenv("TG_DB_URL", f"sqlite+aiosqlite:///{db_file.as_posix()}")
    monkeypatch.setenv("TG_STORAGE_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("TG_STORAGE_CACHE_DIR", str(tmp_path / "cache"))
    monkeypatch.setenv("TG_STORAGE_LOGS_DIR", str(tmp_path / "logs"))
    monkeypatch.setenv("TG_STORAGE_EXPORTS_DIR", str(tmp_path / "exports"))
    monkeypatch.setenv("TG_SECURITY_ADMIN_TOKEN", "admin-secret-xyz")

    await close_database()
    reset_settings()
    app = create_app()
    headers = {"Authorization": "Bearer admin-secret-xyz"}

    with TestClient(app) as client:
        # Unauthenticated rejected
        assert client.get("/api/v1/settings").status_code == 401
        assert client.post("/api/v1/admin/delete-all-data", json={}).status_code == 401

        # Cookie login flow
        bad_login = client.post("/api/v1/auth/login", json={"token": "wrong"})
        assert bad_login.status_code == 401
        good_login = client.post("/api/v1/auth/login", json={"token": "admin-secret-xyz"})
        assert good_login.status_code == 200
        assert client.get("/api/v1/settings").status_code == 200

        # Cannot disable bind_localhost_only or bind public host via API
        r_bind = client.put(
            "/api/v1/settings/bind_localhost_only",
            json={"value": "false", "value_type": "bool"},
            headers=headers,
        )
        assert r_bind.status_code == 403

        r_host = client.put(
            "/api/v1/settings/proxy_host",
            json={"value": "0.0.0.0", "value_type": "string"},
            headers=headers,
        )
        assert r_host.status_code == 400

        # Secret settings are masked on read
        r_put_sec = client.put(
            "/api/v1/settings/upstream_secret",
            json={"value": "super-secret-value", "value_type": "string", "is_secret": True},
            headers=headers,
        )
        assert r_put_sec.status_code == 200
        assert r_put_sec.json()["value"] == "***REDACTED***"
        assert client.get("/api/v1/settings", headers=headers).json()["upstream_secret"] == "***REDACTED***"

        # Provider API key is stored encrypted and never returned
        p_resp = client.post(
            "/api/v1/providers",
            json={
                "name": "test-openai",
                "type": "openai",
                "base_url": "https://api.openai.com/v1",
                "api_key": "sk-secret-provider-key-999999",
            },
            headers=headers,
        )
        assert p_resp.status_code == 201
        body = p_resp.json()
        assert body["has_api_key"] is True
        assert "sk-secret-provider-key" not in p_resp.text

    await close_database()
    reset_settings()


@pytest.mark.asyncio
async def test_request_size_and_concurrency_limits() -> None:
    app = FastAPI()

    @app.post("/echo")
    async def echo(request: Request) -> dict[str, str]:
        await request.body()
        await asyncio.sleep(0.05)
        return {"ok": "yes"}

    app.add_middleware(RequestSizeLimitMiddleware, max_size_mb=0)
    # Override max_size_bytes to 100 bytes for chunked test
    app.user_middleware[0].kwargs["max_size_mb"] = 1
    sized_app = RequestSizeLimitMiddleware(app, max_size_mb=1)
    sized_app.max_size_bytes = 50
    limited_app = ConcurrencyLimitMiddleware(sized_app, max_concurrent=1)

    transport = httpx.ASGITransport(app=limited_app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        # Chunked/streaming body without Content-Length exceeding 50 bytes -> 413
        async def big_gen():
            yield b"x" * 30
            yield b"y" * 30

        r_big = await client.post("/echo", content=big_gen())
        assert r_big.status_code == 413

        # Concurrent requests exceeding max_concurrent=1 -> one 200, one 429
        r1, r2 = await asyncio.gather(
            client.post("/echo", json={"a": 1}),
            client.post("/echo", json={"a": 2}),
        )
        statuses = sorted([r1.status_code, r2.status_code])
        assert statuses == [200, 429]
