"""Smoke tests for TokenGuard configuration, SQLAlchemy 1.4 models, and FastAPI routes."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from tokenguard.config.settings import StorageSettings, reset_settings
from tokenguard.main import create_app
from tokenguard.storage.database import close_database
from tokenguard.storage.models import Base


def test_storage_settings_resolves_string_paths(tmp_path: Path) -> None:
    storage = StorageSettings(
        data_dir=str(tmp_path / "data"),
        cache_dir=str(tmp_path / "cache"),
        logs_dir=str(tmp_path / "logs"),
        exports_dir=str(tmp_path / "exports"),
    )
    assert storage.data_dir == (tmp_path / "data").resolve()
    assert storage.cache_dir == (tmp_path / "cache").resolve()
    assert storage.logs_dir == (tmp_path / "logs").resolve()
    assert storage.exports_dir == (tmp_path / "exports").resolve()


def test_sqlalchemy_14_metadata_tables() -> None:
    expected_tables = {
        "providers",
        "models",
        "routing_policies",
        "request_records",
        "usage_estimates",
        "protection_events",
        "cache_entries",
        "settings",
        "agent_sessions",
    }
    assert expected_tables.issubset(set(Base.metadata.tables.keys()))
    assert "metadata" in Base.metadata.tables["agent_sessions"].columns


@pytest.mark.asyncio
async def test_app_endpoints_with_temp_db(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db_file = tmp_path / "test_tokenguard.db"
    monkeypatch.setenv("TG_DB_URL", f"sqlite+aiosqlite:///{db_file.as_posix()}")
    monkeypatch.setenv("TG_STORAGE_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("TG_STORAGE_CACHE_DIR", str(tmp_path / "cache"))
    monkeypatch.setenv("TG_STORAGE_LOGS_DIR", str(tmp_path / "logs"))
    monkeypatch.setenv("TG_STORAGE_EXPORTS_DIR", str(tmp_path / "exports"))
    monkeypatch.setenv("TG_SECURITY_ADMIN_TOKEN", "test-smoke-admin-token")

    await close_database()
    reset_settings()
    app = create_app()
    headers = {"Authorization": "Bearer test-smoke-admin-token"}

    with TestClient(app) as client:
        health = client.get("/health")
        assert health.status_code == 200
        assert health.json()["status"] == "healthy"

        dashboard = client.get("/dashboard/")
        assert dashboard.status_code == 200
        assert "TokenGuard" in dashboard.text

        unauth = client.get("/api/v1/providers")
        assert unauth.status_code == 401

        providers = client.get("/api/v1/providers", headers=headers)
        assert providers.status_code == 200
        assert providers.json() == []

        summary = client.get("/api/v1/analytics/summary", headers=headers)
        assert summary.status_code == 200
        assert summary.json()["total_requests"] == 0

    await close_database()
    reset_settings()
