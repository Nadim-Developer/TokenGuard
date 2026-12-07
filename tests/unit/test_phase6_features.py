"""Phase 6 tests: RBAC, OIDC, metrics, scoped budgets/webhooks, policies, anomalies, plugins."""

from __future__ import annotations

import base64
import json
import uuid
from decimal import Decimal
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from tokenguard.config.settings import reset_settings
from tokenguard.core.observability import metrics_registry
from tokenguard.core.oidc import oidc_client
from tokenguard.main import create_app
from tokenguard.providers.base import ProviderAdapter, circuit_breaker
from tokenguard.providers.plugin import PluginLoadError, SampleEchoProviderPlugin, plugin_manager
from tokenguard.storage.database import close_database, get_session
from tokenguard.storage.models import RequestRecord, RequestStatus


@pytest.mark.asyncio
async def test_rbac_roles_tenant_isolation_and_oidc_login(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db_file = tmp_path / "phase6_rbac.db"
    monkeypatch.setenv("TG_DB_URL", f"sqlite+aiosqlite:///{db_file.as_posix()}")
    monkeypatch.setenv("TG_STORAGE_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("TG_STORAGE_CACHE_DIR", str(tmp_path / "cache"))
    monkeypatch.setenv("TG_STORAGE_LOGS_DIR", str(tmp_path / "logs"))
    monkeypatch.setenv("TG_STORAGE_EXPORTS_DIR", str(tmp_path / "exports"))
    monkeypatch.setenv("TG_SECURITY_ADMIN_TOKEN", "p6-super-admin")
    monkeypatch.setenv("TG_OIDC_ENABLED", "true")
    monkeypatch.setenv("TG_OIDC_ISSUER_URL", "http://127.0.0.1:19999/oidc")
    monkeypatch.setenv("TG_OIDC_CLIENT_ID", "tg-client")

    await close_database()
    reset_settings()
    metrics_registry.reset()
    app = create_app()
    admin_hdrs = {"Authorization": "Bearer p6-super-admin"}

    with TestClient(app) as client:
        # 1. Admin creates scoped viewer & operator RBAC tokens
        viewer = client.post(
            "/api/v1/rbac/tokens",
            json={"subject": "alice", "role": "viewer", "tenant_id": "acme"},
            headers=admin_hdrs,
        )
        assert viewer.status_code == 201
        v_hdrs = {"Authorization": f"Bearer {viewer.json()['token']}"}

        operator = client.post(
            "/api/v1/rbac/tokens",
            json={"subject": "bob", "role": "operator", "tenant_id": "acme"},
            headers=admin_hdrs,
        )
        assert operator.status_code == 201
        op_hdrs = {"Authorization": f"Bearer {operator.json()['token']}"}

        # Role enforcement: viewer reads OK, mutating ops -> 403
        assert client.get("/api/v1/auth/me", headers=v_hdrs).json()["role"] == "viewer"
        assert client.get("/api/v1/requests", headers=v_hdrs).status_code == 200
        assert client.post("/api/v1/cache/clear", headers=v_hdrs).status_code == 403
        assert (
            client.post("/api/v1/rbac/tokens", json={"subject": "x", "role": "admin"}, headers=v_hdrs).status_code
            == 403
        )

        # Operator can clear cache & pause/resume, but cannot delete-all-data or create settings/rbac tokens
        assert client.post("/api/v1/cache/clear", headers=op_hdrs).status_code == 200
        assert client.post("/api/v1/admin/delete-all-data", headers=op_hdrs).status_code == 403

        # RBAC token metadata list never exposes raw tokens
        tok_list = client.get("/api/v1/rbac/tokens", headers=admin_hdrs)
        assert tok_list.status_code == 200 and viewer.json()["token"] not in tok_list.text

        # 2. OIDC PKCE redirect + mocked code exchange callback -> cookie role = operator
        redir = client.get("/api/v1/auth/oidc/login", follow_redirects=False)
        assert redir.status_code == 302
        location = redir.headers["location"]
        assert "code_challenge=" in location
        state_val = location.split("state=")[1].split("&")[0]

        id_claims = (
            base64.urlsafe_b64encode(
                json.dumps(
                    {"sub": "sso-user", "email": "sso@acme.test", "roles": ["operator"], "tenant_id": "acme"}
                ).encode()
            )
            .rstrip(b"=")
            .decode()
        )
        fake_jwt = f"hdr.{id_claims}.sig"

        async def mock_exchange(*, code: str, state: str, settings=None, transport=None):  # noqa: ARG001
            oidc_client.consume_state(state)
            return {"subject": "sso@acme.test", "role": "operator", "tenant_id": "acme"}

        monkeypatch.setattr(oidc_client, "exchange_code", mock_exchange)
        cb = client.get(f"/api/v1/auth/oidc/callback?code=authcode-1&state={state_val}")
        assert cb.status_code == 200
        assert cb.json()["role"] == "operator"
        assert "set-cookie" in cb.headers
        assert fake_jwt not in str(cb.headers)

        # Viewer dashboard security fixes check: zero mock protection data, formatBytes defined, XSS escaped
        dash_idx = client.get("/dashboard/").text
        assert "mock for now" not in dash_idx
        assert "formatBytes" in dash_idx
        logs_html = client.get("/dashboard/logs").text
        assert "escapeHtml(h.name)" in logs_html

    await close_database()
    reset_settings()


@pytest.mark.asyncio
async def test_observability_budgets_alerts_policies_anomalies_and_plugins(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_file = tmp_path / "phase6_ops.db"
    monkeypatch.setenv("TG_DB_URL", f"sqlite+aiosqlite:///{db_file.as_posix()}")
    monkeypatch.setenv("TG_STORAGE_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("TG_STORAGE_CACHE_DIR", str(tmp_path / "cache"))
    monkeypatch.setenv("TG_STORAGE_LOGS_DIR", str(tmp_path / "logs"))
    monkeypatch.setenv("TG_STORAGE_EXPORTS_DIR", str(tmp_path / "exports"))
    monkeypatch.setenv("TG_SECURITY_ADMIN_TOKEN", "p6-ops-admin")

    await close_database()
    reset_settings()
    metrics_registry.reset()
    circuit_breaker.reset()

    async def fake_get_client(self: ProviderAdapter) -> httpx.AsyncClient:
        if self._client is None or self._client.is_closed:

            def handler(request: httpx.Request) -> httpx.Response:
                return httpx.Response(
                    200,
                    json={
                        "id": "chatcmpl-p6",
                        "object": "chat.completion",
                        "model": "gpt-4o-mini",
                        "choices": [
                            {"index": 0, "message": {"role": "assistant", "content": "secret-prompt-never-in-metrics"}}
                        ],
                        "usage": {"prompt_tokens": 20, "completion_tokens": 10, "total_tokens": 30, "cost": 0.05},
                    },
                )

            self._client = httpx.AsyncClient(
                base_url="http://127.0.0.1:11434/v1", transport=httpx.MockTransport(handler)
            )
        return self._client

    monkeypatch.setattr(ProviderAdapter, "get_client", fake_get_client)
    app = create_app()
    hdrs = {"Authorization": "Bearer p6-ops-admin"}

    with TestClient(app) as client:
        # 1. Register plugin safely & isolate broken plugin
        meta = plugin_manager.register_plugin(SampleEchoProviderPlugin())
        assert meta.name == "sample-echo"
        with pytest.raises(PluginLoadError):
            plugin_manager.register_plugin(object())
        assert any(p["name"] == "sample-echo" for p in client.get("/api/v1/plugins", headers=hdrs).json())

        # 2. Policy YAML preview, apply, effective, and rollback
        yaml_policy = """
version: "1.0"
routing_policies:
  - name: "yaml-cost-policy"
    conditions:
      model_prefix: "gpt-"
    candidates: []
    priority: 50
protection_rules:
  - name: "yaml-loop"
    signal_type: "loop"
    threshold: 8
    action: "warn"
cache:
  semantic_enabled: true
"""
        prev = client.post("/api/v1/policies/preview", json={"content": yaml_policy, "format": "yaml"}, headers=hdrs)
        assert prev.status_code == 200 and "yaml-cost-policy" in prev.json()["routing_policies_add_or_update"]

        applied = client.post("/api/v1/policies/apply", json={"content": yaml_policy, "format": "yaml"}, headers=hdrs)
        assert applied.status_code == 200
        ver_id = applied.json()["bundle_version_id"]

        eff = client.get("/api/v1/policies/effective", headers=hdrs).json()
        assert eff["cache"]["semantic_enabled"] is True

        rb = client.post(f"/api/v1/policies/rollback/{ver_id}", headers=hdrs)
        assert rb.status_code == 200
        assert client.get("/api/v1/policies/effective", headers=hdrs).json()["cache"]["semantic_enabled"] is False

        # 3. Provider + Proxy + Prometheus /metrics check (zero secret/prompt leakage)
        client.post(
            "/api/v1/providers",
            json={
                "name": "p6-local",
                "type": "custom",
                "base_url": "http://127.0.0.1:11434/v1",
                "api_key": "sk-topsecret-never-metrics",
            },
            headers=hdrs,
        )
        res = client.post(
            "/v1/chat/completions",
            json={"model": "gpt-4o-mini", "messages": [{"role": "user", "content": "SENSITIVE_PROMPT_TEXT"}]},
            headers={"x-tenant-id": "tenant-1", "x-agent-tag": "agent-z"},
        )
        assert res.status_code == 200

        prom = client.get("/metrics")
        assert prom.status_code == 200
        assert "tokenguard_requests_total" in prom.text
        assert "tokenguard_tokens_total" in prom.text
        assert "tokenguard_cost_usd_total" in prom.text
        assert "SENSITIVE_PROMPT_TEXT" not in prom.text
        assert "sk-topsecret-never-metrics" not in prom.text

        # 4. Scoped budget quota hard block + SSRF-checked webhook registration
        assert (
            client.put(
                "/api/v1/budgets/quotas",
                json={"scope_type": "agent", "scope_id": "agent-z", "soft_limit_usd": 0.01, "hard_limit_usd": 0.04},
                headers=hdrs,
            ).status_code
            == 200
        )
        assert (
            client.post(
                "/api/v1/alerts/webhooks",
                json={"name": "local-hook", "url": "http://127.0.0.1:19999/hook"},
                headers=hdrs,
            ).status_code
            == 201
        )
        bad_hook = client.post(
            "/api/v1/alerts/webhooks",
            json={"name": "ssrf-hook", "url": "http://169.254.169.254/latest"},
            headers=hdrs,
        )
        assert bad_hook.status_code == 400

        blocked = client.post(
            "/v1/chat/completions",
            json={"model": "gpt-4o-mini", "messages": [{"role": "user", "content": "second request blocked"}]},
            headers={"x-tenant-id": "tenant-1", "x-agent-tag": "agent-z"},
        )
        assert blocked.status_code == 403 and "Hard agent budget exceeded" in blocked.text

    # 5. Advisory statistical anomaly detection
    async with get_session() as session:
        for i, tok in enumerate((50, 55, 60, 5000)):
            session.add(
                RequestRecord(
                    id=str(uuid.uuid4()),
                    correlation_id=f"anom-{i}",
                    request_path="/v1/chat/completions",
                    request_method="POST",
                    status=RequestStatus.COMPLETED,
                    total_tokens=tok,
                    estimated_cost_usd=Decimal("0.001") if tok < 100 else Decimal("1.50"),
                )
            )
    with TestClient(app) as client:
        anom = client.get("/api/v1/analytics/anomalies?hours=24", headers=hdrs).json()
        assert anom["advisory"] is True
        assert anom["method"] == "statistical_heuristic"
        assert any(f["type"] == "token_spike" for f in anom["findings"])

    await close_database()
    reset_settings()
    circuit_breaker.reset()
