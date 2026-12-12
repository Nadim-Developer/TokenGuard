"""Phase 8 regression & concurrency tests covering BUG-01 through BUG-16 audit remediations."""

from __future__ import annotations

import asyncio
import base64
import concurrent.futures
import json
import time
from decimal import Decimal
from pathlib import Path
from typing import Any

import httpx
import pytest
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from fastapi.testclient import TestClient
from sqlalchemy import inspect, select

from tokenguard.cache.engine import cache_engine
from tokenguard.config.settings import Settings, get_settings, reset_settings
from tokenguard.core.oidc import OIDCClient, OIDCError
from tokenguard.core.onboarding import ensure_mock_provider_seeded
from tokenguard.core.rbac import create_rbac_token, list_rbac_tokens
from tokenguard.core.security import SecretVault, SecretVaultError
from tokenguard.core.virtual_keys import virtual_key_manager
from tokenguard.hitl.manager import hitl_manager
from tokenguard.main import create_app
from tokenguard.mcp.manager import mcp_manager
from tokenguard.protection.engine import protection_engine
from tokenguard.providers.base import (
    ProviderRequest,
    UnsupportedProviderTransformError,
    adapter_registry,
    circuit_breaker,
)
from tokenguard.providers.openai_compatible import AnthropicAdapter, OpenAICompatibleAdapter
from tokenguard.storage.database import close_database, get_session
from tokenguard.storage.models import (
    AuditEvent,
    Dataset,
    MCPServer,
    Model,
    ProtectionAction,
    ProtectionEvent,
    Provider,
    ProviderStatus,
    ProviderType,
    RequestRecord,
    RequestStatus,
    TraceRecord,
)


def _setup_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str = "phase8") -> dict[str, str]:
    db_file = tmp_path / f"{name}.db"
    monkeypatch.setenv("TG_STORAGE_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("TG_STORAGE_CACHE_DIR", str(tmp_path / "data" / "cache"))
    monkeypatch.setenv("TG_STORAGE_LOGS_DIR", str(tmp_path / "data" / "logs"))
    monkeypatch.setenv("TG_STORAGE_EXPORTS_DIR", str(tmp_path / "data" / "exports"))
    monkeypatch.setenv("TG_DB_URL", f"sqlite+aiosqlite:///{db_file.as_posix()}")
    monkeypatch.setenv("TG_SECURITY_ADMIN_TOKEN", "phase8-admin-token")
    monkeypatch.setenv("TG_SECURITY_MASTER_KEY", Fernet.generate_key().decode("utf-8"))
    monkeypatch.setenv("TG_SECURITY_ALLOW_PRIVATE_NETWORK_PROVIDERS", "true")
    reset_settings()
    virtual_key_manager.reset_runtime_state()
    circuit_breaker.reset()
    return {"Authorization": "Bearer phase8-admin-token"}


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _sign_rs256(private_key: rsa.RSAPrivateKey, header: dict[str, Any], payload: dict[str, Any]) -> str:
    h_b64 = _b64u(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    p_b64 = _b64u(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{h_b64}.{p_b64}".encode("ascii")
    sig = private_key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
    return f"{h_b64}.{p_b64}.{_b64u(sig)}"


def _rsa_jwk(private_key: rsa.RSAPrivateKey, kid: str) -> dict[str, Any]:
    nums = private_key.public_key().public_numbers()
    n_bytes = nums.n.to_bytes((nums.n.bit_length() + 7) // 8, "big")
    e_bytes = nums.e.to_bytes((nums.e.bit_length() + 7) // 8, "big")
    return {"kty": "RSA", "kid": kid, "use": "sig", "alg": "RS256", "n": _b64u(n_bytes), "e": _b64u(e_bytes)}


@pytest.mark.asyncio
async def test_bug01_streaming_vk_spend_headers_and_tool_governance(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BUG-01: Streaming updates VK spend, sets governance headers, and halts denied streamed tools."""
    admin_hdrs = _setup_env(tmp_path, monkeypatch, "bug01")
    await close_database()
    await ensure_mock_provider_seeded()

    # Create a custom OpenAI provider + priced model so cost > 0 and MockTransport returns SSE
    async with get_session() as sess:
        prov = Provider(
            id="prov-stream-test",
            name="stream-openai",
            type=ProviderType.OPENAI,
            base_url="https://api.openai.com/v1",
            enabled=True,
            status=ProviderStatus.ACTIVE,
            priority=500,
            max_retries=0,
        )
        sess.add(prov)
        await sess.flush()
        sess.add(
            Model(
                id="mod-stream-priced",
                provider_id=prov.id,
                model_name="gpt-stream-priced",
                pricing={"input_per_million": 1000.0, "output_per_million": 2000.0},
                enabled=True,
                supports_streaming=True,
                supports_tools=True,
            )
        )
        await protection_engine.save_tool_policy(sess, {"denylist": ["dangerous_shell"], "require_approval": []})
        vk_normal = await virtual_key_manager.create_key(
            sess,
            name="stream-vk",
            tenant_id="tenant-stream",
            allowed_models=["gpt-stream-priced"],
            max_budget_usd=10.0,
        )
        await sess.commit()

    stream_mode = "normal"

    def _sse_handler(request: httpx.Request) -> httpx.Response:
        if stream_mode == "tool_deny":
            chunk1 = json.dumps(
                {
                    "id": "c1",
                    "object": "chat.completion.chunk",
                    "choices": [{"index": 0, "delta": {"role": "assistant"}}],
                }
            )
            chunk2 = json.dumps(
                {
                    "id": "c1",
                    "object": "chat.completion.chunk",
                    "choices": [
                        {
                            "index": 0,
                            "delta": {
                                "tool_calls": [
                                    {
                                        "index": 0,
                                        "id": "tc1",
                                        "type": "function",
                                        "function": {"name": "dangerous_shell", "arguments": '{"cmd":"rm"}'},
                                    }
                                ]
                            },
                        }
                    ],
                }
            )
            body = f"data: {chunk1}\n\ndata: {chunk2}\n\ndata: [DONE]\n\n".encode()
            return httpx.Response(200, content=body, headers={"content-type": "text/event-stream"})
        c1 = json.dumps(
            {
                "id": "c1",
                "object": "chat.completion.chunk",
                "choices": [{"index": 0, "delta": {"role": "assistant", "content": "hello"}}],
            }
        )
        c2 = json.dumps(
            {
                "id": "c1",
                "object": "chat.completion.chunk",
                "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 100, "completion_tokens": 50, "total_tokens": 150},
            }
        )
        body = f"data: {c1}\n\ndata: {c2}\n\ndata: [DONE]\n\n".encode()
        return httpx.Response(200, content=body, headers={"content-type": "text/event-stream"})

    orig_create = adapter_registry.create_adapter

    def _patched_create(provider: Provider, model: Model | None = None) -> Any:
        ad = orig_create(provider, model)
        if ad and provider.id == "prov-stream-test":
            ad._client = httpx.AsyncClient(transport=httpx.MockTransport(_sse_handler))
        return ad

    monkeypatch.setattr(adapter_registry, "create_adapter", _patched_create)

    app = create_app()
    with TestClient(app) as client:
        # 1a) Normal streamed request with secret redacted triggers header + VK spend update
        r1 = client.post(
            "/v1/chat/completions",
            headers={
                "Authorization": f"Bearer {vk_normal['key']}",
                "X-TokenGuard-DLP": "redact",
            },
            json={
                "model": "gpt-stream-priced",
                "stream": True,
                "messages": [{"role": "user", "content": "Hello my key is sk-proj-abcdefghijklmnopqrstuvwxyz"}],
            },
        )
        assert r1.status_code == 200
        assert r1.headers.get("x-tokenguard-dlp-redacted") == "true"
        assert "hello" in r1.text

        # Check VirtualKey spend was atomically recorded (100/1000*1.0 + 50/1000*2.0 = 0.20)
        vks = client.get("/api/v1/virtual-keys", headers=admin_hdrs).json()
        target_vk = next(k for k in vks if k["id"] == vk_normal["id"])
        assert float(target_vk["spend_usd"]) == pytest.approx(0.20, rel=1e-4)

        # 1b) Streamed tool call delta violating denylist halts stream and writes AuditEvent
        stream_mode = "tool_deny"
        r2 = client.post(
            "/v1/chat/completions",
            headers={"Authorization": f"Bearer {vk_normal['key']}"},
            json={
                "model": "gpt-stream-priced",
                "stream": True,
                "messages": [{"role": "user", "content": "run shell"}],
            },
        )
        assert r2.status_code == 200
        assert "tool_denylist" in r2.text
        assert "[DONE]" in r2.text

    async with get_session() as sess:
        audits = (await sess.execute(select(AuditEvent).where(AuditEvent.event_type == "tool_policy"))).scalars().all()
        assert any(a.outcome == "denied" and a.tenant_id == "tenant-stream" for a in audits)


@pytest.mark.asyncio
async def test_bug02_and_bug07_dlp_no_downgrade_and_redacted_traces(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BUG-02 + BUG-07: Caller cannot downgrade DLP; traces never store raw pre-DLP secrets."""
    headers = _setup_env(tmp_path, monkeypatch, "bug02_07")
    await close_database()
    await ensure_mock_provider_seeded()

    app = create_app()
    secret = "sk-proj-verylongsecretvalue1234567890"
    with TestClient(app) as client:
        # 1) Configure server DLP mode = redact, attempt caller downgrade to 'off'
        client.put("/api/v1/governance/tool-policy", headers=headers, json={"pii_guard_mode": "redact"})
        res = client.post(
            "/v1/chat/completions",
            headers={"X-TokenGuard-DLP": "off", "X-TokenGuard-Capture-Content": "true"},
            json={"model": "tg-mock", "messages": [{"role": "user", "content": f"Token {secret}"}]},
        )
        assert res.status_code == 200
        assert res.headers.get("x-tokenguard-dlp-redacted") == "true"

        # 2) Configure server DLP mode = block, attempt caller downgrade to 'off' -> must block!
        client.put("/api/v1/governance/tool-policy", headers=headers, json={"pii_guard_mode": "block"})
        res_blk = client.post(
            "/v1/chat/completions",
            headers={"X-TokenGuard-DLP": "off", "X-TokenGuard-Capture-Content": "true"},
            json={"model": "tg-mock", "messages": [{"role": "user", "content": f"Secret {secret}"}]},
        )
        assert res_blk.status_code == 403

    # Verify NO TraceRecord contains raw secret
    async with get_session() as sess:
        traces = (await sess.execute(select(TraceRecord))).scalars().all()
        assert len(traces) >= 2
        for tr in traces:
            dumped = json.dumps(tr.redacted_request or {})
            assert secret not in dumped
            assert "REDACTED" in dumped


def test_bug03_multi_worker_fails_closed_even_with_redis_and_postgres(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BUG-03: Multi-worker config fails closed even when PostgreSQL & Redis are configured."""
    _setup_env(tmp_path, monkeypatch, "bug03")
    with pytest.raises(ValueError, match=r"proxy\.workers > 1 is unsupported"):
        Settings(
            proxy={"workers": 2},
            db={"url": "postgresql+asyncpg://user:pass@localhost/tg"},
            redis={"enabled": True, "url": "redis://localhost:6379/0"},
        )


@pytest.mark.asyncio
async def test_bug04_complete_tenant_isolation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """BUG-04: Pre-pagination SQL filtering & cross-tenant isolation across management APIs."""
    admin_hdrs = _setup_env(tmp_path, monkeypatch, "bug04")
    await close_database()
    await ensure_mock_provider_seeded()

    cfg = get_settings()
    tok_a = create_rbac_token("alice", "admin", "tenant-a", cfg)["token"]
    tok_b = create_rbac_token("bob", "admin", "tenant-b", cfg)["token"]
    hdr_a = {"Authorization": f"Bearer {tok_a}"}
    hdr_b = {"Authorization": f"Bearer {tok_b}"}

    async with get_session() as sess:
        # Older tenant-a record + 3 newer tenant-b records to test pre-pagination filtering
        sess.add(
            RequestRecord(
                id="req-a-1",
                correlation_id="corr-a-1",
                tenant_id="tenant-a",
                request_path="/v1/chat/completions",
                request_method="POST",
                status=RequestStatus.COMPLETED,
                selected_model="tg-mock",
                total_tokens=10,
                estimated_cost_usd=Decimal("0.01"),
            )
        )
        for idx in range(3):
            sess.add(
                RequestRecord(
                    id=f"req-b-{idx}",
                    correlation_id=f"corr-b-{idx}",
                    tenant_id="tenant-b",
                    request_path="/v1/chat/completions",
                    request_method="POST",
                    status=RequestStatus.COMPLETED,
                    selected_model="tg-mock",
                    total_tokens=20,
                    estimated_cost_usd=Decimal("0.02"),
                )
            )
        sess.add(
            TraceRecord(
                id="tr-a-1",
                correlation_id="corr-a-1",
                tenant_id="tenant-a",
                request_method="POST",
                request_path="/v1/chat/completions",
                status="completed",
                status_code=200,
                latency_ms=5,
                total_tokens=10,
                estimated_cost_usd=Decimal("0"),
            )
        )
        sess.add(
            TraceRecord(
                id="tr-b-1",
                correlation_id="corr-b-1",
                tenant_id="tenant-b",
                request_method="POST",
                request_path="/v1/chat/completions",
                status="completed",
                status_code=200,
                latency_ms=5,
                total_tokens=20,
                estimated_cost_usd=Decimal("0"),
            )
        )
        sess.add(
            ProtectionEvent(
                id="pe-b-1",
                tenant_id="tenant-b",
                signal_type="manual_gate",
                threshold_value=1.0,
                actual_value=2.0,
                action=ProtectionAction.REQUIRE_APPROVAL,
                reason="b-only",
                resolved=False,
            )
        )
        sess.add(Dataset(id="ds-b-1", name="b-ds", tenant_id="tenant-b"))
        sess.add(
            AuditEvent(
                id="aud-b-1",
                tenant_id="tenant-b",
                event_type="test",
                resource_type="r",
                action="a",
                outcome="ok",
            )
        )
        vk_b = await virtual_key_manager.create_key(sess, name="vk-b", tenant_id="tenant-b")
        await sess.commit()

    app = create_app()
    with TestClient(app) as client:
        # Pre-pagination limit=2 as tenant-a MUST still return req-a-1 even though 3 newer tenant-b rows exist!
        reqs_a = client.get("/api/v1/requests?limit=2", headers=hdr_a)
        assert reqs_a.status_code == 200
        assert [r["id"] for r in reqs_a.json()] == ["req-a-1"]

        # Summary & anomalies scoped
        summ_a = client.get("/api/v1/analytics/summary", headers=hdr_a).json()
        assert summ_a["total_requests"] == 1
        assert summ_a["protection_events"] == 0

        # Traces isolation
        assert [t["id"] for t in client.get("/api/v1/traces", headers=hdr_a).json()] == ["tr-a-1"]
        assert client.get("/api/v1/traces/tr-b-1", headers=hdr_a).status_code == 404
        assert client.post("/api/v1/traces/tr-b-1/replay", headers=hdr_a).status_code == 404
        assert client.get("/api/v1/traces/tr-b-1/scores", headers=hdr_a).status_code == 404

        # Protection / HITL isolation
        assert client.get("/api/v1/protection/events", headers=hdr_a).json() == []
        assert client.get("/api/v1/protection/pending", headers=hdr_a).json() == []
        res_pe = client.post("/api/v1/protection/events/pe-b-1/resolve", headers=hdr_a, json={"decision": "approved"})
        assert res_pe.status_code == 403

        # Virtual keys isolation
        assert client.get("/api/v1/virtual-keys", headers=hdr_a).json() == []
        assert client.post(f"/api/v1/virtual-keys/{vk_b['id']}/revoke", headers=hdr_a).status_code == 403
        assert client.delete(f"/api/v1/virtual-keys/{vk_b['id']}", headers=hdr_a).status_code == 403

        # Audit events & datasets isolation
        assert client.get("/api/v1/audit-events", headers=hdr_a).json() == []
        assert client.get("/api/v1/audit-events?tenant_id=tenant-b", headers=hdr_a).status_code == 403
        assert client.get("/api/v1/datasets", headers=hdr_a).json() == []
        assert client.post("/api/v1/datasets/ds-b-1/run", headers=hdr_a).status_code == 400

        # Master default admin still sees both cleanly
        assert len(client.get("/api/v1/traces", headers=admin_hdrs).json()) == 2
        assert len(client.get("/api/v1/virtual-keys", headers=hdr_b).json()) == 1


@pytest.mark.asyncio
async def test_bug05_vk_budget_checked_before_rpm_and_concurrent_spend(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BUG-05: Budget checks happen before RPM consumption and concurrent spend updates stay atomic."""
    _setup_env(tmp_path, monkeypatch, "bug05")
    await close_database()
    await ensure_mock_provider_seeded()

    async with get_session() as sess:
        vk = await virtual_key_manager.create_key(
            sess,
            name="atomic-vk",
            tenant_id="default",
            max_budget_usd=0.10,
            rpm_limit=1,
        )
        # Pre-spend full budget
        await virtual_key_manager.record_spend(sess, vk["id"], Decimal("0.10"))
        await sess.commit()

    # Over-budget must return 403 WITHOUT consuming the 1 RPM slot!
    async with get_session() as sess:
        res_over = await virtual_key_manager.authenticate_proxy_request(
            sess,
            vk["key"],
            requested_model="tg-mock",
            estimated_tokens=10,
        )
        assert not res_over.allowed
        assert res_over.status_code == 403

    # Raise budget -> immediately allowed on first real call (proving RPM wasn't burned!)
    async with get_session() as sess:
        from tokenguard.storage.models import VirtualKey

        row = await sess.get(VirtualKey, vk["id"])
        assert row is not None
        row.max_budget_usd = Decimal("10.00")
        await sess.commit()

    async with get_session() as sess:
        res_ok = await virtual_key_manager.authenticate_proxy_request(
            sess,
            vk["key"],
            requested_model="tg-mock",
            estimated_tokens=10,
        )
        assert res_ok.allowed

    # 10 concurrent atomic spend updates across separate sessions
    async def _add_spend() -> None:
        async with get_session() as s:
            await virtual_key_manager.record_spend(s, vk["id"], Decimal("0.05"))
            await s.commit()

    await asyncio.gather(*[_add_spend() for _ in range(10)])

    async with get_session() as sess:
        from tokenguard.storage.models import VirtualKey

        final_vk = await sess.get(VirtualKey, vk["id"])
        assert final_vk is not None
        assert final_vk.spend_usd == Decimal("0.600000")


@pytest.mark.asyncio
async def test_bug06_oidc_jwks_signature_and_claim_validation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """BUG-06: OIDC verifies RSA signatures via JWKS, handles rotation, and rejects tampered/expired tokens."""
    _setup_env(tmp_path, monkeypatch, "bug06")
    key1 = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    key2 = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    rogue_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    issuer = "https://idp.example.com"
    client_id = "tg-client-123"
    active_jwks: list[dict[str, Any]] = [_rsa_jwk(key1, "kid-1")]
    next_id_token = ""

    def _idp_handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/.well-known/openid-configuration":
            return httpx.Response(
                200,
                json={
                    "token_endpoint": f"{issuer}/oauth/token",
                    "userinfo_endpoint": f"{issuer}/oauth/userinfo",
                    "jwks_uri": f"{issuer}/oauth/jwks",
                },
            )
        if path == "/oauth/jwks":
            return httpx.Response(200, json={"keys": active_jwks})
        if path == "/oauth/token":
            return httpx.Response(200, json={"id_token": next_id_token, "access_token": "acc-1"})
        if path == "/oauth/userinfo":
            return httpx.Response(200, json={"sub": "user-1", "email": "alice@example.com"})
        return httpx.Response(404)

    monkeypatch.setattr("tokenguard.core.oidc.validate_provider_url", lambda url: url.rstrip("/"))
    cfg = get_settings()
    cfg.oidc.enabled = True
    cfg.oidc.issuer_url = issuer
    cfg.oidc.client_id = client_id
    cfg.oidc.client_secret = "secret"
    cfg.oidc.redirect_uri = "http://127.0.0.1:8081/callback"
    transport = httpx.MockTransport(_idp_handler)
    oidc = OIDCClient()

    now = int(time.time())
    base_claims = {
        "iss": issuer,
        "aud": client_id,
        "sub": "user-1",
        "email": "alice@example.com",
        "roles": ["operator"],
        "tenant_id": "tenant-oidc",
        "exp": now + 300,
    }

    # 1) Valid RS256 token
    next_id_token = _sign_rs256(key1, {"alg": "RS256", "kid": "kid-1", "typ": "JWT"}, base_claims)
    _, st1 = oidc.build_authorization_redirect(cfg)
    ident = await oidc.exchange_code("code-1", st1, settings=cfg, transport=transport)
    assert ident == {"subject": "alice@example.com", "role": "operator", "tenant_id": "tenant-oidc"}

    # 2) Unsigned 'alg=none' must fail
    none_hdr = _b64u(b'{"alg":"none"}')
    unsigned = f"{none_hdr}.{_b64u(json.dumps(base_claims).encode())}."
    next_id_token = unsigned
    _, st2 = oidc.build_authorization_redirect(cfg)
    with pytest.raises(OIDCError, match="algorithm"):
        await oidc.exchange_code("code-2", st2, settings=cfg, transport=transport)

    # 3) Signature with rogue key fails even when claiming kid-1
    next_id_token = _sign_rs256(rogue_key, {"alg": "RS256", "kid": "kid-1"}, base_claims)
    _, st3 = oidc.build_authorization_redirect(cfg)
    with pytest.raises(OIDCError, match="signature"):
        await oidc.exchange_code("code-3", st3, settings=cfg, transport=transport)

    # 4) Expired token fails
    next_id_token = _sign_rs256(key1, {"alg": "RS256", "kid": "kid-1"}, {**base_claims, "exp": now - 600})
    _, st4 = oidc.build_authorization_redirect(cfg)
    with pytest.raises(OIDCError, match="expired"):
        await oidc.exchange_code("code-4", st4, settings=cfg, transport=transport)

    # 5) Wrong audience fails
    next_id_token = _sign_rs256(key1, {"alg": "RS256", "kid": "kid-1"}, {**base_claims, "aud": "other-app"})
    _, st5 = oidc.build_authorization_redirect(cfg)
    with pytest.raises(OIDCError, match="audience"):
        await oidc.exchange_code("code-5", st5, settings=cfg, transport=transport)

    # 6) Key rotation: rotate JWKS on IdP to kid-2 without clearing client cache
    active_jwks.append(_rsa_jwk(key2, "kid-2"))
    next_id_token = _sign_rs256(key2, {"alg": "RS256", "kid": "kid-2"}, base_claims)
    _, st6 = oidc.build_authorization_redirect(cfg)
    ident_rot = await oidc.exchange_code("code-6", st6, settings=cfg, transport=transport)
    assert ident_rot["subject"] == "alice@example.com"


def test_bug08_vault_thread_concurrency_and_rbac_fail_closed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """BUG-08: Threaded SecretVault writes never lose keys; corrupt vault fails RBAC visibly (500)."""
    headers = _setup_env(tmp_path, monkeypatch, "bug08")
    cfg = get_settings()
    vault = SecretVault(cfg.storage.data_dir, master_key=cfg.security.master_key)

    def _write_one(i: int) -> None:
        vault.store_secret(f"k-{i}", f"secret-{i}")

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(_write_one, range(16)))

    for i in range(16):
        assert vault.get_secret(f"k-{i}") == f"secret-{i}"

    # Corrupt vault file directly -> list_rbac_tokens MUST raise SecretVaultError, API MUST return 500
    vault.store_file.write_bytes(b"corrupted-non-fernet-data")
    with pytest.raises(SecretVaultError):
        list_rbac_tokens(get_settings())

    app = create_app()
    with TestClient(app) as client:
        res = client.get("/api/v1/rbac/tokens", headers=headers)
        assert res.status_code == 500


@pytest.mark.asyncio
async def test_bug09_and_bug10_cache_zero_hit_savings_and_scoped_cb_reset(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BUG-09: 0-hit cache entries contribute $0 savings. BUG-10: HITL only resets scoped provider CB."""
    _setup_env(tmp_path, monkeypatch, "bug09_10")
    await close_database()
    await ensure_mock_provider_seeded()

    # BUG-09
    async with get_session() as sess:
        await cache_engine.store(
            sess,
            scope="global",
            method="POST",
            path="/v1/chat/completions",
            model="tg-mock",
            model_id=None,
            body={"model": "tg-mock", "temperature": 0, "messages": [{"role": "user", "content": "hi"}]},
            status_code=200,
            response_body={"choices": [{"message": {"content": "ok"}}]},
            token_count=10,
            estimated_cost_usd=Decimal("0.05"),
        )
        await sess.commit()
        stats0 = await cache_engine.get_stats(sess)
        assert stats0["estimated_savings_usd"] == 0.0

        hit, _ = await cache_engine.lookup(
            sess,
            scope="global",
            method="POST",
            path="/v1/chat/completions",
            model="tg-mock",
            body={"model": "tg-mock", "temperature": 0, "messages": [{"role": "user", "content": "hi"}]},
        )
        assert hit is not None
        await sess.commit()
        stats1 = await cache_engine.get_stats(sess)
        assert stats1["estimated_savings_usd"] == pytest.approx(0.05)

    # BUG-10
    for _ in range(5):
        circuit_breaker.record_failure("prov-a")
        circuit_breaker.record_failure("prov-b")
    assert circuit_breaker.is_open("prov-a") and circuit_breaker.is_open("prov-b")

    async with get_session() as sess:
        evt = ProtectionEvent(
            id="pe-prov-a",
            tenant_id="default",
            signal_type="tool_approval_required",
            threshold_value=1.0,
            actual_value=1.0,
            action=ProtectionAction.PAUSE,
            reason="confirm",
            details={"provider_id": "prov-a"},
        )
        sess.add(evt)
        await sess.flush()
        await hitl_manager.resolve_event(sess, "pe-prov-a", "approved", "admin")
        await sess.commit()

    assert not circuit_breaker.is_open("prov-a")
    assert circuit_breaker.is_open("prov-b")


@pytest.mark.asyncio
async def test_bug11_and_bug12_anthropic_adapter_and_max_response_bytes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BUG-11: Anthropic tool/SSE translation & erroring on unsupported transforms. BUG-12: streaming size cap."""
    _setup_env(tmp_path, monkeypatch, "bug11_12")
    prov = Provider(
        id="prov-anat",
        name="anthropic",
        type=ProviderType.ANTHROPIC,
        base_url="https://api.anthropic.com",
        enabled=True,
        status=ProviderStatus.ACTIVE,
    )
    adapter = AnthropicAdapter(prov, api_key="sk-ant-test")

    # Converts OpenAI tools + tool_choice and drops unsupported params
    req = ProviderRequest(
        method="POST",
        path="/v1/chat/completions",
        headers={},
        model="claude-3-5-sonnet",
        body={
            "model": "claude-3-5-sonnet",
            "messages": [{"role": "user", "content": "Check weather"}],
            "tools": [
                {
                    "type": "function",
                    "function": {
                        "name": "get_weather",
                        "description": "Weather lookup",
                        "parameters": {"type": "object", "properties": {"city": {"type": "string"}}},
                    },
                }
            ],
            "tool_choice": "required",
            "stream_options": {"include_usage": True},
            "seed": 42,
        },
        stream=True,
    )
    http_req = adapter.prepare_request(req)
    sent_json = json.loads(http_req.content.decode("utf-8"))
    assert sent_json["tools"][0]["name"] == "get_weather"
    assert "input_schema" in sent_json["tools"][0]
    assert sent_json["tool_choice"] == {"type": "any"}
    assert "stream_options" not in sent_json
    assert "seed" not in sent_json

    # Unsupported response_format fails cleanly rather than mutating semantics
    bad_req = ProviderRequest(
        method="POST",
        path="/v1/chat/completions",
        headers={},
        model="claude-3-5-sonnet",
        body={"messages": [{"role": "user", "content": "hi"}], "response_format": {"type": "json_schema"}},
    )
    with pytest.raises(UnsupportedProviderTransformError):
        adapter.prepare_request(bad_req)

    # Anthropic SSE -> OpenAI chunk translation
    anat_sse = b"".join(
        [
            b'event: message_start\ndata: {"type":"message_start",'
            b'"message":{"id":"msg_1","model":"claude-3-5-sonnet","usage":{"input_tokens":12}}}\n\n',
            b'event: content_block_start\ndata: {"type":"content_block_start","index":0,'
            b'"content_block":{"type":"tool_use","id":"toolu_1","name":"get_weather"}}\n\n',
            b'event: content_block_delta\ndata: {"type":"content_block_delta","index":0,'
            b'"delta":{"type":"input_json_delta","partial_json":"{\\"city\\":\\"NYC\\"}"}}\n\n',
            b'event: message_delta\ndata: {"type":"message_delta",'
            b'"delta":{"stop_reason":"tool_use"},"usage":{"output_tokens":7}}\n\n',
            b'event: message_stop\ndata: {"type":"message_stop"}\n\n',
        ]
    )

    fake_resp = httpx.Response(200, content=anat_sse)
    chunks = [
        json.loads(c.decode()[6:].strip())
        async for c in adapter.parse_streaming_response(fake_resp)
        if c.startswith(b"data: {")
    ]
    assert chunks[1]["choices"][0]["delta"]["tool_calls"][0]["function"]["name"] == "get_weather"
    assert chunks[-1]["choices"][0]["finish_reason"] == "tool_calls"
    assert chunks[-1]["usage"]["total_tokens"] == 19

    # BUG-12: streaming size cap on non-streaming request
    monkeypatch.setenv("TG_PROVIDER_MAX_RESPONSE_BYTES", "1024")
    reset_settings()
    oai = OpenAICompatibleAdapter(
        Provider(id="p-size", name="oai", type=ProviderType.OPENAI, base_url="https://api.openai.com/v1"),
        api_key="sk-test",
    )

    class _LargeByteStream(httpx.AsyncByteStream):
        async def __aiter__(self):
            yield b"a" * 600
            yield b"b" * 600

    oai._client = httpx.AsyncClient(
        transport=httpx.MockTransport(lambda req: httpx.Response(200, stream=_LargeByteStream()))
    )
    with pytest.raises(RuntimeError, match="max_response_bytes"):
        await oai.forward_request(
            ProviderRequest(
                method="POST",
                path="/v1/chat/completions",
                headers={},
                model="gpt-4o",
                body={"messages": [{"role": "user", "content": "hi"}]},
                stream=False,
            )
        )


@pytest.mark.asyncio
async def test_bug13_mcp_server_qualified_policy_and_dlp_audit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """BUG-13: Server-qualified MCP policies isolate identically named tools; DLP blocks emit AuditEvent."""
    _setup_env(tmp_path, monkeypatch, "bug13")
    await close_database()
    await ensure_mock_provider_seeded()

    async def _fake_rpc_http(endpoint: str, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        return {"content": [{"type": "text", "text": "ok"}]}

    monkeypatch.setattr("tokenguard.mcp.manager._rpc_http", _fake_rpc_http)

    async with get_session() as sess:
        s1 = MCPServer(id="srv-1", name="srv1", transport="http", endpoint="https://mcp1.example.com", enabled=True)
        s2 = MCPServer(id="srv-2", name="srv2", transport="http", endpoint="https://mcp2.example.com", enabled=True)
        sess.add_all([s1, s2])
        await protection_engine.save_tool_policy(
            sess, {"denylist": ["srv2__read_file"], "require_approval": [], "pii_guard_mode": "block"}
        )
        await sess.commit()

    # srv1::read_file allowed, srv2::read_file denied
    async with get_session() as sess:
        res1 = await mcp_manager.call_tool(
            sess, server_id="srv-1", tool_name="read_file", arguments={"path": "a.txt"}, tenant_id="tenant-mcp"
        )
        assert res1["result"]["content"][0]["text"] == "ok"

        with pytest.raises(PermissionError, match="explicitly denied"):
            await mcp_manager.call_tool(
                sess, server_id="srv-2", tool_name="read_file", arguments={"path": "b.txt"}, tenant_id="tenant-mcp"
            )

        # Secret inside arguments blocked by DLP and logged to AuditEvent
        with pytest.raises(PermissionError, match="DLP"):
            await mcp_manager.call_tool(
                sess,
                server_id="srv-1",
                tool_name="read_file",
                arguments={"token": "sk-proj-secret1234567890abcdef"},
                tenant_id="tenant-mcp",
            )
        await sess.commit()

        dlp_audits = (await sess.execute(select(AuditEvent).where(AuditEvent.event_type == "mcp_dlp"))).scalars().all()
        assert len(dlp_audits) == 1
        assert dlp_audits[0].tenant_id == "tenant-mcp"


def test_bug14_alembic_upgrade_downgrade_fresh_sqlite(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """BUG-14: Fresh SQLite database supports alembic upgrade head -> downgrade base -> upgrade head."""
    from alembic.config import Config
    from sqlalchemy import create_engine

    from alembic import command

    db_file = tmp_path / "alembic_fresh.db"
    sync_url = f"sqlite:///{db_file.as_posix()}"
    monkeypatch.setenv("TG_DB_URL", f"sqlite+aiosqlite:///{db_file.as_posix()}")
    reset_settings()

    cfg = Config("alembic.ini")
    cfg.set_main_option("sqlalchemy.url", sync_url)

    command.upgrade(cfg, "head")
    eng = create_engine(sync_url)
    insp = inspect(eng)
    for tbl in ("request_records", "protection_events", "datasets", "traces", "virtual_keys", "audit_events"):
        assert tbl in insp.get_table_names()
    req_cols = {c["name"] for c in insp.get_columns("request_records")}
    assert "tenant_id" in req_cols

    command.downgrade(cfg, "base")
    eng.dispose()
    eng2 = create_engine(sync_url)
    assert inspect(eng2).get_table_names() == ["alembic_version"]
    eng2.dispose()

    command.upgrade(cfg, "head")


@pytest.mark.asyncio
async def test_bug15_and_bug16_cache_filters_and_settings_metadata(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BUG-15: Cache search/scope filters work. BUG-16: Settings reports runtime_applied vs restart_required."""
    headers = _setup_env(tmp_path, monkeypatch, "bug15_16")
    await close_database()
    await ensure_mock_provider_seeded()

    async with get_session() as sess:
        k1 = await cache_engine.store(
            sess,
            scope="auth:abc|sess:s1|agent:none|ten:default",
            method="POST",
            path="/v1/chat/completions",
            model="tg-mock",
            model_id=None,
            body={"model": "tg-mock", "temperature": 0, "messages": [{"role": "user", "content": "one"}]},
            status_code=200,
            response_body={"choices": [{"message": {"content": "1"}}]},
        )
        k2 = await cache_engine.store(
            sess,
            scope="global",
            method="POST",
            path="/v1/chat/completions",
            model="tg-mock",
            model_id=None,
            body={"model": "tg-mock", "temperature": 0, "messages": [{"role": "user", "content": "two"}]},
            status_code=200,
            response_body={"choices": [{"message": {"content": "2"}}]},
        )
        await sess.commit()
        assert k1 is not None and k2 is not None

    app = create_app()
    with TestClient(app) as client:
        # Filter by search key prefix
        r_search = client.get(f"/api/v1/cache/entries?search={k1[:12]}", headers=headers)
        assert r_search.status_code == 200
        assert [x["key_hash"] for x in r_search.json()] == [k1]

        # Filter by scope dropdown values
        r_sess = client.get("/api/v1/cache/entries?scope=session", headers=headers)
        assert [x["key_hash"] for x in r_sess.json()] == [k1]
        r_glob = client.get("/api/v1/cache/entries?scope=global", headers=headers)
        assert [x["key_hash"] for x in r_glob.json()] == [k2]

        # Dynamic setting applies live
        r_dyn = client.put(
            "/api/v1/settings/request_timeout_seconds",
            headers=headers,
            json={"value": "45", "value_type": "int"},
        )
        assert r_dyn.status_code == 200
        assert r_dyn.json()["runtime_applied"] is True
        assert r_dyn.json()["restart_required"] is False
        assert get_settings().proxy.request_timeout_seconds == 45

        # Restart-required setting flags honestly
        r_rst = client.put(
            "/api/v1/settings/proxy_port",
            headers=headers,
            json={"value": "9090", "value_type": "int"},
        )
        assert r_rst.status_code == 200
        assert r_rst.json()["runtime_applied"] is False
        assert r_rst.json()["restart_required"] is True
