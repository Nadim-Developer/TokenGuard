"""Hardening regression tests: CSRF, DNS rebinding SSRF, SecretVault, SSE cancel, and concurrency."""

from __future__ import annotations

import asyncio
import json
import os
import socket
import uuid
from collections.abc import AsyncIterator
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from tokenguard.config.settings import reset_settings
from tokenguard.core.security import SecretVault, SecretVaultError, resolve_and_validate_host, validate_provider_url
from tokenguard.main import create_app
from tokenguard.providers.base import ProviderAdapter, SafeHTTPTransport, circuit_breaker
from tokenguard.providers.openai_compatible import OpenAICompatibleAdapter
from tokenguard.storage.database import close_database, get_session, init_database
from tokenguard.storage.models import (
    Provider,
    ProviderStatus,
    ProviderType,
    RequestRecord,
    RequestStatus,
    UsageEstimate,
)


@pytest.mark.asyncio
async def test_csrf_strict_origin_and_bearer_compatibility(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db_file = tmp_path / "csrf.db"
    monkeypatch.setenv("TG_DB_URL", f"sqlite+aiosqlite:///{db_file.as_posix()}")
    monkeypatch.setenv("TG_STORAGE_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("TG_STORAGE_CACHE_DIR", str(tmp_path / "cache"))
    monkeypatch.setenv("TG_STORAGE_LOGS_DIR", str(tmp_path / "logs"))
    monkeypatch.setenv("TG_STORAGE_EXPORTS_DIR", str(tmp_path / "exports"))
    monkeypatch.setenv("TG_SECURITY_ADMIN_TOKEN", "csrf-admin-secret")

    await close_database()
    reset_settings()
    app = create_app()

    with TestClient(app, base_url="http://127.0.0.1:8080") as client:
        # Bearer token API integration works without Origin header
        bearer_res = client.post(
            "/api/v1/protection/rules",
            json={"name": "bearer-rule", "signal_type": "loop", "threshold": 5, "action": "warn"},
            headers={"Authorization": "Bearer csrf-admin-secret"},
        )
        assert bearer_res.status_code == 201

        # Cookie login
        login = client.post("/api/v1/auth/login", json={"token": "csrf-admin-secret"})
        assert login.status_code == 200

        # Cookie GET allowed without Origin
        assert client.get("/api/v1/protection/rules").status_code == 200

        # Cookie state-changing POST with missing Origin -> 403
        missing_origin = client.post(
            "/api/v1/protection/rules",
            json={"name": "no-origin", "signal_type": "loop", "threshold": 5, "action": "warn"},
        )
        assert missing_origin.status_code == 403

        # Null Origin -> 403
        null_origin = client.post(
            "/api/v1/protection/rules",
            json={"name": "null-origin", "signal_type": "loop", "threshold": 5, "action": "warn"},
            headers={"Origin": "null"},
        )
        assert null_origin.status_code == 403

        # Cross-port Origin -> 403
        cross_port = client.post(
            "/api/v1/protection/rules",
            json={"name": "cross-port", "signal_type": "loop", "threshold": 5, "action": "warn"},
            headers={"Origin": "http://127.0.0.1:3000"},
        )
        assert cross_port.status_code == 403

        # Cross-scheme Origin -> 403
        cross_scheme = client.post(
            "/api/v1/protection/rules",
            json={"name": "cross-scheme", "signal_type": "loop", "threshold": 5, "action": "warn"},
            headers={"Origin": "https://127.0.0.1:8080"},
        )
        assert cross_scheme.status_code == 403

        # Cross-host Origin -> 403
        cross_host = client.post(
            "/api/v1/protection/rules",
            json={"name": "cross-host", "signal_type": "loop", "threshold": 5, "action": "warn"},
            headers={"Origin": "http://evil.example:8080"},
        )
        assert cross_host.status_code == 403

        # Exact same-origin (scheme + host + port) -> 201
        same_origin = client.post(
            "/api/v1/protection/rules",
            json={"name": "same-origin", "signal_type": "loop", "threshold": 5, "action": "warn"},
            headers={"Origin": "http://127.0.0.1:8080"},
        )
        assert same_origin.status_code == 201

    await close_database()
    reset_settings()


@pytest.mark.asyncio
async def test_dns_rebinding_mixed_answers_ipv4_ipv6_and_real_local_server(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("TG_STORAGE_DATA_DIR", str(tmp_path))
    reset_settings()

    # DNS failure is never silently ignored
    def fail_dns(host, port, proto=0):
        raise socket.gaierror(11001, "getaddrinfo failed")

    monkeypatch.setattr(socket, "getaddrinfo", fail_dns)
    with pytest.raises(ValueError, match="Failed to resolve"):
        validate_provider_url("https://nonexistent.invalid/v1", allow_private=False)

    # Mixed public + private IPv4/IPv6 DNS answers rejected
    def mixed_dns(host, port, proto=0):
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port)),
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("fe80::1", port, 0, 0)),
        ]

    monkeypatch.setattr(socket, "getaddrinfo", mixed_dns)
    with pytest.raises(ValueError, match="Blocked provider IP"):
        resolve_and_validate_host("mixed.example.com", 443, allow_private=False)

    # Pure public IPv4 + IPv6 accepted
    def public_dns(host, port, proto=0):
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port)),
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2606:4700:7::f3", port, 0, 0)),
        ]

    monkeypatch.setattr(socket, "getaddrinfo", public_dns)
    ips = resolve_and_validate_host("public.example.com", 443, allow_private=False)
    assert ips == ["93.184.216.34", "2606:4700:7::f3"]

    # Changing DNS response (DNS rebinding TOCTOU): passes initial check, fails at connect_tcp
    call_count = 0

    def rebinding_dns(host, port, proto=0):
        nonlocal call_count
        call_count += 1
        if call_count == 1:
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))]

    monkeypatch.setattr(socket, "getaddrinfo", rebinding_dns)
    assert (
        validate_provider_url("https://rebind.example.com/v1", allow_private=False) == "https://rebind.example.com/v1"
    )

    transport = SafeHTTPTransport(allow_private=False, limits=httpx.Limits(max_connections=5))
    assert transport._pool._ssl_context.check_hostname is True
    async with httpx.AsyncClient(transport=transport, follow_redirects=False) as client:
        with pytest.raises(httpx.ConnectError, match="disabled by security policy"):
            await client.get("https://rebind.example.com/v1/models")

    # Restore real socket.getaddrinfo and test real local asyncio TCP server (Ollama-style localhost provider)
    monkeypatch.undo()

    async def handle_local_http(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await reader.read(4096)
        payload = json.dumps({"object": "list", "data": [{"id": "llama3"}]}).encode("utf-8")
        writer.write(
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Type: application/json\r\n"
            + f"Content-Length: {len(payload)}\r\nConnection: close\r\n\r\n".encode("ascii")
            + payload
        )
        await writer.drain()
        writer.close()

    server = await asyncio.start_server(handle_local_http, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    try:
        prov = Provider(
            id="local-ollama",
            name="ollama",
            type=ProviderType.CUSTOM,
            base_url=f"http://127.0.0.1:{port}/v1",
            enabled=True,
            status=ProviderStatus.ACTIVE,
        )
        monkeypatch.setenv("TG_SECURITY_ALLOW_PRIVATE_NETWORK_PROVIDERS", "true")
        reset_settings()
        adapter = OpenAICompatibleAdapter(prov)
        healthy, err = await adapter.health_check()
        await adapter.close()
        assert healthy is True and err is None
    finally:
        server.close()
        await server.wait_closed()
        reset_settings()


def test_secret_vault_integrity_wrong_key_corrupt_empty_and_interrupted_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from cryptography.fernet import Fernet

    k1 = Fernet.generate_key().decode("utf-8")
    k2 = Fernet.generate_key().decode("utf-8")

    # Empty store file (0 bytes) initializes cleanly
    (tmp_path / ".secrets.enc").write_bytes(b"")
    v1 = SecretVault(tmp_path, master_key=k1)
    v1.store_secret("prov:1", "sk-first-secret")
    assert v1.get_secret("prov:1") == "sk-first-secret"
    original_bytes = (tmp_path / ".secrets.enc").read_bytes()

    # Wrong master key raises SecretVaultError on read AND write, never overwriting existing file
    v_wrong = SecretVault(tmp_path, master_key=k2)
    with pytest.raises(SecretVaultError, match="Failed to decrypt"):
        v_wrong.get_secret("prov:1")
    with pytest.raises(SecretVaultError, match="Failed to decrypt"):
        v_wrong.store_secret("prov:2", "sk-second-secret")
    assert (tmp_path / ".secrets.enc").read_bytes() == original_bytes

    # Original key still recovers prov:1 intact
    assert SecretVault(tmp_path, master_key=k1).get_secret("prov:1") == "sk-first-secret"

    # Interrupted atomic write (os.replace failure) preserves original store intact
    def fail_replace(src, dst):
        raise OSError("simulated crash during rename")

    monkeypatch.setattr(os, "replace", fail_replace)
    with pytest.raises(OSError, match="simulated crash"):
        v1.store_secret("prov:3", "sk-third-secret")
    monkeypatch.undo()
    assert SecretVault(tmp_path, master_key=k1).get_secret("prov:1") == "sk-first-secret"
    assert SecretVault(tmp_path, master_key=k1).get_secret("prov:3") is None

    # Corrupted ciphertext raises SecretVaultError and is not overwritten
    (tmp_path / ".secrets.enc").write_bytes(b"not-valid-fernet-ciphertext")
    with pytest.raises(SecretVaultError, match="Failed to decrypt"):
        v1.store_secret("prov:4", "sk-fourth")
    assert (tmp_path / ".secrets.enc").read_bytes() == b"not-valid-fernet-ciphertext"


@pytest.mark.asyncio
async def test_sse_cancellation_and_disconnect_accounting(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db_file = tmp_path / "sse_cancel.db"
    monkeypatch.setenv("TG_DB_URL", f"sqlite+aiosqlite:///{db_file.as_posix()}")
    monkeypatch.setenv("TG_STORAGE_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("TG_STORAGE_CACHE_DIR", str(tmp_path / "cache"))
    monkeypatch.setenv("TG_STORAGE_LOGS_DIR", str(tmp_path / "logs"))
    monkeypatch.setenv("TG_STORAGE_EXPORTS_DIR", str(tmp_path / "exports"))
    monkeypatch.setenv("TG_SECURITY_ADMIN_TOKEN", "cancel-token")

    await close_database()
    reset_settings()
    circuit_breaker.reset()

    async def fake_get_client(self: ProviderAdapter) -> httpx.AsyncClient:
        if self._client is None or self._client.is_closed:

            class CancelledAsyncStream(httpx.AsyncByteStream):
                async def __aiter__(self) -> AsyncIterator[bytes]:
                    yield b'data: {"choices":[{"delta":{"content":"First"}}]}\n\n'
                    raise asyncio.CancelledError

            def handler(request: httpx.Request) -> httpx.Response:
                return httpx.Response(
                    200,
                    stream=CancelledAsyncStream(),
                    headers={"content-type": "text/event-stream"},
                )

            self._client = httpx.AsyncClient(
                base_url=self.provider.base_url,
                transport=httpx.MockTransport(handler),
            )
        return self._client

    monkeypatch.setattr(ProviderAdapter, "get_client", fake_get_client)

    app = create_app()

    await init_database()
    async with get_session() as sess:
        sess.add(
            Provider(
                id="p-sse",
                name="sse-prov",
                type=ProviderType.OPENAI,
                base_url="http://127.0.0.1:9999/v1",
                enabled=True,
                status=ProviderStatus.ACTIVE,
            )
        )

    transport = httpx.ASGITransport(app=app)
    async with (
        httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8080") as client,
        client.stream(
            "POST",
            "/v1/chat/completions",
            json={"model": "gpt-4o-mini", "stream": True, "messages": [{"role": "user", "content": "hi"}]},
            headers={"x-session-tag": "cancel-sess"},
        ) as resp,
    ):
        chunks = [chunk async for chunk in resp.aiter_bytes()]
        assert b"First" in b"".join(chunks)

    async with get_session() as sess:
        rec = (await sess.execute(select(RequestRecord).where(RequestRecord.session_tag == "cancel-sess"))).scalar_one()
        assert rec.status == RequestStatus.FAILED
        assert rec.error_code == "CLIENT_DISCONNECTED"
        assert rec.completed_at is not None
        assert rec.response_metadata.get("usage_quality") == "partial"

        est = (await sess.execute(select(UsageEstimate).where(UsageEstimate.request_id == rec.id))).scalar_one()
        assert est.estimate_quality == "partial"

    # Also verify explicit Request.is_disconnected() == True mid-stream
    from fastapi import Request as FastAPIRequest

    async def fake_is_disconnected(self: FastAPIRequest) -> bool:
        return True

    monkeypatch.setattr(FastAPIRequest, "is_disconnected", fake_is_disconnected)
    async with (
        httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8080") as client,
        client.stream(
            "POST",
            "/v1/chat/completions",
            json={"model": "gpt-4o-mini", "stream": True, "messages": [{"role": "user", "content": "hi"}]},
            headers={"x-session-tag": "disconnect-sess"},
        ) as resp,
    ):
        _ = [chunk async for chunk in resp.aiter_bytes()]

    async with get_session() as sess:
        rec2 = (
            await sess.execute(select(RequestRecord).where(RequestRecord.session_tag == "disconnect-sess"))
        ).scalar_one()
        assert rec2.status == RequestStatus.FAILED
        assert rec2.error_code == "CLIENT_DISCONNECTED"
        assert rec2.response_metadata.get("usage_quality") == "partial"

    await close_database()
    reset_settings()


@pytest.mark.asyncio
async def test_concurrent_sqlite_writes_succeed_without_lock_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_file = tmp_path / "conc.db"
    monkeypatch.setenv("TG_DB_URL", f"sqlite+aiosqlite:///{db_file.as_posix()}")
    monkeypatch.setenv("TG_STORAGE_DATA_DIR", str(tmp_path / "data"))

    await close_database()
    reset_settings()
    await init_database()

    async def write_record(idx: int) -> None:
        async with get_session() as session:
            session.add(
                RequestRecord(
                    id=str(uuid.uuid4()),
                    correlation_id=f"corr-conc-{idx}",
                    session_tag=f"sess-{idx % 3}",
                    request_path="/v1/chat/completions",
                    request_method="POST",
                    status=RequestStatus.COMPLETED,
                )
            )

    await asyncio.gather(*(write_record(i) for i in range(15)))

    async with get_session() as session:
        rows = (await session.execute(select(RequestRecord))).scalars().all()
        assert len(rows) == 15

    await close_database()
    reset_settings()
