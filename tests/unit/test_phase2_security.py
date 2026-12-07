"""Phase 2 security regression tests: cookies, IPv6/proxy CSRF, TLS SNI SSRF, Vault rotation, CSP, log safety."""

from __future__ import annotations

import asyncio
import datetime as dt
import ipaddress
import json
import ssl
from pathlib import Path

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient

from tokenguard.config.settings import reset_settings
from tokenguard.core.logging import redact_secrets
from tokenguard.core.security import SecretVault, SecretVaultError, validate_provider_url
from tokenguard.main import create_app
from tokenguard.providers.base import SafeHTTPTransport
from tokenguard.providers.openai_compatible import OpenAICompatibleAdapter
from tokenguard.storage.database import close_database
from tokenguard.storage.models import Provider, ProviderStatus, ProviderType


def _write_self_signed_cert(cert_path: Path, key_path: Path, dns_names: list[str]) -> None:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, dns_names[0])])
    alt_names: list[x509.GeneralName] = [x509.DNSName(n) for n in dns_names]
    alt_names.append(x509.IPAddress(ipaddress.ip_address("127.0.0.1")))
    now = dt.datetime.now(dt.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName(alt_names), critical=False)
        .sign(private_key, hashes.SHA256())
    )
    key_path.write_bytes(
        private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))


@pytest.mark.asyncio
async def test_session_revocation_rotation_secure_cookie_and_ipv6_proxy_csrf(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_file = tmp_path / "phase2_auth.db"
    monkeypatch.setenv("TG_DB_URL", f"sqlite+aiosqlite:///{db_file.as_posix()}")
    monkeypatch.setenv("TG_STORAGE_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("TG_STORAGE_CACHE_DIR", str(tmp_path / "cache"))
    monkeypatch.setenv("TG_STORAGE_LOGS_DIR", str(tmp_path / "logs"))
    monkeypatch.setenv("TG_STORAGE_EXPORTS_DIR", str(tmp_path / "exports"))
    monkeypatch.setenv("TG_SECURITY_ADMIN_TOKEN", "phase2-admin-secret")
    monkeypatch.setenv("TG_SECURITY_TRUSTED_PROXIES", '["testclient","127.0.0.1"]')

    await close_database()
    reset_settings()
    app = create_app()

    # IPv6 + default port CSRF validation & cookie logout revocation
    with TestClient(app, base_url="http://[::1]:8080") as client:
        login = client.post("/api/v1/auth/login", json={"token": "phase2-admin-secret"})
        assert login.status_code == 200
        cookie_val = login.cookies.get("tg_admin_session")
        assert cookie_val
        assert "Secure" not in login.headers.get("set-cookie", "")

        # IPv6 same-origin succeeds
        ok = client.post(
            "/api/v1/protection/rules",
            json={"name": "ipv6-rule", "signal_type": "loop", "threshold": 5, "action": "warn"},
            headers={"Origin": "http://[::1]:8080"},
        )
        assert ok.status_code == 201

        # Cross-port IPv6 fails
        bad_port = client.post(
            "/api/v1/protection/rules",
            json={"name": "ipv6-bad-port", "signal_type": "loop", "threshold": 5, "action": "warn"},
            headers={"Origin": "http://[::1]:9090"},
        )
        assert bad_port.status_code == 403

        # Logout revokes nonce even if old cookie replayed manually
        logout = client.post(
            "/api/v1/auth/logout",
            headers={"Origin": "http://[::1]:8080"},
        )
        assert logout.status_code == 200
        client.cookies.set("tg_admin_session", cookie_val)
        replay = client.get("/api/v1/providers")
        assert replay.status_code == 401

    # Reverse-proxy HTTPS sets Secure flag & validates forwarded origin
    with TestClient(app, base_url="http://127.0.0.1:8080") as proxy_client:
        login_https = proxy_client.post(
            "/api/v1/auth/login",
            json={"token": "phase2-admin-secret"},
            headers={"X-Forwarded-Proto": "https", "X-Forwarded-Host": "guard.example.com"},
        )
        assert login_https.status_code == 200
        assert "Secure" in login_https.headers.get("set-cookie", "")

    # Over HTTPS client transport, the Secure cookie is stored and sent & default port :443 matches
    with TestClient(app, base_url="https://guard.example.com") as https_client:
        ok_login = https_client.post("/api/v1/auth/login", json={"token": "phase2-admin-secret"})
        assert ok_login.status_code == 200
        assert "Secure" in ok_login.headers.get("set-cookie", "")

        ok_fwd = https_client.post(
            "/api/v1/protection/rules",
            json={"name": "fwd-rule", "signal_type": "loop", "threshold": 5, "action": "warn"},
            headers={"Origin": "https://guard.example.com:443"},
        )
        assert ok_fwd.status_code == 201

        # Epoch rotation invalidates active sessions
        rot = https_client.post(
            "/api/v1/auth/rotate-sessions",
            headers={"Authorization": "Bearer phase2-admin-secret"},
        )
        assert rot.status_code == 200
        assert https_client.get("/api/v1/providers").status_code == 401

    await close_database()
    reset_settings()


@pytest.mark.asyncio
async def test_ssrf_private_blocked_by_default_loopback_allowed_redirect_blocked_and_tls_sni(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("TG_STORAGE_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.delenv("TG_SECURITY_ALLOW_PRIVATE_NETWORK_PROVIDERS", raising=False)
    monkeypatch.delenv("TG_SECURITY_ALLOW_LOOPBACK_PROVIDERS", raising=False)
    reset_settings()

    # Private RFC1918 network blocked by default, loopback Ollama allowed
    with pytest.raises(ValueError, match="disabled by security policy"):
        validate_provider_url("http://192.168.1.50:8000/v1")
    with pytest.raises(ValueError, match="disabled by security policy"):
        validate_provider_url("http://10.0.0.5:8000/v1")
    assert validate_provider_url("http://127.0.0.1:11434/v1") == "http://127.0.0.1:11434/v1"

    # Malformed hosts rejected
    for bad in ("http://", "https://user:pass@localhost/v1", "http://127.0.0.1\n/v1", "ftp://example.com/v1"):
        with pytest.raises(ValueError):
            validate_provider_url(bad)

    # Real local HTTPS TLS server verifies SNI + certificate hostname validation through SafeHTTPTransport
    cert_path = tmp_path / "srv.crt"
    key_path = tmp_path / "srv.key"
    _write_self_signed_cert(cert_path, key_path, ["localhost"])

    server_ssl = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ssl.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))

    async def handle_tls_http(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        req = await reader.read(4096)
        if b"/redirect" in req:
            writer.write(b"HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/\r\nContent-Length: 0\r\n\r\n")
        else:
            payload = json.dumps({"object": "list", "data": [{"id": "tls-ok"}]}).encode("utf-8")
            writer.write(
                b"HTTP/1.1 200 OK\r\n"
                b"Content-Type: application/json\r\n"
                + f"Content-Length: {len(payload)}\r\nConnection: close\r\n\r\n".encode("ascii")
                + payload
            )
        await writer.drain()
        writer.close()

    server = await asyncio.start_server(handle_tls_http, "127.0.0.1", 0, ssl=server_ssl)
    port = server.sockets[0].getsockname()[1]

    client_ssl = ssl.create_default_context(cafile=str(cert_path))
    assert client_ssl.check_hostname is True
    try:
        transport = SafeHTTPTransport(
            allow_private=False,
            allow_loopback=True,
            limits=httpx.Limits(max_connections=5),
            ssl_context=client_ssl,
        )
        async with httpx.AsyncClient(transport=transport, follow_redirects=False) as client:
            ok_resp = await client.get(f"https://localhost:{port}/v1/models")
            assert ok_resp.status_code == 200
            assert ok_resp.json()["data"][0]["id"] == "tls-ok"

            # Mismatched TLS hostname fails certificate verification
            with pytest.raises((httpx.ConnectError, ssl.SSLError)):
                await client.get(f"https://[::1]:{port}/v1/models")

        # Redirect blocking in ProviderAdapter.health_check
        prov = Provider(
            id="redir-prov",
            name="redir",
            type=ProviderType.CUSTOM,
            base_url=f"https://localhost:{port}/redirect",
            enabled=True,
            status=ProviderStatus.ACTIVE,
        )

        class _TLSLoopbackAdapter(OpenAICompatibleAdapter):
            async def get_client(self) -> httpx.AsyncClient:
                if self._client is None or self._client.is_closed:
                    t = SafeHTTPTransport(
                        allow_private=False,
                        allow_loopback=True,
                        limits=httpx.Limits(max_connections=5),
                        ssl_context=client_ssl,
                    )
                    self._client = httpx.AsyncClient(
                        base_url=self.provider.base_url,
                        transport=t,
                        follow_redirects=False,
                    )
                return self._client

        adapter = _TLSLoopbackAdapter(prov)
        healthy, err = await adapter.health_check()
        await adapter.close()
        assert healthy is False and err and "redirect" in err.lower()
    finally:
        server.close()
        await server.wait_closed()
        reset_settings()


def test_secret_vault_rotation_backup_restore_and_selective_delete(tmp_path: Path) -> None:
    from cryptography.fernet import Fernet

    k1 = Fernet.generate_key().decode("utf-8")
    k2 = Fernet.generate_key().decode("utf-8")
    (tmp_path / ".master.key").write_text(k1, encoding="utf-8")

    vault = SecretVault(tmp_path)
    vault.store_secret("prov:a", "sk-alpha-1111111111")
    vault.store_secret("prov:b", "sk-bravo-2222222222")

    backup = vault.export_backup(tmp_path / "vault.bak")
    vault.delete_secret("prov:a")
    assert vault.get_secret("prov:a") is None
    assert vault.get_secret("prov:b") == "sk-bravo-2222222222"

    # Rotate key cleanly preserves remaining secret
    count = vault.rotate_master_key(k2)
    assert count == 1
    assert SecretVault(tmp_path).get_secret("prov:b") == "sk-bravo-2222222222"

    # Backup encrypted with k1 fails restore under k2 without clobbering current store
    with pytest.raises(SecretVaultError):
        vault.restore_backup(backup)
    assert SecretVault(tmp_path).get_secret("prov:b") == "sk-bravo-2222222222"


@pytest.mark.asyncio
async def test_csp_modern_headers_and_log_injection_sanitization(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_file = tmp_path / "headers.db"
    monkeypatch.setenv("TG_DB_URL", f"sqlite+aiosqlite:///{db_file.as_posix()}")
    monkeypatch.setenv("TG_STORAGE_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("TG_STORAGE_CACHE_DIR", str(tmp_path / "cache"))
    monkeypatch.setenv("TG_STORAGE_LOGS_DIR", str(tmp_path / "logs"))
    monkeypatch.setenv("TG_STORAGE_EXPORTS_DIR", str(tmp_path / "exports"))
    monkeypatch.setenv("TG_SECURITY_ADMIN_TOKEN", "hdr-admin")

    await close_database()
    reset_settings()
    app = create_app()

    with TestClient(app) as client:
        resp = client.get(
            "/health",
            headers={"x-request-id": "req-1\r\nFAKE_LOG_LINE", "x-session-tag": "sess\nadmin=true"},
        )
        assert resp.status_code == 200
        assert "X-XSS-Protection" not in resp.headers
        assert "Content-Security-Policy" in resp.headers
        assert resp.headers.get("Permissions-Policy") == "camera=(), microphone=(), geolocation=()"
        assert "\r" not in resp.headers.get("x-request-id", "")
        assert "\n" not in resp.headers.get("x-request-id", "")

        dash = client.get("/dashboard/")
        assert dash.status_code == 200
        assert "nonce-" in dash.headers.get("Content-Security-Policy", "")

    redacted = redact_secrets(None, "info", {"event": "hello\r\nForged: admin Bearer sk-1234567890abcdef"})
    assert "\r" not in redacted["event"] and "\n" not in redacted["event"]
    assert "sk-1234567890abcdef" not in redacted["event"]

    await close_database()
    reset_settings()
