"""TokenGuard security primitives: secret vault, admin authentication, and URL validation."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import os
import secrets
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from cryptography.fernet import Fernet, InvalidToken
from fastapi import HTTPException, Request

from tokenguard.config.settings import Settings, get_settings


class SecretVault:
    """Fernet-encrypted local secret store for provider API keys and secrets."""

    def __init__(self, data_dir: Path, master_key: str | None = None) -> None:
        self.data_dir = data_dir
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.key_file = self.data_dir / ".master.key"
        self.store_file = self.data_dir / ".secrets.enc"
        self._fernet = Fernet(self._load_or_create_key(master_key))

    def _load_or_create_key(self, master_key: str | None) -> bytes:
        if master_key:
            return master_key.encode("utf-8")
        env_key = os.environ.get("TG_SECURITY_MASTER_KEY")
        if env_key:
            return env_key.encode("utf-8")
        if self.key_file.exists():
            return self.key_file.read_bytes().strip()
        key = Fernet.generate_key()
        self.key_file.write_bytes(key)
        try:
            os.chmod(self.key_file, 0o600)
        except OSError:
            pass
        return key

    def _read_store(self) -> dict[str, str]:
        if not self.store_file.exists():
            return {}
        try:
            raw = self.store_file.read_bytes()
            if not raw:
                return {}
            decrypted = self._fernet.decrypt(raw)
            data = json.loads(decrypted.decode("utf-8"))
            return data if isinstance(data, dict) else {}
        except (InvalidToken, json.JSONDecodeError, OSError):
            return {}

    def _write_store(self, data: dict[str, str]) -> None:
        payload = json.dumps(data, sort_keys=True).encode("utf-8")
        encrypted = self._fernet.encrypt(payload)
        self.store_file.write_bytes(encrypted)
        try:
            os.chmod(self.store_file, 0o600)
        except OSError:
            pass

    def store_secret(self, ref: str, plaintext: str) -> str:
        """Encrypt and persist a secret under the given reference ID."""
        if not plaintext:
            return ref
        data = self._read_store()
        data[ref] = plaintext
        self._write_store(data)
        return ref

    def get_secret(self, ref: str | None) -> str | None:
        """Retrieve a decrypted secret by reference ID."""
        if not ref:
            return None
        return self._read_store().get(ref)

    def delete_secret(self, ref: str | None) -> None:
        """Delete a stored secret if present."""
        if not ref:
            return
        data = self._read_store()
        if ref in data:
            del data[ref]
            self._write_store(data)

    def clear_all(self) -> None:
        """Remove all stored secrets."""
        if self.store_file.exists():
            self.store_file.unlink()


def get_vault(settings: Settings | None = None) -> SecretVault:
    """Build a SecretVault for the active settings."""
    cfg = settings or get_settings()
    return SecretVault(cfg.storage.data_dir, master_key=cfg.security.master_key or None)


def get_admin_token(settings: Settings | None = None) -> str:
    """Return configured admin token, or load/create a persistent local token."""
    cfg = settings or get_settings()
    if cfg.security.admin_token:
        return cfg.security.admin_token

    token_file = cfg.storage.data_dir / ".admin_token"
    cfg.storage.data_dir.mkdir(parents=True, exist_ok=True)
    if token_file.exists():
        existing = token_file.read_text(encoding="utf-8").strip()
        if existing:
            return existing

    token = secrets.token_urlsafe(32)
    token_file.write_text(token, encoding="utf-8")
    try:
        os.chmod(token_file, 0o600)
    except OSError:
        pass
    return token


def verify_admin_token(candidate: str | None, settings: Settings | None = None) -> bool:
    """Constant-time verification of an admin bearer/header token."""
    if not candidate:
        return False
    expected = get_admin_token(settings)
    return secrets.compare_digest(candidate.strip(), expected)


def create_session_cookie(settings: Settings | None = None, ttl_seconds: int = 86400) -> str:
    """Create a short-lived HMAC-signed admin session cookie value."""
    expected = get_admin_token(settings)
    expires = int(time.time()) + ttl_seconds
    nonce = secrets.token_hex(12)
    payload = f"{expires}:{nonce}"
    sig = hmac.new(expected.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{payload}:{sig}"


def verify_session_cookie(cookie_val: str | None, settings: Settings | None = None) -> bool:
    """Verify HMAC signature and expiry of an admin session cookie."""
    if not cookie_val:
        return False
    parts = cookie_val.split(":")
    if len(parts) != 3:
        return False
    expires_str, nonce, sig = parts
    try:
        expires = int(expires_str)
    except ValueError:
        return False
    if expires < int(time.time()):
        return False
    expected = get_admin_token(settings)
    payload = f"{expires_str}:{nonce}"
    expected_sig = hmac.new(expected.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()
    return secrets.compare_digest(sig, expected_sig)


async def require_admin(request: Request) -> None:
    """FastAPI dependency enforcing admin authentication on management APIs."""
    settings = get_settings()
    if not settings.security.require_admin_auth:
        return

    auth_header = request.headers.get("authorization", "")
    bearer_token = None
    if auth_header.lower().startswith("bearer "):
        bearer_token = auth_header[7:].strip()

    header_token = request.headers.get("x-admin-token")
    session_cookie = request.cookies.get("tg_admin_session")

    if (
        verify_admin_token(bearer_token, settings)
        or verify_admin_token(header_token, settings)
        or verify_session_cookie(session_cookie, settings)
    ):
        return

    raise HTTPException(
        status_code=401,
        detail="Unauthorized: valid admin token required",
        headers={"WWW-Authenticate": "Bearer"},
    )


def validate_provider_url(url: str, allow_private: bool | None = None) -> str:
    """Validate provider base URL scheme and block dangerous/metadata targets."""
    settings = get_settings()
    if allow_private is None:
        allow_private = settings.security.allow_private_network_providers

    parsed = urlparse(url.strip())
    if parsed.scheme not in ("http", "https"):
        raise ValueError("Provider base_url must use http or https")
    if not parsed.hostname:
        raise ValueError("Provider base_url must include a valid hostname")

    host = parsed.hostname.strip().lower()
    # Always block cloud metadata and unspecified hosts
    if host in ("0.0.0.0", "169.254.169.254", "metadata.google.internal"):
        raise ValueError(f"Blocked provider host: {host}")

    try:
        ip = ipaddress.ip_address(host)
        if ip.is_link_local or ip.is_multicast or ip.is_unspecified:
            raise ValueError(f"Blocked provider IP address: {host}")
        if not allow_private and (ip.is_private or ip.is_loopback or ip.is_reserved):
            raise ValueError("Private/loopback provider URLs are disabled by security policy")
    except ValueError as exc:
        if "Blocked" in str(exc) or "disabled by security policy" in str(exc):
            raise
        # Hostname (not an IP literal)
        if not allow_private and (host == "localhost" or host.endswith(".local")):
            raise ValueError("Localhost/private provider URLs are disabled by security policy")

    return url.strip().rstrip("/")


def hash_auth_scope(auth_header: str | None, session_tag: str | None = None, agent_tag: str | None = None) -> str:
    """Derive a non-reversible tenant/caller isolation scope hash for caching."""
    raw_auth = (auth_header or "anonymous").strip()
    auth_digest = hashlib.sha256(raw_auth.encode("utf-8")).hexdigest()[:16]
    session_part = (session_tag or "-").strip()[:64]
    agent_part = (agent_tag or "-").strip()[:64]
    return f"auth:{auth_digest}|sess:{session_part}|agent:{agent_part}"


def redact_secret_text(text: str) -> str:
    """Mask common token/key substrings inside free-form error or log strings."""
    if not text:
        return text
    import re

    patterns = [
        (r"Bearer\s+[A-Za-z0-9\-._~+/]+=*", "Bearer ***REDACTED***"),
        (r"\bsk-[A-Za-z0-9\-_]{10,}", "sk-***REDACTED***"),
        (r"\bgh[pousr]_[A-Za-z0-9]{10,}", "gh*_***REDACTED***"),
        (r"(api[_-]?key[\"':=\s]+)[^\s\"',;}]+", r"\1***REDACTED***"),
    ]
    masked = text
    for pattern, repl in patterns:
        masked = re.sub(pattern, repl, masked, flags=re.IGNORECASE)
    return masked
