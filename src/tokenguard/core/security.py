"""TokenGuard security primitives: vault integrity, admin auth, CSRF, rate limiting, and SSRF protection."""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import socket
import time
from collections import defaultdict, deque
from pathlib import Path
from urllib.parse import urlparse

from cryptography.fernet import Fernet, InvalidToken
from fastapi import HTTPException, Request

from tokenguard.config.settings import Settings, get_settings


class SecretVaultError(RuntimeError):
    """Raised when the encrypted SecretVault cannot be read or decrypted safely."""


class SecretVault:
    """Fernet-encrypted local secret store with atomic writes and corruption protection."""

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
        tmp_key = self.key_file.with_suffix(".key.tmp")
        tmp_key.write_bytes(key)
        with contextlib.suppress(OSError):
            tmp_key.chmod(0o600)
        tmp_key.replace(self.key_file)
        return key

    def _read_store(self) -> dict[str, str]:
        if not self.store_file.exists():
            return {}
        try:
            raw = self.store_file.read_bytes()
        except OSError as exc:
            raise SecretVaultError(f"Unable to read SecretVault file '{self.store_file}': {exc}") from exc

        if not raw:
            return {}

        try:
            decrypted = self._fernet.decrypt(raw)
        except InvalidToken as exc:
            raise SecretVaultError(
                f"Failed to decrypt SecretVault '{self.store_file}'. "
                "Verify TG_SECURITY_MASTER_KEY / .master.key or restore from backup. "
                "Existing vault file was preserved without overwriting."
            ) from exc

        try:
            data = json.loads(decrypted.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise SecretVaultError(
                f"Corrupted JSON payload in SecretVault '{self.store_file}': {exc}. "
                "Restore from backup; existing vault file was preserved."
            ) from exc

        if not isinstance(data, dict):
            raise SecretVaultError(f"Unexpected data structure in SecretVault '{self.store_file}'.")
        return {str(k): str(v) for k, v in data.items()}

    def _write_store(self, data: dict[str, str]) -> None:
        payload = json.dumps(data, sort_keys=True).encode("utf-8")
        encrypted = self._fernet.encrypt(payload)
        tmp_file = self.store_file.with_suffix(".enc.tmp")
        with tmp_file.open("wb") as handle:
            handle.write(encrypted)
            handle.flush()
            os.fsync(handle.fileno())
        with contextlib.suppress(OSError):
            tmp_file.chmod(0o600)
        tmp_file.replace(self.store_file)

    def store_secret(self, ref: str, plaintext: str) -> str:
        """Encrypt and atomically persist a secret without clobbering unreadable vaults."""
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
    tmp_file = token_file.with_suffix(".tmp")
    tmp_file.write_text(token, encoding="utf-8")
    with contextlib.suppress(OSError):
        tmp_file.chmod(0o600)
    tmp_file.replace(token_file)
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


_COOKIE_PARTS = 3
_WINDOW_SECONDS = 60.0
_MIN_PRINTABLE_ORD = 32


def verify_session_cookie(cookie_val: str | None, settings: Settings | None = None) -> bool:
    """Verify HMAC signature and expiry of an admin session cookie."""
    if not cookie_val:
        return False
    parts = cookie_val.split(":")
    if len(parts) != _COOKIE_PARTS:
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


class LoginRateLimiter:
    """Sliding-window brute-force limiter for admin login attempts."""

    def __init__(self) -> None:
        self._failures: dict[str, deque[float]] = defaultdict(deque)

    def check_allowed(self, client_key: str, max_failures: int) -> None:
        if max_failures <= 0:
            return
        now = time.monotonic()
        dq = self._failures[client_key]
        while dq and (now - dq[0]) > _WINDOW_SECONDS:
            dq.popleft()
        if len(dq) >= max_failures:
            raise HTTPException(
                status_code=429,
                detail="Too many failed login attempts; retry in 60 seconds",
                headers={"Retry-After": "60"},
            )

    def record_failure(self, client_key: str) -> None:
        self._failures[client_key].append(time.monotonic())

    def record_success(self, client_key: str) -> None:
        self._failures.pop(client_key, None)

    def reset(self) -> None:
        self._failures.clear()


login_rate_limiter = LoginRateLimiter()


def _default_port_for_scheme(scheme: str) -> int:
    return 443 if scheme == "https" else 80


def _parse_host_header(host_header: str, default_scheme: str) -> tuple[str, int]:
    """Parse HTTP Host header (supporting IPv6 literals and optional :port)."""
    raw = host_header.strip().lower()
    if not raw:
        return "", _default_port_for_scheme(default_scheme)
    parsed = urlparse(f"{default_scheme}://{raw}")
    hostname = (parsed.hostname or "").lower()
    port = parsed.port if parsed.port is not None else _default_port_for_scheme(default_scheme)
    return hostname, port


def _check_csrf_origin(request: Request) -> None:
    """Enforce strict same-origin validation (scheme, host, port) for cookie-auth mutations.

    Compatibility policy:
    - Safe read-only methods (GET, HEAD, OPTIONS) are exempt.
    - Non-browser API clients authenticating with `Authorization: Bearer <token>` or
      `X-Admin-Token` bypass cookie CSRF checks in `require_admin()`.
    - Cookie-authenticated state-changing requests (POST, PUT, PATCH, DELETE) MUST include
      a valid `Origin` header whose (scheme, hostname, port) exactly matches the request target.
    """
    if request.method.upper() in ("GET", "HEAD", "OPTIONS"):
        return

    origin = request.headers.get("origin")
    if not origin or origin.strip().lower() == "null":
        raise HTTPException(
            status_code=403,
            detail="Missing or null Origin header for cookie-authenticated state-changing request",
        )

    parsed_origin = urlparse(origin.strip())
    origin_scheme = parsed_origin.scheme.lower()
    origin_host = (parsed_origin.hostname or "").lower()
    if origin_scheme not in ("http", "https") or not origin_host:
        raise HTTPException(status_code=403, detail="Invalid Origin header")
    origin_port = parsed_origin.port if parsed_origin.port is not None else _default_port_for_scheme(origin_scheme)

    req_scheme = request.url.scheme.lower() or "http"
    host_header = request.headers.get("host", "")
    if host_header:
        req_host, req_port = _parse_host_header(host_header, req_scheme)
    else:
        req_host = (request.url.hostname or "").lower()
        req_port = request.url.port if request.url.port is not None else _default_port_for_scheme(req_scheme)

    if (origin_scheme, origin_host, origin_port) != (req_scheme, req_host, req_port):
        raise HTTPException(
            status_code=403,
            detail=(
                f"Cross-origin state-changing request rejected "
                f"(origin={origin_scheme}://{origin_host}:{origin_port}, "
                f"target={req_scheme}://{req_host}:{req_port})"
            ),
        )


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

    # Bearer / header-token clients are immune to ambient cookie CSRF
    if verify_admin_token(bearer_token, settings) or verify_admin_token(header_token, settings):
        return

    if verify_session_cookie(session_cookie, settings):
        _check_csrf_origin(request)
        return

    raise HTTPException(
        status_code=401,
        detail="Unauthorized: valid admin token required",
        headers={"WWW-Authenticate": "Bearer"},
    )


def _check_ip_safety(
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
    host_label: str,
    allow_private: bool,
) -> None:
    if ip.is_link_local or ip.is_multicast or ip.is_unspecified:
        raise ValueError(f"Blocked provider IP address: {host_label}")
    if not allow_private and (ip.is_private or ip.is_loopback or ip.is_reserved):
        raise ValueError("Private/loopback provider URLs are disabled by security policy")


def resolve_and_validate_host(
    host: str,
    port: int | None = None,
    allow_private: bool | None = None,
) -> list[str]:
    """Resolve host to all IPv4/IPv6 targets and reject if any answer is unsafe or DNS fails."""
    settings = get_settings()
    if allow_private is None:
        allow_private = settings.security.allow_private_network_providers

    clean_host = host.strip().lower()
    if clean_host in ("0.0.0.0", "169.254.169.254", "metadata.google.internal"):
        raise ValueError(f"Blocked provider host: {clean_host}")

    try:
        ip = ipaddress.ip_address(clean_host)
    except ValueError:
        ip = None

    if ip is not None:
        _check_ip_safety(ip, clean_host, allow_private)
        return [str(ip)]

    if not allow_private and (clean_host == "localhost" or clean_host.endswith((".local", ".internal"))):
        raise ValueError("Localhost/private provider URLs are disabled by security policy")

    try:
        infos = socket.getaddrinfo(clean_host, port or 443, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise ValueError(f"Failed to resolve provider hostname '{clean_host}': {exc}") from exc

    resolved_ips: list[str] = []
    for info in infos:
        addr_str = info[4][0].split("%")[0]
        resolved_ip = ipaddress.ip_address(addr_str)
        _check_ip_safety(resolved_ip, f"{clean_host} ({addr_str})", allow_private)
        if addr_str not in resolved_ips:
            resolved_ips.append(addr_str)

    if not resolved_ips:
        raise ValueError(f"No valid IP addresses resolved for provider hostname '{clean_host}'")
    return resolved_ips


def validate_provider_url(url: str, allow_private: bool | None = None) -> str:
    """Validate provider base URL scheme, userinfo, literal IPs, and DNS-resolved targets."""
    cleaned = url.strip()
    if any(ch.isspace() or ord(ch) < _MIN_PRINTABLE_ORD for ch in cleaned):
        raise ValueError("Provider base_url contains invalid whitespace or control characters")

    parsed = urlparse(cleaned)
    if parsed.scheme not in ("http", "https"):
        raise ValueError("Provider base_url must use http or https")
    if parsed.username or parsed.password:
        raise ValueError("Provider base_url must not contain embedded credentials")
    if not parsed.hostname:
        raise ValueError("Provider base_url must include a valid hostname")

    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    resolve_and_validate_host(parsed.hostname, port=port, allow_private=allow_private)
    return cleaned.rstrip("/")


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
