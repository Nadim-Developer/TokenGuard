"""TokenGuard security primitives: vault integrity, admin auth, CSRF, rate limiting, and SSRF protection."""

from __future__ import annotations

import base64
import contextlib
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import socket
import threading
import time
from collections import defaultdict, deque
from collections.abc import Callable, Coroutine
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlparse

from cryptography.fernet import Fernet, InvalidToken
from fastapi import HTTPException, Request

from tokenguard.config.settings import Settings, get_settings


class SecretVaultError(RuntimeError):
    """Raised when the encrypted SecretVault cannot be read, decrypted, or rotated safely."""


_VAULT_LOCK = threading.RLock()


def sanitize_log_text(value: str | None, max_len: int = 200) -> str | None:
    """Strip CR/LF and non-printable control characters and bound length to prevent log injection."""
    if value is None:
        return None
    cleaned = "".join(ch for ch in str(value) if ch >= " " and ch != "\x7f")
    return cleaned[:max_len]


def _write_atomic_bytes(target: Path, data: bytes) -> None:
    """Atomically write bytes with 0o600 permissions and guaranteed temp-file cleanup."""
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = target.with_name(f".{target.name}.{secrets.token_hex(4)}.tmp")
    try:
        with tmp_path.open("wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        with contextlib.suppress(OSError):
            tmp_path.chmod(0o600)
        tmp_path.replace(target)
    finally:
        with contextlib.suppress(OSError):
            if tmp_path.exists():
                tmp_path.unlink()


class SecretVault:
    """Fernet-encrypted local secret store with atomic writes, rotation, backup/restore, and corruption protection."""

    def __init__(self, data_dir: Path, master_key: str | None = None) -> None:
        self.data_dir = data_dir
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.key_file = self.data_dir / ".master.key"
        self.store_file = self.data_dir / ".secrets.enc"
        self._env_or_explicit_key = bool(master_key or os.environ.get("TG_SECURITY_MASTER_KEY"))
        try:
            self._fernet = Fernet(self._load_or_create_key(master_key))
        except Exception as exc:
            raise SecretVaultError("Invalid SecretVault master key configuration") from exc

    def _load_or_create_key(self, master_key: str | None) -> bytes:
        if master_key:
            return master_key.encode("utf-8")
        env_key = os.environ.get("TG_SECURITY_MASTER_KEY")
        if env_key:
            return env_key.encode("utf-8")
        if self.key_file.exists():
            return self.key_file.read_bytes().strip()
        key = Fernet.generate_key()
        _write_atomic_bytes(self.key_file, key)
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
        _write_atomic_bytes(self.store_file, encrypted)

    def store_secret(self, ref: str, plaintext: str) -> str:
        """Encrypt and atomically persist a secret without clobbering unreadable vaults."""
        if not plaintext:
            return ref
        with _VAULT_LOCK:
            data = self._read_store()
            data[ref] = plaintext
            self._write_store(data)
        return ref

    def get_secret(self, ref: str | None) -> str | None:
        """Retrieve a decrypted secret by reference ID."""
        if not ref:
            return None
        with _VAULT_LOCK:
            return self._read_store().get(ref)

    def delete_secret(self, ref: str | None) -> None:
        """Delete a stored secret if present, preserving unrelated secrets."""
        if not ref:
            return
        with _VAULT_LOCK:
            data = self._read_store()
            if ref in data:
                del data[ref]
                self._write_store(data)

    def rotate_master_key(self, new_master_key: str) -> int:
        """Re-encrypt all secrets using a new Fernet master key without corrupting existing data."""
        if self._env_or_explicit_key and os.environ.get("TG_SECURITY_MASTER_KEY"):
            raise SecretVaultError(
                "Cannot rotate file-backed master key while TG_SECURITY_MASTER_KEY is set in environment"
            )
        try:
            new_fernet = Fernet(new_master_key.encode("utf-8"))
        except Exception as exc:
            raise SecretVaultError("Invalid new Fernet master key provided for rotation") from exc

        with _VAULT_LOCK:
            data = self._read_store()
            payload = json.dumps(data, sort_keys=True).encode("utf-8")
            re_encrypted = new_fernet.encrypt(payload)
            _write_atomic_bytes(self.key_file, new_master_key.strip().encode("utf-8"))
            _write_atomic_bytes(self.store_file, re_encrypted)
            self._fernet = new_fernet
            return len(data)

    def export_backup(self, dest_path: Path) -> Path:
        """Verify vault integrity and write an encrypted backup snapshot."""
        with _VAULT_LOCK:
            self._read_store()
            raw = self.store_file.read_bytes() if self.store_file.exists() else b""
            _write_atomic_bytes(dest_path, raw)
            return dest_path

    def restore_backup(self, src_path: Path) -> int:
        """Validate backup decryptability before atomically restoring the vault store."""
        if not src_path.exists():
            raise SecretVaultError(f"SecretVault backup file not found: '{src_path}'")
        with _VAULT_LOCK:
            try:
                raw = src_path.read_bytes()
                decrypted = self._fernet.decrypt(raw) if raw else b"{}"
                parsed = json.loads(decrypted.decode("utf-8"))
            except (OSError, InvalidToken, UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise SecretVaultError("Backup file cannot be decrypted or parsed with active master key") from exc
            if not isinstance(parsed, dict):
                raise SecretVaultError("Backup file contains unexpected payload structure")
            _write_atomic_bytes(self.store_file, raw)
            return len(parsed)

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
    _write_atomic_bytes(token_file, token.encode("utf-8"))
    return token


def verify_admin_token(candidate: str | None, settings: Settings | None = None) -> bool:
    """Constant-time verification of an admin bearer/header token."""
    if not candidate:
        return False
    expected = get_admin_token(settings)
    return secrets.compare_digest(candidate.strip(), expected)


_revoked_nonces: set[str] = set()
_revoked_lock = threading.Lock()
_MAX_REVOKED_NONCES = 10000


def get_session_epoch(settings: Settings | None = None) -> str:
    """Load persistent session epoch identifier used for global session revocation."""
    cfg = settings or get_settings()
    epoch_file = cfg.storage.data_dir / ".session_epoch"
    if epoch_file.exists():
        val = epoch_file.read_text(encoding="utf-8").strip()
        if val:
            return val
    epoch = "1"
    _write_atomic_bytes(epoch_file, epoch.encode("utf-8"))
    return epoch


def rotate_session_epoch(settings: Settings | None = None) -> str:
    """Rotate persistent session epoch to revoke all previously issued session cookies."""
    cfg = settings or get_settings()
    epoch_file = cfg.storage.data_dir / ".session_epoch"
    new_epoch = secrets.token_hex(8)
    _write_atomic_bytes(epoch_file, new_epoch.encode("utf-8"))
    with _revoked_lock:
        _revoked_nonces.clear()
    return new_epoch


def revoke_session_cookie(cookie_val: str | None) -> None:
    """Invalidate a specific session cookie nonce on explicit logout."""
    if not cookie_val:
        return
    parts = cookie_val.split(":")
    if len(parts) == _COOKIE_PARTS:
        with _revoked_lock:
            if len(_revoked_nonces) > _MAX_REVOKED_NONCES:
                _revoked_nonces.clear()
            _revoked_nonces.add(parts[2])


def _encode_principal_meta(subject: str, role: str, tenant_id: str) -> str:
    raw = json.dumps({"s": subject[:100], "r": role, "t": tenant_id[:64]}, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii")


def _decode_principal_meta(meta_b64: str) -> tuple[str, Literal["admin", "operator", "viewer"], str] | None:
    try:
        raw = base64.urlsafe_b64decode(meta_b64.encode("ascii"))
        parsed = json.loads(raw.decode("utf-8"))
        if not isinstance(parsed, dict):
            return None
        role_val = parsed.get("r", "viewer")
        role: Literal["admin", "operator", "viewer"] = (
            role_val if role_val in ("admin", "operator", "viewer") else "viewer"
        )
        return str(parsed.get("s", "admin")), role, str(parsed.get("t", "default"))
    except (ValueError, json.JSONDecodeError):
        return None


def create_session_cookie(
    settings: Settings | None = None,
    ttl_seconds: int | None = None,
    subject: str = "admin",
    role: Literal["admin", "operator", "viewer"] = "admin",
    tenant_id: str = "default",
) -> str:
    """Create a short-lived HMAC-signed session cookie bound to active session epoch and principal metadata."""
    cfg = settings or get_settings()
    expected = get_admin_token(cfg)
    effective_ttl = ttl_seconds if ttl_seconds is not None else cfg.security.session_ttl_seconds
    expires = int(time.time()) + effective_ttl
    epoch = get_session_epoch(cfg)
    nonce = secrets.token_hex(12)
    meta = _encode_principal_meta(subject, role, tenant_id)
    payload = f"{expires}:{epoch}:{nonce}:{meta}"
    sig = hmac.new(expected.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{payload}:{sig}"


_COOKIE_PARTS = 5
_WINDOW_SECONDS = 60.0
_MIN_PRINTABLE_ORD = 32


def extract_session_principal(
    cookie_val: str | None,
    settings: Settings | None = None,
) -> tuple[str, Literal["admin", "operator", "viewer"], str] | None:
    """Verify HMAC signature, epoch, revocation, and expiry; return (subject, role, tenant_id) or None."""
    if not cookie_val:
        return None
    parts = cookie_val.split(":")
    if len(parts) != _COOKIE_PARTS:
        return None
    expires_str, epoch, nonce, meta_b64, sig = parts
    try:
        expires = int(expires_str)
    except ValueError:
        return None
    if expires < int(time.time()):
        return None

    cfg = settings or get_settings()
    if not secrets.compare_digest(epoch, get_session_epoch(cfg)):
        return None
    with _revoked_lock:
        if nonce in _revoked_nonces:
            return None

    expected = get_admin_token(cfg)
    payload = f"{expires_str}:{epoch}:{nonce}:{meta_b64}"
    expected_sig = hmac.new(expected.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()
    if not secrets.compare_digest(sig, expected_sig):
        return None
    return _decode_principal_meta(meta_b64)


def verify_session_cookie(cookie_val: str | None, settings: Settings | None = None) -> bool:
    """Verify HMAC signature, epoch, revocation state, and expiry of an admin session cookie."""
    return extract_session_principal(cookie_val, settings) is not None


class LoginRateLimiter:
    """Thread/async-safe sliding-window brute-force & credential-stuffing limiter."""

    def __init__(self) -> None:
        self._failures: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def check_allowed(self, client_key: str, max_failures: int, max_global_failures: int = 60) -> None:
        now = time.monotonic()
        with self._lock:
            if max_failures > 0:
                dq = self._failures[client_key]
                while dq and (now - dq[0]) > _WINDOW_SECONDS:
                    dq.popleft()
                if len(dq) >= max_failures:
                    raise HTTPException(
                        status_code=429,
                        detail="Too many failed login attempts; retry in 60 seconds",
                        headers={"Retry-After": "60"},
                    )
            if max_global_failures > 0:
                gdq = self._failures["__global__"]
                while gdq and (now - gdq[0]) > _WINDOW_SECONDS:
                    gdq.popleft()
                if len(gdq) >= max_global_failures:
                    raise HTTPException(
                        status_code=429,
                        detail="Too many global authentication failures; retry in 60 seconds",
                        headers={"Retry-After": "60"},
                    )

    def record_failure(self, client_key: str) -> None:
        now = time.monotonic()
        with self._lock:
            self._failures[client_key].append(now)
            self._failures["__global__"].append(now)

    def record_success(self, client_key: str) -> None:
        with self._lock:
            self._failures.pop(client_key, None)

    def reset(self) -> None:
        with self._lock:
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


def _effective_scheme_and_host(request: Request, settings: Settings) -> tuple[str, str, int]:
    """Resolve effective request (scheme, host, port) honoring trusted reverse-proxy headers."""
    client_ip = request.client.host if request.client else ""
    trust_proxy = bool(client_ip and client_ip in settings.security.trusted_proxies)

    req_scheme = (request.url.scheme or "http").lower()
    if trust_proxy:
        fwd_proto = request.headers.get("x-forwarded-proto", "").split(",")[0].strip().lower()
        if fwd_proto in ("http", "https"):
            req_scheme = fwd_proto

    host_header = ""
    if trust_proxy:
        host_header = request.headers.get("x-forwarded-host", "").split(",")[0].strip()
    if not host_header:
        host_header = request.headers.get("host", "").strip()

    if host_header:
        req_host, req_port = _parse_host_header(host_header, req_scheme)
    else:
        req_host = (request.url.hostname or "").lower()
        req_port = request.url.port if request.url.port is not None else _default_port_for_scheme(req_scheme)

    return req_scheme, req_host, req_port


def should_use_secure_cookie(request: Request, settings: Settings | None = None) -> bool:
    """Determine whether the session cookie Secure attribute should be enabled."""
    cfg = settings or get_settings()
    mode = cfg.security.cookie_secure_mode
    if mode == "always":
        return True
    if mode == "never":
        return False
    scheme, _, _ = _effective_scheme_and_host(request, cfg)
    return scheme == "https" or cfg.environment == "production"


def _check_csrf_origin(request: Request, settings: Settings | None = None) -> None:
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

    cfg = settings or get_settings()
    req_scheme, req_host, req_port = _effective_scheme_and_host(request, cfg)

    if (origin_scheme, origin_host, origin_port) != (req_scheme, req_host, req_port):
        raise HTTPException(
            status_code=403,
            detail=(
                f"Cross-origin state-changing request rejected "
                f"(origin={origin_scheme}://{origin_host}:{origin_port}, "
                f"target={req_scheme}://{req_host}:{req_port})"
            ),
        )


@dataclass
class Principal:
    """Authenticated management caller identity and role."""

    subject: str = "admin"
    role: Literal["admin", "operator", "viewer"] = "admin"
    tenant_id: str = "default"
    auth_method: str = "token"


async def require_admin(request: Request) -> None:
    """FastAPI dependency authenticating admin, RBAC, or signed cookie callers."""
    from tokenguard.core.rbac import verify_rbac_token

    settings = get_settings()
    if not settings.security.require_admin_auth:
        request.state.principal = Principal(subject="anonymous-dev", role="admin", auth_method="disabled")
        return

    auth_header = request.headers.get("authorization", "")
    bearer_token = None
    if auth_header.lower().startswith("bearer "):
        bearer_token = auth_header[7:].strip()

    header_token = request.headers.get("x-admin-token")
    session_cookie = request.cookies.get("tg_admin_session")

    # Legacy global admin token -> full admin principal
    if verify_admin_token(bearer_token, settings) or verify_admin_token(header_token, settings):
        request.state.principal = Principal(subject="admin", role="admin", tenant_id="default", auth_method="token")
        return

    # Scoped RBAC API tokens -> exact role & tenant isolation (fail loudly if vault unreadable)
    if bearer_token or header_token:
        try:
            rbac_match = verify_rbac_token(bearer_token, settings) or verify_rbac_token(header_token, settings)
        except SecretVaultError as exc:
            raise HTTPException(
                status_code=500,
                detail="SecretVault decryption error during RBAC authentication; verify master key",
            ) from exc
        if rbac_match is not None:
            subj, role, tenant = rbac_match
            request.state.principal = Principal(subject=subj, role=role, tenant_id=tenant, auth_method="rbac_token")
            return

    # Cookie session -> CSRF origin check + principal extraction
    cookie_principal = extract_session_principal(session_cookie, settings)
    if cookie_principal is not None:
        _check_csrf_origin(request, settings)
        subj, role, tenant = cookie_principal
        request.state.principal = Principal(subject=subj, role=role, tenant_id=tenant, auth_method="cookie")
        return

    raise HTTPException(
        status_code=401,
        detail="Unauthorized: valid admin token required",
        headers={"WWW-Authenticate": "Bearer"},
    )


def get_current_principal(request: Request) -> Principal:
    """Return authenticated Principal stored by require_admin/require_role."""
    principal = getattr(request.state, "principal", None)
    if isinstance(principal, Principal):
        return principal
    return Principal()


def require_role(min_role: Literal["viewer", "operator", "admin"]) -> Callable[[Request], Coroutine[Any, Any, None]]:
    """Build a FastAPI dependency enforcing minimum RBAC role."""
    from tokenguard.core.rbac import ROLE_LEVEL

    required_level = ROLE_LEVEL[min_role]

    async def _dep(request: Request) -> None:
        await require_admin(request)
        principal = get_current_principal(request)
        if ROLE_LEVEL.get(principal.role, 0) < required_level:
            raise HTTPException(
                status_code=403,
                detail=f"Forbidden: role '{principal.role}' lacks required '{min_role}' permission",
            )

    return _dep


def _check_ip_safety(
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
    host_label: str,
    allow_private: bool,
    allow_loopback: bool,
) -> None:
    if ip.is_link_local or ip.is_multicast or ip.is_unspecified:
        raise ValueError(f"Blocked provider IP address: {host_label}")
    if ip.is_loopback:
        if not (allow_private or allow_loopback):
            raise ValueError("Private/loopback provider URLs are disabled by security policy")
        return
    if ip.is_reserved or (ip.is_private and not allow_private):
        raise ValueError(
            "Private/loopback provider URLs are disabled by security policy"
            if ip.is_private
            else f"Blocked provider IP address: {host_label}"
        )


def resolve_and_validate_host(
    host: str,
    port: int | None = None,
    allow_private: bool | None = None,
    allow_loopback: bool | None = None,
) -> list[str]:
    """Resolve host to all IPv4/IPv6 targets and reject if any answer is unsafe or DNS fails."""
    settings = get_settings()
    eff_private = settings.security.allow_private_network_providers if allow_private is None else allow_private
    eff_loopback = (
        (settings.security.allow_loopback_providers if allow_private is None else False)
        if allow_loopback is None
        else allow_loopback
    )

    clean_host = host.strip().lower().strip("[]")
    if clean_host in ("0.0.0.0", "169.254.169.254", "metadata.google.internal"):
        raise ValueError(f"Blocked provider host: {clean_host}")

    try:
        ip = ipaddress.ip_address(clean_host)
    except ValueError:
        ip = None

    if ip is not None:
        _check_ip_safety(ip, clean_host, eff_private, eff_loopback)
        return [str(ip)]

    if clean_host == "localhost" and not (eff_private or eff_loopback):
        raise ValueError("Localhost/private provider URLs are disabled by security policy")
    if clean_host.endswith((".local", ".internal")) and not eff_private:
        raise ValueError("Localhost/private provider URLs are disabled by security policy")

    try:
        infos = socket.getaddrinfo(clean_host, port or 443, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise ValueError(f"Failed to resolve provider hostname '{clean_host}': {exc}") from exc

    resolved_ips: list[str] = []
    for info in infos:
        addr_str = str(info[4][0]).split("%")[0]
        resolved_ip = ipaddress.ip_address(addr_str)
        _check_ip_safety(resolved_ip, f"{clean_host} ({addr_str})", eff_private, eff_loopback)
        if addr_str not in resolved_ips:
            resolved_ips.append(addr_str)

    if not resolved_ips:
        raise ValueError(f"No valid IP addresses resolved for provider hostname '{clean_host}'")
    return resolved_ips


def validate_provider_url(
    url: str,
    allow_private: bool | None = None,
    allow_loopback: bool | None = None,
) -> str:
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
    resolve_and_validate_host(parsed.hostname, port=port, allow_private=allow_private, allow_loopback=allow_loopback)
    return cleaned.rstrip("/")


def hash_auth_scope(
    auth_header: str | None,
    session_tag: str | None = None,
    agent_tag: str | None = None,
    tenant_id: str | None = None,
) -> str:
    """Derive a non-reversible tenant/caller isolation scope hash for caching."""
    raw_auth = (auth_header or "anonymous").strip()
    auth_digest = hashlib.sha256(raw_auth.encode("utf-8")).hexdigest()[:16]
    session_part = sanitize_log_text(session_tag, max_len=64) or "-"
    agent_part = sanitize_log_text(agent_tag, max_len=64) or "-"
    if tenant_id and tenant_id.strip() and tenant_id.strip() != "default":
        tenant_part = sanitize_log_text(tenant_id, max_len=32) or "default"
        return f"ten:{tenant_part}|auth:{auth_digest}|sess:{session_part}|agent:{agent_part}"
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
