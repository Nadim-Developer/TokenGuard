# TokenGuard — Security Audit

**Audit Date:** 2026-12-06  
**Scope:** Authentication, authorization, secret storage, log redaction, cache isolation, SSRF, CORS, input/size/rate limits, SQL injection, path traversal, XSS, and network binding.

---

## 1. Verified Security Controls

| Control | Implementation | Location | Status |
| --- | --- | --- | --- |
| Admin Authentication | Bearer / `X-Admin-Token` / HMAC-signed `HttpOnly` `SameSite=Strict` cookie + strict `(scheme, host, port)` CSRF `Origin` validation | `src/tokenguard/core/security.py`, `api/router.py` | **Verified** |
| Login Brute-Force Protection | `LoginRateLimiter` sliding window (`429` after `auth_max_failures_per_minute`) | `src/tokenguard/core/security.py`, `api/router.py` | **Verified** |
| Constant-Time Token Check | `secrets.compare_digest` | `src/tokenguard/core/security.py` | **Verified** |
| API Key Encryption & Vault Integrity | Fernet symmetric encryption (`data/.secrets.enc` with `data/.master.key` / `TG_SECURITY_MASTER_KEY`), atomic temp-file writes (`fsync` + `replace`), fail-closed `SecretVaultError` on invalid key/corruption | `src/tokenguard/core/security.py`, `api/router.py`, `proxy/router.py` | **Verified** |
| Secret Redaction in Logs & Errors | `redact_secrets` + `redact_secret_text` | `src/tokenguard/core/logging.py`, `core/security.py` | **Verified** |
| Cache Scope Isolation | `SHA-256` of `Authorization` + `session_tag` + `agent_tag` + model + `optimization_applied` | `src/tokenguard/core/security.py`, `cache/engine.py` | **Verified** |
| Sensitive Response Cache Exclusion | Excludes `Set-Cookie`, `Cache-Control: private/no-store`, and secret token substrings | `src/tokenguard/cache/engine.py` | **Verified** |
| SSRF, DNS Rebinding & Redirect Protection | URL scheme (`http`/`https`), no userinfo (`@`), strict fail-closed IPv4/IPv6 DNS validation + connection-time `SafeNetworkBackend`/`SafeHTTPTransport` with TLS SNI preserved and `follow_redirects=False` | `src/tokenguard/core/security.py`, `providers/base.py` | **Verified** |
| CORS Hardening | Disables `allow_credentials` whenever `"*"` is present in `cors_origins` | `src/tokenguard/main.py` | **Verified** |
| Request Size, Concurrency & Rate Limits | ASGI `RequestSizeLimitMiddleware` (Content-Length + streaming), `ConcurrencyLimitMiddleware`, `RateLimitMiddleware` | `src/tokenguard/proxy/middleware.py` | **Verified** |
| Loopback Binding Guard | `enforce_localhost_binding` + CLI `--host` check + `/api/v1/settings/*` guardrails | `src/tokenguard/config/settings.py`, `cli/main.py`, `api/router.py` | **Verified** |
| SQL Injection Prevention | Parameterized SQLAlchemy ORM queries throughout | `src/tokenguard/api/router.py`, `proxy/router.py` | **Verified** |
| Path Traversal Protection | Strict 64-hex `key_hash` validation + `Path.resolve()` containment in `CacheEngine` | `src/tokenguard/cache/engine.py` | **Verified** |
| Dashboard XSS Mitigation | `escapeHtml()` applied to dynamic values interpolated into `innerHTML` | `src/tokenguard/dashboard/templates/*.html` | **Verified** |

---

## 2. Remediated Findings Summary

| ID | Severity | Vulnerability / Gap | Resolution Applied |
| --- | --- | --- | --- |
| SEC-1 | **P0** | **Dashboard XSS via `innerHTML`** | Added `escapeHtml()` in `base.html` and escaped dynamic values across all dashboard templates. |
| SEC-2 | **P0** | **SSRF, DNS Rebinding & Redirect Gap** | Added strict fail-closed IPv4/IPv6 DNS resolution (`resolve_and_validate_host`), connection-time `SafeNetworkBackend`/`SafeHTTPTransport` preserving TLS SNI, rejected `@` credentials, and set `follow_redirects=False` on `httpx.AsyncClient`. |
| SEC-3 | **P0** | **CORS Wildcard + Credentials** | Disabled `allow_credentials` when `cors_origins` contains `"*"`. |
| SEC-4 | **P0** | **Missing Rate Limiting & Login Lockout** | Added `LoginRateLimiter` (`429`) on `/api/v1/auth/login` and `RateLimitMiddleware` (`429`) on `/v1/*`. |
| SEC-5 | **P1** | **Sensitive Response Caching** | Excluded responses with `Set-Cookie`, `Cache-Control: private/no-store`, or secret token patterns. |
| SEC-6 | **P1** | **Path Traversal & Cache Bounds** | Enforced 64-hex `key_hash` regex + `resolve()` containment and `max_cache_size_mb` LRU eviction. |
| SEC-7 | **P1** | **Strict CSRF Origin Validation** | Strengthened `_check_csrf_origin()` to require exact `(scheme, hostname, port)` match and reject missing/`null`/malformed `Origin` headers for cookie-authenticated state-changing requests while preserving Bearer/`X-Admin-Token` API clients. |
| SEC-8 | **P0** | **SecretVault Key-Mismatch / Corruption Overwrite** | Fixed `SecretVault._read_store()` to raise `SecretVaultError` instead of returning `{}` on invalid key or corrupted ciphertext, made writes atomic (`flush` + `fsync` + `replace`), and surfaced HTTP `500` recovery errors without overwriting stored credentials. |

---

## 3. CSRF Compatibility Policy & Remaining Limitations

1. **CSRF Compatibility Policy**: State-changing admin requests (`POST`, `PUT`, `PATCH`, `DELETE`) authenticated with `Authorization: Bearer ...` or `X-Admin-Token` bypass `Origin` checks so CLI scripts and programmatic HTTP clients work without browser headers. Any state-changing request relying on the dashboard session cookie MUST send a valid `Origin` matching the request `(scheme, hostname, port)` — missing, `"null"`, or cross-scheme/cross-host/cross-port `Origin` headers are rejected with `403 Forbidden`. (If an uncommon non-browser HTTP client authenticates purely via cookies without an `Origin` header, it is intentionally rejected by design and must switch to Bearer/`X-Admin-Token` auth.)
2. **TLS Termination for Remote Access**: TokenGuard defaults to HTTP on `127.0.0.1` (`SameSite=Strict`, `HttpOnly` cookie without `Secure` flag so localhost HTTP works out of the box). If deployed behind a reverse proxy, terminate TLS at the proxy and configure forwarded headers consistently.
3. **Process-Local Rate Limiters**: `RateLimitMiddleware`, `LoginRateLimiter`, and `ProtectionEngine` sliding windows are in-memory per worker (`workers=1` default). Multi-worker deployments would require shared state.
4. **Database Storage**: Provider API keys are encrypted via Fernet in `data/.secrets.enc` rather than SQLite, while request metadata and session tags in `data/tokenguard.db` rely on OS filesystem permissions.
5. **Static Type Checking (`mypy`)**: Configured in `.github/workflows/ci.yml` (`mypy src/`), but blocked locally on this Windows 11 machine by AppLocker (`fscache` `.pyd` binary load failure), so `mypy` verification depends on GitHub Actions Linux/non-AppLocker runners.
