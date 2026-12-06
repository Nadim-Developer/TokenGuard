# TokenGuard — Security Audit

**Audit Date:** 2026-12-06  
**Scope:** Authentication, authorization, secret storage, log redaction, cache isolation, SSRF, CORS, input/size/rate limits, SQL injection, path traversal, XSS, and network binding.

---

## 1. Verified Security Controls

| Control | Implementation | Location | Status |
| --- | --- | --- | --- |
| Admin Authentication | Bearer / `X-Admin-Token` / HMAC-signed `HttpOnly` `SameSite=Strict` cookie + Origin CSRF check | `src/tokenguard/core/security.py`, `api/router.py` | **Verified** |
| Login Brute-Force Protection | `LoginRateLimiter` sliding window (`429` after `auth_max_failures_per_minute`) | `src/tokenguard/core/security.py`, `api/router.py` | **Verified** |
| Constant-Time Token Check | `secrets.compare_digest` | `src/tokenguard/core/security.py` | **Verified** |
| API Key Encryption at Rest | Fernet symmetric encryption (`data/.secrets.enc` with `data/.master.key` / `TG_SECURITY_MASTER_KEY`) | `src/tokenguard/core/security.py` | **Verified** |
| Secret Redaction in Logs & Errors | `redact_secrets` + `redact_secret_text` | `src/tokenguard/core/logging.py`, `core/security.py` | **Verified** |
| Cache Scope Isolation | `SHA-256` of `Authorization` + `session_tag` + `agent_tag` + model + `optimization_applied` | `src/tokenguard/core/security.py`, `cache/engine.py` | **Verified** |
| Sensitive Response Cache Exclusion | Excludes `Set-Cookie`, `Cache-Control: private/no-store`, and secret token substrings | `src/tokenguard/cache/engine.py` | **Verified** |
| SSRF & Redirect Protection | URL scheme (`http`/`https`), no userinfo (`@`), literal IP + DNS resolution check, `follow_redirects=False` | `src/tokenguard/core/security.py`, `providers/base.py` | **Verified** |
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
| SEC-2 | **P0** | **SSRF via DNS, Userinfo & Redirects** | Added `socket.getaddrinfo` private-IP checks, rejected `@` credentials, and set `follow_redirects=False` on `httpx.AsyncClient`. |
| SEC-3 | **P0** | **CORS Wildcard + Credentials** | Disabled `allow_credentials` when `cors_origins` contains `"*"`. |
| SEC-4 | **P0** | **Missing Rate Limiting & Login Lockout** | Added `LoginRateLimiter` (`429`) on `/api/v1/auth/login` and `RateLimitMiddleware` (`429`) on `/v1/*`. |
| SEC-5 | **P1** | **Sensitive Response Caching** | Excluded responses with `Set-Cookie`, `Cache-Control: private/no-store`, or secret token patterns. |
| SEC-6 | **P1** | **Path Traversal & Cache Bounds** | Enforced 64-hex `key_hash` regex + `resolve()` containment and `max_cache_size_mb` LRU eviction. |
| SEC-7 | **P2** | **CSRF on Cookie-Auth API Calls** | Added `_check_csrf_origin()` rejecting cross-origin `Origin` headers on state-changing cookie-auth requests. |

---

## 3. Remaining Security Considerations

1. **TLS Termination for Remote Access**: TokenGuard defaults to HTTP on `127.0.0.1` (`SameSite=Strict`, `HttpOnly` cookie without `Secure` flag so localhost HTTP works out of the box). If ever deployed behind a reverse proxy for remote access, terminate TLS at the proxy and enable `Secure` cookies.
2. **Process-Local Rate Limiters**: `RateLimitMiddleware`, `LoginRateLimiter`, and `ProtectionEngine` sliding windows are in-memory per worker (`workers=1` default). Multi-worker deployments would require shared state (e.g., SQLite/Redis).
3. **Database Encryption**: Provider API keys are encrypted via Fernet in `data/.secrets.enc` rather than SQLite, while request metadata and prompt/session tags in `data/tokenguard.db` rely on OS filesystem permissions.
