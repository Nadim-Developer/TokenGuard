# TokenGuard — Security Audit

**Audit Date:** 2026-12-07 (`v0.2.0`)  
**Scope:** Authentication, RBAC/SSO, session lifecycle, secret vault & key rotation, log redaction, cache isolation, SSRF/redirects/response caps, CORS, CSRF/reverse proxy, rate limits, XSS, CSP, and network binding.

---

## 1. Verified Security Controls

| Control | Implementation | Location | Status |
| --- | --- | --- | --- |
| Admin Authentication & Session Lifecycle | Constant-time Bearer / `X-Admin-Token` + epoch/nonce HMAC-signed `HttpOnly` `SameSite=Strict` cookie + `/auth/logout` nonce revocation + `/auth/rotate-sessions` | `src/tokenguard/core/security.py`, `api/router.py` | **Verified** |
| RBAC & Tenant Isolation | `viewer`, `operator`, `admin` roles; hashed `SecretVault`-stored RBAC tokens + `require_role()` endpoint enforcement + `tenant_id` principal metadata | `src/tokenguard/core/rbac.py`, `api/router.py` | **Verified** |
| OIDC SSO with PKCE | Authorization Code + `S256` PKCE verifier + JWKS signature verification issuing identity-only session cookies | `src/tokenguard/core/oidc.py`, `api/router.py` | **Verified** |
| Reverse-Proxy CSRF & Cookie Flags | Exact `(scheme, hostname, port)` `Origin` checks honoring `trusted_proxies` / `X-Forwarded-Proto` + `should_use_secure_cookie()` (`auto`/`always`/`never`) | `src/tokenguard/core/security.py`, `config/settings.py` | **Verified** |
| Brute-Force & Credential-Stuffing Protection | Per-IP (`auth_max_failures_per_minute`) + non-blocking global cap (`auth_max_failures_global_per_minute`) | `src/tokenguard/core/security.py`, `api/router.py` | **Verified** |
| Encrypted `SecretVault` & Rotation | Fernet symmetric encryption (`data/.secrets.enc`), fail-closed `SecretVaultError` on invalid keys/corrupt blobs, atomic temp writes (`flush` + `fsync` + `0o600` + `replace`), master-key rotation, encrypted backup/restore | `src/tokenguard/core/security.py` | **Verified** |
| Log & Query Redaction | `redact_secrets`, `redact_secret_text`, and `sanitize_log_text` applied to correlation/session/agent IDs and sanitized query strings | `src/tokenguard/core/logging.py`, `proxy/middleware.py` | **Verified** |
| Cache Scope Isolation & Exclusion | Exact-first & opt-in semantic cache isolate keys by `SHA-256` caller auth + session/agent/model/tools/optimization flags; excludes `Set-Cookie`, `Cache-Control: private/no-store`, and secret patterns; validates 64-hex key paths | `src/tokenguard/cache/engine.py`, `cache/semantic.py` | **Verified** |
| SSRF, DNS Rebinding, Loopback & Redirect Guard | `allow_private_network_providers=False` default, explicit `allow_loopback_providers=True`, IPv6 `::1` checked before `is_reserved`, `@` userinfo blocked, fail-closed DNS + `SafeNetworkBackend`/`SafeHTTPTransport` TCP-time check (TLS SNI preserved), request-time revalidation, `follow_redirects=False` + 3xx refusal, bounded `max_response_bytes`, SSRF-validated webhooks | `src/tokenguard/core/security.py`, `providers/base.py`, `core/alerts.py` | **Verified** |
| Modern Security Headers & Dashboard XSS | Per-request CSP nonce (`script-src 'self' 'nonce-...'`), `Permissions-Policy`, `Cross-Origin-Opener-Policy`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY` (`X-XSS-Protection` removed), `escapeHtml()` across all templates including `logs.html` health checks | `src/tokenguard/proxy/middleware.py`, `dashboard/templates/*.html` | **Verified** |
| Bounded Execution & SQL Injection Prevention | Streaming ASGI size limits (`413`), concurrency limits (`429`), per-IP rate limits (`429`), `workers == 1` guardrail, parameterized SQLAlchemy 2.x ORM queries | `src/tokenguard/proxy/middleware.py`, `storage/models.py` | **Verified** |

---

## 2. CSRF Compatibility Policy & Operational Notes

1. **CSRF Compatibility Policy**: State-changing admin requests (`POST`, `PUT`, `PATCH`, `DELETE`) authenticated with `Authorization: Bearer ...` or `X-Admin-Token` bypass `Origin` checks so CLI scripts and API integrations work without browser headers. Cookie-authenticated state-changing requests MUST include a valid `Origin` matching `(scheme, hostname, port)` of the effective request URL (respecting `TG_SECURITY_TRUSTED_PROXIES`).
2. **HTTPS Cookies Behind Proxies**: Set `TG_SECURITY_COOKIE_SECURE_MODE=always` (or keep `auto` with `TG_SECURITY_TRUSTED_PROXIES` configured) when serving TokenGuard behind a TLS-terminating reverse proxy.
3. **Host AppLocker / Environment Note**: Static type checks (`mypy src/`) and `pytest` pass cleanly inside `.venv` (`SQLAlchemy 2.1.9`, `mypy 2.4.1`). On restricted Windows workstations with Application Control policies, freshly compiled `.exe` wrapper scripts and temporary `.pyd` installs outside approved paths may be blocked by Windows policy; invoke TokenGuard via `python -m tokenguard` or `python run.py` inside the project virtual environment.
4. **Dependency Vulnerability Audit**: `pip_audit --vulnerability-service osv` executed cleanly with `0` known vulnerabilities reported, backed by GitHub Actions CI (`ubuntu-latest`/`windows-latest` × Python `3.11`–`3.14`), `CodeQL`, and `dependency-review` workflows.
