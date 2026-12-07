# TokenGuard — Code-Level Engineering Audit Report

**Audit Date:** 2026-12-07  
**Upgrade Baseline:** `60f5c8d` (`main`) -> `v0.2.0`  
**Runtime Audited:** Windows 11, Python 3.14.7 (`.venv`), SQLAlchemy 2.1.9, Alembic 1.20.1, FastAPI, Pydantic Settings v2

---

## 1. Architecture Summary

TokenGuard is a local-first AI agent optimization & protection FastAPI gateway (`src/tokenguard/main.py`) with:

- **Ingress Middleware** (`src/tokenguard/proxy/middleware.py`): Concurrency limiting (`429`), per-IP rate limiting (`429`), ASGI streaming body size checks (`413`), sanitized correlation/session/agent/query context logging, nonce-based CSP + modern security headers, and safe CORS policy.
- **OpenAI-Compatible Proxy** (`src/tokenguard/proxy/router.py`): Handles `/v1/chat/completions`, `/v1/completions`, `/v1/embeddings`, `/v1/models`, Anthropic non-streaming normalization, SSE usage & disconnect accounting, async HITL wait queue, and circuit-broken fallback routing.
- **Core Pipeline Engines**:
  - Protection & HITL (`src/tokenguard/protection/engine.py`, `src/tokenguard/hitl/manager.py`)
  - Optimization (`src/tokenguard/optimization/engine.py`)
  - Exact-First + Opt-In Semantic Cache (`src/tokenguard/cache/engine.py`, `src/tokenguard/cache/semantic.py`)
  - Policy Routing (`src/tokenguard/routing/engine.py`)
  - Cost Analytics & Anomaly Advisories (`src/tokenguard/analytics/engine.py`, `src/tokenguard/analytics/anomalies.py`)
- **Security, RBAC, SSO, Quotas, Policies & Telemetry**:
  - Security & `SecretVault` (`src/tokenguard/core/security.py`), RBAC (`src/tokenguard/core/rbac.py`), OIDC PKCE (`src/tokenguard/core/oidc.py`)
  - Prometheus `/metrics` & OTel spans (`src/tokenguard/core/observability.py`), Scoped Budget Quotas & Webhooks (`src/tokenguard/core/alerts.py`), YAML/JSON Policy Bundles (`src/tokenguard/config/policy.py`), Provider Plugins (`src/tokenguard/providers/plugin.py`)
- **Storage & Migrations** (`src/tokenguard/storage/models.py`, `database.py`, `alembic/`): SQLAlchemy 2.x typed declarative models (`DeclarativeBase`, `Mapped`, `mapped_column`), async `sqlite+aiosqlite`, integrity verification, and online backup/restore.

---

## 2. Implementation & Verification Matrix (`v0.2.0`)

| Component | Status | Verification |
| --- | --- | --- |
| Gateway, Readiness & Prometheus `/metrics` (`main.py`, `proxy/middleware.py`) | **Implemented & Verified** | `/health`, `/health/ready` (`SELECT 1`), `/metrics` (`200`), per-request CSP nonce, concurrency/rate/size guards |
| Security, `SecretVault`, RBAC & OIDC (`core/security.py`, `core/rbac.py`, `core/oidc.py`) | **Implemented & Verified** | Session revocation/epoch rotation, reverse-proxy CSRF + `Secure` cookies, global login rate limit, key rotation/backup/restore, RBAC roles (`viewer`/`operator`/`admin`), OIDC PKCE callback |
| OpenAI-Compatible Proxy & Adapters (`proxy/router.py`, `providers/`) | **Implemented & Verified** | Streaming/non-streaming, Anthropic `tool_use` + response normalization, malformed 2xx JSON -> `502`, safe `POST` retry rules + `Retry-After`, request-time SSRF/redirect blocking, plugin loader |
| Routing, Optimization, Protection & HITL | **Implemented & Verified** | Policy + capability filtering, active-cache invalidation, opt-in semantic cache (`false` default), async HITL `asyncio.Event` pause/resume, fallback avoiding all-open circuit breakers |
| Storage, Alembic & CLI (`storage/`, `cli/main.py`, `__main__.py`) | **Implemented & Verified** | SQLAlchemy 2.x models (`100%` test coverage on `models.py`), `get_session()` clean rollback/commit semantics, `backup-db`/`restore-db`, `alembic upgrade/downgrade/upgrade`, `python -m tokenguard` |
| Dashboard UI (`dashboard/templates/*.html`) | **Implemented & Verified** | Real chart series on `index.html`, `editProvider`/`editPolicy` modals, `models.html` pricing/filter fixes, `requests.html` filters + CSV export, `logs.html` XSS fix, `formatBytes()` + `aria-label` |

---

## 3. Remediated Findings Across Audit Rounds

### Baseline Stabilization (`ca417d0` – `60f5c8d`)
- Streaming SSE cancellation/disconnect accounting (`CancelledError`/`GeneratorExit`), stored XSS `escapeHtml()` coverage, DNS + TCP connection-time SSRF `SafeNetworkBackend`/`SafeHTTPTransport`, CORS wildcard+credential guard, rate/login limiters, HITL `409`/`410`/`403` guards, SQLite `NullPool` pragmas, LRU cache bounds, strict `(scheme, host, port)` CSRF, and fail-closed atomic `SecretVault`.

### `0.2.0` Engineering, Security & Release Upgrade (`b95b8bc` – `bf3d306`)
1. **SEC-201**: `allow_private_network_providers` defaulted safely to `False` with separate `allow_loopback_providers: bool = True`; IPv6 `::1` loopback check fixed ahead of `is_reserved`.
2. **SEC-202**: Cookie logout revocation (`nonce`), `/api/v1/auth/rotate-sessions` (`epoch`), reverse-proxy `trusted_proxies` / `X-Forwarded-Proto` handling, and global credential-stuffing rate limit added.
3. **SEC-203**: Deprecated `X-XSS-Protection` replaced with per-request nonce `Content-Security-Policy`, `Permissions-Policy`, and `Cross-Origin-Opener-Policy`; correlation/session/agent/query log injection sanitized.
4. **SEC-204**: `SecretVault` master-key rotation, encrypted backup export/restore, and request-time provider URL validation + HTTP `3xx` redirect refusal + `max_response_bytes` enforcement added.
5. **REL-201**: Malformed upstream 2xx JSON no longer leaks `200 OK` (returns `502 Bad Gateway`); non-streaming Anthropic responses normalized to OpenAI format; non-idempotent `POST` retries restricted to safe pre-transmission failures.
6. **REL-202**: `/health/ready` runs live SQLite `SELECT 1` (`503` on DB error); `database.py` stops committing read-only `get_session()` requests automatically; `AgentSession` & `CacheEntry` guarded against concurrent `IntegrityError`; `workers` safely locked to `1`; true async `asyncio.Event` HITL wait queue implemented.
7. **REL-203**: Dashboard bugs fixed (`index.html` mock protection chart replaced, `providers.html` `editProvider` completed, `routing.html` `editPolicy` completed, `models.html` filter/pricing fixed, `requests.html` search/date/CSV fixed, `logs.html` `escapeHtml` XSS fixed, `formatBytes` defined in `base.html`).
8. **REL-204**: Upgraded ORM & pyproject from legacy SQLAlchemy 1.4 pattern to SQLAlchemy `>=2.0.36,<3.0` (`2.1.9` verified with `mypy 2.4.1` cleanly in `.venv`), removed unused `tiktoken`, added `python -m tokenguard` (`__main__.py`), CodeQL + dependency review + OSV audit CI gates.
