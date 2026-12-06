# TokenGuard — Code-Level Engineering Audit Report

**Audit Date:** 2026-12-06  
**Baseline Commit:** `ca417d0` (`main`)  
**Runtime Audited:** Windows 11 (AppLocker), Python 3.14.7/3.14.9, SQLAlchemy 1.4.54, FastAPI 0.165.0, Starlette 1.10.0, Pydantic 2.14.4

---

## 1. Existing Architecture Summary

TokenGuard is structured as a local-first FastAPI gateway (`src/tokenguard/main.py`) with:

- **Ingress Middleware** (`src/tokenguard/proxy/middleware.py`): Concurrency limiting, ASGI body size limits, correlation ID / contextvar initialization, structured request logging, and security headers.
- **OpenAI-Compatible Proxy** (`src/tokenguard/proxy/router.py`): Handles `/v1/chat/completions`, `/v1/completions`, `/v1/embeddings`, `/v1/models`, and fallback routing.
- **Core Pipeline Engines**:
  - Protection (`src/tokenguard/protection/engine.py`)
  - Optimization (`src/tokenguard/optimization/engine.py`)
  - Cache (`src/tokenguard/cache/engine.py`)
  - Routing (`src/tokenguard/routing/engine.py`)
  - Analytics (`src/tokenguard/analytics/engine.py`)
  - HITL (`src/tokenguard/hitl/manager.py`)
- **Provider Adapters** (`src/tokenguard/providers/`): `OpenAICompatibleAdapter`, `AnthropicAdapter`, `AzureOpenAIAdapter`, `OpenRouterAdapter`, `CustomOpenAIAdapter`, bounded retries, and `ProviderCircuitBreaker`.
- **Storage** (`src/tokenguard/storage/`): SQLAlchemy 1.4 declarative models (`models.py`), async `sqlite+aiosqlite` engine (`database.py`), and Alembic migration (`alembic/versions/20261130_000000_initial.py`).
- **Management API & Dashboard** (`src/tokenguard/api/router.py`, `src/tokenguard/dashboard/`): Authenticated `/api/v1/*` routes and Jinja2/Tailwind dashboard views.

---

## 2. Implementation Matrix

| Component | Status | Notes |
| --- | --- | --- |
| FastAPI Gateway & CLI (`run.py`, `cli/main.py`) | Implemented | Working on Windows 11 + SQLAlchemy 1.4 |
| Encrypted SecretVault & Admin Auth (`core/security.py`) | Implemented | Fernet vault + bearer/cookie auth; needs rate limit & DNS SSRF hardening |
| OpenAI-Compatible Proxy (`proxy/router.py`) | Partially Complete | Non-streaming works; streaming lacks SSE usage accounting, cancellation/disconnect handling |
| Provider Adapters (`providers/openai_compatible.py`) | Partially Complete | OpenAI/Azure/OpenRouter work; Anthropic `tool_calls` / response normalization incomplete |
| Intelligent Routing (`routing/engine.py`) | Partially Complete | Policy matching & fallback work; lacks capability/context-limit filtering & cost/latency strategies |
| Token Optimization (`optimization/engine.py`) | Partially Complete | Whitespace normalization works; lacks repeated-context/tool dedup and explicit optimization modes |
| Cache Engine (`cache/engine.py`) | Partially Complete | Scope-isolated exact-first caching works; lacks `max_cache_size_mb` eviction & secret-response exclusion |
| Agent Protection (`protection/engine.py`) | Partially Complete | Loop, frequency, token volume, budget & emergency stop work; lacks max duration/session request caps & retry tracking |
| HITL (`hitl/manager.py`) | Partially Complete | Resolve endpoint works; lacks duplicate-approval conflict guard, pending TTL expiry, and audit trail |
| Dashboard UI (`dashboard/templates/*.html`) | Partially Complete | Core pages render; several `innerHTML` XSS vectors, mock charts, and broken `showRequestDetail` lookup |

---

## 3. Prioritized Findings & Remediation Status

> All **P0**, **P1**, and core **P2** items below (except optional provider-edit modal and live paid-API CI tests) were fixed and verified in commit series following `ca417d0`. See [IMPLEMENTATION_STATUS.md](IMPLEMENTATION_STATUS.md), [TEST_RESULTS.md](TEST_RESULTS.md), and [REMAINING_ROADMAP.md](REMAINING_ROADMAP.md).

### P0 — Critical Security, Data-Loss, or Correctness Issues (Resolved)
1. **P0-1: Streaming Analytics & Disconnect/Cancellation Accounting** (`src/tokenguard/proxy/router.py`)
   - `stream_generator()` catches `except Exception:` which misses `asyncio.CancelledError` and `GeneratorExit` (`BaseException` in Python 3.8+), leaving disconnected streams in `STREAMING` status.
   - Streaming responses never inspect SSE chunks for provider `usage`, never estimate completion tokens when usage is omitted, and never record `UsageEstimate` or update `AgentSession`.
   - Partial stream failures after headers are sent must record `FAILED` with partial accounting rather than `COMPLETED`.
2. **P0-2: Dashboard Stored/Reflected XSS via `innerHTML`** (`src/tokenguard/dashboard/templates/*.html`)
   - Multiple templates (`providers.html`, `requests.html`, `protection.html`, `analytics.html`, `cache.html`, `models.html`, `routing.html`, `base.html`) interpolate request/database fields (`session_tag`, `error_message`, `reason`, `name`, `base_url`) directly into `innerHTML` without HTML escaping.
3. **P0-3: SSRF DNS Resolution & Redirect Gap** (`src/tokenguard/core/security.py`, `src/tokenguard/providers/base.py`)
   - `validate_provider_url()` validates literal IPs and `.local`/`localhost`, but does not resolve DNS hostnames to block private/link-local targets when `allow_private=False` or block URL `username:password@` userinfo. `httpx.AsyncClient` should explicitly set `follow_redirects=False` to block redirect-based SSRF.
4. **P0-4: CORS Wildcard with Credentials** (`src/tokenguard/main.py`)
   - When `enable_cors=True`, default `cors_origins=["*"]` combined with `allow_credentials=True` creates an insecure CORS configuration.
5. **P0-5: Missing Rate Limiting on Proxy & Auth Login** (`src/tokenguard/proxy/middleware.py`, `src/tokenguard/api/router.py`)
   - `POST /api/v1/auth/login` lacks brute-force rate limiting; proxy endpoints lack per-client/IP rate limiting.
6. **P0-6: HITL Duplicate Resolution & Missing Expiry** (`src/tokenguard/hitl/manager.py`, `src/tokenguard/api/router.py`)
   - Re-submitting `POST /api/v1/protection/events/{id}/resolve` overwrites prior resolution without returning `409 Conflict`, risking duplicate action execution. Pending HITL events also lack expiration/timeout enforcement and structured audit history.

### P1 — Important Functionality & Reliability Issues
7. **P1-1: SQLite `NullPool` Missing Per-Connection Pragmas** (`src/tokenguard/storage/database.py`)
   - With `NullPool`, each session opens a new connection without `PRAGMA busy_timeout=5000` or `PRAGMA foreign_keys=ON`.
8. **P1-2: Unbounded Cache Growth & Missing Sensitive Exclusion** (`src/tokenguard/cache/engine.py`)
   - `StorageSettings.max_cache_size_mb` is ignored; expired/oversized entries are not evicted, and responses containing secret patterns or `Set-Cookie` are not excluded.
9. **P1-3: Routing Ignores Model Capabilities & Context Limits** (`src/tokenguard/routing/engine.py`)
   - Does not filter out candidate models lacking `supports_tools`, `supports_vision`, `supports_json_mode`, or sufficient `context_limit`. Lacks cost/latency sorting strategies.
10. **P1-4: Optimization Lacks Context/Tool Deduplication & Modes** (`src/tokenguard/optimization/engine.py`)
    - Only implements whitespace normalization; lacks repeated system/context deduplication, repeated tool-schema check, and configurable `off`/`safe`/`aggressive` modes.
11. **P1-5: Protection Missing Session Duration, Request/Token Caps & Retry Signal** (`src/tokenguard/protection/engine.py`)
    - Lacks `max_session_duration_seconds`, `max_session_requests`, `max_session_tokens`, and upstream `retry` event recording.
12. **P1-6: Anthropic Tool-Call Conversion & Request Detail Lookup** (`src/tokenguard/providers/openai_compatible.py`, `src/tokenguard/dashboard/templates/requests.html`)
    - `AnthropicAdapter` drops `assistant.tool_calls`; `requests.html` `showRequestDetail` fetches `/requests?limit=1` instead of `/requests/{correlation_id}`.

### P2 / P3 — Maintainability, Performance, Dependencies & Docs
13. **P2-1**: Dashboard `index.html` and `analytics.html` charts use hardcoded mock series instead of real database buckets.
14. **P2-2**: Database backup helper (`backup-db` CLI / `/api/v1/admin/backup`) is missing.
15. **P2-3**: `pyproject.toml` lists `tiktoken` (unused after offline estimator) while `psutil` is optional; runtime settings updates via `PUT /api/v1/settings/{key}` should propagate safely or clearly document restart-required vs runtime keys.
16. **P3-1**: Missing `GET /api/v1/requests/{correlation_id}`, `providers.html` edit modal, and `protection.html` HITL approve/reject/resume UI controls.
