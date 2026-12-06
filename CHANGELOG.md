# Changelog

## [0.1.1] - 2026-12-06 (Audit & Stabilization)

### Security
- Added `escapeHtml()` escaping across all dashboard templates to mitigate stored/reflected XSS via `innerHTML`.
- Added DNS-resolved IP checking, URL credential (`user:pass@`) rejection, and explicit `follow_redirects=False` on `httpx.AsyncClient` to prevent SSRF and redirect-based SSRF.
- Prevented insecure CORS `allow_credentials=True` when `cors_origins` includes `"*"`.
- Added per-IP sliding-window `RateLimitMiddleware` on `/v1/*` and `LoginRateLimiter` on `POST /api/v1/auth/login`.
- Added `Origin` vs `Host` CSRF validation for cookie-authenticated state-changing admin API requests.
- Excluded sensitive responses (`Set-Cookie`, `Cache-Control: private/no-store`, or secret token substrings) from cache storage and added strict 64-hex cache key path validation.

### Reliability & Streaming Analytics
- Updated `proxy/router.py` `stream_generator()` with incremental `_SSEUsageAccumulator` parsing for OpenAI and Anthropic SSE usage events plus estimated token fallback (`observed` vs `estimated` vs `partial`).
- Handled `request.is_disconnected()`, `asyncio.CancelledError`, `GeneratorExit`, and mid-stream exceptions cleanly so incomplete/cancelled streams are marked `FAILED` and `AgentSession` / `UsageEstimate` are always recorded.
- Added `Observed` provider-reported cost support (`usage.cost`) in `analytics/engine.py`.
- Added `assistant.tool_calls` -> Anthropic `tool_use` conversion in `AnthropicAdapter`.

### Core Engines & HITL
- Added capability (`tools`, `vision`, `json_mode`, `streaming`), `context_limit`, `agent_tag`/`session_tag`, and `cost`/`latency` strategy routing in `routing/engine.py`.
- Added `off`/`safe`/`aggressive` optimization modes, JSON payload preservation, and duplicate system/tool removal in `optimization/engine.py`.
- Enforced `max_cache_size_mb` LRU eviction and atomic temp-file writes in `cache/engine.py`.
- Added `max_requests`, `max_tokens`, `max_duration`, and `retry` tracking to `protection/engine.py`.
- Enforced HITL duplicate-resolution protection (`409 Conflict`), TTL expiration (`410 Gone`), ownership checks (`403`), and audit logs in `hitl/manager.py`.

### Database & Tooling
- Fixed `alembic/versions/20261130_000000_initial.py` inline `UniqueConstraint` on `models` and enabled `render_as_batch=True` in `alembic/env.py` so `alembic upgrade head` succeeds on SQLite.
- Added per-connection SQLite `PRAGMA busy_timeout=5000`, `PRAGMA foreign_keys=ON`, and `PRAGMA synchronous=NORMAL` listeners for `NullPool`.
- Added `backup_database()`, `POST /api/v1/admin/backup`, and `python run.py backup-db`.
- Added `correlation_id` filtering on `GET /api/v1/requests`, real `status_counts` and `time_series` on `GET /api/v1/analytics/summary`, and HITL approve/reject/resume controls in `protection.html`.

## [0.1.0] - 2026-12-06
- Initial SQLAlchemy 1.4 Windows 11/AppLocker compatibility release, encrypted `SecretVault`, admin auth, core pipeline engines, and initial smoke/integration suite.
