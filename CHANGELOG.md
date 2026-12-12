# Changelog

## [0.5.0] - 2026-12-12 (Independent Security Audit Remediation & Reliability Hardening)

### Fixed — Security, Accounting & Tenant Isolation (Phase A)
- **Streaming Accounting, Headers & Tool Governance (`src/tokenguard/proxy/router.py`, `BUG-01`)**: Wired `virtual_key_manager.record_spend()` into SSE `stream_generator()` using atomic SQL spend increments, propagated `X-TokenGuard-DLP-Redacted` / `X-TokenGuard-Budget-Fallback` / `X-TokenGuard-Prompt-Version` headers on `StreamingResponse`, and inspected OpenAI & Anthropic streamed tool-call deltas via `_SSEUsageAccumulator` to halt denied/unapproved tools mid-stream with audit logging.
- **Monotonic DLP Floor (`src/tokenguard/proxy/router.py`, `BUG-02`)**: Replaced permissive caller override with monotonic rank (`block > redact > off`) so untrusted `X-TokenGuard-DLP` headers can escalate scanning but never weaken server `pii_guard_mode`.
- **Fail-Closed Multi-Worker Guard (`src/tokenguard/config/settings.py`, `BUG-03`)**: Updated `enforce_localhost_binding()` to reject `proxy.workers != 1` fail-closed even when `TG_REDIS_ENABLED=true` and PostgreSQL are configured, until distributed coordination is wired and integration-tested across all stateful subsystems.
- **Database-Level Tenant Isolation (`src/tokenguard/storage/models.py`, `alembic/versions/20261212_000005_tenant_scoping.py`, `api/router.py`, `traces/datasets.py`, `traces/engine.py`, `analytics/anomalies.py`, `hitl/manager.py`, `core/alerts.py`, `core/virtual_keys.py`, `BUG-04`)**: Added indexed `tenant_id` on `RequestRecord`, `ProtectionEvent`, and `Dataset`; moved `/requests` filtering to SQL before `.limit()/.offset()`; and enforced caller `tenant_id` scoping/ownership checks across `/traces*`, `/audit-events`, `/virtual-keys*`, `/datasets*`, `/analytics/*`, `/protection/*`, and `MCPManager.call_tool()`.
- **Virtual Key Budget & Atomic Spend (`src/tokenguard/core/virtual_keys.py`, `BUG-05`)**: Checked `max_budget_usd` (with fallback) before mutating RPM/TPM windows, and updated `spend_usd` via atomic SQL `UPDATE` (`func.coalesce(spend_usd, 0) + delta`).
- **DLP-Safe Trace Capture (`src/tokenguard/proxy/router.py`, `BUG-07`)**: Passed DLP-sanitized `opt_body` (instead of raw pre-DLP `body`) to `record_trace()`, including applying `"redact"` sanitization on DLP-blocked requests.
- **SecretVault Locking & RBAC Fail-Closed Errors (`src/tokenguard/core/security.py`, `core/rbac.py`, `api/router.py`, `BUG-08`)**: Guarded `SecretVault` store mutations/rotations/backups with `threading.RLock`, stopped swallowing `SecretVaultError` as `[]` in `rbac._load_records()`, preserved master admin emergency access ordering in `require_admin()`, and surfaced vault errors cleanly as HTTP `500` on `/api/v1/rbac/tokens*`.

### Fixed & Improved — Protocol, Caching, Migrations, UI & Packaging (Phase B)
- **JWKS-Verified OIDC ID Tokens (`src/tokenguard/core/oidc.py`, `BUG-06`)**: Added `.well-known/openid-configuration` discovery fallback, JWKS key fetching & `kid` rotation refresh over `SafeHTTPTransport`, `cryptography` verification for `RS256`/`RS384`/`RS512`/`ES256`/`ES384`/`ES512` (rejecting `"none"` / symmetric algs), and strict `iss`/`aud`/`exp`/`nbf`/`sub` claim checks.
- **Cache Savings, Foreign-Key Integrity & Scoped HITL Reset (`src/tokenguard/cache/engine.py`, `src/tokenguard/hitl/manager.py`, `BUG-09`, `BUG-10`)**: Fixed zero-hit cache savings (`max(0, hits)`), re-raised non-duplicate FK `IntegrityError` inside `CacheEngine.store()`, and scoped HITL provider circuit-breaker resets to explicit `details["provider_id"]` or emergency stop.
- **Anthropic Tool Schema & SSE Chunk Translation (`src/tokenguard/providers/openai_compatible.py`, `providers/base.py`, `proxy/router.py`, `BUG-11`)**: Converted OpenAI `tools`/`tool_choice` to Anthropic `input_schema`/`tool_choice`, stripped unsupported OpenAI-only parameters, raised `UnsupportedProviderTransformError` (`400`) on unsupported `response_format`/`n > 1`, and implemented stateful Anthropic-to-OpenAI SSE chunk translation.
- **Chunk-Metered Upstream Size Limit & Retry Safety (`src/tokenguard/providers/base.py`, `BUG-12`)**: Enforced `max_response_bytes` incrementally while streaming non-streaming upstream responses (preventing unbounded RAM buffering), and handled unsaved `Provider.max_retries=None` safely.
- **Cross-Server MCP Qualification & Bidirectional DLP Audits (`src/tokenguard/protection/engine.py`, `src/tokenguard/mcp/manager.py`, `src/tokenguard/mcp/gateway.py`, `BUG-13`)**: Qualified MCP policies cleanly as `{server}__{tool}`, inspected both MCP request `arguments` and response payloads for DLP, and logged `mcp_dlp` `AuditEvent` entries before blocking.
- **Portable Migration Dialect (`alembic/versions/20261130_000000_initial.py`, `alembic/env.py`, `BUG-14`)**: Replaced `sqlalchemy.dialects.sqlite.JSON` with `sa.JSON`, restricted `NullPool` to SQLite URLs, and normalized `sqlite:///` URLs cleanly when overrides are passed.
- **Dashboard Filter, Settings Metadata & Error Handling (`src/tokenguard/api/router.py`, `cache.html`, `settings.html`, `traces.html`, `keys.html`, `mcp.html`, `BUG-15`, `BUG-16`)**: Wired `/api/v1/cache/entries?search=&scope=` filters, added live dynamic setting updates vs `restart_required` response metadata and UI notices, rendered trace scores inside `traces.html` modals, wrapped UI button handlers with `try/catch` toasts, updated SPDX `license` metadata, and removed unused `tenacity`, `keyring`, and `aiohttp` dependencies in `pyproject.toml`.

## [0.4.0] - 2026-12-10 (Competitor Feature Parity & Dashboard Security Hardening)

### Added — Gateway, Guardrails, Prompts, Datasets & Unified MCP
- **Scoped Virtual Proxy Keys (`VirtualKey`, `src/tokenguard/core/virtual_keys.py`)**: Issue `tg-vk-...` proxy keys hashed at rest (SHA-256) with tenant scoping, model allowlists (`403 VIRTUAL_KEY_MODEL_FORBIDDEN`), per-key sliding-window RPM/TPM limits (`429`), hard USD spend caps (`403 VIRTUAL_KEY_BUDGET_EXCEEDED`), and automatic `budget_fallback_model` downgrade (`X-TokenGuard-Budget-Fallback`), stripped before upstream forwarding. Exposed via `/api/v1/virtual-keys*`, `tokenguard keys create|list|revoke`, and `/dashboard/keys`.
- **Model Groups & Weighted Traffic Splitting (`src/tokenguard/routing/engine.py`)**: Added `model_alias` / `model_aliases` condition matching and deterministic seeded weighted candidate ordering (`strategy: "weighted"`, `x-tokenguard-route-seed`) with capability-aware fallback.
- **Pre-Upstream & MCP PII/Secret DLP Guardrail (`src/tokenguard/protection/dlp.py`)**: Added `pii_guard_mode` (`off` | `redact` | `block`) in tool governance policies and `/dashboard/policies` to detect/redact/block AWS keys, `sk-` keys, GitHub tokens, Bearer headers, SSNs, emails, and cards before upstream transmission (`X-TokenGuard-DLP-Redacted`) and sanitize MCP tool outputs in `mcp/manager.py`.
- **Versioned Prompt Registry & Labels (`PromptTemplate`, `src/tokenguard/core/prompts.py`)**: Added immutable numbered prompt versions, mutable release labels (e.g., `production`), safe `{{var}}` placeholder substitution, CLI `tokenguard prompts create|list|render`, `/api/v1/prompts*`, `/dashboard/prompts`, and native `tokenguard_prompt` injection in `/v1/chat/completions` (`X-TokenGuard-Prompt-Version`).
- **Trace Feedback Scores & One-Click Golden Datasets (`TraceScore`, `Dataset`, `DatasetItem`, `src/tokenguard/traces/datasets.py`)**: Added trace quality scoring (`/api/v1/traces/{id}/scores`), one-click trace-to-dataset curation (`/api/v1/traces/{id}/dataset`), dataset eval runs (`/api/v1/datasets/{id}/run`), and interactive buttons inside `/dashboard/traces`.
- **Unified MCP JSON-RPC Gateway (`POST /mcp`, `src/tokenguard/mcp/gateway.py`)**: Added single authenticated MCP aggregator endpoint routing `{server}__{tool}` calls across active MCP servers with denylist/allowlist filtering, HITL, DLP, and tracing, plus ready-to-paste `.mcp.json` export at `GET /api/v1/mcp/client-config` and `/dashboard/mcp`.
- **Database Schema Migration (`alembic/versions/20261210_000004_competitor_features.py`)**: Added `virtual_keys`, `prompt_templates`, `trace_scores`, `datasets`, and `dataset_items`.

### Fixed — Security, Protocol Validation & Dashboard UX Bugs
- **Strict Nonce CSP & Zero Inline Event Handlers**: Added `nonce="{{ request.state.csp_nonce }}"` to every inline `<script>` and converted all `onclick=`/`onchange=` attributes to delegated event listeners across all 18 dashboard templates, plus cleaned duplicate listener bindings in `providers.html`.
- **Malformed `Content-Length` Fail-Closed (`src/tokenguard/proxy/middleware.py`)**: Rejected non-numeric or negative `Content-Length` headers with `400 {"error": "Invalid Content-Length header"}` instead of silently ignoring parse errors.
- **Malformed Request Shape Guard (`src/tokenguard/proxy/router.py`)**: Rejected non-list `messages` and `tools` payloads cleanly with HTTP `400` instead of surfacing downstream `TypeError` failures.

## [0.3.0] - 2026-12-08 (Local-First AI Agent Control Plane)

### Added — First-Run, Mock Provider & Agent Workflow (Phases 0–2)
- Added strategy & architecture documentation (`docs/strategy/*`, `docs/architecture/ARCHITECTURE.md`, `BACKLOG.md`) and `macos-latest` CI matrix coverage.
- Implemented deterministic local `MockProviderAdapter` (`mock` provider type / `tg-mock`), `OllamaAdapter` (`ollama`), runtime `mock_engine` overrides (`/api/v1/mock/config`, `/mock/reset`), and standalone `tokenguard mock-server`.
- Implemented one-command `tokenguard init [--docker]` and `tokenguard dev` onboarding CLI commands, zero-key quickstart UI banner, and `deploy/docker/Dockerfile` + `docker-compose.dev.yml`.
- Added correlated `TraceRecord`, `TraceSpan`, and `EvalRun` models (`alembic/versions/20261208_000001_traces_evals.py`), privacy-by-default redacted capture (`TG_OBS_CAPTURE_PROMPTS=false`, `TG_OBS_TELEMETRY_EXPORT_ENABLED=false`), deterministic replay (`/api/v1/traces/{id}/replay`, `tokenguard trace`), YAML/JSON evaluation runner (`tokenguard eval`, `/api/v1/evals/*`), `/dashboard/traces` + `/dashboard/evals`, and `.github/actions/tokenguard-eval/action.yml`.

### Added — Governance, MCP & Project Templates (Phases 3–4)
- Added immutable `AuditEvent` store (`alembic/versions/20261208_000002_audit_tool_policies.py`, `/api/v1/audit-events`), tool allowlists/denylists, dangerous-tool HITL approvals across both pre-request & LLM response `tool_calls`, prompt-injection heuristics, and unified `/dashboard/policies`.
- Added `MCPServer` registry (`alembic/versions/20261208_000003_mcp_servers.py`), SSRF/stdio-safe discovery + version check, governed audited MCP tool execution (`/api/v1/mcp/servers*`), `tokenguard add-mcp`, and `/dashboard/mcp`.
- Added secret-free project bundle export/import (`tokenguard project export|import`, `/api/v1/projects/*`, `/dashboard/projects`) and offline runnable templates (`examples/quickstart`, `mock-provider`, `trace-replay`, `evaluation`, `mcp`, `langgraph`, `crewai-or-autogen`, `generic-openai-agent`).

### Added — Ecosystem, Team & Production Readiness (Phases 5–6)
- Added `CoordinationBackend` (`InMemoryCoordinationBackend` default, optional `RedisCoordinationBackend`), `RedisSettings`, optional `[postgres]`/`[redis]` extras in `pyproject.toml`, fail-closed multi-worker guard, `/api/v1/workspaces`, Helm chart (`deploy/helm/tokenguard`), Prometheus alert rules (`deploy/monitoring/prometheus-alerts.yaml`), sample plugin SDK (`examples/plugins/sample_provider_plugin`), VS Code prototype (`integrations/vscode-tokenguard`), RFC/community templates, unpublished `docs/launch/*`, `docs/BENCHMARKS.md`, and 10-step E2E Primary Journey test (`tests/integration/test_primary_journey.py`).

## [0.2.0] - 2026-12-07 (Security, Reliability, Packaging & Production Feature Upgrade)

### Security & Dependencies
- Migrated ORM models (`src/tokenguard/storage/models.py`) to SQLAlchemy 2.x (`DeclarativeBase`, `Mapped`, `mapped_column`), upgraded `pyproject.toml` to `sqlalchemy>=2.0.36,<3.0` and `alembic>=1.14.0,<2.0`, removed unused `tiktoken`, added `opentelemetry-api`, and unified `__version__ = "0.2.0"` in `src/tokenguard/_version.py`.
- Set `allow_private_network_providers: bool = False` by default alongside `allow_loopback_providers: bool = True`, and fixed IPv6 `::1` loopback ordering before `is_reserved` in `core/security.py`.
- Added cookie `nonce` revocation (`/api/v1/auth/logout`), server-side session epoch rotation (`/api/v1/auth/rotate-sessions`), reverse-proxy-aware CSRF + `should_use_secure_cookie()` (`trusted_proxies`, `cookie_secure_mode`), and global credential-stuffing lockout (`auth_max_failures_global_per_minute`).
- Added `SecretVault.rotate_master_key()`, `export_backup()`, `restore_backup()`, and guaranteed `.tmp` cleanup on atomic write failures.
- Replaced deprecated `X-XSS-Protection` with per-request CSP nonce (`script-src` / `style-src` / `base-uri 'none'` / `object-src 'none'`), `Permissions-Policy`, and `Cross-Origin-Opener-Policy`, plus `sanitize_log_text()` for correlation/session/agent/query fields.
- Added request-time provider URL validation, explicit HTTP `3xx` redirect refusal, `max_response_bytes` caps, and thread-safe `ProviderCircuitBreaker` locking in `providers/base.py`.

### Reliability & Correctness
- Raised `UpstreamInvalidResponseError` on malformed 2xx upstream JSON payloads (`proxy/router.py` returns `502 Bad Gateway` instead of leaking `200`).
- Normalized non-streaming Anthropic `/v1/messages` responses to OpenAI `choices[0].message` format in `providers/openai_compatible.py`.
- Restricted non-idempotent `POST` upstream retries to pre-request connection failures (`_is_retry_safe`) and honored `Retry-After` headers with backoff jitter.
- Implemented live SQLite `SELECT 1` readiness probe in `GET /health/ready` (`503` on failure) and lifespan runtime state resets in `src/tokenguard/main.py`.
- Removed implicit commits from read-only `database.get_session()` requests; added `verify_database_integrity()` and `restore_database()` (`restore-db` CLI command).
- Guarded concurrent `AgentSession` and `CacheEntry` inserts with `IntegrityError` savepoints, randomized cache temp-file names, invalidated active cache entries on provider/model/policy changes, prevented fallback onto all-open circuit breakers, and enforced `proxy.workers == 1`.
- Implemented true async HITL wait-and-resume (`asyncio.Event` waiters in `hitl/manager.py` honoring `x-tokenguard-hitl-wait` / `TG_PROTECTION_HITL_WAIT_TIMEOUT_SECONDS`).

### New Production Capabilities, Deferred Features & Dashboard Fixes
- Added RBAC (`viewer`/`operator`/`admin`, hashed `SecretVault` tokens, `tenant_id`, `/api/v1/rbac/tokens`, `/api/v1/auth/me`) and OIDC PKCE SSO (`/api/v1/auth/oidc/login`, `/callback`).
- Added Prometheus exposition endpoint (`GET /metrics`) and OpenTelemetry span instrumentation (`core/observability.py`) without sensitive prompt or key labels.
- Added scoped budget quotas (`provider`/`agent`/`session`/`tenant`, soft & hard USD caps) and SSRF-validated webhook alerts (`core/alerts.py`, `/api/v1/budgets/quotas`, `/api/v1/alerts/webhooks`).
- Added declarative YAML/JSON policy bundle preview, versioned apply, and rollback (`/api/v1/policies/effective`, `/preview`, `/apply`, `/rollback/{version_id}`).
- Added median-anchored advisory anomaly detection (`GET /api/v1/analytics/anomalies`), custom provider plugin loader (`/api/v1/plugins`), upstream `/models` discovery sync (`POST /api/v1/providers/{id}/test` and `/discover-models`), and opt-in local semantic caching (`TG_CACHE_SEMANTIC_ENABLED=false` default).
- Fixed dashboard mock protection chart (`index.html`), completed `editProvider(id)` (`providers.html`) and `editPolicy(id)` (`routing.html`), fixed `models.html` filter & pricing fields, fixed `requests.html` search/date filtering + CSV export, fixed `logs.html` XSS via `escapeHtml()`, and added shared `formatBytes()` + accessibility `aria-label` improvements (`base.html`).

### Packaging, CI & Documentation
- Added `src/tokenguard/__main__.py` (`python -m tokenguard`) and `[project.scripts]` (`tokenguard` console entrypoint).
- Upgraded `.github/workflows/ci.yml` (`concurrency`, `permissions`, OSV `pip-audit`, `--cov-fail-under=60`, wheel smoke build/install) and added `.github/workflows/codeql.yml` and `.github/workflows/dependency-review.yml`.
- Added [docs/API.md](docs/API.md), [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md), [docs/MIGRATION_GUIDE.md](docs/MIGRATION_GUIDE.md), [docs/PROVIDER_PLUGINS.md](docs/PROVIDER_PLUGINS.md), [docs/RELEASE_CHECKLIST.md](docs/RELEASE_CHECKLIST.md), and [UPGRADE_REPORT.md](UPGRADE_REPORT.md).

## [0.1.2] - 2026-12-06 (Final Security & Reliability Hardening)

### Security & Data Integrity
- Strengthened `_check_csrf_origin()` in `src/tokenguard/core/security.py` to validate complete `(scheme, hostname, port)` tuples, reject missing/`"null"`/malformed `Origin` headers for cookie-authenticated state-changing requests, and preserve Bearer/`X-Admin-Token` integrations.
- Prevented TOCTOU DNS-rebinding SSRF by validating all IPv4/IPv6 DNS answers strictly (`resolve_and_validate_host()`, fail-closed on DNS failure) and adding connection-time IP verification via `SafeNetworkBackend` / `SafeHTTPTransport` in `src/tokenguard/providers/base.py` with TLS SNI hostname verification preserved (`verify=True`, `trust_env=False`, `follow_redirects=False`).
- Fixed `SecretVault._read_store()` in `src/tokenguard/core/security.py` to raise `SecretVaultError` instead of returning `{}` on wrong master keys or corrupt ciphertext, preventing silent vault overwrites; added atomic temp-file writes (`flush` + `os.fsync` + `chmod(0o600)` + `Path.replace`) and HTTP `500` error handling in `api/router.py` and `proxy/router.py`.

### Testing, CI & Tooling
- Added focused regression tests in `tests/unit/test_hardening_2.py` covering strict CSRF, DNS-rebinding/IPv4/IPv6/local TCP server transport, `SecretVault` integrity & interrupted writes, SSE cancellation/disconnect accounting, and 15-way concurrent SQLite writes.
- Updated `pyproject.toml` (`[tool.ruff.lint]`, `[tool.mypy]`) and `.github/workflows/ci.yml` to enforce `pytest`, `ruff check`, `ruff format --check`, and `mypy` across `ubuntu-latest`/`windows-latest` and Python `3.11`–`3.14`.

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
- Initial Windows 11/AppLocker compatibility release, encrypted `SecretVault`, admin auth, core pipeline engines, and initial smoke/integration suite.
