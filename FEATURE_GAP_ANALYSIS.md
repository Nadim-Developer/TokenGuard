# TokenGuard `v0.4.0` -> `v0.5.0` — Feature Gap Analysis vs `REMAINING_ROADMAP.md`

> **Update (`v0.5.0`):** Streaming virtual key spend & SSE tool governance, monotonic DLP + redacted traces, SQL tenant scoping, atomic spend & `SecretVault` locking, real RS256/ES256 JWKS OIDC verification, Anthropic `tools`/SSE translation, chunk-metered `max_response_bytes`, scoped HITL breaker reset, MCP server qualification & DLP audits, initial migration `sa.JSON` portability, dashboard cache/settings/scores UX, and clean SPDX packaging have all been implemented and offline-verified (`BUG-01`–`BUG-16`). Multi-worker Redis coordination (`workers > 1` blocked fail-closed), live PostgreSQL server tests, live paid provider tests, headless browser DOM tests, `packaging/`, and OTLP exporter remain deferred/unverified.

Comparison based on direct code and test verification against [REMAINING_ROADMAP.md](REMAINING_ROADMAP.md) and core platform capabilities.

---

## 1. Roadmap Comparison (`REMAINING_ROADMAP.md`)

| Item in `REMAINING_ROADMAP.md` | Status Classification | Verified Implementation Reality |
| --- | --- | --- |
| **Multi-Worker / Shared Redis Coordination** | **Partially implemented** *(interface + backend class exist, NOT wired)* | `src/tokenguard/core/coordination.py` defines `RedisCoordinationBackend` and `settings.py` allows `workers > 1` when `TG_REDIS_ENABLED=true` + PostgreSQL, **but zero runtime subsystems call `get_coordination_backend()`**. Rate limiters, circuit breakers, virtual key RPM/TPM, HITL waiters, and session revocations remain strictly per-process. *Contradiction:* `REMAINING_ROADMAP.md` lists it as future while `docs/DEPLOYMENT.md` & `README.md` document it as ready. |
| **PostgreSQL Production Migration Validation** | **Implemented but insufficiently tested** | ORM models and `000001`–`000004` migrations use portable SA types (`asyncpg` extra in `pyproject.toml`), **but `000000_initial.py` still imports `sqlite.JSON`**, `alembic/env.py` hardcodes `NullPool`, and **zero tests run against PostgreSQL**. |
| **Additional Provider Streaming Normalization** | **Missing / Partial** | Non-streaming Anthropic `/v1/messages` normalizes cleanly to OpenAI format (`test_phase3_reliability.py`). Anthropic streaming SSE normalization and Bedrock/Vertex native formats are absent; Anthropic `prepare_request` leaves OpenAI `tools`/`response_format` untransformed. |
| **Signed Windows Desktop Tray / Installer (`packaging/`)** | **Missing** | `pyproject.toml` declares `packaging` extras (`pyinstaller`, `nsist`), and README documents `python -m tokenguard` AppLocker workaround, **but no `packaging/` directory, tray app, Inno/NSIS script, or signed binary pipeline exists**. |
| **Distributed Tracing Exporter Configuration** | **Partially implemented** | OTel span context helpers (`start_trace_span`) and `/metrics` Prometheus exposition are implemented (`core/observability.py`), **but no live OTLP exporter (`opentelemetry-sdk` / `OTLP` HTTP/gRPC client) or Grafana JSON dashboards exist** (`otlp_endpoint` in `ObservabilitySettings` is unused). |

---

## 2. Core Platform & `v0.4.0` Feature Completeness Matrix

| Subsystem | Classification | Verified Assessment & Gap Notes |
| --- | --- | --- |
| OpenAI-Compatible Proxy (`/v1/chat/completions`, `/completions`, `/embeddings`, `/models`) | **Complete** *(non-streaming & OpenAI SSE)* | Deterministic `tg-mock`, caching, routing, optimization, malformed `Content-Length`/`messages`/`tools` 400 checks verified. Missing: virtual key spend recording on SSE streams (`BUG-01`) and live-provider full proxy pipeline tests. |
| Virtual Proxy Keys (`tg-vk-...`) | **Implemented but insufficiently tested (Concurrency & Streaming)** | Create, SHA-256 hash, list, revoke, delete, model allowlist, RPM/TPM caps, budget fallback, and CLI/UI all work in sync tests. Gaps: streaming spend bypass (`BUG-01`), concurrent SQLite/PG atomic spend update race (`BUG-05`), and quota drain on budget-blocked calls. |
| Model Groups & Weighted Routing | **Complete** *(for `model_alias` + seeded weights)* | Capability/context filtering, `cost`/`latency`/seeded `weighted` ordering, and 5xx/error fallback verified via unit & integration tests. |
| PII / Secrets DLP Guardrail (`off` / `redact` / `block`) | **Partially hardened** *(bypassable via header)* | Request & MCP payload scanning verified in tests, **but `x-tokenguard-dlp: off` header overrides server policy (`BUG-02`)** and raw `body` reaches `record_trace()` (`BUG-07`). |
| Prompt Registry & Labels | **Complete** | Immutable versions, mutable release labels (`production`), safe `{{var}}` rendering, CLI `prompts`, UI `prompts.html`, and `/v1/chat/completions` injection verified. Missing: concurrency lock/retry on parallel version publish (`UNIQUE(name, version)` collision under race). |
| Trace Recording, Replay, Scores & Datasets | **Complete** *(single-tenant)* | Privacy-default metadata capture (`capture_prompts=false`), deterministic replay, scores, and dataset eval runner verified. Missing: per-tenant query scoping (`BUG-04`), score display in `traces.html` modal, and UI error handling. |
| Unified MCP Gateway (`POST /mcp`) & Server Registry | **Complete** *(stdio/HTTP)* | JSON-RPC `initialize`, denylist-filtered `tools/list`, governed `{server}__{tool}` `tools/call`, `.mcp.json` snippet, SSRF + stdio shell metacharacter guards verified. Gaps: cross-server policy collision on raw tool name & missing DLP-block audit (`BUG-13`). |
| Authentication, RBAC & OIDC | **Partially implemented** | Constant-time tokens, strict CSRF `(scheme, host, port)`, nonce/epoch cookies, RBAC tokens, and PKCE redirect verified. **Gaps:** No real JWKS signature verification in `core/oidc.py` (`BUG-06`), missing tenant isolation across most APIs (`BUG-04`), and `rbac.py` swallows `SecretVaultError`. |
| SSRF, CSP & XSS Protection | **Complete** *(backend + static HTML verified)* | IPv4/IPv6 + mixed DNS fail-closed, `SafeHTTPTransport` IP pinning + TLS SNI, redirect refusal, per-request CSP nonces + zero inline `on*` handlers verified across all 18 templates. **Gap:** No Playwright headless browser execution test yet. |
| Dashboard UI (18 templates) | **Partially polished** | Every page renders `200` with strict CSP nonces and clean static bindings; `keys.html` & `prompts.html` added. Gaps: `cache.html` search/scope inputs unused, `settings.html` disconnected from runtime env config, missing `try/catch` error toasts on newer pages. |
| Live External Provider Verification | **Implemented but insufficiently tested** | `test_live_providers.py` only probes `/v1/models` directly with `httpx`; zero live `/v1/chat/completions` end-to-end proxy tests exist. |
