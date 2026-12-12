# TokenGuard — Upgrade & Audit Remediation Report (`v0.4.0` -> `v0.5.0`)

**Date:** 2026-12-12
**Baseline Audited:** `v0.4.0` (`bb6a55081443360d2e94c122587c38977d736bed`) -> **Target Release:** `v0.5.0`
**Repository:** `https://github.com/Nadim-Developer/TokenGuard`

---

## Executive Summary

Following the independent engineering audit of `v0.4.0`, release `v0.5.0` delivers both **Phase A (Immediate Security & Accounting Fixes)** and **Phase B (Reliability, Protocol, Dashboard & Packaging Hardening)** in a single coherent release (`0.5.0` across `_version.py`, `pyproject.toml`, Helm chart, runtime `/health`, CLI, CHANGELOG, and docs):

1. **Security & Governance Fixes**:
   - **Virtual Key Streaming Parity (`BUG-01`, `BUG-05`)**: Recorded atomic SQL `spend_usd` increments on SSE completions, propagated governance response headers on `StreamingResponse`, inspected streamed tool-call deltas to halt denied tools mid-stream, and checked USD budget caps before mutating RPM/TPM windows.
   - **Monotonic DLP & Clean Traces (`BUG-02`, `BUG-07`)**: Enforced `block > redact > off` precedence against caller `X-TokenGuard-DLP` header downgrades and persisted DLP-sanitized payloads in `TraceRecord`.
   - **Complete Tenant Isolation (`BUG-04`)**: Added indexed `tenant_id` (`alembic/versions/20261212_000005_tenant_scoping.py`) to `request_records`, `protection_events`, and `datasets`, and enforced SQL-level tenant filtering before pagination plus cross-tenant mutation checks across `/requests`, `/traces*`, `/audit-events`, `/virtual-keys*`, `/datasets*`, `/analytics/*`, `/protection/*`, and MCP calls.
   - **Fail-Closed Multi-Worker & Vault Integrity (`BUG-03`, `BUG-08`)**: Enforced `proxy.workers == 1` fail-closed at startup until Redis coordination is integrated; added `threading.RLock` around `SecretVault` store mutations and visible HTTP `500` responses when vault corruption breaks RBAC loading.
   - **JWKS OIDC Signature & Claim Validation (`BUG-06`)**: Added `.well-known/openid-configuration` discovery, JWKS fetching with `kid` key-rotation refresh, `cryptography` RS256/RS384/RS512 & ES256/ES384/ES512 verification, and strict `iss`/`aud`/`exp`/`nbf` validation.
2. **Protocol, Caching, Migrations, UI & Packaging**:
   - Fixed exact cache zero-hit savings (`BUG-09`), foreign-key `IntegrityError` handling in `CacheEngine.store()`, scoped HITL circuit-breaker reset (`BUG-10`), Anthropic tool/SSE translation & unsupported `response_format`/`n>1` erroring (`BUG-11`), chunk-metered `max_response_bytes` enforcement + null `max_retries` guard (`BUG-12`), cross-server `{server}__{tool}` MCP policy isolation & bidirectional `mcp_dlp` audits (`BUG-13`), portable `sa.JSON` in initial Alembic migration (`BUG-14`), working cache search/scope filters + dynamic/restart settings feedback + trace score modal rendering + UI error toasts (`BUG-15`), and modern SPDX `pyproject.toml` without unused `tenacity`/`keyring`/`aiohttp` dependencies (`BUG-16`).

## Unverified Environments / Deferred Work
- **Multi-Worker Redis Coordination, PostgreSQL Runtime, Live Paid LLM Calls, and Headless Browser E2E Tests**: Not verified locally because PostgreSQL, Redis, live LLM API credentials, and headless Chromium are not available in this environment. Multi-worker startup (`workers > 1`) intentionally fails closed.
- **Deferred Enhancements**: Wire Redis distributed coordination across rate limiters/circuit breakers/HITL waiters, verify PostgreSQL/Redis in CI services, add Playwright browser suite, and complete Windows desktop installer / live OTLP exporter (`REMAINING_ROADMAP.md`).

See [TEST_RESULTS.md](TEST_RESULTS.md) for exact command outputs and coverage metrics.
