# TokenGuard `v0.4.0` -> `v0.5.0` — Independent Engineering Audit & Remediation Report

> **Update (`2026-12-12`, Release `v0.5.0`):** All `BUG-01`–`BUG-16` findings identified below on `v0.4.0` (`bb6a550`) have been remediated (`BUG-03` mitigated fail-closed by enforcing `workers == 1` at startup) and verified offline (`66 passed, 2 skipped`, `83.11%` coverage, `0` ruff/mypy/OSV issues, clean-venv `0.5.0` wheel build & install). PostgreSQL live server migrations, distributed Redis multi-worker coordination, live external paid LLM calls, and headless Playwright browser tests remain unverified / deferred. See [UPGRADE_REPORT.md](UPGRADE_REPORT.md) and [TEST_RESULTS.md](TEST_RESULTS.md).

**Baseline Audit Date:** 2026-12-12  
**Repository:** `https://github.com/Nadim-Developer/TokenGuard`  
**Audited Baseline:** `main` @ `bb6a55081443360d2e94c122587c38977d736bed` -> **Remediated in `v0.5.0`**

---

## Executive Verdict

TokenGuard `v0.4.0` is **solid as a local-first, single-worker (`TG_PROXY_WORKERS=1`) SQLite developer control plane**, with strong SQLAlchemy 2.x foundations, Fernet-encrypted `SecretVault`, SSRF/DNS-rebinding `SafeHTTPTransport`, strict cookie CSRF validation, strict nonce CSP headers, offline deterministic mocking (`tg-mock`), governed stdio/HTTP MCP tooling, and passing offline static/test gates (`54 passed, 2 skipped`, `0` ruff/mypy/OSV findings, clean-venv wheel install verified).

However, TokenGuard `v0.4.0` is **NOT genuinely production-ready for multi-worker, multi-tenant, or internet-facing SaaS/team deployments** without completing the remediation plan below. Independent code inspection uncovered **4 High**, **9 Medium**, and **3 Low** verified engineering defects/contradictions between implemented runtime code and existing documentation.

---

## 1. Repository & Documentation Integrity

| Check | Result | Findings |
| --- | --- | --- |
| Git HEAD vs `origin/main` | **Match** | Both `HEAD` and `origin/main` resolve to `bb6a55081443360d2e94c122587c38977d736bed`. |
| Version Consistency | **Mostly Consistent (`0.4.0`)** | `_version.py`, `pyproject.toml`, Helm `Chart.yaml` & `values.yaml`, CLI `--version`, API `/health`, `CHANGELOG.md`, `docs/API.md` match `0.4.0`. **Stale exceptions:** `README.md:129` still says `v0.3.0 is an actively developed Beta control plane`, and `integrations/vscode-tokenguard/package.json:5` is `0.1.0`. |
| Documentation Accuracy | **Contradictions Found** | 1) `docs/DEPLOYMENT.md:7` & `README.md:129` claim multi-worker horizontal scaling works with PostgreSQL + Redis, yet `get_coordination_backend()` has zero runtime callers; `REMAINING_ROADMAP.md:8-9` simultaneously calls Redis scaling future work. 2) `docs/API.md:63` claims `oidc/callback` "verifies id_token via JWKS", whereas `core/oidc.py:116-123` only base64-decodes claims without JWKS signature verification. 3) `README.md` CLI section omits `keys` and `prompts`. |
| Packaging & Dependencies | **Pass with Warnings** | `SQLAlchemy >=2.0.36,<3.0`, `alembic >=1.14.0,<2.0`, `pydantic >=2.10.0`. Setuptools warns about deprecated TOML `project.license` table and license classifier; `[project.optional-dependencies.dashboard]` lists unused `aiohttp>=3.10.0`. |

---

## 2. Verification & Runtime Execution Summary

All verification commands below were executed directly against baseline `bb6a550`:

| Check | Command | Outcome |
| --- | --- | --- |
| Linter | `.\.venv\Scripts\python.exe -m ruff check src/ tests/` | **Passed** (`All checks passed!`) |
| Formatter | `.\.venv\Scripts\python.exe -m ruff format --check src/ tests/` | **Passed** (`80 files already formatted`) |
| Type Check | `.\.venv\Scripts\python.exe -m mypy src/` | **Passed** (`0` issues across `61` source files) |
| Dependency Graph | `.\.venv\Scripts\python.exe -m pip check` | **Passed** (`No broken requirements found.`) |
| CVE / Advisory Scan | `.\.venv\Scripts\python.exe -m pip_audit --vulnerability-service osv` | **Passed** (`No known vulnerabilities found`) |
| Test Suite | `.\.venv\Scripts\python.exe -m pytest tests/ -v` | **`54 passed, 2 skipped`** (`test_live_providers.py` skipped without live API credentials) |
| Clean Wheel Install | `python -m build --no-isolation` + fresh venv `pip install dist\tokenguard-0.4.0-py3-none-any.whl` + import & `python -m tokenguard --version` from `%TEMP%` | **Passed** (`tokenguard, version 0.4.0`, `keys.html` & packaged templates verified) |
| Staged DB Migrations | `alembic upgrade 20261130_000000_initial` -> `20261208_000003_mcp_servers` -> `head` on fresh SQLite | **Passed** across all `5` revisions |

---

## 3. High & Medium Findings Overview

*(Full evidence, reproduction steps, and fixes are in [BUGS_AND_FIXES.md](BUGS_AND_FIXES.md).)*

1. **[HIGH] Streaming Requests Bypass Virtual Key Spend Caps (`proxy/router.py:931-1067`)**: `stream_generator()` never calls `virtual_key_manager.record_spend()`. Streaming also drops control headers (`X-TokenGuard-Budget-Fallback`, `X-TokenGuard-DLP-Redacted`, `X-TokenGuard-Prompt-Version`) and response tool-call governance.
2. **[HIGH] Caller Header `x-tokenguard-dlp: off` Bypasses Server DLP Policy (`proxy/router.py:640-645`)**: Untrusted callers can disable server-enforced `pii_guard_mode="block"` / `"redact"` via request header.
3. **[HIGH] Multi-Worker Redis Coordination Is Unwired (`core/coordination.py`, `settings.py:230`)**: `get_coordination_backend()` is never invoked anywhere; setting `TG_PROXY_WORKERS > 1` with Redis leaves rate limits, circuit breakers, virtual key RPM/TPM, HITL waiters, session revocations, and loop windows siloed per worker.
4. **[HIGH] Incomplete RBAC Tenant Isolation Across Management APIs (`api/router.py`, `mcp/manager.py:295`)**: Non-default tenant RBAC tokens can query other tenants' traces, audit events, virtual keys, datasets, analytics, providers, and protection events; `/requests` filters tenant after `LIMIT/OFFSET` pagination.
5. **[MEDIUM-HIGH] Virtual Key Concurrent Spend Race & Rejected-Request Quota Drain (`core/virtual_keys.py:191-266`)**: Read-modify-write ORM spend updates risk lost updates under concurrency; RPM/TPM windows mutate before checking budget caps.
6. **[MEDIUM-HIGH] OIDC `id_token` Decoded Without JWKS Signature Validation (`core/oidc.py:116-123`)**: Contradicts `docs/API.md:63` JWKS claim and lacks JWT `iss`/`aud`/`exp` validation.
7. **[MEDIUM] Pre-DLP Payload Forwarded to `record_trace()` (`proxy/router.py:685,764,1038,1270`)**: Raw pre-DLP `body` passed instead of sanitized `opt_body`.
8. **[MEDIUM] `SecretVault` Lacks Write Locking & `core/rbac.py` Masks Vault Errors (`core/security.py`, `core/rbac.py:22-26`)**: Concurrent `store_secret` calls can overwrite one another; `SecretVaultError` in `_load_records` returns `[]`.
9. **[MEDIUM] Exact Cache Stats Inflate Savings (`cache/engine.py:340`)**: `max(1, hits)` credits un-hit cached entries with `1x` cost savings.
10. **[MEDIUM] Global Circuit Breaker Wipe on Single HITL Approval (`hitl/manager.py:173`)**: Approving one event resets circuit breakers for all providers.
11. **[MEDIUM] Anthropic Streaming & Tool Parameter Gaps (`providers/openai_compatible.py`)**: Raw Anthropic SSE events are not converted to OpenAI chunks, and OpenAI `tools`/`response_format` pass untransformed to `/v1/messages`.
12. **[MEDIUM] Non-Streaming Upstream Response Buffered Before Size Limit Check (`providers/base.py:380-385`)**: Large non-streaming upstream responses load into memory before checking `max_response_bytes`.
13. **[MEDIUM] Cross-Server MCP Tool Name Collision & Missing DLP-Block Audit (`mcp/manager.py:217-286`)**: Raw tool name lookup collides across servers; DLP-blocked MCP calls raise before writing `AuditEvent`.

---

## 4. Missing Tests Identified

- **Multi-Worker / Concurrency Tests**: No concurrent virtual key budget race test, no concurrent `SecretVault` mutation test, no PostgreSQL (`asyncpg`) or real Redis integration tests.
- **Browser E2E UI Tests**: No headless Playwright/Selenium DOM tests verify dashboard JS execution (`keys.html`, `prompts.html`, `traces.html`, `providers.html`, `policies.html`, `mcp.html`) under real browser CSP enforcement.
- **Gateway Live Provider Proxy Tests**: `test_live_providers.py` only probes `/v1/models` directly, not TokenGuard `/v1/chat/completions` against live OpenAI/Anthropic/Ollama servers.
- **Streaming + Virtual Key / DLP Tests**: No test asserts virtual key `spend_usd` increment or tool governance on `"stream": true` requests, nor `x-tokenguard-dlp: off` bypass resistance.

---

## 5. Proposed Remediation Plan Before `v0.5.0`

**Phase A — P0/P1 Security & Accounting Fixes (Target: Next Patch / `v0.4.1`)**
1. Wire `vk_check.key_id` + atomic SQL `spend_usd = spend_usd + :cost` (`UPDATE ...`) into both streaming (`stream_generator`) and non-streaming proxy paths; check `max_budget_usd` before mutating RPM/TPM windows.
2. Make server `pii_guard_mode` a floor (`block > redact > off`) so caller `x-tokenguard-dlp` header can only tighten, never weaken, policy; pass DLP-sanitized `opt_body` to `record_trace()`.
3. Enforce SQL-level `tenant_id == principal.tenant_id` across `/requests`, `/traces*`, `/virtual-keys*`, `/audit-events`, `/datasets*`, `/evals*`, `/analytics/*`, `/protection/*`, and `mcp_manager.call_tool()` when `principal.tenant_id != "default"`.
4. Add `threading.Lock` around `SecretVault` read-modify-write operations; stop silently catching `SecretVaultError` in `core/rbac.py` for write/auth flows.

**Phase B — Reliability, Architecture & Compatibility (Target: `v0.5.0`)**
5. Either keep `workers == 1` enforced fail-closed until `get_coordination_backend()` is wired with atomic Redis Lua sliding windows across `RateLimitMiddleware`, `VirtualKeyManager`, `ProviderCircuitBreaker`, `LoginRateLimiter`, `ProtectionEngine`, and `HITLManager` Pub/Sub — never advertise multi-worker scaling while coordination state is local.
6. Implement JWKS signature + `iss`/`aud`/`exp` verification in `core/oidc.py` (using `cryptography` / PyJWT) or update docs strictly if backchannel-only mode is selected.
7. Fix `cache/engine.py:340` (`max(0, hits)`), scope `hitl/manager.py` circuit breaker reset per provider, stream-meter non-streaming upstream responses against `max_response_bytes`, qualify MCP policies by `server__tool`, record DLP-block audits, and convert Anthropic streaming SSE + OpenAI `tools` format.
8. Wire `cache.html` search/scope filters, clarify/unify `settings.html` vs runtime config, add Playwright browser smoke tests and PostgreSQL + Redis service container CI jobs, and fix migration dialect import (`sa.JSON` in `20261130_000000_initial.py`) + doc/pyproject cleanup.
