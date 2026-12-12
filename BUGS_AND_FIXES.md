# TokenGuard `v0.4.0` Audit -> `v0.5.0` Remediated Bugs & Fixes

Every finding below was audited against `v0.4.0` (`bb6a550`) and **resolved + regression-tested in `v0.5.0`** (`tests/unit/test_phase8_audit_remediation.py`). Multi-worker Redis coordination (`BUG-03`) is remediated via fail-closed `proxy.workers == 1` startup enforcement while distributed Redis wiring remains deferred.

| ID | Summary | `v0.5.0` Status |
| --- | --- | --- |
| BUG-01 | SSE streaming virtual-key spend, governance headers & tool-call delta blocking | **Fixed & Verified** (`proxy/router.py`) |
| BUG-02 | Monotonic DLP floor (`block > redact > off`) prevents header downgrade | **Fixed & Verified** (`proxy/router.py`) |
| BUG-03 | Multi-worker startup fails closed (`workers != 1`) even with Redis+PG | **Mitigated (Fail-Closed) & Verified** (`config/settings.py`) |
| BUG-04 | Indexed `tenant_id` migration + pre-pagination SQL isolation across APIs & MCP | **Fixed & Verified** (`models.py`, `alembic 000005`, `api/router.py`, `mcp/manager.py`) |
| BUG-05 | Budget check before RPM/TPM mutation + atomic SQL `spend_usd` increment | **Fixed & Verified** (`core/virtual_keys.py`) |
| BUG-06 | Real JWKS RSA/EC signature + `iss`/`aud`/`exp`/`nbf` validation + rotation refresh | **Fixed & Verified** (`core/oidc.py`) |
| BUG-07 | DLP-sanitized `opt_body` passed to `record_trace()` across all paths | **Fixed & Verified** (`proxy/router.py`) |
| BUG-08 | `SecretVault` `threading.RLock` concurrency safety + visible HTTP `500` on vault/RBAC error | **Fixed & Verified** (`core/security.py`, `core/rbac.py`, `api/router.py`) |
| BUG-09 | Zero-hit exact cache savings (`max(0, hits)`) + FK `IntegrityError` safety | **Fixed & Verified** (`cache/engine.py`) |
| BUG-10 | Scoped HITL provider circuit-breaker reset (non-global) | **Fixed & Verified** (`hitl/manager.py`) |
| BUG-11 | Anthropic tool schema mapping, `response_format`/`n>1` erroring & SSE chunk translator | **Fixed & Verified** (`providers/openai_compatible.py`, `providers/base.py`) |
| BUG-12 | Streaming chunk-metered `max_response_bytes` cap + null `max_retries` guard | **Fixed & Verified** (`providers/base.py`) |
| BUG-13 | Server-qualified `{server}__{tool}` MCP policy + bidirectional DLP `mcp_dlp` audit | **Fixed & Verified** (`protection/engine.py`, `mcp/manager.py`, `mcp/gateway.py`) |
| BUG-14 | Portable `sa.JSON` in initial migration + SQLite URL/pool handling (PostgreSQL live run still unverified) | **Fixed for SQLite & Migration Portable** (`alembic/`) |
| BUG-15 | Functional cache search/scope filters, runtime/restart settings metadata, score modal & UI error toasts | **Fixed & Verified** (`api/router.py`, dashboard templates) |
| BUG-16 | Unified `0.5.0` versioning, SPDX `pyproject.toml`, unused deps (`tenacity`/`keyring`/`aiohttp`) removed | **Fixed & Verified** (`pyproject.toml`, `_version.py`, `docs/`) |

---

## BUG-01 [HIGH] — SSE Streaming Bypasses Virtual Key USD Budget Tracking & Tool Governance

- **Severity:** High (Security / Billing & Policy Bypass)
- **Affected Files:** `src/tokenguard/proxy/router.py` (`lines 922-1067`)
- **Evidence:** `stream_generator()` closes over `prov_id`, `sel_model`, `sess_tag`, and `est_in`, records usage/cost via `analytics_engine.record_usage()`, and updates `RequestRecord.estimated_cost_usd`, **but never receives `vk_check.key_id` or calls `await virtual_key_manager.record_spend(...)`** (only called on the non-streaming path at lines 1209-1210). Furthermore, `StreamingResponse` omits `X-TokenGuard-DLP-Redacted`, `X-TokenGuard-Budget-Fallback`, and `X-TokenGuard-Prompt-Version`, and does not check streamed `delta.tool_calls` against `denylist` / `require_approval`.
- **Reproduction:**
  1. Create a virtual key with `max_budget_usd = 0.01`.
  2. Send 10 `POST /v1/chat/completions` requests with `"stream": true`.
  3. Query `GET /api/v1/virtual-keys`: `spend_usd` remains `0.0`, and all requests keep passing.
- **Recommended Fix:** Pass `vk_key_id=vk_check.key_id` into `stream_generator()` and call `await virtual_key_manager.record_spend(finish_sess, vk_key_id, cost)` before committing `finish_sess`. Attach control headers to `StreamingResponse` and inspect accumulated streamed `tool_calls` names in `_SSEUsageAccumulator`.

---

## BUG-02 [HIGH] — Untrusted Header `x-tokenguard-dlp: off` Disables Server PII/Secret DLP Policy

- **Severity:** High (Security Guardrail Bypass)
- **Affected Files:** `src/tokenguard/proxy/router.py` (`lines 640-645`)
- **Evidence:**
  ```python
  dlp_hdr = headers_lower.get("x-tokenguard-dlp")
  if dlp_hdr in ("off", "redact", "block"):
      dlp_mode = dlp_hdr
  ```
  If an administrator sets `pii_guard_mode="block"` or `"redact"` via `/api/v1/governance/tool-policy`, any proxy client can pass header `x-tokenguard-dlp: off` and silently disable DLP inspection.
- **Reproduction:** Set `pii_guard_mode="block"`, then send a `POST /v1/chat/completions` with `"SSN 123-45-6789"` and header `x-tokenguard-dlp: off`. Upstream receives the raw SSN with HTTP `200`.
- **Recommended Fix:** Enforce a strict monotonicity rank `{"off": 0, "redact": 1, "block": 2}` and compute `dlp_mode = max(server_mode, header_mode)` so callers can request stricter scanning (e.g. `redact` -> `block`) but never weaken server policy.

---

## BUG-03 [HIGH] — Multi-Worker Redis Coordination Allowed by Settings While Unwired Everywhere

- **Severity:** High (Architectural / Security Boundary Violation)
- **Affected Files:** `src/tokenguard/core/coordination.py` (`lines 1-107`), `src/tokenguard/config/settings.py` (`lines 228-236`), `src/tokenguard/proxy/middleware.py`, `src/tokenguard/providers/base.py`, `src/tokenguard/core/virtual_keys.py`, `src/tokenguard/hitl/manager.py`, `src/tokenguard/protection/engine.py`, `src/tokenguard/core/security.py`
- **Evidence:** Recursive search across `src/tokenguard/` proves `get_coordination_backend()` and `RedisCoordinationBackend` have **zero callers** in runtime code. Yet `Settings.enforce_localhost_binding()` allows `workers > 1` whenever `TG_REDIS_ENABLED=true` and PostgreSQL are configured, and `README.md` / `docs/DEPLOYMENT.md` present Redis multi-worker mode as active. Additionally, `RedisCoordinationBackend.increment_window()` uses fixed-window `INCR` + non-atomic `EXPIRE`.
- **Reproduction:** Configure `TG_PROXY_WORKERS=4`, `TG_REDIS_ENABLED=true`, and PostgreSQL: startup validation passes, yet each worker uses independent in-memory dicts for `RateLimitMiddleware`, `LoginRateLimiter`, `VirtualKeyManager`, `ProviderCircuitBreaker`, `HITLManager._waiters`, and `_revoked_nonces`.
- **Recommended Fix:** Either re-enable fail-closed `workers == 1` enforcement until shared Redis state is genuinely integrated, OR wire atomic Redis Lua scripts / Pub/Sub into every stateful coordinator before permitting `workers > 1`.

---

## BUG-04 [HIGH] — Missing Tenant Isolation on Most Management APIs

- **Severity:** High (Cross-Tenant Authorization / IDOR)
- **Affected Files:** `src/tokenguard/api/router.py` (`lines 883-884`, `916-970`, `1729-2275`), `src/tokenguard/mcp/manager.py` (`line 295`)
- **Evidence:** Only `/api/v1/workspaces` and `/api/v1/requests` inspect `principal.tenant_id` (and `/requests` filters *after* `.limit().offset()`, causing truncated pages). `GET /traces`, `GET /traces/{id}`, `POST /traces/{id}/replay`, `/traces/{id}/scores`, `GET /virtual-keys`, `GET /audit-events` (accepts arbitrary `?tenant_id=`), `GET /datasets`, `GET /analytics/summary`, and `GET /protection/events` return rows from all tenants. `mcp_manager.call_tool()` hardcodes `tenant_id="default"`.
- **Reproduction:** Issue a `viewer` RBAC token for `tenant_id="tenant-b"`; call `GET /api/v1/traces` or `GET /api/v1/audit-events` and observe records created by `tenant-a` and `default`.
- **Recommended Fix:** Introduce a shared SQL tenant-scoping helper applying `WHERE tenant_id == principal.tenant_id` (or metadata extraction for legacy tables) before `.limit()`/`.offset()` whenever `principal.tenant_id != "default"` and `principal.role != "admin"` (or for any tenant-bound token).

---

## BUG-05 [MEDIUM-HIGH] — Virtual Key Concurrent Spend Race & Rejected-Request Quota Consumption

- **Severity:** Medium-High (Concurrency / Accounting)
- **Affected Files:** `src/tokenguard/core/virtual_keys.py` (`lines 191-266`)
- **Evidence:**
  1. `authenticate_proxy_request()` checks `rpm_limit` and `tpm_limit` (mutating `_rpm_windows` and `_tpm_windows`) **before** checking `max_budget_usd` at line 230. Requests rejected `403` for exceeded budget still consume RPM/TPM quota.
  2. `record_spend()` reads `vk.spend_usd` in ORM Python memory and assigns `vk.spend_usd = Decimal(...) + cost_usd`, causing lost updates under parallel requests.
- **Reproduction:** Launch 10 concurrent non-streaming requests against a virtual key near `max_budget_usd` using `asyncio.gather`; multiple concurrent requests read the pre-update `spend_usd`, pass checks simultaneously, and overwrite each other's increments.
- **Recommended Fix:** Perform `max_budget_usd` checks (with fallback) before mutating rate-limit windows; update `spend_usd` via atomic SQL `UPDATE virtual_keys SET spend_usd = COALESCE(spend_usd, 0) + :cost WHERE id = :id`; optionally reconcile actual completion tokens into TPM tracking post-response.

---

## BUG-06 [MEDIUM-HIGH] — OIDC `id_token` Decoded Without JWKS Signature or Claim Validation

- **Severity:** Medium-High (Authentication Integrity / Doc Contradiction)
- **Affected Files:** `src/tokenguard/core/oidc.py` (`lines 116-124`), `docs/API.md` (`line 63`)
- **Evidence:** `docs/API.md:63` documents `verifies id_token via JWKS`. In `oidc.py`, `exchange_code()` splits on `.` and base64url-decodes the JWT payload without fetching IdP JWKS or validating cryptographic signature, `iss`, `aud`, or `exp` — and unguarded `urlsafe_b64decode`/`json.loads` throws unhandled exceptions on malformed JWTs.
- **Reproduction:** Mock an IdP `/token` response returning an unsigned dummy JWT `"eyJhbGciOiJub25lIn0.eyJzdWIiOiJhIiwiZXhwIjoxfQ.sig"`: `exchange_code()` accepts expired/unsigned claims without contacting JWKS.
- **Recommended Fix:** Fetch the provider's `.well-known/openid-configuration` `jwks_uri` over `SafeHTTPTransport`, verify JWT signatures and `iss`/`aud`/`exp` claims using `cryptography`/JWK verification, and wrap malformed token parsing in `OIDCError`.

---

## BUG-07 [MEDIUM] — Raw Pre-DLP Request Payload Passed to `record_trace()`

- **Severity:** Medium (Privacy / Data Hygiene)
- **Affected Files:** `src/tokenguard/proxy/router.py` (`lines 685, 764, 1038, 1270`), `src/tokenguard/traces/engine.py` (`lines 20-31`)
- **Evidence:** Calls to `record_trace(..., request_body=body, ...)` pass the un-redacted `body` rather than DLP-sanitized `opt_body`. While `traces/engine.py:redact_value()` masks API keys, emails, and SSNs when `capture_prompts=true`, DLP patterns such as payment card numbers (`_DLP_PATTERNS` in `dlp.py:17`) are not masked by `redact_value()`.
- **Reproduction:** Enable `TG_OBS_CAPTURE_PROMPTS=true` and `pii_guard_mode="redact"`, send a payment card number in `messages`, then inspect `GET /api/v1/traces/{id}`.
- **Recommended Fix:** Pass `request_body=opt_body` to `record_trace()` after `apply_dlp_to_request()`.

---

## BUG-08 [MEDIUM] — `SecretVault` Concurrent Mutation Race & Masked Vault Errors in `rbac.py`

- **Severity:** Medium (Data Integrity)
- **Affected Files:** `src/tokenguard/core/security.py` (`lines 123-145`), `src/tokenguard/core/rbac.py` (`lines 22-26`)
- **Evidence:** `SecretVault.store_secret()` / `delete_secret()` perform unprotected `_read_store()` -> JSON dict edit -> `_write_store()`, allowing concurrent API mutations (`POST /providers` + `POST /rbac/tokens`) to overwrite one another's keys. Meanwhile `rbac._load_records()` catches `SecretVaultError` and returns `[]`.
- **Reproduction:** Invoke `store_secret` concurrently across two threads on distinct refs; one update silently disappears from `.secrets.enc`.
- **Recommended Fix:** Guard `SecretVault` mutations with a re-entrant `threading.RLock` (keyed by canonical `store_file` path), and avoid masking `SecretVaultError` in `list_rbac_tokens()` / admin operations.

---

## BUG-09 [MEDIUM] — Exact Cache `get_stats()` Credits Un-Hit Entries as Savings

- **Severity:** Medium (Analytics Accuracy)
- **Affected Files:** `src/tokenguard/cache/engine.py` (`line 340`)
- **Evidence:** `estimated_savings = sum(float(cost) * max(1, hits) for hits, cost in savings_rows if cost is not None)` multiplies `cost` by `1` even when `hits == 0`.
- **Reproduction:** Store 1 cacheable completion costing `$0.05` with zero subsequent requests; `GET /api/v1/cache/stats` reports `$0.05` saved (`hits=0`).
- **Recommended Fix:** Change `max(1, hits)` to `max(0, hits or 0)` so only genuine cache hits (`hits >= 1`) count toward `estimated_savings_usd`.

---

## BUG-10 [MEDIUM] — Single HITL Approval Resets All Provider Circuit Breakers Globally

- **Severity:** Medium (Fault Isolation)
- **Affected Files:** `src/tokenguard/hitl/manager.py` (`line 173`)
- **Evidence:** Resolving any pending HITL event with `"approved"` executes `circuit_breaker.reset()` globally instead of scoping recovery only when appropriate or per affected provider.
- **Recommended Fix:** Scope circuit breaker resets strictly to explicit recovery events or the targeted provider ID rather than all providers globally.

---

## BUG-11 [MEDIUM] — Anthropic Streaming & OpenAI Tool Schema Incompatibilities

- **Severity:** Medium (Provider Compatibility)
- **Affected Files:** `src/tokenguard/providers/openai_compatible.py` (`lines 186-212, 366-368`)
- **Evidence:** `AnthropicAdapter.prepare_request()` forwards OpenAI-format `tools`, `tool_choice`, `response_format`, and `stream_options` untransformed to `/v1/messages`, and `parse_streaming_response()` emits native Anthropic SSE frames rather than OpenAI `chat.completion.chunk` frames.
- **Recommended Fix:** Translate OpenAI `tools`/`tool_choice` schemas to Anthropic `tools`/`input_schema`, drop unsupported OpenAI-only parameters, and add an Anthropic-to-OpenAI SSE chunk translator.

---

## BUG-12 [MEDIUM] — Non-Streaming `max_response_bytes` Checked Only After Full RAM Buffering

- **Severity:** Medium (Resource Exhaustion / DoS)
- **Affected Files:** `src/tokenguard/providers/base.py` (`lines 380-385`)
- **Evidence:** `response = await client.send(http_request)` downloads the entire upstream response into memory before `if len(response.content) > max_response_bytes:` raises.
- **Recommended Fix:** Use `async with client.stream(http_request) as response:` or read chunks incrementally up to `max_response_bytes + 1` and abort early when exceeded.

---

## BUG-13 [MEDIUM] — Cross-Server MCP Tool Name Collisions & Unaudited DLP Blocks

- **Severity:** Medium (Governance & Audit Completeness)
- **Affected Files:** `src/tokenguard/mcp/manager.py` (`lines 217-286`)
- **Evidence:** `evaluate_tool_names` inspects unqualified `tool_name` (`read`), causing policy collisions if multiple MCP servers define identically named tools. When `pii_guard_mode == "block"` triggers on line 285, `PermissionError` is raised before `record_audit_event()` on line 321 runs.
- **Recommended Fix:** Support both `server__tool` and unqualified tool matching in policies, propagate caller `tenant_id` into `call_tool()`, and record an `mcp_dlp` `AuditEvent` before raising on blocked output.

---

## BUG-14 [LOW-MEDIUM] — Initial Migration Uses SQLite Dialect `JSON` Type

- **Severity:** Low-Medium (PostgreSQL Portability)
- **Affected Files:** `alembic/versions/20261130_000000_initial.py` (`line 6`), `alembic/env.py` (`line 77`)
- **Evidence:** Initial migration imports `from sqlalchemy.dialects.sqlite import JSON` (subsequent 4 migrations correctly use `sa.JSON`), and `alembic/env.py` uses `NullPool` even for non-SQLite URLs.
- **Recommended Fix:** Switch `alembic/versions/20261130_000000_initial.py` to `sa.JSON()` and verify full Alembic migrations + pytest suite against a real PostgreSQL container in CI.

---

## BUG-15 [LOW-MEDIUM] — Non-Functional Dashboard Filter/Settings Controls & Missing UI Error Catching

- **Severity:** Low-Medium (Dashboard UX)
- **Affected Files:** `src/tokenguard/dashboard/templates/cache.html` (`lines 75-87, 142-150`), `settings.html`, `traces.html` (`lines 80-116`), `keys.html` (`lines 83-118`), `mcp.html` (`lines 65-77`)
- **Evidence:**
  1. `cache.html` binds `keypress`/`change` listeners on `#cache-search` and `#cache-scope-filter`, but `loadCache()` hardcodes `apiGet('/cache/entries?limit=100')` and ignores both inputs.
  2. `settings.html` edits SQLite `Setting` keys while `config/settings.py` never reads runtime settings from DB.
  3. Action click handlers in `keys.html`, `mcp.html`, and `traces.html` omit `try/catch` around `apiPost`/`apiDelete`, and `traces.html` does not fetch/render existing `GET /traces/{id}/scores` in the trace modal.
- **Recommended Fix:** Filter cache entries client/server-side in `cache.html`, clearly banner env-managed vs DB-managed settings in `settings.html` (or wire hot reload where safe), wrap async UI actions with `try/catch` + `showToast(..., 'error')`, render trace scores in `traces.html`, and add automated Playwright browser tests.

---

## BUG-16 [LOW] — Documentation, Extra Dependencies & Packaging Metadata Drift

- **Severity:** Low (Release Polish)
- **Affected Files:** `README.md` (`lines 94-106, 129`), `pyproject.toml` (`lines 7-18, 71-74`), `integrations/vscode-tokenguard/package.json` (`line 5`), `REMAINING_ROADMAP.md`, `tests/integration/test_live_providers.py`
- **Evidence:** `README.md:129` says `v0.3.0`; `README.md` CLI cheatsheet omits `keys` and `prompts`; `pyproject.toml` still declares unused `[dashboard] aiohttp>=3.10.0` and deprecated TOML `project.license` table; `test_live_providers.py` only probes `/v1/models` instead of full TokenGuard proxy routing.
- **Recommended Fix:** Reconcile `README.md`, `REMAINING_ROADMAP.md`, `pyproject.toml` SPDX license string, and expand opt-in live-provider proxy tests.
