# TokenGuard API Reference (`v0.5.0`)

All management endpoints under `/api/v1/*` require authentication unless noted otherwise.

---

## 1. Authentication & Security Model

### Credential Formats
1. **Bearer Token**: `Authorization: Bearer <admin-token-or-rbac-token>`
2. **Custom Header**: `X-Admin-Token: <admin-token-or-rbac-token>`
3. **Dashboard Cookie Session**: `tg_admin_session` (`HttpOnly`, `SameSite=Strict`, optional `Secure` via `TG_SECURITY_COOKIE_SECURE_MODE`) issued by `POST /api/v1/auth/login` or `GET /api/v1/auth/oidc/callback`.

### Role-Based Access Control (RBAC)
TokenGuard distinguishes three roles:
- `viewer`: read-only access to management `GET` endpoints (including `/api/v1/auth/me`, `/api/v1/providers`, `/api/v1/models`, `/api/v1/requests`, `/api/v1/analytics/*`, `/api/v1/budgets/quotas`, `/api/v1/policies/effective`, `/api/v1/plugins`).
- `operator`: inherits `viewer` plus operational control (`POST /api/v1/providers/{id}/test`, `POST /api/v1/providers/{id}/discover-models`, `POST /api/v1/protection/events/{id}/resolve`, `POST /api/v1/protection/emergency-stop`, `POST /api/v1/protection/emergency-resume`, `POST /api/v1/cache/clear`, `POST /api/v1/cache/invalidate`).
- `admin`: full administrative control (default local admin token, master vault export/restore/delete, RBAC token issuance/deletion, budget quota & webhook mutations, declarative policy apply/rollback, settings updates, session rotation).

### CSRF Protection
- Bearer and `X-Admin-Token` clients bypass `Origin` checks.
- Cookie-authenticated state-changing requests (`POST`, `PUT`, `PATCH`, `DELETE`) MUST send a matching `Origin` header validating exact `(scheme, hostname, port)` against the effective request URL (honoring configured `TG_SECURITY_TRUSTED_PROXIES`).

---

## 2. Health & Observability Endpoints (No Auth / Public Local)

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/health` | Basic liveness JSON (`{"status":"healthy","service":"tokenguard","version":"0.5.0"}`). |
| `GET` | `/health/live` | Fast process liveness indicator. |
| `GET` | `/health/ready` | Database readiness check running `SELECT 1`; returns `200` when ready or `503` if SQLite connectivity fails. |
| `GET` | `/metrics` | Prometheus text exposition metrics (`tokenguard_requests_total`, `tokenguard_request_duration_seconds`, `tokenguard_tokens_total`, `tokenguard_cost_usd_total`, `tokenguard_cache_hits_total`, `tokenguard_provider_retries_total`, `tokenguard_protected_requests_total`, `tokenguard_provider_healthy`). |

---

## 3. OpenAI-Compatible Proxy Endpoints

| Method | Path | Description |
| --- | --- | --- |
| `POST` | `/v1/chat/completions` | Chat completions with protection checks, opt-in optimization, scope-isolated exact-first + optional semantic cache (`X-TokenGuard-Cache`), policy routing & fallback, SSE streaming usage capture, Anthropic response normalization, and bounded circuit-broken retries. |
| `POST` | `/v1/completions` | OpenAI-compatible text completions. |
| `POST` | `/v1/embeddings` | OpenAI-compatible embeddings. |
| `GET` | `/v1/models` | Proxies `/models` from active provider or falls back to local database catalog (`x-tokenguard-local-catalog: true`). |

### Proxy Headers
- `x-session-tag`: Optional session identifier for budget/loop guards and cache isolation.
- `x-agent-tag`: Optional agent identifier for routing policies, scoped budgets, and cache isolation.
- `x-request-id`: Correlation ID echoed on responses.
- `x-tokenguard-hitl-wait`: Set `"true"`/`"1"` (or enable `TG_PROTECTION_HITL_WAIT_TIMEOUT_SECONDS > 0`) to hold the request asynchronously up to timeout awaiting dashboard HITL resolution before rejecting (`403`/`429`/`408`).

---

## 4. Management API (`/api/v1`)

### Auth & OIDC SSO
- `POST /api/v1/auth/login` — Body `{"token": "..."}`; sets signed `tg_admin_session` cookie (rate-limited per IP and globally).
- `POST /api/v1/auth/logout` — Revokes active session cookie nonce and clears cookie.
- `POST /api/v1/auth/rotate-sessions` *(admin)* — Bumps session epoch to invalidate all existing cookies.
- `GET /api/v1/auth/status` — Checks whether caller holds a valid session or credential.
- `GET /api/v1/auth/me` — Returns `{subject, role, tenant_id, auth_method}`.
- `GET /api/v1/auth/oidc/login` — Redirects (`302`) to configured OIDC authorize endpoint with PKCE `S256`.
- `GET /api/v1/auth/oidc/callback?code=...&state=...` — Validates PKCE state, verifies `id_token` via JWKS, maps role claim, and sets signed identity-only session cookie.

### RBAC Tokens *(admin)*
- `GET /api/v1/rbac/tokens` — Lists active RBAC tokens (masked metadata, never plaintext token values).
- `POST /api/v1/rbac/tokens` (`201`) — Body `{"subject": "ci-bot", "role": "viewer|operator|admin", "tenant_id": "default"}`; returns generated token once.
- `DELETE /api/v1/rbac/tokens/{token_id}` (`204`) — Revokes and deletes RBAC token.

### Providers & Models
- `GET /api/v1/providers`, `POST /api/v1/providers` *(admin)*, `GET /api/v1/providers/{id}`, `PATCH /api/v1/providers/{id}` *(admin)*, `DELETE /api/v1/providers/{id}` *(admin)*
  - `POST` and `PATCH` validate outbound URLs fail-closed (`validate_provider_url`) and encrypt `api_key` in `SecretVault` (API responses always mask `api_key`).
- `POST /api/v1/providers/{id}/test` *(operator+)* — Tests upstream reachability and returns health status plus `discovered_models` count when model discovery sync succeeds.
- `POST /api/v1/providers/{id}/discover-models` *(operator+)* — Fetches upstream `/models` and non-destructively upserts discovered models (preserving manual pricing and capability overrides).
- `GET /api/v1/models`, `PATCH /api/v1/models/{id}` *(admin)*

### Routing & Declarative Policy Bundles
- `GET /api/v1/routing-policies`, `POST /api/v1/routing-policies` *(admin)*, `PATCH /api/v1/routing-policies/{id}` *(admin)*, `DELETE /api/v1/routing-policies/{id}` *(admin)*
- `GET /api/v1/policies/effective` — Exports effective routing/protection policy snapshot.
- `POST /api/v1/policies/preview` *(admin)* — Body `{"content": "...", "format": "yaml|json"}`; previews diff without persisting.
- `POST /api/v1/policies/apply` *(admin)* — Validates, snapshots previous state, applies bundle, and invalidates active caches.
- `POST /api/v1/policies/rollback/{version_id}` *(admin)* — Restores a previously applied snapshot.

### Requests, Analytics & Anomaly Insights
- `GET /api/v1/requests` — Supports `limit`, `offset`, `model`, `status`, `correlation_id`, `search`, `from_date`, `to_date`.
- `GET /api/v1/analytics/summary` — Token totals, estimated vs observed costs, cache savings, status breakdown, and time-series buckets.
- `GET /api/v1/analytics/anomalies` — Returns median-anchored cost/token/error anomaly advisories (`advisory: true`, minimum-sample gated).

### Protection, HITL, Budgets & Alert Webhooks
- `GET /api/v1/protection/rules`, `POST /api/v1/protection/rules` *(admin)*, `PATCH /api/v1/protection/rules/{id}` *(admin)*, `DELETE /api/v1/protection/rules/{id}` *(admin)*
- `GET /api/v1/protection/events` — Lists protection/HITL events.
- `GET /api/v1/protection/pending` — Lists active pending HITL items awaiting approval.
- `POST /api/v1/protection/events/{id}/resolve` *(operator+)* — Resolves HITL item (`approve`/`reject`/`dismiss`), waking any async waiter immediately (`409` on duplicate resolve, `410` on expiry, `403` on non-owner).
- `POST /api/v1/protection/emergency-stop` *(operator+)*, `POST /api/v1/protection/emergency-resume` *(operator+)*
- `GET /api/v1/sessions`, `PUT /api/v1/sessions/{session_tag}/budget` *(admin)*
- `GET /api/v1/budgets/quotas`, `PUT /api/v1/budgets/quotas` *(admin)* — Body `{"scope_type": "provider|agent|session|tenant", "scope_id": "...", "soft_limit_usd": 10.0, "hard_limit_usd": 25.0}`.
- `GET /api/v1/alerts/webhooks` *(admin)*, `POST /api/v1/alerts/webhooks` (`201`, *admin*) — Body `{"name": "ops", "url": "https://..."}`; SSRF-validated outbound webhook registration with sanitized payloads.

### Cache, Logs, Diagnostics, Settings & Plugins
- `GET /api/v1/cache/stats`, `GET /api/v1/cache/entries` (`limit`, `scope`, `search`), `POST /api/v1/cache/clear` *(operator+)*, `POST /api/v1/cache/invalidate` *(operator+)*
- `GET /api/v1/logs`, `GET /api/v1/logs/download` *(admin)*, `GET /api/v1/diagnostics`, `GET /api/v1/health/providers`
- `GET /api/v1/settings`, `GET /api/v1/settings/{key}`, `PUT /api/v1/settings/{key}` *(admin)* — Persists SQLite settings; dynamically applies safe runtime keys (`pass_through_mode`, `request_timeout_seconds`, `max_request_body_log_chars`, `max_cache_size_mb`, `default_cache_ttl_seconds`) and flags host/port/size/retention keys with `restart_required: true`.
- `POST /api/v1/admin/export` *(admin)*, `POST /api/v1/admin/backup` *(admin)*, `POST /api/v1/admin/delete-all-data` *(admin)*
- `GET /api/v1/plugins` — Lists loaded provider plugins (`load_plugins` manifest/entry-point validation).

### Mock Provider, Onboarding & Workspaces
- `GET /api/v1/mock/config`, `PUT /api/v1/mock/config` *(operator+)*, `POST /api/v1/mock/reset` *(operator+)* — Inspect or update deterministic `mock_engine` responses/rules for development and replay.
- `POST /api/v1/onboarding/seed-mock` *(operator+)* — Idempotently seeds `local-mock` and default `tg-mock` models.
- `GET /api/v1/workspaces` — Aggregates trace/token/cost metrics by `tenant_id` (isolated to caller's `tenant_id` for non-admin tokens).

### Traces, Deterministic Replay & Evaluations
- `GET /api/v1/traces` — Filter recorded traces (`limit`, `session_tag`, `agent_tag`, `model`, `status`). Default mode captures redacted metadata (`capture_prompts=false`).
- `GET /api/v1/traces/{trace_id}` — Returns full trace + chronological spans (`ingress`, `protection`, `cache`, `routing`, `provider`, `tool`, `mcp`) + redacted payloads.
- `POST /api/v1/traces/{trace_id}/replay` *(operator+)* — Deterministically replays trace via `mock_engine` and persists a linked replay trace.
- `GET /api/v1/evals`, `GET /api/v1/evals/{run_id}`, `POST /api/v1/evals/run` *(operator+)* — List stored eval runs or run a manifest suite cleanly.

### Tool Permissions, Audit Trail, MCP & Project Bundles
- `GET /api/v1/governance/tool-policy`, `PUT /api/v1/governance/tool-policy` *(admin)* — Manage tool `allowlist`, `denylist`, `require_approval`, `prompt_injection_action` (`off`|`warn`|`block`), and `pii_guard_mode` (`off`|`redact`|`block`).
- `GET /api/v1/audit-events` — Query immutable redacted governance & MCP audit events (`event_type`, `tenant_id`, `limit`).
- `GET /api/v1/mcp/servers`, `POST /api/v1/mcp/servers` *(admin)*, `DELETE /api/v1/mcp/servers/{id}` *(admin)* — Manage stdio/HTTP MCP servers.
- `POST /api/v1/mcp/servers/{id}/discover` *(operator+)* — Checks MCP protocol compatibility and discovers tools.
- `POST /api/v1/mcp/servers/{id}/call` *(operator+)* — Executes governed MCP tool call (enforces tool policy, HITL approval, DLP output sanitization, trace span, and audit log).
- `POST /mcp` *(operator+)* — Unified MCP JSON-RPC 2.0 gateway endpoint (`initialize`, curated `tools/list`, governed `tools/call` across `{server}__{tool}`).
- `GET /api/v1/mcp/client-config` — Generates `.mcp.json` snippet for Cursor / Claude Code.
- `GET /api/v1/projects/export` *(admin)*, `POST /api/v1/projects/import` *(admin)* — Export/import secret-free portable `tokenguard.project/v1` YAML/JSON bundles.

### Virtual Keys, Prompt Registry, Trace Scores & Golden Datasets *(v0.4.0)*
- `GET /api/v1/virtual-keys`, `POST /api/v1/virtual-keys` *(admin)*, `POST /api/v1/virtual-keys/{id}/revoke` *(admin)*, `DELETE /api/v1/virtual-keys/{id}` *(admin)* — Issue SHA-256-hashed `tg-vk-...` proxy keys with model allowlists, RPM/TPM caps, USD budget limits, and `budget_fallback_model` auto-downgrade.
- `GET /api/v1/prompts`, `POST /api/v1/prompts` *(operator+)*, `POST /api/v1/prompts/{name}/render` *(operator+)* — Versioned prompts (`v1`, `v2`, ...) with mutable release labels (`production`), safe `{{var}}` rendering, and native `tokenguard_prompt` support in `/v1/chat/completions`.
- `GET /api/v1/traces/{trace_id}/scores`, `POST /api/v1/traces/{trace_id}/scores` *(operator+)* — Record and query feedback scores (`value`, `label`, `comment`) per trace.
- `GET /api/v1/datasets`, `POST /api/v1/datasets` *(operator+)*, `POST /api/v1/traces/{trace_id}/dataset` *(operator+)*, `POST /api/v1/datasets/{dataset_id}/run` *(operator+)* — Curate golden datasets from live traces and execute offline or gateway evaluations.
