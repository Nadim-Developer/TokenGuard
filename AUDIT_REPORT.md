# TokenGuard — Code-Level Engineering Audit Report (`v0.3.0`)

**Audit Date:** 2026-12-08  
**Control-Plane Upgrade Scope:** Baseline `60f5c8d` -> `v0.2.0` (`7e7cc17`) -> `v0.3.0` (Phases 0–6)

---

## 1. Architecture Summary

TokenGuard (`src/tokenguard/main.py`) provides a local-first AI agent control plane:
1. **Unified Gateway & Mock Engine**: OpenAI-compatible `/v1/*`, OpenAI/Anthropic/Azure/OpenRouter/Ollama/Custom/Plugin adapters plus in-process deterministic `MockProviderAdapter` (`tg-mock`) and standalone `tokenguard mock-server`.
2. **Agent Observability & Evaluations**: `TraceRecord` + chronological `TraceSpan` timeline (`ingress`, `protection`, `cache`, `routing`, `provider`, `tool`, `mcp`), deterministic offline replay (`POST /api/v1/traces/{id}/replay`), Prometheus `/metrics`, OTel spans, and `EvalRun` runner (`tokenguard eval`).
3. **Governance & Protection**: Tool allowlist/denylist/HITL rules across proxy & MCP calls, prompt-injection heuristics, scoped USD quotas, webhook alerts, emergency stop, RBAC (`viewer`/`operator`/`admin`), OIDC PKCE, immutable `AuditEvent` store, and YAML policy bundle preview/apply/rollback.
4. **MCP, Projects & Production Foundations**: Stdio/HTTP MCP discovery & audited execution (`MCPServer`), secret-free portable bundles (`tokenguard project export|import`), `CoordinationBackend` (`in_memory`/`redis`), optional `[postgres,redis]` extras, `/api/v1/workspaces`, Docker Compose dev, Helm chart, and VS Code prototype.

---

## 2. Remediated Findings (`v0.1` -> `v0.3.0`)

- **Security & Data Integrity (`v0.2.0` + `v0.3.0`)**: Fixed SSRF defaults/IPv6 loopback order/request-time checks/redirect blocking; atomic fail-closed `SecretVault` + rotation/backup; strict CSRF `(scheme, host, port)` + reverse-proxy trust; cookie revocation/epoch rotation; nonce CSP + log sanitization; strict `stdio` MCP metacharacter & `http` SSRF validation; secret-free project exports.
- **Privacy Guarantee**: `TG_OBS_CAPTURE_PROMPTS=false` and `TG_OBS_TELEMETRY_EXPORT_ENABLED=false` verified by automated test (`test_phase2_traces_evals.py`) so raw prompts are not recorded unless explicitly opted in.
- **Reliability & Concurrency**: Malformed 2xx JSON -> `502`; safe `POST` retry gating; live DB `/health/ready`; concurrent savepoints; true async `asyncio.Event` HITL wait queue; fail-closed multi-worker check requiring `TG_REDIS_ENABLED=true` and non-SQLite DB; Alembic 4-revision upgrade/downgrade round-trip verified.
