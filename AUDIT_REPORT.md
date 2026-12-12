# TokenGuard — Code-Level Engineering Audit Report (`v0.5.0`)

**Audit Date:** 2026-12-12
**Control-Plane Upgrade Scope:** Baseline `60f5c8d` -> `v0.2.0` (`7e7cc17`) -> `v0.3.0` (`1b4ef7a`) -> `v0.4.0` (`bb6a550`) -> **`v0.5.0` (Audit Remediation)**

---

## 1. Architecture Summary

TokenGuard (`src/tokenguard/main.py`) provides a local-first AI agent control plane:
1. **Unified Gateway, Virtual Keys & Mock Engine**: OpenAI-compatible `/v1/*`, OpenAI/Anthropic/Azure/OpenRouter/Ollama/Custom/Plugin adapters, scoped `tg-vk-...` virtual proxy keys (`VirtualKey`), Model Groups & weighted splitting, plus in-process deterministic `MockProviderAdapter` (`tg-mock`) and standalone `tokenguard mock-server`.
2. **Prompts, Observability, Scores, Datasets & Evaluations**: `PromptTemplate` versioning/labels (`{{var}}` substitution), `TraceRecord` + chronological `TraceSpan` timeline, `TraceScore` feedback, one-click `Dataset`/`DatasetItem` curation, deterministic offline replay, Prometheus `/metrics`, OTel spans, and `EvalRun` runner (`tokenguard eval`).
3. **Governance, DLP & Protection**: Pre-upstream & MCP PII/secret DLP guardrails (`off`/`redact`/`block`), tool allowlist/denylist/HITL rules across proxy & MCP calls, prompt-injection heuristics, scoped USD quotas, webhook alerts, emergency stop, RBAC (`viewer`/`operator`/`admin`), OIDC PKCE, immutable `AuditEvent` store, and YAML policy bundle preview/apply/rollback.
4. **Unified MCP Gateway, Projects & Production Foundations**: Authenticated `POST /mcp` JSON-RPC 2.0 aggregator (`{server}__{tool}`) + `.mcp.json` export, stdio/HTTP MCP discovery & audited execution (`MCPServer`), secret-free portable bundles (`tokenguard project export|import`), `CoordinationBackend` (`in_memory`/`redis`), optional `[postgres,redis]` extras, `/api/v1/workspaces`, Docker Compose dev, Helm chart, and VS Code prototype.

---

## 2. Remediated Findings (`v0.1` -> `v0.4.0`)

- **Confirmed Bug Fixes in `v0.4.0`**:
  - Fixed strict nonce CSP incompatibility across dashboard templates (16 existing + 2 new): added `nonce="{{ request.state.csp_nonce }}"` on every inline `<script>`, removed all ~40 inline `onclick=`/`onchange=` attributes in favor of delegated DOM listeners, and removed duplicate pasted listeners in `providers.html`.
  - Fixed fail-open `except ValueError: pass` in `RequestSizeLimitMiddleware` (`src/tokenguard/proxy/middleware.py`) so non-numeric or negative `Content-Length` headers return `400 {"error": "Invalid Content-Length header"}`.
  - Fixed non-list `messages` / `tools` request validation in `src/tokenguard/proxy/router.py` so malformed shapes return `400` instead of surfacing `TypeError`.
  - Fixed `POST /mcp` FastAPI dependency extraction in `src/tokenguard/main.py` (`get_current_principal(request)` instead of inspecting `None` dependency return value).
- **Security & Data Integrity (`v0.2.0` -> `v0.4.0`)**: Virtual proxy keys SHA-256 hashed at rest and stripped before upstream; pre-upstream & MCP DLP redaction/blocking; SSRF defaults/IPv6 loopback order/request-time checks/redirect blocking; atomic fail-closed `SecretVault` + rotation/backup; strict CSRF `(scheme, host, port)` + reverse-proxy trust; cookie revocation/epoch rotation; log sanitization; strict `stdio` MCP metacharacter & `http` SSRF validation; secret-free project exports.
- **Privacy Guarantee**: `TG_OBS_CAPTURE_PROMPTS=false` and `TG_OBS_TELEMETRY_EXPORT_ENABLED=false` verified by automated test (`test_phase2_traces_evals.py`) so raw prompts are not recorded unless explicitly opted in.
- **Reliability & Concurrency**: Malformed 2xx JSON -> `502`; safe `POST` retry gating; live DB `/health/ready`; concurrent savepoints; true async `asyncio.Event` HITL wait queue; fail-closed multi-worker check requiring `TG_REDIS_ENABLED=true` and non-SQLite DB; Alembic 5-revision upgrade/downgrade round-trip verified.
