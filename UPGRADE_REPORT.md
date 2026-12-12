# TokenGuard — Upgrade & Transformation Report (`0.2.0` -> `0.4.0`)

**Date:** 2026-12-10  
**Baseline:** `60f5c8d` (`backup/pre-upgrade-60f5c8d`) -> `v0.2.0` (`7e7cc17`) -> `v0.3.0` (`1b4ef7a`) -> `v0.4.0`  
**Repository:** `https://github.com/Nadim-Developer/TokenGuard`

---

## Executive Summary

Across three engineering arcs (`v0.2.0` hardening, `v0.3.0` control-plane Phases 0–6, and `v0.4.0` competitor-feature parity & browser CSP bugfixes), TokenGuard delivers a cohesive, local-first open-source control plane for AI agents:

1. **Zero-Key First Run (`v0.3.0`)**: Deterministic `MockProviderAdapter` (`tg-mock`), standalone `tokenguard mock-server`, one-command `tokenguard init [--docker]`, `tokenguard dev`, onboarding UI banner, `OllamaAdapter`, and runnable Docker Dev & Quickstart workflows.
2. **Traces, Replay & CI Evals (`v0.3.0`)**: `TraceRecord`, chronological `TraceSpan`, `EvalRun`, privacy-safe metadata-only trace defaults (`capture_prompts=false`, `telemetry_export_enabled=false`), deterministic replay (`tokenguard trace`, `/api/v1/traces/{id}/replay`), YAML/JSON assertions (`tokenguard eval`), Traces/Evals dashboard views, and `.github/actions/tokenguard-eval`.
3. **Governance, MCP & Templates (`v0.3.0`)**: Immutable `AuditEvent` store (`/api/v1/audit-events`), tool allowlists/denylists/HITL approval gates, prompt-injection heuristics, stdio/HTTP MCP discovery & governed execution, secret-free `tokenguard project export|import`, starter stdio/HTTP MCP server, offline framework templates, plugin SDK, Helm/Prometheus manifests, and `CoordinationBackend`.
4. **Competitor Parity & CSP/Proxy Fixes (`v0.4.0`)**:
   - **Virtual Proxy Keys** (`tg-vk-...` scoped keys, allowlists, RPM/TPM caps, USD budgets + `budget_fallback_model`, CLI `tokenguard keys`, `/dashboard/keys`)
   - **Model Groups & Weighted Routing** (`model_alias`/`model_aliases`, seeded `strategy: "weighted"` + automatic fallback)
   - **Pre-Upstream & MCP PII/Secret DLP** (`pii_guard_mode` `off`/`redact`/`block` in `/dashboard/policies`, `proxy/router.py`, and `mcp/manager.py`)
   - **Versioned Prompt Registry & Labels** (`PromptTemplate`, `{{var}}` substitution, `tokenguard prompts`, `/dashboard/prompts`, `tokenguard_prompt` proxy injection)
   - **Trace Feedback Scores & One-Click Golden Datasets** (`TraceScore`, `Dataset`, `DatasetItem`, trace modal curation + eval runner)
   - **Unified MCP JSON-RPC Gateway** (`POST /mcp` `{server}__{tool}` aggregator + `GET /api/v1/mcp/client-config` `.mcp.json` generator)
   - **Bug Fixes**: Per-request CSP `nonce` on every inline script and zero inline `on*` attributes across all 18 HTML templates, fail-closed `400` on malformed/negative `Content-Length`, and `400` shape validation for non-list `messages`/`tools`.

See [TEST_RESULTS.md](TEST_RESULTS.md) for exact post-final-edit test, lint, type-check, Alembic, vulnerability audit, and wheel build observations.
