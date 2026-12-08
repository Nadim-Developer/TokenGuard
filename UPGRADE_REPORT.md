# TokenGuard — Upgrade & Transformation Report (`0.2.0` -> `0.3.0`)

**Date:** 2026-12-08  
**Baseline:** `60f5c8d` (`backup/pre-upgrade-60f5c8d`) -> `v0.2.0` (`7e7cc17`) -> `v0.3.0` Control Plane  
**Repository:** `https://github.com/Nadim-Developer/TokenGuard`

---

## Executive Summary

Across two engineering arcs (`v0.2.0` security/reliability hardening and `v0.3.0` control-plane Phases 0–6), TokenGuard was transformed into a complete local-first control plane for AI agents without breaking backward compatibility:

1. **Zero-Key First Run (Phase 1)**: Deterministic `MockProviderAdapter` (`tg-mock`), standalone `tokenguard mock-server`, one-command `tokenguard init [--docker]`, `tokenguard dev`, onboarding UI banner, `OllamaAdapter`, and runnable Docker Dev & Quickstart workflows.
2. **Traces, Replay & CI Evals (Phase 2)**: `TraceRecord`, chronological `TraceSpan`, `EvalRun`, privacy-safe metadata-only trace defaults (`capture_prompts=false`, `telemetry_export_enabled=false`), deterministic replay (`tokenguard trace`, `/api/v1/traces/{id}/replay`), YAML/JSON assertions (`tokenguard eval`), Traces/Evals dashboard views, and `.github/actions/tokenguard-eval`.
3. **Governance Depth (Phase 3)**: Immutable `AuditEvent` store (`/api/v1/audit-events`), tool allowlists/denylists/HITL approval gates covering both incoming requests and LLM `tool_calls`, prompt-injection heuristics, and unified `/dashboard/policies`.
4. **MCP & Project Templates (Phase 4)**: Stdio/HTTP MCP registry, health/protocol verification, tool discovery, governed/traced MCP execution, secret-free `tokenguard project export|import`, `/dashboard/mcp`, `/dashboard/projects`, starter stdio/HTTP MCP server, and offline `langgraph`, `crewai-or-autogen`, & `generic-openai-agent` templates.
5. **Ecosystem & Production Foundations (Phases 5–6)**: Sample plugin SDK, Helm chart & Prometheus alert rules, VS Code extension prototype, RFC/issue/PR/Code-of-Conduct files, unpublished launch drafts (`docs/launch/*`), `CoordinationBackend` (`InMemoryCoordinationBackend` default / optional `RedisCoordinationBackend`), `[postgres,redis]` extras, `/api/v1/workspaces`, fail-closed multi-worker guard, and 10-step E2E Primary Journey test.

See [TEST_RESULTS.md](TEST_RESULTS.md) for exact post-final-edit test, lint, type-check, Alembic, vulnerability audit, and wheel build observations.
