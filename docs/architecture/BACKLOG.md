# TokenGuard Phased Implementation Backlog (`v0.3.0`)

All Phases 0–6 (`B0-1` through `B6-1`) are implemented, tested, and committed cleanly on `main`.

| ID | Phase | Deliverable | Status |
| --- | --- | --- | --- |
| `B0-1` | Phase 0 | Reconcile CI (`macos-latest`), strategy/architecture docs, backlog & `UPGRADE_REPORT.md` | **Done (`78b0272`)** |
| `B1-1` | Phase 1 | Deterministic `MockProviderAdapter` + `mock` provider registration + `OllamaAdapter` | **Done (`2e58b29`)** |
| `B1-2` | Phase 1 | `tokenguard init [--docker]`, `tokenguard dev`, `tokenguard mock-server` CLI + project manifest | **Done (`2e58b29`)** |
| `B1-3` | Phase 1 | Onboarding UI, `deploy/docker/`, `examples/quickstart` & `mock-provider`, first-run smoke test | **Done (`2e58b29`)** |
| `B2-1` | Phase 2 | `TraceRecord`, `TraceSpan` models + Alembic migration + redacted capture + `/api/v1/traces*` + `/dashboard/traces` | **Done (`632bdc9`)** |
| `B2-2` | Phase 2 | Request recording & deterministic replay (`POST /api/v1/traces/{id}/replay`, `tokenguard trace`) | **Done (`632bdc9`)** |
| `B2-3` | Phase 2 | Eval manifest + runner (`tokenguard eval`), `/api/v1/evals*`, `/dashboard/evals`, golden examples + GitHub Action | **Done (`632bdc9`)** |
| `B3-1` | Phase 3 | Tool/MCP permission rules (`allowlist`, `denylist`, dangerous-tool HITL pause) + prompt-injection heuristics | **Done (`51afa5f`)** |
| `B3-2` | Phase 3 | Immutable `AuditEvent` store + `/api/v1/audit-events` + unified `/dashboard/policies` governance UI | **Done (`51afa5f`)** |
| `B4-1` | Phase 4 | MCP server registry, discovery, SSRF/stdio checks, audited MCP calls, `/dashboard/mcp`, `add-mcp`, `examples/mcp` | **Done (`f6f645e`)** |
| `B4-2` | Phase 4 | `tokenguard project import/export` + starter templates (`langgraph`, `crewai-or-autogen`, `generic-openai-agent`) | **Done (`f6f645e`)** |
| `B5-1` | Phase 5 | Plugin SDK sample, Helm/Prometheus manifests, VS Code prototype, community/RFC templates, launch kit (unpublished) | **Done (`7cf826b`)** |
| `B6-1` | Phase 6 | Multi-backend coordination/workspace support, deployment & benchmark docs, 10-step E2E journey test | **Done (`v0.3.0`)** |
