# TokenGuard Product Roadmap

| Phase | Scope | Core Deliverables | Status |
| --- | --- | --- | --- |
| **Baseline (`v0.2.0`)** | Hardened Gateway, Vault, RBAC, OIDC, Observability, Policies | SQLAlchemy 2.x, strict CSRF/SSRF/Vault rotation, Anthropic normalization, async HITL, Prometheus `/metrics`, OTel spans, scoped USD quotas, webhooks, YAML bundles, anomaly detection, plugins, CodeQL + OSV CI | **Complete (`7e7cc17`)** |
| **Phase 0** | Foundation & Product Clarity | Version/SQLAlchemy/CI/health checks verified, `macos-latest` CI addition, `docs/strategy/*`, `docs/architecture/*`, `UPGRADE_REPORT.md` | **Complete (`78b0272`)** |
| **Phase 1** | Killer First-Run Experience | `tokenguard init` (`--docker`), `tokenguard dev`, deterministic `MockProviderAdapter` + `mock-server`, Docker Compose dev, onboarding UI, demo script, first-run smoke test | **Complete (`2e58b29`)** |
| **Phase 2** | Traces, Replay & Evaluations | `TraceRecord` / `TraceSpan` DB + Alembic migration, `/api/v1/traces*`, chronological trace UI, redacted capture, `tokenguard trace` & deterministic replay, `tokenguard.eval.yaml` + `tokenguard eval`, golden datasets, GitHub Eval Action | **Complete (`632bdc9`)** |
| **Phase 3** | Governance Depth | Tool/MCP allowlists/denylists, dangerous-tool HITL pause/resume trigger, prompt-injection heuristics, dedicated `AuditEvent` store + API/UI, unified Policies & Budgets dashboard view | **Complete (`51afa5f`)** |
| **Phase 4** | MCP & Project Templates | MCP server registry, health & tool discovery, audited MCP `call_tool` permissions/approvals, `tokenguard add-mcp`, `tokenguard project import/export`, LangGraph, CrewAI/AutoGen, Generic OpenAI & MCP starter templates | **Complete (`f6f645e`)** |
| **Phase 5** | Open-Source Ecosystem | Plugin SDK example, Helm/Prometheus manifests, VS Code extension prototype, RFC template, GitHub community files (`CODE_OF_CONDUCT.md`, templates), launch kit (`docs/launch/*`, held unpublished) | **Complete (`7cf826b`)** |
| **Phase 6** | Team & Production Readiness (`v0.3.0`) | Coordination backend abstraction (`in_memory`/`redis`), optional `[postgres]`/`[redis]` extras, `/api/v1/workspaces`, deployment/benchmark guides, 10-step E2E Primary Journey test | **Complete (`v0.3.0`)** |
| **Next (`v1.0` path)** | Live Multi-Node Soak & Signed Packaging | Full Redis integration tests against live Redis container, PostgreSQL `asyncpg` migration CI job, code-signed Windows installer/tray packaging (`packaging/`) | **Planned** |
