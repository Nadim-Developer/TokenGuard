# TokenGuard Phased Implementation Backlog

Dependencies flow top-to-bottom across vertical slices; every phase ends with full `ruff`, `mypy`, `pytest`, clean commit, and handoff state.

| ID | Phase | Deliverable | Depends On | Acceptance Criteria |
| --- | --- | --- | --- | --- |
| `B0-1` | Phase 0 | Reconcile CI (`macos-latest`), strategy/architecture docs, backlog & `UPGRADE_REPORT.md` | `7e7cc17` | All strategy/architecture files exist, accurately reflect `0.2.0`, `ruff`/`mypy`/`pytest` pass |
| `B1-1` | Phase 1 | Deterministic `MockProviderAdapter` + `mock` provider registration + fixture overrides | `B0-1` | Supports `/v1/chat/completions` (non-streaming, streaming SSE, tool calls) & `/v1/models` with zero network calls |
| `B1-2` | Phase 1 | `tokenguard init [--docker]`, `tokenguard dev`, `tokenguard mock-server` CLI + project manifest | `B1-1` | Single-command onboarding initializes DB, seeds `mock` provider, boots gateway + dashboard cleanly |
| `B1-3` | Phase 1 | Onboarding/empty-state UI, `deploy/docker/docker-compose.dev.yml`, `examples/quickstart` & `mock-provider`, first-run smoke test | `B1-2` | Automated first-run test completes traced request against mock provider without external credentials |
| `B2-1` | Phase 2 | `TraceRecord`, `TraceSpan` models + Alembic migration + opt-in redacted capture + `/api/v1/traces*` + `/dashboard/traces` | `B1-3` | Proxied requests produce correlated trace & spans (proxy, routing, cache, upstream/mock, protection/tool) |
| `B2-2` | Phase 2 | Request recording & deterministic replay (`POST /api/v1/traces/{id}/replay`, `tokenguard trace`) | `B2-1` | User can change mock response & replay recorded request deterministically without API keys |
| `B2-3` | Phase 2 | Eval manifest + runner + assertions (`tokenguard eval`), `/api/v1/evals*`, `/dashboard/evals`, golden examples + GitHub Action | `B2-2` | Pass/fail exit codes in CLI & CI, assertions tested (`contains`, `regex`, `json_schema`, `max_tokens`, `max_cost_usd`, `tool_called`) |
| `B3-1` | Phase 3 | Tool/MCP permission rules (`allowlist`, `denylist`, dangerous-tool HITL pause) + prompt-injection heuristics | `B2-1` | Dangerous tool calls trigger HITL pause/approve/reject flow cleanly |
| `B3-2` | Phase 3 | Immutable `AuditEvent` store + `/api/v1/audit-events` + unified `/dashboard/policies` governance UI | `B3-1` | Admin actions, blocks, HITL resolutions, policy rollbacks write sanitized audit records |
| `B4-1` | Phase 4 | MCP server registry, health & tool discovery, SSRF/command safety, audited MCP `call_tool`, `/api/v1/mcp/*`, `/dashboard/mcp`, `add-mcp`, `examples/mcp` | `B3-2` | Registered starter MCP server exposes tools, executes allowed calls, pauses/blocks restricted calls, emits trace + audit |
| `B4-2` | Phase 4 | `tokenguard project import/export` + starter templates (`langgraph`, `crewai-or-autogen`, `generic-openai-agent`) + smoke tests | `B4-1` | Export omits plaintext secrets; import restores topology; all templates run cleanly offline via mock provider |
| `B5-1` | Phase 5 | Plugin SDK sample, Helm/Prometheus manifests, VS Code extension prototype, community/RFC templates, unpublished launch assets & upgraded README | `B4-2` | Docs, manifests, sample plugin verified cleanly |
| `B6-1` | Phase 6 | Team/workspace context polish, PostgreSQL + Redis config/backend adapters, full 10-step E2E Primary Journey test & clean release check | `B5-1` | All Acceptance Criteria pass cleanly on final suite (`ruff`, `mypy`, `pytest`, Alembic, wheel install, E2E journey) |
