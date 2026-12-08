# TokenGuard — Implementation Status (`v0.3.0`)

**Last Verified:** 2026-12-08  
**Verified Runtime:** Windows 11, `.venv` Python 3.14.7, SQLAlchemy 2.1.9, Alembic 1.20.1, FastAPI + `aiosqlite`

| Pillar / Module | Paths | Status | Verification |
| --- | --- | --- | --- |
| Gateway & Providers (`P1`) | `src/tokenguard/main.py`, `proxy/`, `providers/openai_compatible.py`, `providers/mock.py` | **Verified & Tested** | OpenAI, Anthropic (normalized), Azure, OpenRouter, Ollama, Custom, `MockProviderAdapter` (`tg-mock`), standalone `mock-server`, `502` on malformed 2xx, safe `POST` retry |
| Agent Traces, Replay & Evals (`P2/P4`) | `src/tokenguard/traces/engine.py`, `src/tokenguard/evals/runner.py` | **Verified & Tested** | `TraceRecord`, `TraceSpan`, `EvalRun`, privacy-default metadata capture (`capture_prompts=false`), redacted replay, YAML/JSON `tokenguard eval`, CI Action |
| Governance, Budgets, HITL & Audits (`P3`) | `src/tokenguard/protection/engine.py`, `hitl/manager.py`, `core/alerts.py`, `core/audit.py`, `core/rbac.py`, `core/oidc.py` | **Verified & Tested** | Tool allow/deny, dangerous-tool HITL pause/resume (pre & post LLM tool calls + MCP), prompt-injection guard, scoped budgets, SSRF-safe webhooks, `AuditEvent`, RBAC & OIDC PKCE |
| MCP & Starter Templates (`P4/P5`) | `src/tokenguard/mcp/manager.py`, `core/projects.py`, `examples/*` | **Verified & Tested** | Stdio/HTTP MCP registry, discovery, protocol check, governed calls, secret-free `project import|export`, 8 offline examples + plugin SDK |
| Coordination & Storage (`P6`) | `src/tokenguard/storage/`, `core/coordination.py`, `alembic/` | **Verified & Tested** | SQLAlchemy 2.x models, 4 Alembic migrations (`upgrade/downgrade/upgrade`), `InMemoryCoordinationBackend` default, optional `[postgres,redis]`, `/api/v1/workspaces`, fail-closed multi-worker guard |
| Dashboard UI (`16` pages) | `src/tokenguard/dashboard/` | **Verified & Tested** | `index`, `providers`, `models`, `routing`, `requests`, `traces`, `evals`, `policies`, `mcp`, `projects`, `protection`, `cache`, `analytics`, `settings`, `logs`, `base` |
| CLI & Packaging | `src/tokenguard/cli/main.py`, `__main__.py`, `deploy/`, `integrations/` | **Verified & Tested** | `init [--docker]`, `dev`, `mock-server`, `trace`, `eval`, `add-mcp`, `project export|import`, `backup-db`, `restore-db`, Docker/Helm/Prometheus/VS Code assets |
