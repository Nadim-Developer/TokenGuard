# Target Users

TokenGuard is engineered for developers and small-to-mid platform teams running AI agents locally and in CI/production without wanting vendor lock-in.

| Segment | Primary Tools & Context | Core Pain Points | 5-Minute Win in TokenGuard |
| --- | --- | --- | --- |
| **A. Independent Agent Developers** | Cursor, Claude Code, LangGraph, CrewAI, AutoGen, local MCP servers | Burning paid tokens during debugging; opaque loops; hard to reproduce non-deterministic LLM failures | Run `tokenguard dev`, point SDK base URL at `127.0.0.1:8080/v1`, inspect requests & replay deterministically offline |
| **B. AI Application Engineers** | Python/TypeScript backends calling OpenAI, Anthropic, Azure, OpenRouter, Ollama | Model lock-in, missing fallback on 5xx, manual cost/token tracking, brittle prompt regressions | Enable routing policies + fallback, record traces into golden eval sets, gate PRs via `tokenguard eval` |
| **C. Small Engineering Teams** | Shared staging/internal apps, self-hosted Docker Compose services | Lack of central API key governance, runaway test spend, and dangerous tool invocation auditing | Enforce per-session/agent hard budgets, require HITL approval for destructive tools, assign `viewer`/`operator`/`admin` RBAC tokens |
| **D. Platform & Security Teams** | Internal AI gateways, TLS proxies, compliance & observability stacks | Secret leakage in logs, SSRF/DNS-rebinding risks, missing audit events, Prometheus/OTel gaps | Verified `SecretVault` encryption, fail-closed SSRF guard, `/metrics` & OTel spans, versioned YAML policy bundles with rollback |
| **E. Open-Source Contributors** | Plugin authors, MCP builders, starter template maintainers | Fragmented standards across providers, MCP servers, and eval runners | Implement `ProviderPlugin`, contribute MCP/agent templates runnable offline via Mock provider, propose RFCs |
