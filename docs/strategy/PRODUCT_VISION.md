# TokenGuard Product Vision

## North-Star Statement

> **TokenGuard is the open-source control plane for AI agents: one local-first platform to run, observe, secure, optimize, evaluate, and govern AI agents.**

Category mental model: **Docker Desktop + Postman + LiteLLM-style gateway for AI agents** — an all-in-one local workspace where developers iterate offline or online, inspect every model and tool boundary, enforce guardrails before traffic leaves their machine, and export portable configurations to CI and production.

---

## Core Design Principles

1. **Local-First Ownership**: Starts cleanly on `127.0.0.1` with SQLite + `aiosqlite`, zero mandatory cloud accounts, and bring-your-own API keys stored in an encrypted local vault (`SecretVault`).
2. **Five-Minute Time-to-Value**: A developer runs `pipx install tokenguard && tokenguard init && tokenguard dev` and completes a traced request against the built-in deterministic mock provider with zero paid API keys.
3. **Privacy by Default**: Telemetry and unredacted prompt/response capture are disabled unless explicitly opted in; API keys, authorization headers, and secret tokens are masked automatically.
4. **Integrated Six-Pillar Control Plane**:
   - **Pillar 1 — Unified Gateway**: OpenAI-compatible proxy (`/v1/*`), capability/cost/latency routing, fallback, retries, circuit breakers, Anthropic normalization, exact + opt-in semantic caching, provider discovery, plugin interface.
   - **Pillar 2 — Agent Observability**: Correlated request/agent/session traces, model/tool/MCP spans, chronological timeline, redacted inspection, replay, Prometheus `/metrics`, OpenTelemetry spans.
   - **Pillar 3 — Governance & Protection**: Hierarchical soft/hard budgets, rate/token limits, tool/MCP allowlists/denylists, HITL pause-and-resume for dangerous tools, PII/secret redaction, prompt-injection heuristics, emergency stop, RBAC, audit trail, validated YAML policy bundles.
   - **Pillar 4 — Agent Development Workflow**: Built-in deterministic mock LLM provider, recording & deterministic replay, golden datasets & assertions (`tokenguard eval`), reusable project manifests & starter templates.
   - **Pillar 5 — MCP & Integrations**: MCP server discovery, tool listing & health state, audited MCP calls, per-tool policy & HITL approvals, starter integrations for Cursor/Claude Code/LangGraph/CrewAI/AutoGen, GitHub Action, Docker Compose/Helm.
   - **Pillar 6 — Open-Source Ecosystem**: Public RFC process, provider plugin SDK, starter templates, contributor guides, transparent roadmap.

---

## Anti-Goals

- Requiring a proprietary cloud service or paid seat license to inspect traces or enforce local guardrails.
- Collecting hidden usage analytics or storing raw credentials in plaintext config or SQLite tables.
- Replacing user frameworks (`LangGraph`, `CrewAI`, `AutoGen`, IDE agents); TokenGuard acts as their neutral local gateway and safety/evaluation harness.
