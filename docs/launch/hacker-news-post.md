# Show HN Draft (Unpublished)

**Title:** Show HN: TokenGuard – Open-source, local-first control plane for AI agents (gateway, traces, mock replay, MCP & evals)

Hi HN, I built TokenGuard (`https://github.com/Nadim-Developer/TokenGuard`, MIT), a local-first Python/FastAPI control plane that sits between AI agents (Cursor, Claude Code, LangGraph, CrewAI, AutoGen, or custom scripts) and model providers / MCP servers.

Why I built it: debugging multi-step agents locally often burns paid tokens cleanly on repeated runs, hides tool-call boundaries, and lacks simple local pause-and-approve guardrails or repeatable assertions before merging PRs.

What works out of the box today (`python -m tokenguard init && python -m tokenguard dev`):
- **OpenAI-compatible gateway** (`/v1/*`) across OpenAI, Anthropic (with tool + non-streaming normalization), Azure, OpenRouter, Ollama, custom plugins, and a built-in deterministic `tg-mock` provider requiring zero API keys.
- **Correlated Traces & Deterministic Replay**: span timeline (`ingress`, `protection`, `cache`, `routing`, `provider`, `tool`, `mcp`) with redacted metadata by default (`capture_prompts=False`, zero phone-home telemetry) and offline replay via `tg-mock`.
- **Governance & Async HITL**: per-session/agent/provider/tenant USD budgets, tool allowlists/denylists, dangerous-tool HITL pause/resume (`asyncio.Event`), prompt-injection heuristics, audit trail, and an encrypted local `SecretVault` (Fernet + atomic writes + strict CSRF + fail-closed SSRF guard).
- **MCP & Evals**: register/discover stdio or HTTP MCP servers, gate MCP tools through permissions/HITL, export secret-free project bundles, and run `tokenguard eval` locally or in GitHub Actions.

I'd love technical feedback on the SSRF transport, single-worker local SQLite tradeoffs, and what starter MCP/agent integrations would help you most.
