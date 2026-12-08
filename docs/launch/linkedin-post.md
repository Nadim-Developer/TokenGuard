# LinkedIn Update Draft (Unpublished)

Open-sourced the latest release of **TokenGuard** (MIT): a local-first control plane for AI agent teams and builders.

Instead of stitching together separate proxies, trace loggers, eval scripts, and credential wrappers, TokenGuard brings them into one local FastAPI gateway and dashboard:
- Route `/v1/*` traffic across OpenAI, Anthropic, Azure, OpenRouter, Ollama, or custom deterministic mocks (`tg-mock`) for zero-key development
- Inspect correlated agent/tool/MCP spans with privacy-first defaults (no background telemetry; prompt capture opt-in)
- Enforce scoped budgets, tool allowlists/denylists, and async human-in-the-loop approvals for destructive actions
- Export secret-free project manifests (`tokenguard project export`) and gate PRs with `tokenguard eval`

Feedback and RFC contributions welcome: `https://github.com/Nadim-Developer/TokenGuard`
