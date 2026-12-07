# Core User Journeys

## Journey 1 — Zero-Key First Run (< 5 Minutes)

1. Developer installs TokenGuard (`pipx install tokenguard` or `pip install -e .`).
2. Runs `tokenguard init` -> creates `tokenguard.yaml`, initializes SQLite database, registers a local deterministic `mock` provider (`tg-mock`) and starter example config.
3. Runs `tokenguard dev` -> starts proxy (`127.0.0.1:8080`), dashboard (`/dashboard/`), and mock provider cleanly, printing working copy-paste `curl`/Python snippets.
4. Sends an OpenAI SDK or `curl` request to `http://127.0.0.1:8080/v1/chat/completions` with `"model": "tg-mock"` (no paid API key required).
5. Opens `/dashboard/` -> inspects request latency, token estimate, provider routing decision, and trace timeline.

## Journey 2 — Deterministic Replay & Evaluation Regression

1. Developer updates mock fixture response (e.g., testing tool call handling or edge formatting).
2. Replays recorded request ID via `POST /api/v1/traces/{id}/replay` or CLI `tokenguard trace replay <id>`.
3. Runs `tokenguard eval examples/evaluation/tokenguard.eval.yaml` locally and in GitHub Actions to verify assertions (`contains`, `max_tokens`, `max_cost_usd`, `tool_called`) pass before merging.

## Journey 3 — Governance & Dangerous Tool Protection

1. Team admin or developer configures scoped budget quota (`session` / `agent` / `provider` / `tenant`) and a dangerous-tool policy (`tool_denylist` / `require_approval` for `delete_file` or `run_shell`).
2. Agent attempts a blocked/dangerous tool call or triggers soft/hard USD thresholds.
3. TokenGuard pauses the request via async HITL (`x-tokenguard-hitl-wait`) or blocks with clear audit reason (`403`/`429`), emitting redacted audit events and webhook notifications if configured.
4. Operator approves or rejects from `/dashboard/protection` -> execution resumes or terminates cleanly.

## Journey 4 — MCP Discovery, Auditing & Starter Templates

1. Developer registers a local MCP server (`tokenguard add-mcp`) and inspects discovered tools + health status in `/dashboard/mcp`.
2. Tool calls pass through TokenGuard's permission filter and generate correlated trace spans + audit events.
3. Team exports portable bundle (`tokenguard project export`) and runs starter LangGraph, CrewAI/AutoGen, and OpenAI-compatible templates cleanly against the local mock or live BYOK providers.
