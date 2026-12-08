# Reddit Technical Post Draft (Unpublished)

**Title:** TokenGuard (MIT): Local-first AI agent gateway + trace replay + tool/MCP guardrails + CLI evals (zero API key quickstart)

If you build local agents with Ollama, OpenAI, Anthropic, or MCP servers and want visibility and safety without SaaS lock-in:

```bash
pip install -e .
python -m tokenguard init
python -m tokenguard dev
```

What you get locally on `127.0.0.1:8080`:
1. **Mock + Multi-Provider Gateway**: Run examples (`examples/quickstart`, `examples/langgraph`, `examples/mcp`) offline with `tg-mock`, or route to OpenAI/Anthropic/Ollama/OpenRouter with encrypted keys in `SecretVault`.
2. **Privacy-First Tracing & Replay**: Traces keep metadata only unless `TG_OBS_CAPTURE_PROMPTS=true` or per-request header opts in, and secrets/emails are masked cleanly.
3. **Dangerous Tool & MCP Approvals**: Put `delete_file` or `run_shell` behind HITL approval and hold in-flight requests cleanly until approved from `/dashboard/protection`.
4. **CI Evals**: Run YAML assertion suites (`tokenguard eval`) deterministically in PR checks.

Repo: `https://github.com/Nadim-Developer/TokenGuard`
