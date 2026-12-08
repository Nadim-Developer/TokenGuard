# 45-Second Short Video Storyboard (Unpublished)

| Shot | Time | Screen Action | Voiceover / Caption |
| --- | --- | --- | --- |
| 1 | 0:00–0:08 | Terminal: `python -m tokenguard init && python -m tokenguard dev` | "Start a complete local AI agent control plane in one command — no API key needed." |
| 2 | 0:08–0:18 | Run `examples/quickstart/quickstart.py`; open `/dashboard/traces` | "Every completion routes through TokenGuard, logging redacted traces, latency, and token estimates." |
| 3 | 0:18–0:28 | Modify mock response -> click Replay on Trace | "Change mock outputs and replay recorded agent runs deterministically offline." |
| 4 | 0:28–0:38 | `/dashboard/mcp` + `/dashboard/policies`: `delete_artifact` triggers HITL pause -> approve | "Put dangerous tools and MCP servers behind budget caps and human approval." |
| 5 | 0:38–0:45 | Terminal: `python -m tokenguard eval examples/evaluation/tokenguard.eval.yaml` -> `PASSED 3/3` | "Lock behavior down with repeatable CI evaluations. TokenGuard — open source on GitHub." |
