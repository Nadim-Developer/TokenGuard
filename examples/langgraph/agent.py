"""LangGraph-style state-machine agent routed through TokenGuard with zero external API keys."""

from __future__ import annotations

import json
import os
import sys
from typing import Any

import httpx


def run_langgraph_agent(base_url: str, *, client: httpx.Client | None = None) -> dict[str, Any]:
    """Execute Plan -> Tool -> Summarize graph nodes against TokenGuard gateway."""
    state: dict[str, Any] = {
        "session_tag": "template-langgraph",
        "messages": [{"role": "user", "content": "tool: fetch deployment metrics"}],
        "steps": [],
    }
    tools = [{"type": "function", "function": {"name": "fetch_metrics", "parameters": {"type": "object"}}}]
    headers = {"x-session-tag": state["session_tag"], "x-agent-tag": "langgraph-node"}

    owns = client is None
    cli = client or httpx.Client(trust_env=False, timeout=15.0)
    try:
        # Node 1: Planner calls LLM -> proposes tool call
        r1 = cli.post(
            f"{base_url.rstrip('/')}/chat/completions",
            json={"model": "tg-mock", "messages": state["messages"], "tools": tools},
            headers=headers,
        )
        r1.raise_for_status()
        msg1 = r1.json()["choices"][0]["message"]
        state["messages"].append(msg1)
        state["steps"].append("planner")

        # Node 2: Execute deterministic local tool if proposed
        for tc in msg1.get("tool_calls") or []:
            state["messages"].append(
                {
                    "role": "tool",
                    "tool_call_id": tc["id"],
                    "content": json.dumps({"cpu_pct": 18.4, "healthy": True}),
                }
            )
            state["steps"].append(f"tool:{tc['function']['name']}")

        # Node 3: Final synthesis
        r2 = cli.post(
            f"{base_url.rstrip('/')}/chat/completions",
            json={"model": "tg-mock", "messages": state["messages"]},
            headers=headers,
        )
        r2.raise_for_status()
        state["final_answer"] = r2.json()["choices"][0]["message"]["content"]
        state["steps"].append("summarize")
        return state
    finally:
        if owns:
            cli.close()


if __name__ == "__main__":
    url = os.environ.get("TOKENGUARD_BASE_URL", "http://127.0.0.1:8080/v1")
    out = run_langgraph_agent(url)
    sys.stdout.write(f"Steps: {out['steps']}\nFinal: {out['final_answer']}\n")
