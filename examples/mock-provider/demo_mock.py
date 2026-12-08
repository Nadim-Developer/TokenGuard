"""Demonstrate deterministic mock tool calls, streaming SSE, and live response overrides."""

from __future__ import annotations

import os
import sys

import httpx


def main() -> None:
    root = os.environ.get("TOKENGUARD_ROOT", "http://127.0.0.1:8080").rstrip("/")
    with httpx.Client(trust_env=False, timeout=15.0) as client:
        resp = client.post(
            f"{root}/v1/chat/completions",
            json={
                "model": "tg-mock",
                "messages": [{"role": "user", "content": "tool: look up cluster status"}],
                "tools": [
                    {"type": "function", "function": {"name": "check_cluster", "parameters": {"type": "object"}}}
                ],
            },
        )
        resp.raise_for_status()
        sys.stdout.write(f"Tool Call Simulation: {resp.json()['choices'][0]['message']}\n")

        with client.stream(
            "POST",
            f"{root}/v1/chat/completions",
            json={"model": "tg-mock", "messages": [{"role": "user", "content": "Stream test"}], "stream": True},
        ) as stream_resp:
            stream_resp.raise_for_status()
            lines = [line for line in stream_resp.iter_lines() if line.startswith("data: ")]
            sys.stdout.write(f"SSE chunks received: {len(lines)}\n")


if __name__ == "__main__":
    main()
