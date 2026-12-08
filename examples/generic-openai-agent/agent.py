"""Generic OpenAI-compatible agent demonstrating tool governance and session attribution."""

from __future__ import annotations

import os
import sys
from typing import Any

import httpx


def run_generic_agent(base_url: str, *, client: httpx.Client | None = None) -> dict[str, Any]:
    owns = client is None
    cli = client or httpx.Client(trust_env=False, timeout=15.0)
    try:
        resp = cli.post(
            f"{base_url.rstrip('/')}/chat/completions",
            json={
                "model": "tg-mock",
                "messages": [{"role": "user", "content": "Summarize local agent safety policies."}],
            },
            headers={"x-session-tag": "template-generic", "x-agent-tag": "generic-agent"},
        )
        resp.raise_for_status()
        data = resp.json()
        return {
            "model": data["model"],
            "content": data["choices"][0]["message"]["content"],
            "usage": data["usage"],
        }
    finally:
        if owns:
            cli.close()


if __name__ == "__main__":
    url = os.environ.get("TOKENGUARD_BASE_URL", "http://127.0.0.1:8080/v1")
    res = run_generic_agent(url)
    sys.stdout.write(f"Model: {res['model']}\nContent: {res['content']}\n")
