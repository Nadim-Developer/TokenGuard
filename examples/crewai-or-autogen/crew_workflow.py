"""Multi-agent (CrewAI/AutoGen-style) researcher -> reviewer handoff over TokenGuard."""

from __future__ import annotations

import os
import sys
from typing import Any

import httpx


def run_multi_agent_crew(base_url: str, *, client: httpx.Client | None = None) -> dict[str, Any]:
    """Run researcher and reviewer turns sharing session_tag with distinct agent_tags."""
    owns = client is None
    cli = client or httpx.Client(trust_env=False, timeout=15.0)
    try:
        r_res = cli.post(
            f"{base_url.rstrip('/')}/chat/completions",
            json={
                "model": "tg-mock",
                "messages": [{"role": "user", "content": "Draft release readiness notes for TokenGuard."}],
            },
            headers={"x-session-tag": "template-crew", "x-agent-tag": "researcher"},
        )
        r_res.raise_for_status()
        draft = r_res.json()["choices"][0]["message"]["content"]

        r_rev = cli.post(
            f"{base_url.rstrip('/')}/chat/completions",
            json={
                "model": "tg-mock",
                "messages": [
                    {"role": "system", "content": "Review the release readiness draft."},
                    {"role": "user", "content": f"Review draft: {draft}"},
                ],
            },
            headers={"x-session-tag": "template-crew", "x-agent-tag": "reviewer"},
        )
        r_rev.raise_for_status()
        review = r_rev.json()["choices"][0]["message"]["content"]
        return {"draft": draft, "review": review}
    finally:
        if owns:
            cli.close()


if __name__ == "__main__":
    url = os.environ.get("TOKENGUARD_BASE_URL", "http://127.0.0.1:8080/v1")
    result = run_multi_agent_crew(url)
    sys.stdout.write(f"Researcher: {result['draft']}\nReviewer: {result['review']}\n")
