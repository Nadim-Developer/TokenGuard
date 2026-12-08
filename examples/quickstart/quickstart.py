"""TokenGuard Quickstart: send a traced OpenAI-compatible request to the local mock provider."""

from __future__ import annotations

import os
import sys

import httpx


def main() -> int:
    base_url = os.environ.get("TOKENGUARD_BASE_URL", "http://127.0.0.1:8080/v1").rstrip("/")
    payload = {
        "model": "tg-mock",
        "messages": [
            {"role": "system", "content": "You are a helpful agent."},
            {"role": "user", "content": "Explain TokenGuard in one sentence."},
        ],
    }
    with httpx.Client(trust_env=False, timeout=15.0) as client:
        resp = client.post(
            f"{base_url}/chat/completions",
            json=payload,
            headers={"x-session-tag": "quickstart-demo", "x-agent-tag": "quickstart-agent"},
        )
    resp.raise_for_status()
    data = resp.json()
    sys.stdout.write(f"Model: {data['model']}\n")
    sys.stdout.write(f"Response: {data['choices'][0]['message']['content']}\n")
    sys.stdout.write(f"Usage: {data['usage']}\n")
    sys.stdout.write(f"Header X-TokenGuard-Mock: {resp.headers.get('X-TokenGuard-Mock')}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
