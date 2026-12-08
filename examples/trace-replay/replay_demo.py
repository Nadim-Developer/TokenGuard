"""Record a traced mock request, change mock response, and replay deterministically."""

from __future__ import annotations

import os
import sys

import httpx


def main() -> int:
    root = os.environ.get("TOKENGUARD_ROOT", "http://127.0.0.1:8080").rstrip("/")
    token = os.environ.get("TG_ADMIN_TOKEN", "")
    auth_hdrs = {"Authorization": f"Bearer {token}"} if token else {}

    with httpx.Client(trust_env=False, timeout=15.0) as client:
        r = client.post(
            f"{root}/v1/chat/completions",
            json={"model": "tg-mock", "messages": [{"role": "user", "content": "Verify replay snapshot"}]},
            headers={"x-tokenguard-capture-content": "true", "x-session-tag": "replay-example"},
        )
        r.raise_for_status()
        sys.stdout.write(f"Original: {r.json()['choices'][0]['message']['content']}\n")

        traces = client.get(f"{root}/api/v1/traces?limit=5", headers=auth_hdrs).json()
        trace_id = traces[0]["id"]
        client.put(
            f"{root}/api/v1/mock/config", headers=auth_hdrs, json={"default_response": "v2 deterministic replay"}
        )
        rep = client.post(f"{root}/api/v1/traces/{trace_id}/replay", headers=auth_hdrs, json={}).json()
        sys.stdout.write(f"Replayed: {rep['replayed_text']} (differs={rep['differs']})\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
