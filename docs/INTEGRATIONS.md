# Integrating TokenGuard with AI Agents & Frameworks

TokenGuard exposes a local OpenAI-compatible HTTP gateway at `http://127.0.0.1:8080/v1`.
Any agent framework or SDK that supports a custom `base_url` can route traffic through TokenGuard without changing application logic.

## Optional Tracking & Control Headers

| Header | Purpose | Example |
| --- | --- | --- |
| `x-session-tag` | Groups requests, cost, cache isolation, and budget limits per agent session | `x-session-tag: hermes-run-42` |
| `x-agent-tag` | Identifies the agent or subagent role in analytics and protection events | `x-agent-tag: code-reviewer` |
| `x-tokenguard-optimize` | Opts in (`true`) or out (`false`) of prompt whitespace normalization | `x-tokenguard-optimize: true` |
| `x-tokenguard-cache` | Forces exact-first caching (`true`) or bypass (`bypass`) | `x-tokenguard-cache: true` |
| `x-tokenguard-provider` | Pins a request to a named provider | `x-tokenguard-provider: openai-main` |
| `x-task-type` | Supplies a task label for `RoutingPolicy` matching | `x-task-type: coding` |

---

## 1. OpenAI Python SDK

```python
from openai import OpenAI

client = OpenAI(
    base_url="http://127.0.0.1:8080/v1",
    api_key="your-upstream-key-or-placeholder-if-configured-in-vault",
    default_headers={
        "x-session-tag": "my-agent-session",
        "x-agent-tag": "planner",
    },
)

response = client.chat.completions.create(
    model="gpt-4o-mini",
    messages=[{"role": "user", "content": "Summarize TokenGuard."}],
    temperature=0,
)
print(response.choices[0].message.content)
```

## 2. Hermes & OpenClaw Agents

Set the OpenAI-compatible provider base URL in your agent environment or config:

```env
OPENAI_BASE_URL=http://127.0.0.1:8080/v1
OPENAI_API_KEY=tg-managed-in-vault
```

If your agent framework supports custom default headers, pass `x-session-tag` and `x-agent-tag` so TokenGuard can isolate cache entries per session, enforce per-session USD budgets (`PUT /api/v1/sessions/{session_tag}/budget`), and trigger loop/frequency protection per agent run.

## 3. Custom `httpx` / `curl` Clients

```bash
curl -X POST http://127.0.0.1:8080/v1/chat/completions \
  -H "Content-Type: application/json" \
  -H "x-session-tag: cli-test" \
  -H "x-agent-tag: curl" \
  -d '{"model":"gpt-4o-mini","temperature":0,"messages":[{"role":"user","content":"Hello"}]}'
```
