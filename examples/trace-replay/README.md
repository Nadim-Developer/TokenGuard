# Trace Recording & Deterministic Replay Example

Shows how to:
1. Send an opted-in recorded request (`x-tokenguard-capture-content: true`).
2. Inspect the correlated trace and spans (`GET /api/v1/traces/{id}`).
3. Update the deterministic mock response and replay (`POST /api/v1/traces/{id}/replay`).

```bash
python -m tokenguard dev
python examples/trace-replay/replay_demo.py
```
