# Terminal Demo Script & GIF Recording Guide

## Goal (10–15 Seconds)
Show a developer starting TokenGuard locally with zero paid API keys, sending a traced request to `tg-mock`, inspecting metrics/requests, and changing mock responses cleanly.

## Step-by-Step Script (`asciinema` / `vhs` / screen capture)

```bash
# 1. Initialize workspace cleanly (creates DB, seeds local-mock, writes tokenguard.yaml)
python -m tokenguard init

# 2. Start local dev control plane in background or tmux pane
python -m tokenguard dev

# 3. Send zero-key traced request
python scripts/demo_quickstart.py
```

## Video/GIF Recording Notes (e.g., Charmbracelet VHS)
- Set terminal width `100` cols, font size `16`, clean prompt (`$ `).
- Run `python scripts/demo_quickstart.py` which prints request, token count, latency, and mock response in under 3 seconds.
- Do **not** print `tokenguard admin-token` values into public terminal recordings.
