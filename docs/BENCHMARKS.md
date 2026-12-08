# TokenGuard Benchmark & Latency Measurement Methodology

TokenGuard intentionally avoids marketing claims ("fastest", "cheapest", etc.) without reproducible measurements on matching hardware.

## How to Benchmark Gateway Overhead Locally

1. **Start isolated mock mode** (excludes upstream network variance cleanly):
   ```bash
   python -m tokenguard dev --port 8080
   ```
2. **Send deterministic baseline load** (`100` sequential/concurrent calls against `tg-mock` using `httpx`):
   - Measure `p50`, `p95`, and `p99` end-to-end latency with SQLite WAL logging and tracing enabled vs direct `mock-server` (`python -m tokenguard mock-server --port 8099`).
   - Record environment facts explicitly: Python version, OS, CPU cores, SQLite WAL vs PostgreSQL (`asyncpg`), `capture_prompts=false` vs `true`, and semantic cache `off` vs `on`.
3. **Rule for Publishing Results**: Always include exact command, payload size, sample count (`N >= 100`), hardware specs, and variance rather than cherry-picked peak runs.
