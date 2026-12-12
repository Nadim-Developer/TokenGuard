# TokenGuard — Test & Verification Results (`v0.4.0`)

**Updated:** 2026-12-10  
**Runtime:** `C:\Users\NADIM\Apps\TokenGuard\.venv\Scripts\python.exe` (Python 3.14.7, SQLAlchemy 2.1.9, Alembic 1.20.1, Windows 11)

---

## Verification Scope Notes
- Non-live unit, security, MCP stdio subprocess, and E2E journey suites run locally against real FastAPI ASGI stacks, SQLite (`aiosqlite` + concurrency tests), encrypted `SecretVault`, local TCP `SafeHTTPTransport`, stdio JSON-RPC subprocesses, deterministic `MockProviderAdapter`, and `httpx.MockTransport` where external providers are simulated.
- Paid live external provider checks (`tests/integration/test_live_providers.py`) remain opt-in (`TG_RUN_LIVE_TESTS=1`) and are skipped by default (`2 deselected` when running `-m "not live_provider"`, or `2 skipped` under `pytest tests/ -v`).

## Checks Summary
| Check | Command | Observed Result |
| --- | --- | --- |
| Formatting | `.\.venv\Scripts\python.exe -m ruff format --check src/ tests/` | Passed (`80 files already formatted`) |
| Linting | `.\.venv\Scripts\python.exe -m ruff check src/ tests/` | Passed (`All checks passed!`) |
| Type Checking | `.\.venv\Scripts\python.exe -m mypy src/` | Passed (`Success: no issues found in 61 source files`) |
| Test Suite + Coverage | `.\.venv\Scripts\python.exe -m pytest tests/ -m "not live_provider" --cov=tokenguard --cov-fail-under=60 -v` | `54 passed, 2 deselected`; coverage `82.62%` |
| Alembic Round-Trip | `alembic upgrade head -> downgrade base -> upgrade head` (fresh SQLite DB, all 5 revisions) | Passed (`20261130_000000_initial` through `20261210_000004_competitor_features`) |
| Package Sanity | `.\.venv\Scripts\python.exe -m pip check` | Passed (`No broken requirements found.`) |
| Vulnerability Scan | `.\.venv\Scripts\python.exe -m pip_audit --vulnerability-service osv` | Passed (`No known vulnerabilities found`) |
| Wheel Build | `.\.venv\Scripts\python.exe -m build --no-isolation` | Passed (`tokenguard-0.4.0-py3-none-any.whl`, `18` packaged HTML templates) |

### Covered Test Modules (`56` collected tests: `54` non-live + `2` opt-in live)
- `tests/unit/test_phase7_competitor_features.py` — CSP nonces & zero inline handlers across all 17 dashboard HTML routes, malformed `Content-Length` `400`, non-list `messages`/`tools` `400`, Virtual Keys CLI/API/RPM/allowlist/budget-fallback/revoke, Prompt Registry versioning/labels/proxy injection, pre-upstream DLP redact/block + MCP payload redaction, Trace scores & Golden Datasets, Unified `POST /mcp` JSON-RPC + `.mcp.json`, and weighted Model Group routing
- `tests/integration/test_primary_journey.py` — 10-step E2E Primary Product Journey + multi-worker/coordination guardrail
- `tests/integration/test_proxy_pipeline.py` — Proxy, cache isolation, routing fallback, SSE streaming, HITL
- `tests/unit/test_phase1_control_plane.py` — `init --docker`, `dev`, `MockProviderAdapter`, SSE/tools, standalone `mock-server`
- `tests/unit/test_phase2_traces_evals.py` — Default privacy redaction, spans, replay, `tokenguard eval` pass/fail
- `tests/unit/test_phase3_governance.py` — Tool allow/deny/HITL approvals, prompt-injection heuristics, audit trail
- `tests/unit/test_phase4_mcp_projects.py` — Stdio MCP discovery/governed execution, secret-free export/import, starter templates
- `tests/unit/test_phase5_ecosystem.py` — Sample plugin SDK, Helm/Prometheus YAML, RFC/community/launch files
- `tests/unit/test_phase5_release.py` — Single-source `0.4.0` version & 18 packaged HTML templates check
- `tests/unit/test_phase2_security.py`, `test_phase3_reliability.py`, `test_phase4_roadmap.py`, `test_phase6_features.py`, `test_hardening_2.py`, `test_hardening_and_engines.py`, `test_adapters_and_engines.py`, `test_security_and_vault.py`, `test_smoke.py`
- `tests/integration/test_live_providers.py` — Opt-in (`SKIPPED` without live keys)
