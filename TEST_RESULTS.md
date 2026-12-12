# TokenGuard — Test & Verification Results (`v0.5.0`)

**Updated:** 2026-12-12
**Runtime:** `C:\Users\NADIM\Apps\TokenGuard\.venv\Scripts\python.exe` (Python `3.14.7`, SQLAlchemy `2.1.10`, Alembic `1.20.1`, Windows 11)

---

## Verification Scope Notes
- Offline unit, security, concurrency, MCP stdio subprocess, and E2E journey suites run locally against real FastAPI ASGI stacks, SQLite WAL (`aiosqlite`), threaded/atomic `SecretVault`, `cryptography` RS256 JWKS signing, local TCP `SafeHTTPTransport`, stdio JSON-RPC subprocesses, `MockProviderAdapter`, and `httpx.MockTransport` where external services are simulated.
- **Not Verified Locally**: Live external LLM provider requests (`tests/integration/test_live_providers.py`, `2 skipped` without paid credentials), live PostgreSQL (`asyncpg`) runtime/migrations, live Redis multi-worker coordination, and headless Playwright/Selenium browser DOM execution (none of PostgreSQL, Redis, paid provider keys, or headless Chromium are present on this host).

## Checks Summary
| Check | Command | Observed Result |
| --- | --- | --- |
| Formatting | `.\.venv\Scripts\python.exe -m ruff format --check src/ tests/ alembic/env.py` | Passed (`82 files already formatted`) |
| Linting | `.\.venv\Scripts\python.exe -m ruff check src/ tests/ alembic/env.py` | Passed (`All checks passed!`) |
| Type Checking | `.\.venv\Scripts\python.exe -m mypy src/` | Passed (`Success: no issues found in 61 source files`) |
| Test Suite + Coverage | `.\.venv\Scripts\python.exe -m pytest tests/ -v --cov=tokenguard --cov-fail-under=60` | **`66 passed, 2 skipped`**; total coverage **`83.11%`** |
| Staged Alembic Upgrade | `20261130_000000_initial` -> `20261210_000004_competitor_features` -> `head` (`20261212_000005_tenant_scoping`) on fresh SQLite | Passed (`20` tables verified including `tenant_id` columns & indexes) |
| Alembic Full Round-Trip | `upgrade("head") -> downgrade("base") -> upgrade("head")` (`test_bug14_alembic_upgrade_downgrade_fresh_sqlite`) | Passed on fresh SQLite DB |
| Package Dependency Check | `.\.venv\Scripts\python.exe -m pip check` | Passed (`No broken requirements found.`) |
| Vulnerability Scan | `.\.venv\Scripts\python.exe -m pip_audit --vulnerability-service osv` | Passed (`No known vulnerabilities found`) |
| Clean-Venv Wheel Install | `python -m build --no-isolation --wheel` + fresh venv `pip install tokenguard-0.5.0-py3-none-any.whl` + `/health` check | Passed (`CLEAN_WHEEL_OK 0.5.0 {'status': 'healthy', 'service': 'tokenguard', 'version': '0.5.0'}`, zero setuptools warnings) |

### Test Suite Breakdown (`68` collected: `66` offline passed + `2` live-provider skipped)
- `tests/unit/test_phase8_audit_remediation.py` (`12` tests) — Regressions and concurrency verification for `BUG-01` through `BUG-16` (streaming VK spend/headers/SSE denied tool halt, monotonic DLP floor + DLP-sanitized trace persistence, fail-closed multi-worker guard, SQL pre-pagination cross-tenant isolation across all management endpoints, budget-before-RPM check + 10-way concurrent VK spend race, real RS256 JWKS OIDC signature/rotation/expiry/aud validation, 8-thread `SecretVault` concurrency + corrupt vault HTTP `500`, 0-hit cache savings accuracy + scoped provider CB reset, Anthropic `tools`/`tool_choice`/SSE translation + `response_format` error, chunk-metered non-streaming `max_response_bytes`, server-qualified MCP policy + `mcp_dlp` audit log, SQLite Alembic `head`->`base`->`head`, `/cache/entries?search=&scope=` + `/settings` live/restart metadata).
- `tests/unit/test_phase7_competitor_features.py` — CSP nonces, `Content-Length` `400`, Virtual Keys, Prompt Registry, DLP, Trace scores & Golden Datasets, Unified `POST /mcp`, Weighted Model Groups.
- `tests/integration/test_primary_journey.py` & `test_proxy_pipeline.py` — 10-step E2E Primary Journey, multi-worker guard, caching, fallback routing, SSE streaming, HITL.
- `tests/unit/test_phase1_control_plane.py`, `test_phase2_traces_evals.py`, `test_phase3_governance.py`, `test_phase4_mcp_projects.py`, `test_phase5_ecosystem.py`, `test_phase5_release.py`, `test_phase6_features.py` — CLI, mock server, evals, governance, MCP stdio, plugins, version & template packaging.
- `tests/unit/test_phase2_security.py`, `test_phase3_reliability.py`, `test_phase4_roadmap.py`, `test_hardening_2.py`, `test_hardening_and_engines.py`, `test_adapters_and_engines.py`, `test_security_and_vault.py`, `test_smoke.py` — Security, CSRF, SSRF/DNS rebinding, vault atomic integrity, SQLite concurrency.
- `tests/integration/test_live_providers.py` (`2 skipped`) — Opt-in live OpenAI/Ollama tests (`TG_RUN_LIVE_TESTS=1`).
