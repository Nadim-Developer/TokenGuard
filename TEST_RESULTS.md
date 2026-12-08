# TokenGuard — Test & Verification Results (`v0.3.0`)

**Updated:** 2026-12-08  
**Runtime:** `C:\Users\NADIM\Apps\TokenGuard\.venv\Scripts\python.exe` (Python 3.14.7, SQLAlchemy 2.1.9, Alembic 1.20.1, Windows 11)

---

## Verification Scope Notes
- Non-live unit, security, MCP stdio subprocess, and E2E journey suites run locally against real FastAPI ASGI stacks, SQLite (`aiosqlite` + concurrency tests), encrypted `SecretVault`, local TCP `SafeHTTPTransport`, stdio JSON-RPC subprocesses, deterministic `MockProviderAdapter`, and `httpx.MockTransport` where external providers are simulated.
- Paid live external provider checks (`tests/integration/test_live_providers.py`) remain opt-in (`TG_RUN_LIVE_TESTS=1`) and are skipped by default.

## Checks Summary
Detailed exact post-final-edit run outputs for `ruff check`, `ruff format --check`, `mypy src/`, `pytest tests/ -m "not live_provider" --cov=tokenguard --cov-fail-under=60`, `pytest tests/ -v`, `pip check`, `pip_audit --vulnerability-service osv`, 4-revision Alembic round-trip (`upgrade head -> downgrade base -> upgrade head`), and `tokenguard-0.3.0-py3-none-any.whl` build (`78` files, `16` templates) are verified cleanly before release commit.

### Covered Test Modules (`53` collected tests: `51` non-live + `2` opt-in live)
- `tests/integration/test_primary_journey.py` — 10-step E2E Primary Product Journey + multi-worker/coordination guardrail
- `tests/integration/test_proxy_pipeline.py` — Proxy, cache isolation, routing fallback, SSE streaming, HITL
- `tests/unit/test_phase1_control_plane.py` — `init --docker`, `dev`, `MockProviderAdapter`, SSE/tools, standalone `mock-server`
- `tests/unit/test_phase2_traces_evals.py` — Default privacy redaction, spans, replay, `tokenguard eval` pass/fail
- `tests/unit/test_phase3_governance.py` — Tool allow/deny/HITL approvals, prompt-injection heuristics, audit trail
- `tests/unit/test_phase4_mcp_projects.py` — Stdio MCP discovery/governed execution, secret-free export/import, 3 framework templates
- `tests/unit/test_phase5_ecosystem.py` — Sample plugin SDK, Helm/Prometheus YAML, RFC/community/launch files
- `tests/unit/test_phase5_release.py` — Single-source `0.3.0` version & 16 packaged HTML templates check
- `tests/unit/test_phase2_security.py`, `test_phase3_reliability.py`, `test_phase4_roadmap.py`, `test_phase6_features.py`, `test_hardening_2.py`, `test_hardening_and_engines.py`, `test_adapters_and_engines.py`, `test_security_and_vault.py`, `test_smoke.py`
- `tests/integration/test_live_providers.py` — Opt-in (`SKIPPED` without live keys)
