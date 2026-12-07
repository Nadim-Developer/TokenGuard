# TokenGuard `0.2.0` Engineering, Security & Release Upgrade Report

**Date:** 2026-12-07  
**Baseline Commit:** `60f5c8d62ed8091670e2dede5a7681b4d187b94d` (`backup/pre-upgrade-60f5c8d`)  
**Target Version:** `0.2.0`  
**Repository:** `https://github.com/Nadim-Developer/TokenGuard`

---

## 1. Executive Summary

Starting from baseline commit `60f5c8d`, TokenGuard underwent a 7-phase security, reliability, packaging, CI, and feature upgrade while preserving full backward compatibility on `/v1/*` proxy routes and `/api/v1/*` management endpoints:

- **Security & Dependencies (`b95b8bc`)**: Upgraded ORM models from SQLAlchemy 1.4 (`declarative_base()`) to SQLAlchemy 2.x (`DeclarativeBase`, `Mapped`, `mapped_column`), fixed IPv6 loopback SSRF precedence (`::1` checked before `is_reserved`), changed `allow_private_network_providers` default to `False` with explicit `allow_loopback_providers=True`, added reverse-proxy-aware CSRF + TLS cookie detection, added nonce session revocation & epoch rotation, added non-blocking global credential-stuffing rate limiting, implemented `SecretVault` master-key rotation & authenticated backup/restore, replaced deprecated `X-XSS-Protection` with nonce-based CSP headers, and sanitized correlation/session/agent/query log fields.
- **Reliability & Correctness (`b8ec327`)**: Prevented malformed upstream 2xx JSON payloads from returning `200` (`502 Bad Gateway`), normalized non-streaming Anthropic `/v1/messages` responses to OpenAI `choices[0].message` format, restricted `POST` retries to safe network/pre-request failures and honored `Retry-After`, implemented genuine SQLite `SELECT 1` readiness checks on `/health/ready`, fixed `database.py` `get_session()` implicit commits, added `AgentSession` & `CacheEntry` savepoint concurrency guards + active-cache invalidation on config edits, completed async HITL pause-and-wait resolution via `asyncio.Event`, and added `restore-db` CLI + DB integrity verification.
- **Deferred Roadmap & Release Readiness (`7da5740`, `757295c`)**: Delivered dashboard `editProvider(id)` & `editPolicy(id)` modals, upstream `/models` discovery sync, opt-in local semantic caching (`TG_CACHE_SEMANTIC_ENABLED=false` by default), opt-in `@pytest.mark.live_provider` integration suite, `[project.scripts]` CLI entry point (`tokenguard` + `python -m tokenguard`), CodeQL + dependency review + OSV `pip-audit` + coverage CI gates (`--cov-fail-under=60`), and operational docs (`DEPLOYMENT.md`, `MIGRATION_GUIDE.md`, `RELEASE_CHECKLIST.md`).
- **Production Capabilities (`bf3d306`)**: Added RBAC (`viewer`/`operator`/`admin`), OIDC PKCE SSO, Prometheus `/metrics` & OpenTelemetry instrumentation, scoped budget quotas & SSRF-validated alert webhooks, YAML/JSON declarative policy bundles with preview/apply/rollback, median-anchored anomaly detection, provider plugin extension API, live dashboard analytics/protection charts replacing mock data, `logs.html` XSS fix, and request search/filter/CSV export.

---

## 2. Architecture & Migration Highlights

1. **SQLAlchemy 2.x Migration & Windows 11 AppLocker Behavior**:
   - Models in [models.py](file:///C:/Users/NADIM/Apps/TokenGuard/src/tokenguard/storage/models.py) now use native SQLAlchemy 2.x typed mappings (`sqlalchemy>=2.0.36,<3.0`, verified on `.venv` with `SQLAlchemy 2.1.9`, `mypy 2.4.1`, and `Python 3.14.7`).
   - Added [__main__.py](file:///C:/Users/NADIM/Apps/TokenGuard/src/tokenguard/__main__.py) (`python -m tokenguard`) after observing Windows 11 Application Control (AppLocker) blocking freshly generated `.exe` console-script wrappers (`tokenguard.exe`) and newly written `%TEMP%` `.pyd` files on locked-down workstations. Running from an approved project `.venv` via `python -m tokenguard` or `python run.py` avoids `.exe` script-shim blocks.
2. **Removed Unused Dependencies**:
   - Removed unused `tiktoken` dependency from [pyproject.toml](file:///C:/Users/NADIM/Apps/TokenGuard/pyproject.toml) (TokenGuard uses deterministic offline model-aware token estimation), keeping `opentelemetry-api` as the minimal observability addition.

---

## 3. Verification Summary (`v0.2.0`)

| Check | Environment | Outcome | Observed Result |
| --- | --- | --- | --- |
| `ruff check src/ tests/` | `.venv` (Python 3.14.7) | **Passed** | `All checks passed!` |
| `ruff format --check src/ tests/` | `.venv` (Python 3.14.7) | **Passed** | `57 files already formatted` |
| `mypy src/` | `.venv` (mypy 2.4.1) | **Passed** | `Success: no issues found in 45 source files` |
| `pytest tests/ -m "not live_provider" --cov=tokenguard --cov-fail-under=60` | `.venv` (pytest 9.2.0) | **Passed** | `41 passed, 2 deselected`, **82.52%** total line coverage |
| `pytest tests/ -v` | `.venv` (pytest 9.2.0) | **Passed (2 opt-in skipped)** | `41 passed, 2 skipped` (`test_live_openai_models_endpoint`, `test_live_ollama_models_endpoint`) |
| `pip check` | `.venv` | **Passed** | `No broken requirements found.` |
| `pip_audit --vulnerability-service osv` | `.venv` | **Passed** | `No known vulnerabilities found` |
| `python -m build --no-isolation` | `.venv` | **Built & Inspected** | `tokenguard-0.2.0-py3-none-any.whl` (`61` archive files, all `11` HTML templates, console script entry point); temp `%TEMP%` venv installation execution blocked by host AppLocker `.exe`/`.pyd` policy |
| Alembic `upgrade head` -> `downgrade base` -> `upgrade head` | Fresh temp SQLite DB | **Passed** | Clean round-trip across revision `20261130_000000_initial` (`10` tables including `alembic_version`) |
| Live Server HTTP Check (`run.py serve --port 18091`/`18093`) | Windows 11 localhost | **Passed** | `/health` `200`, `/health/ready` `200`, `/metrics` `200` (`948` bytes), `/api/v1/providers` `401` unauth / `200 []` auth, `/dashboard/` `200` (`30307` bytes) |

> **Full file-by-file breakdown**: See [TEST_RESULTS.md](file:///C:/Users/NADIM/Apps/TokenGuard/TEST_RESULTS.md), [AUDIT_REPORT.md](file:///C:/Users/NADIM/Apps/TokenGuard/AUDIT_REPORT.md), and [SECURITY_AUDIT.md](file:///C:/Users/NADIM/Apps/TokenGuard/SECURITY_AUDIT.md).
