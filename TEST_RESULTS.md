# TokenGuard — Test Results

**Execution Date:** 2026-12-07  
**Python Runtime:** `C:\Users\NADIM\Apps\TokenGuard\.venv\Scripts\python.exe` (Python 3.14.7, SQLAlchemy 2.1.9, Alembic 1.20.1, Windows 11)  
**Test Framework:** `pytest 9.2.0` (`asyncio_mode=auto`)

---

## 1. Automated Test Suite

### A. Non-Live Suite with Coverage Gate
- **Command:** `.\.venv\Scripts\python.exe -m pytest tests/ -m "not live_provider" --cov=tokenguard --cov-fail-under=60 -v`
- **Result:** **41 passed, 2 deselected** (1 Starlette `httpx` deprecation warning) in **42.82s**
- **Coverage:** **82.52%** total line coverage (`4988` statements, `872` missed — `60%` gate passed)

### B. Full Collection Run (with Opt-In Live Provider Tests)
- **Command:** `.\.venv\Scripts\python.exe -m pytest tests/ -v`
- **Result:** **41 passed, 2 skipped** in **34.35s**
- **Skipped Tests (Opt-In Only):**
  - `tests/integration/test_live_providers.py::test_live_openai_models_endpoint` (skipped: requires `TG_RUN_LIVE_TESTS=1` and `TG_LIVE_OPENAI_API_KEY`)
  - `tests/integration/test_live_providers.py::test_live_ollama_models_endpoint` (skipped: requires `TG_RUN_LIVE_TESTS=1` and `TG_LIVE_OLLAMA_URL`)
- **Scope Note:** Non-live unit and integration suites simulate external HTTP responses via `httpx.MockTransport`, while exercising real FastAPI ASGI routing/middleware, real SQLite (`aiosqlite` + concurrency tests), real `SecretVault` encryption, real local TCP sockets (`SafeHTTPTransport`), Alembic migrations, RBAC, OIDC state/JWKS handlers, Prometheus metrics, policy bundles, and semantic caching locally.

### Test Breakdown (`43` collected tests)
| File | Test | Outcome |
| --- | --- | --- |
| `tests/integration/test_live_providers.py` | `test_live_openai_models_endpoint` | **SKIPPED** (opt-in env required) |
| `tests/integration/test_live_providers.py` | `test_live_ollama_models_endpoint` | **SKIPPED** (opt-in env required) |
| `tests/integration/test_proxy_pipeline.py` | `test_end_to_end_proxy_cache_isolation_routing_streaming_and_hitl` | **PASSED** |
| `tests/unit/test_adapters_and_engines.py` | `test_resolve_upstream_path_avoids_duplicate_v1` | **PASSED** |
| `tests/unit/test_adapters_and_engines.py` | `test_openai_adapter_uses_vault_key_and_preserves_tools` | **PASSED** |
| `tests/unit/test_adapters_and_engines.py` | `test_anthropic_adapter_preserves_system_and_tools` | **PASSED** |
| `tests/unit/test_adapters_and_engines.py` | `test_azure_adapter_headers_do_not_crash` | **PASSED** |
| `tests/unit/test_adapters_and_engines.py` | `test_bounded_retry_and_circuit_breaker` | **PASSED** |
| `tests/unit/test_adapters_and_engines.py` | `test_optimization_engine_opt_in_and_code_block_safe` | **PASSED** |
| `tests/unit/test_hardening_2.py` | `test_csrf_strict_origin_and_bearer_compatibility` | **PASSED** |
| `tests/unit/test_hardening_2.py` | `test_dns_rebinding_mixed_answers_ipv4_ipv6_and_real_local_server` | **PASSED** |
| `tests/unit/test_hardening_2.py` | `test_secret_vault_integrity_wrong_key_corrupt_empty_and_interrupted_write` | **PASSED** |
| `tests/unit/test_hardening_2.py` | `test_sse_cancellation_and_disconnect_accounting` | **PASSED** |
| `tests/unit/test_hardening_2.py` | `test_concurrent_sqlite_writes_succeed_without_lock_errors` | **PASSED** |
| `tests/unit/test_hardening_and_engines.py` | `test_validate_provider_url_blocks_userinfo_and_dns_private` | **PASSED** |
| `tests/unit/test_hardening_and_engines.py` | `test_anthropic_converts_assistant_tool_calls` | **PASSED** |
| `tests/unit/test_hardening_and_engines.py` | `test_optimization_preserves_json_and_dedups_in_aggressive_mode` | **PASSED** |
| `tests/unit/test_hardening_and_engines.py` | `test_proxy_rate_limit_and_login_brute_force` | **PASSED** |
| `tests/unit/test_hardening_and_engines.py` | `test_capability_routing_cache_eviction_hitl_and_backup` | **PASSED** |
| `tests/unit/test_hardening_and_engines.py` | `test_alembic_upgrade_head_on_fresh_sqlite` | **PASSED** |
| `tests/unit/test_phase2_security.py` | `test_session_revocation_rotation_secure_cookie_and_ipv6_proxy_csrf` | **PASSED** |
| `tests/unit/test_phase2_security.py` | `test_ssrf_private_blocked_by_default_loopback_allowed_redirect_blocked_and_tls_sni` | **PASSED** |
| `tests/unit/test_phase2_security.py` | `test_secret_vault_rotation_backup_restore_and_selective_delete` | **PASSED** |
| `tests/unit/test_phase2_security.py` | `test_csp_modern_headers_and_log_injection_sanitization` | **PASSED** |
| `tests/unit/test_phase3_reliability.py` | `test_anthropic_non_streaming_response_normalizes_to_openai_format` | **PASSED** |
| `tests/unit/test_phase3_reliability.py` | `test_malformed_upstream_json_raises_and_idempotent_retry_behavior` | **PASSED** |
| `tests/unit/test_phase3_reliability.py` | `test_proxy_malformed_json_returns_502_readiness_hitl_pause_and_cache_invalidation` | **PASSED** |
| `tests/unit/test_phase3_reliability.py` | `test_concurrent_agent_session_and_cache_routing_and_backup_restore_and_alembic_downgrade` | **PASSED** |
| `tests/unit/test_phase4_roadmap.py` | `test_model_discovery_sync_preserves_manual_models_and_handles_missing_endpoint` | **PASSED** |
| `tests/unit/test_phase4_roadmap.py` | `test_opt_in_semantic_cache_isolation_threshold_and_disable_switch` | **PASSED** |
| `tests/unit/test_phase5_release.py` | `test_version_single_source_of_truth_and_package_data` | **PASSED** |
| `tests/unit/test_phase6_features.py` | `test_rbac_roles_tenant_isolation_and_oidc_login` | **PASSED** |
| `tests/unit/test_phase6_features.py` | `test_observability_budgets_alerts_policies_anomalies_and_plugins` | **PASSED** |
| `tests/unit/test_security_and_vault.py` | `test_secret_vault_encrypts_at_rest` | **PASSED** |
| `tests/unit/test_security_and_vault.py` | `test_validate_provider_url_blocks_dangerous_targets` | **PASSED** |
| `tests/unit/test_security_and_vault.py` | `test_settings_blocks_public_bind_when_localhost_only` | **PASSED** |
| `tests/unit/test_security_and_vault.py` | `test_redact_secrets_masks_keys_and_bearer_tokens` | **PASSED** |
| `tests/unit/test_security_and_vault.py` | `test_hash_auth_scope_isolates_callers` | **PASSED** |
| `tests/unit/test_security_and_vault.py` | `test_admin_auth_and_settings_guardrails` | **PASSED** |
| `tests/unit/test_security_and_vault.py` | `test_request_size_and_concurrency_limits` | **PASSED** |
| `tests/unit/test_smoke.py` | `test_storage_settings_resolves_string_paths` | **PASSED** |
| `tests/unit/test_smoke.py` | `test_sqlalchemy_14_metadata_tables` | **PASSED** |
| `tests/unit/test_smoke.py` | `test_app_endpoints_with_temp_db` | **PASSED** |

---

## 2. Static Analysis, Security, Packaging & Live Server Checks

| Check | Command / Target | Outcome | Observed Result |
| --- | --- | --- | --- |
| Ruff Lint | `.\.venv\Scripts\python.exe -m ruff check src/ tests/` | **PASSED** | `All checks passed!` |
| Ruff Format | `.\.venv\Scripts\python.exe -m ruff format --check src/ tests/` | **PASSED** | `57 files already formatted` |
| Mypy Type Check (`.venv`) | `.\.venv\Scripts\python.exe -m mypy src/` | **PASSED** | `Success: no issues found in 45 source files` |
| Pip Consistency | `.\.venv\Scripts\python.exe -m pip check` | **PASSED** | `No broken requirements found.` |
| Vulnerability Audit | `.\.venv\Scripts\python.exe -m pip_audit --vulnerability-service osv` | **PASSED** | `No known vulnerabilities found` |
| Wheel & sdist Build | `.\.venv\Scripts\python.exe -m build --no-isolation` | **PASSED** | Built `tokenguard-0.2.0.tar.gz` & `tokenguard-0.2.0-py3-none-any.whl` (`61` archive files, `11` HTML templates, `[console_scripts]` entry point) |
| Module CLI Invocation | `.\.venv\Scripts\python.exe -m tokenguard --version` | **PASSED** | `tokenguard, version 0.2.0` |
| Windows AppLocker Host Check | `.venv\Scripts\tokenguard.exe` & fresh `%TEMP%` venv `pip install` | **HOST POLICY BLOCKED** | Windows Application Control blocked freshly emitted `.exe` script shims and newly written temporary `.pyd` C-extension DLLs; use `python -m tokenguard` / `python run.py` in `.venv` |
| Alembic Round-Trip | `alembic -c alembic.ini upgrade head -> downgrade base -> upgrade head` (temp SQLite DB) | **PASSED** | Clean `20261130_000000_initial` round-trip (`10` tables created including `alembic_version`) |
| Live Server Health & Readiness | `run.py serve --port 18091` -> `/health`, `/health/ready` | **PASSED** | `200 OK` (`0.2.0`, `database: ok`) |
| Live Server Prometheus Metrics | `GET /metrics` | **PASSED** | `200 OK` (`948` bytes Prometheus text exposition) |
| Live Server Auth & Dashboard | `GET /api/v1/providers`, `GET /dashboard/` | **PASSED** | `/api/v1/providers` returned `401` unauth / `200 []` with Bearer token; `/dashboard/` returned `200` (`30307` bytes) |
