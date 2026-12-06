# TokenGuard — Test Results

**Execution Date:** 2026-12-06  
**Python Runtime:** `C:/Program Files/Python314/python.exe` (Python 3.14.7 / Windows 11)  
**Test Framework:** `pytest 9.2.0` (`asyncio_mode=auto`)

---

## 1. Automated Test Suite (`pytest tests/ -v`)

- **Command:** `& "C:/Program Files/Python314/python.exe" -m pytest tests/ -v`
- **Result:** **23 passed, 0 failed** (4 warnings) in **6.78s**
- **Note on Mocking:** Upstream LLM HTTP calls are simulated deterministically via `httpx.MockTransport`; no paid API keys are required, and all database, vault, middleware, routing, cache, protection, HITL, and Alembic tests execute against real local SQLite files and real FastAPI ASGI stacks.

### Test Breakdown
| File | Test | Outcome |
| --- | --- | --- |
| `tests/integration/test_proxy_pipeline.py` | `test_end_to_end_proxy_cache_isolation_routing_streaming_and_hitl` | **PASSED** |
| `tests/unit/test_adapters_and_engines.py` | `test_resolve_upstream_path_avoids_duplicate_v1` | **PASSED** |
| `tests/unit/test_adapters_and_engines.py` | `test_openai_adapter_uses_vault_key_and_preserves_tools` | **PASSED** |
| `tests/unit/test_adapters_and_engines.py` | `test_anthropic_adapter_preserves_system_and_tools` | **PASSED** |
| `tests/unit/test_adapters_and_engines.py` | `test_azure_adapter_headers_do_not_crash` | **PASSED** |
| `tests/unit/test_adapters_and_engines.py` | `test_bounded_retry_and_circuit_breaker` | **PASSED** |
| `tests/unit/test_adapters_and_engines.py` | `test_optimization_engine_opt_in_and_code_block_safe` | **PASSED** |
| `tests/unit/test_hardening_and_engines.py` | `test_validate_provider_url_blocks_userinfo_and_dns_private` | **PASSED** |
| `tests/unit/test_hardening_and_engines.py` | `test_anthropic_converts_assistant_tool_calls` | **PASSED** |
| `tests/unit/test_hardening_and_engines.py` | `test_optimization_preserves_json_and_dedups_in_aggressive_mode` | **PASSED** |
| `tests/unit/test_hardening_and_engines.py` | `test_proxy_rate_limit_and_login_brute_force` | **PASSED** |
| `tests/unit/test_hardening_and_engines.py` | `test_capability_routing_cache_eviction_hitl_and_backup` | **PASSED** |
| `tests/unit/test_hardening_and_engines.py` | `test_alembic_upgrade_head_on_fresh_sqlite` | **PASSED** |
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

## 2. Live Runtime & Migration Checks

| Check | Command / Target | Observed Result |
| --- | --- | --- |
| Live Server Health | `python run.py serve` -> `GET http://127.0.0.1:8080/health` | `200 OK` (`{"status":"healthy","service":"tokenguard","version":"0.1.0"}`) |
| Admin Auth Enforcement | `GET http://127.0.0.1:8080/api/v1/providers` (no token) | `401 Unauthorized` |
| Admin Auth Success | `GET http://127.0.0.1:8080/api/v1/providers` (with `admin-token`) | `200 OK` (`[]`) |
| Dashboard HTML Render | `GET http://127.0.0.1:8080/dashboard/` | `200 OK` (28,738 bytes) |
| Alembic Migration | `python -m alembic upgrade head` on fresh SQLite DB | Exit `0`, created all 10 tables including `alembic_version` |
