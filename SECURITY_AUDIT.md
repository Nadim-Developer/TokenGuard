# TokenGuard — Security Audit (`v0.4.0`)

**Audit Date:** 2026-12-10  
**Scope:** Virtual Keys & credential isolation, DLP guardrails, strict dashboard nonce CSP, HTTP framing & input validation, RBAC/OIDC, `SecretVault`, CSRF/cookies, SSRF/redirects, unified `POST /mcp` safety, privacy redaction defaults, and multi-worker guardrails.

| Control | Implementation | Location | Status |
| --- | --- | --- | --- |
| Virtual Proxy Keys Isolation | SHA-256 hashed `tg-vk-...` keys; model allowlist, RPM/TPM & budget caps; Bearer header stripped prior to forwarding so `SecretVault` provider keys remain hidden | `src/tokenguard/core/virtual_keys.py`, `proxy/router.py` | **Verified** |
| Pre-Upstream & MCP DLP | `pii_guard_mode` (`off`/`redact`/`block`) scrubs or blocks AWS/`sk-`/GitHub/Bearer secrets, SSNs, emails, cards before upstream calls and on MCP tool outputs | `src/tokenguard/protection/dlp.py`, `proxy/router.py`, `mcp/manager.py` | **Verified** |
| Strict Dashboard CSP & Handler Hygiene | Per-request CSP `nonce` on every inline `<script>` + zero inline `onclick=`/`onchange=` attributes across all 18 HTML templates; `escapeHtml()` output encoding | `src/tokenguard/proxy/middleware.py`, `dashboard/templates/*.html` | **Verified** |
| HTTP Framing & Shape Guards | Rejects malformed/negative `Content-Length` (`400`) and non-list `messages`/`tools` payloads (`400`) fail-closed | `src/tokenguard/proxy/middleware.py`, `proxy/router.py` | **Verified** |
| Default Privacy & Redaction | `capture_prompts=false`, `telemetry_export_enabled=false`; recursive redaction for keys, Bearer tokens, emails, and IDs across traces & audit events | `src/tokenguard/traces/engine.py`, `core/audit.py`, `config/settings.py` | **Verified** |
| Tool & Unified MCP Governance | Authenticated `POST /mcp` (`operator+` + CSRF for cookies), tool `allowlist`, `denylist`, `require_approval` HITL gate across `/v1/*` and MCP `tools/call`; prompt-injection heuristics | `src/tokenguard/mcp/gateway.py`, `protection/engine.py`, `mcp/manager.py` | **Verified** |
| MCP Endpoint & Command Guard | `http` transport enforces fail-closed `validate_provider_url` + `SafeHTTPTransport` + `follow_redirects=False`; `stdio` blocks shell metacharacters & uses `create_subprocess_exec` without `shell=True` | `src/tokenguard/mcp/manager.py` | **Verified** |
| Secret-Free Project Exports | `export_project_bundle` outputs metadata and `secret_required` booleans only; never reads or writes Vault keys during export/import | `src/tokenguard/core/projects.py` | **Verified** |
| Admin Auth, RBAC, OIDC & CSRF | Constant-time Bearer/`X-Admin-Token`, `viewer`/`operator`/`admin`, nonce/epoch `HttpOnly` cookie, OIDC PKCE `S256`, reverse-proxy `(scheme, host, port)` CSRF `Origin` checks | `src/tokenguard/core/security.py`, `rbac.py`, `oidc.py` | **Verified** |
| Vault Integrity & Rotation | Fernet encryption, `SecretVaultError` fail-closed on invalid key/corruption, atomic writes (`fsync` + `replace`), rotation & encrypted backup/restore | `src/tokenguard/core/security.py` | **Verified** |
| Multi-Worker Safety Guardrail | Startup fails closed if `proxy.workers > 1` without both `TG_REDIS_ENABLED=true` and non-SQLite database | `src/tokenguard/config/settings.py` | **Verified** |

## Honest Operational Boundaries
1. Single-worker SQLite (`workers=1`) uses in-memory coordination (`InMemoryCoordinationBackend`). Production horizontal multi-worker clusters must configure PostgreSQL (`asyncpg`) + Redis (`TG_REDIS_ENABLED=true`) and still verify external Redis connectivity in their target cluster.
2. Live paid LLM provider tests (`test_live_providers.py`) are opt-in and skipped in standard runs; unit and E2E journey tests exercise `MockProviderAdapter`, local TCP `SafeHTTPTransport`, real stdio MCP subprocesses, and real SQLite migrations.
3. On Windows workstations with AppLocker/Application Control policies blocking temp/untrusted binaries, invoke TokenGuard via `.venv\Scripts\python.exe -m tokenguard` or `python run.py` rather than generated `.exe` shims.
