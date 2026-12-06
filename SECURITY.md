# Security Policy

## Implemented Security Controls

TokenGuard enforces a local-first, defense-in-depth security model:

1. **Management API Authentication**: All `/api/v1/*` routes require admin authentication (`Authorization: Bearer <token>`, `X-Admin-Token`, or an HMAC-signed `HttpOnly` `tg_admin_session` cookie issued via `POST /api/v1/auth/login`). When `TG_SECURITY_ADMIN_TOKEN` is unset, a random token is generated locally in `data/.admin_token`.
2. **Encrypted Secret Storage**: Provider API keys and secret settings (`is_secret=True`) are encrypted at rest with `cryptography.fernet` (`SecretVault` -> `data/.secrets.enc`) using a local key (`data/.master.key` or `TG_SECURITY_MASTER_KEY`). Plaintext API keys are never written to SQLite or returned by API responses.
3. **Log & Error Redaction**: `redact_secrets` masks sensitive field names (`authorization`, `api_key`, `password`, `secret`, `token`) as well as `Bearer ...`, `sk-*`, and `gh*_*` patterns inside error strings and log lines.
4. **Cache Tenant/Agent Isolation**: Cache keys include `SHA-256(authorization_header)` alongside `session_tag` and `agent_tag`, preventing cross-caller or cross-agent cache leakage.
5. **Request Size, Timeouts & Concurrency Limits**: ASGI middleware rejects oversized `Content-Length` and chunked request streams (`413`), caps concurrent in-flight requests (`429`), enforces upstream timeouts, bounds retries (`<= 3`), and trips a per-provider circuit breaker on repeated failures.
6. **Loopback Binding & SSRF Protection**: `bind_localhost_only=True` rejects non-loopback hosts at configuration load, CLI `--host`, and `/api/v1/settings/*`. Provider URLs reject non-HTTP(S) schemes and cloud metadata / link-local endpoints (`169.254.169.254`, `0.0.0.0`).
7. **No Unsolicited External Calls**: Telemetry is disabled, and token estimation runs offline without fetching remote tokenizer vocabularies.

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 0.1.x   | Yes       |

## Reporting a Vulnerability

If you discover a security vulnerability, please **do not** open a public issue with exploit details or credentials:

1. Open a private security advisory on GitHub (`Security` -> `Advisories` -> `Report a vulnerability`), or
2. Contact `@Nadim-Developer` on GitHub.
