# TokenGuard — Remaining Roadmap (`Post-0.5.0`)

All `0.2.0`–`0.5.0` single-node security, accounting, tenant-isolation, OIDC JWKS, Anthropic streaming/tool translation, MCP governance, dashboard, and packaging remediations are implemented in `v0.5.0`.

The items below remain **genuinely unfinished / deferred / not yet verified**:

## Future Work & Unverified Environments
1. **Distributed Multi-Worker Redis Coordination**:
   - Wire atomic Redis sliding windows / Pub/Sub across `RateLimitMiddleware`, `LoginRateLimiter`, `VirtualKeyManager`, `ProviderCircuitBreaker`, `ProtectionEngine`, `HITLManager` waiters, and session nonce revocations before lifting the fail-closed `TG_PROXY_WORKERS == 1` startup guard, and verify with live multi-worker + Redis + PostgreSQL integration tests in CI.
2. **PostgreSQL (`asyncpg`) Live Verification**:
   - ORM and all 6 Alembic migrations use database-portable types (`sa.JSON`, dialect-scoped `NullPool`), **not yet executed against a live PostgreSQL server** in CI/local runs.
3. **Headless Browser E2E Suite & Live Paid LLM Tests**:
   - Add headless Playwright DOM verification under strict CSP nonces, and run opt-in live external `/v1/chat/completions` tests against OpenAI/Anthropic/Ollama credentials (`TG_RUN_LIVE_TESTS=1`).
4. **Bedrock / Vertex Native Formats & Signed Windows Packaging**:
   - Extend streaming translation beyond OpenAI & Anthropic (e.g., AWS Bedrock / Vertex AI), complete `packaging/` Windows installer/tray tooling, and add an active OTLP HTTP/gRPC exporter for `TG_OBS_TELEMETRY_EXPORT_ENABLED=true`.
