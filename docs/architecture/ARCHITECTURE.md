# TokenGuard Control Plane Architecture

```text
+-------------------------------------------------------------------------+
|                    AI Clients, IDEs, Agents & CI                        |
|   Cursor · Claude Code · LangGraph · CrewAI · AutoGen · CLI · Evals     |
+------------------------------------+------------------------------------+
                                     | OpenAI HTTP (/v1/*) & MCP (/mcp)
                                     v
+-------------------------------------------------------------------------+
|                    TokenGuard Control Plane (FastAPI)                   |
|                                                                         |
|  1. Ingress Middleware (proxy/middleware.py)                            |
|     - Concurrency limit (429), IP rate limit (429), body size (413)     |
|     - Correlation ID, sanitized logging, CSP nonce + COOP + Permissions |
|                                                                         |
|  2. Governance & Protection Layer (protection/, hitl/, core/alerts.py)  |
|     - Scoped budgets (provider/agent/session/tenant), loop/retry guards |
|     - Tool allow/deny rules, prompt-injection heuristics, async HITL    |
|     - Emergency stop & immutable audit events                           |
|                                                                         |
|  3. Optimization & Scope-Isolated Cache (optimization/, cache/)         |
|     - Opt-in whitespace & deduplication + offline token accounting      |
|     - Exact-first cache + opt-in semantic cache (strict caller hash)    |
|                                                                         |
|  4. Intelligent Router & Replay (routing/, providers/mock.py)           |
|     - Policy matching, capability filtering, circuit-aware fallback     |
|     - Deterministic MockProviderAdapter for zero-key dev & replay       |
|                                                                         |
|  5. Provider Adapters, Plugins & MCP Gateway (providers/, mcp/)         |
|     - OpenAI, Anthropic (normalized), Azure, OpenRouter, Custom, Plugin |
|     - Fail-closed SSRF SafeHTTPTransport (IP check + SNI + no 3xx)      |
|     - MCP server registry, tool discovery, audited tool execution       |
+-------------------+-------------------------+---------------------------+
                    |                         |
                    v                         v
+-------------------------------+   +-------------------------------------+
|   Encrypted Vault & Auth      |   |   Storage, Traces & Observability   |
| - SecretVault (Fernet atomic) |   | - SQLAlchemy 2.x + Alembic          |
| - RBAC (viewer/operator/admin)|   | - SQLite WAL (PG optional)          |
| - Strict CSRF & OIDC PKCE     |   | - Traces, Spans, Evals & Audits     |
+-------------------------------+   | - Prometheus /metrics + OTel spans  |
                                    +-------------------------------------+
```

## Storage & Runtime Constraints
- **Default Storage**: Local SQLite (`sqlite+aiosqlite`, WAL mode, `busy_timeout=5000`, `foreign_keys=ON`), managed incrementally with Alembic migrations. Optional PostgreSQL (`asyncpg`) uses SQLAlchemy 2.x standard constructs cleanly without raw SQLite assumptions in business logic.
- **Process Concurrency**: Single-worker mode (`TG_PROXY_WORKERS=1`) is enforced by default so in-memory rate limits, circuit breakers, and `asyncio.Event` HITL waiters stay coherent unless an optional Redis coordination backend is configured.
- **Privacy Guarantee**: Request/response payloads captured in traces default to redacted/metadata-only (`opt-in` content storage).
