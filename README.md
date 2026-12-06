# TokenGuard

**AI Agent Optimization & Protection Platform**

TokenGuard sits between AI applications/agents and model providers, helping developers observe, control, and optimize model traffic. It provides an OpenAI-compatible local gateway with encrypted provider secret storage, admin authentication, agent protection & HITL controls, policy-based routing with fallback, opt-in prompt optimization, scope-isolated exact-first caching, and cost analytics.

## Gateway Pipeline Architecture

```text
AI Applications / Agents (Hermes · OpenClaw · OpenAI SDK · Custom)
        │
        ▼
TokenGuard Gateway (FastAPI @ 127.0.0.1:8080)
  ├── Concurrency & Streaming Size Limits + Correlation/Logging Middleware
  ├── Deterministic Handlers (/health*, /v1/models local catalog)
  ├── Agent Protection Engine (Loop, Frequency, Token Volume, Budget, Emergency Stop)
  ├── Optimization Engine (Opt-in Whitespace Normalization & Offline Token Accounting)
  ├── Cache Engine (Exact-First Disk/SQLite Cache Isolated by Caller Auth/Session Scope)
  ├── Intelligent Router (RoutingPolicy Evaluation, Pinning, & Automatic Fallback)
  └── Provider Adapters (OpenAI, Anthropic, Azure OpenAI, OpenRouter, Custom)
        │
        ▼
Upstream Model Providers
```

## Implemented Security Controls

- **Admin Auth & Strict CSRF Protection**: `/api/v1/*` management endpoints require a valid admin bearer token (`Authorization: Bearer ...` / `X-Admin-Token`) or signed `HttpOnly` cookie (`POST /api/v1/auth/login`); state-changing cookie-authenticated requests enforce strict `(scheme, hostname, port)` `Origin` validation while preserving Bearer/`X-Admin-Token` API clients.
- **Encrypted Secret Vault with Integrity Guarantees**: Provider API keys and secret settings are encrypted at rest with `cryptography.fernet` (`SecretVault` in `data/.secrets.enc`) using atomic temp-file writes (`fsync` + `replace`) and fail-closed `SecretVaultError` errors on invalid master keys or corrupted stores, never returning plaintext in API responses or overwriting existing vaults on decryption failures.
- **Log & Error Redaction**: Structured logs and stored error strings automatically mask sensitive keys, `Bearer` tokens, `sk-*`, and `gh*_*` patterns.
- **Cache Isolation**: Cache keys include a non-reversible `SHA-256` hash of the caller's authorization header, `x-session-tag`, and `x-agent-tag` so responses never leak across users or agents.
- **Loopback Guardrails, DNS Rebinding & SSRF Defense**: `bind_localhost_only=True` rejects non-loopback proxy/dashboard hosts at startup and via `/api/v1/settings/*`; provider URLs reject non-HTTP(S) schemes, `@` userinfo, DNS resolution failures, and private/link-local IPv4/IPv6 answers, enforced both at validation time and at TCP connection time via `SafeNetworkBackend`/`SafeHTTPTransport` with TLS SNI verification preserved and redirects disabled (`follow_redirects=False`).
- **Bounded Execution**: Enforces streaming body size limits (including chunked requests without `Content-Length`), bounded concurrent requests (`TG_PROXY_MAX_CONCURRENT_REQUESTS`), upstream timeouts, capped retries (`<= 3`), and a per-provider circuit breaker.

## Quick Start

### Prerequisites

- Python 3.11+ (verified locally on Windows 11 with Python 3.14.9 and SQLAlchemy 1.4.54; CI matrix tests Python 3.11–3.14 on Ubuntu and Windows)

### Installation

```bash
git clone https://github.com/Nadim-Developer/TokenGuard.git
cd TokenGuard

python -m venv .venv
.venv\Scripts\activate      # Windows
# source .venv/bin/activate  # Linux / macOS

pip install -e ".[dev]"

# Initialize local SQLite database
python run.py init-db

# Start TokenGuard (proxy + dashboard)
python run.py serve

# View the auto-generated local admin token for /api/v1/* and dashboard login
python run.py admin-token
```

### Accessing TokenGuard

- **Proxy Base URL**: `http://127.0.0.1:8080/v1`
- **Dashboard UI**: `http://127.0.0.1:8080/dashboard/` (or standalone `python run.py dashboard` on `http://127.0.0.1:8081/`)
- **Health Checks**: `http://127.0.0.1:8080/health`, `/health/ready`, `/health/live`
- **Agent Integrations Guide**: See [docs/INTEGRATIONS.md](docs/INTEGRATIONS.md) for Hermes, OpenClaw, and OpenAI SDK examples.

### CLI Commands

```bash
python run.py init-db          # Create SQLite tables
python run.py serve            # Start FastAPI proxy + dashboard server
python run.py admin-token      # Print local admin token for dashboard/API auth
python run.py backup-db        # Create an online SQLite backup in data/backups/
python run.py dashboard        # Start standalone dashboard server
python run.py config           # Print resolved configuration
python run.py doctor           # Check proxy and dashboard health
python run.py migrate          # Run Alembic migrations
python run.py add-provider     # Register a provider (encrypts API key in SecretVault)
```

## API Endpoints

### Proxy (OpenAI-Compatible)
- `POST /v1/chat/completions` — Chat completions (streaming, tool calls, routing, caching, protection)
- `POST /v1/completions` — Text completions
- `POST /v1/embeddings` — Embeddings
- `GET /v1/models` — Upstream models or deterministic local catalog (`x-tokenguard-local-catalog: true`)
- `GET /health` — Health check

### Management API (`/api/v1`, Admin Auth Required)
- `POST /api/v1/auth/login` / `logout` / `GET /api/v1/auth/status` — Dashboard session auth
- `GET` / `POST /api/v1/providers`, `GET` / `PATCH` / `DELETE /api/v1/providers/{id}`, `POST /api/v1/providers/{id}/test`
- `GET /api/v1/models`, `PATCH /api/v1/models/{id}`
- `GET` / `POST /api/v1/routing-policies`, `PATCH` / `DELETE /api/v1/routing-policies/{id}`
- `GET /api/v1/requests`, `GET /api/v1/analytics/summary`
- `GET` / `POST /api/v1/protection/rules`, `PATCH` / `DELETE /api/v1/protection/rules/{id}`
- `GET /api/v1/protection/events`, `POST /api/v1/protection/events/{id}/resolve` (HITL approve/reject)
- `POST /api/v1/protection/emergency-stop`, `POST /api/v1/protection/emergency-resume`
- `GET /api/v1/sessions`, `PUT /api/v1/sessions/{session_tag}/budget`
- `GET /api/v1/cache/stats`, `GET /api/v1/cache/entries`, `POST /api/v1/cache/clear`, `POST /api/v1/cache/invalidate`
- `GET /api/v1/logs`, `GET /api/v1/logs/download`, `GET /api/v1/diagnostics`, `GET /api/v1/health/providers`
- `GET` / `PUT /api/v1/settings/{key}`, `POST /api/v1/admin/export`, `POST /api/v1/admin/delete-all-data`

## Development & Testing

```bash
# Run full unit + security + integration suite
pytest tests/ -v

# Lint, format & type check
ruff check src/ tests/
ruff format --check src/ tests/
mypy src/
```

## Project Structure

```text
TokenGuard/
├── src/tokenguard/
│   ├── analytics/     # Token & cost accounting + AgentSession aggregation
│   ├── api/           # Authenticated REST API (/api/v1)
│   ├── cache/         # Scope-isolated exact-first cache engine
│   ├── cli/           # Click CLI commands
│   ├── config/        # Pydantic v2 settings + loopback enforcement
│   ├── core/          # Request context, SecretVault, auth, redacted logging
│   ├── dashboard/     # Web dashboard (FastAPI + Jinja2 templates)
│   ├── hitl/          # Human-in-the-loop event resolution & recovery
│   ├── optimization/  # Opt-in whitespace normalization & offline token estimation
│   ├── protection/    # Loop, frequency, token volume, budget & emergency-stop guards
│   ├── providers/     # Provider adapters + bounded retries + circuit breaker
│   ├── proxy/         # OpenAI-compatible gateway router & ASGI limits
│   ├── routing/       # Policy-based routing & automatic fallback
│   └── storage/       # SQLAlchemy 1.4 models & async SQLite database
├── tests/
│   ├── unit/          # Smoke, security/vault, adapter, and engine unit tests
│   └── integration/   # End-to-end proxy, streaming, cache isolation, routing & HITL tests
├── alembic/           # Database migrations
├── docs/              # Integration documentation
├── .github/workflows/ # GitHub Actions CI
├── pyproject.toml     # Dependencies & tooling config
└── run.py             # CLI launcher
```

## Documentation & Reports

- [docs/INTEGRATIONS.md](docs/INTEGRATIONS.md) — Hermes, OpenClaw, OpenAI SDK, and custom agent setup
- [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md) — Windows 11/AppLocker, SQLAlchemy 1.4, auth, and streaming troubleshooting
- [AUDIT_REPORT.md](AUDIT_REPORT.md) — Full engineering audit & P0–P3 classification
- [SECURITY_AUDIT.md](SECURITY_AUDIT.md) — Security review & verified mitigations
- [IMPLEMENTATION_STATUS.md](IMPLEMENTATION_STATUS.md) — Module-by-module implementation & verification status
- [TEST_RESULTS.md](TEST_RESULTS.md) — Executed `pytest`, Alembic, and live server verification results
- [CHANGELOG.md](CHANGELOG.md) — Versioned engineering changes
- [REMAINING_ROADMAP.md](REMAINING_ROADMAP.md) — Deferred enhancements

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for setup and pull request guidelines.

## License

MIT License — see [LICENSE](LICENSE) for details.

## Security

See [SECURITY.md](SECURITY.md) for implemented controls and vulnerability reporting instructions.
