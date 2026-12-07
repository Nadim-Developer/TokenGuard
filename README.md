# TokenGuard (`v0.2.0`)

**AI Agent Optimization & Protection Platform**

TokenGuard sits between AI applications/agents and model providers, helping developers observe, control, and optimize model traffic. It provides an OpenAI-compatible local gateway with encrypted provider secret storage, RBAC and optional OIDC SSO, agent protection with async pause-and-resume HITL controls, policy-based routing with fallback, opt-in prompt optimization, scope-isolated exact-first + optional semantic caching, scoped budget quotas with webhook alerts, Prometheus/OpenTelemetry observability, and cost analytics.

## Gateway Pipeline Architecture

```text
AI Applications / Agents (Hermes · OpenClaw · OpenAI SDK · Custom)
        │
        ▼
TokenGuard Gateway (FastAPI @ 127.0.0.1:8080)
  ├── Concurrency, Rate & Streaming Size Limits + Sanitized Correlation Logging + CSP Nonce
  ├── Deterministic Handlers (/health, /health/ready, /health/live, /metrics, /v1/models)
  ├── Agent Protection Engine (Loop, Frequency, Retry, Token Volume, Scoped Budgets, Emergency Stop, Async HITL)
  ├── Optimization Engine (Opt-in Whitespace/Deduplication Normalization & Offline Token Estimation)
  ├── Cache Engine (Exact-First Disk/SQLite + Opt-In Semantic Cache Isolated by Caller Scope)
  ├── Intelligent Router (Declarative Policies, Model Discovery Sync, Fallback & Circuit Breaker)
  └── Provider Adapters & Plugins (OpenAI, Anthropic Normalized, Azure OpenAI, OpenRouter, Custom/Plugin)
        │
        ▼
Upstream Model Providers
```

## Implemented Security & Production Controls

- **RBAC, OIDC SSO & Session Lifecycle**: `/api/v1/*` management routes enforce role-based access (`viewer`, `operator`, `admin`) across Bearer/`X-Admin-Token`/HMAC-signed `HttpOnly` session cookies, plus `/api/v1/auth/logout` nonce revocation, `/api/v1/auth/rotate-sessions` epoch rotation, `/api/v1/rbac/tokens` token management, and OIDC PKCE (`S256`) login (`/api/v1/auth/oidc/login`).
- **Reverse-Proxy-Aware Strict CSRF Protection**: State-changing cookie-authenticated requests enforce strict `(scheme, hostname, port)` `Origin` validation (honoring configured `TG_SECURITY_TRUSTED_PROXIES` and `TG_SECURITY_COOKIE_SECURE_MODE`), while preserving Bearer and `X-Admin-Token` automation clients.
- **Encrypted Secret Vault with Rotation & Integrity Guarantees**: Provider keys, OIDC secrets, and RBAC tokens are encrypted at rest via `cryptography.fernet` (`SecretVault` in `data/.secrets.enc`) using atomic temp-file writes (`fsync` + `0o600` + `replace`), fail-closed `SecretVaultError` handling, and master-key rotation + encrypted backup/restore APIs.
- **SSRF, DNS Rebinding & Redirect Defense**: `allow_private_network_providers=False` and `allow_loopback_providers=True` defaults validate schemes, reject `@` userinfo, check IPv6 `::1` cleanly, resolve DNS fail-closed, re-verify peer IPs at TCP connection time (`SafeNetworkBackend`/`SafeHTTPTransport`) with TLS SNI intact, enforce request-time validation, refuse HTTP `3xx` redirects, and bound upstream response bytes.
- **Observability, Quotas & Policy Bundles**: Exports Prometheus metrics at `GET /metrics` and OpenTelemetry spans without secrets/prompts in labels; enforces scoped USD quotas (`provider`/`agent`/`session`/`tenant`) with SSRF-validated webhook alerts, advisory anomaly detection (`/api/v1/analytics/anomalies`), and YAML/JSON policy preview/apply/rollback (`/api/v1/policies/*`).

## Quick Start

### Prerequisites

- Python `3.11+` (verified locally on Windows 11 with `.venv` Python `3.14.7` and `SQLAlchemy 2.1.9`; CI matrix tests Python `3.11`–`3.14` on Ubuntu and Windows).

### Installation

```bash
git clone https://github.com/Nadim-Developer/TokenGuard.git
cd TokenGuard

python -m venv .venv
.venv\Scripts\activate      # Windows
# source .venv/bin/activate  # Linux / macOS

pip install -e ".[dev]"

# Initialize local SQLite database
python -m tokenguard init-db

# Start TokenGuard (proxy + dashboard)
python -m tokenguard serve

# View the auto-generated local admin token for /api/v1/* and dashboard login
python -m tokenguard admin-token
```

> **Windows AppLocker Note**: On locked-down Windows systems where newly emitted `.exe` script shims (like `.venv\Scripts\tokenguard.exe`) or temporary `%TEMP%` `.pyd` binaries are blocked by Application Control policies, invoke TokenGuard via `python -m tokenguard ...` or `python run.py ...` inside the project `.venv`.

### Accessing TokenGuard

- **Proxy Base URL**: `http://127.0.0.1:8080/v1`
- **Dashboard UI**: `http://127.0.0.1:8080/dashboard/` (or standalone `python -m tokenguard dashboard`)
- **Health & Metrics**: `http://127.0.0.1:8080/health`, `/health/ready`, `/health/live`, `/metrics`
- **Agent Integrations & API Docs**: See [docs/INTEGRATIONS.md](docs/INTEGRATIONS.md) and [docs/API.md](docs/API.md).

### CLI Commands

```bash
python -m tokenguard init-db        # Create SQLite tables
python -m tokenguard serve          # Start FastAPI proxy + dashboard server (workers=1)
python -m tokenguard dashboard      # Start standalone dashboard server
python -m tokenguard admin-token    # Print local admin token for dashboard/API auth
python -m tokenguard backup-db      # Create an online SQLite backup in data/backups/
python -m tokenguard restore-db     # Verify and restore SQLite backup
python -m tokenguard migrate        # Run Alembic migrations
python -m tokenguard config         # Print resolved configuration
python -m tokenguard doctor         # Check proxy and dashboard health
python -m tokenguard add-provider   # Register a provider (encrypts API key in SecretVault)
```

*(Using `python run.py ...` or `tokenguard ...` where console scripts are allowed provides identical commands.)*

## API Endpoints Overview

See [docs/API.md](docs/API.md) for full request/response contracts, RBAC role requirements, headers, and query filters.

- **Proxy (`/v1/*`)**: `POST /v1/chat/completions`, `POST /v1/completions`, `POST /v1/embeddings`, `GET /v1/models`
- **Health & Telemetry**: `GET /health`, `GET /health/ready`, `GET /health/live`, `GET /metrics`
- **Auth & RBAC**: `POST /api/v1/auth/login`, `/logout`, `/rotate-sessions`, `GET /api/v1/auth/status`, `/auth/me`, `/auth/oidc/login`, `/auth/oidc/callback`, `GET/POST/DELETE /api/v1/rbac/tokens`
- **Providers, Models & Plugins**: `/api/v1/providers`, `/api/v1/providers/{id}/test`, `/api/v1/providers/{id}/discover-models`, `/api/v1/models`, `GET /api/v1/plugins`
- **Routing & Policy Bundles**: `/api/v1/routing-policies`, `GET /api/v1/policies/effective`, `POST /api/v1/policies/preview`, `/apply`, `/rollback/{version_id}`
- **Protection, Quotas, Webhooks & HITL**: `/api/v1/protection/*`, `/api/v1/sessions/*`, `GET/PUT /api/v1/budgets/quotas`, `GET/POST /api/v1/alerts/webhooks`
- **Analytics, Cache, Logs & Admin**: `/api/v1/requests`, `/api/v1/analytics/summary`, `/api/v1/analytics/anomalies`, `/api/v1/cache/*`, `/api/v1/logs*`, `/api/v1/diagnostics`, `/api/v1/settings*`, `/api/v1/admin/*`

## Development & Testing

```bash
# Run unit + integration suite (live-provider tests skipped unless opted in)
pytest tests/ -m "not live_provider" --cov=tokenguard --cov-fail-under=60 -v

# Lint, format & type check
ruff check src/ tests/
ruff format --check src/ tests/
mypy src/
```

## Project Structure

```text
TokenGuard/
├── src/tokenguard/
│   ├── __main__.py    # `python -m tokenguard` entrypoint
│   ├── _version.py    # Single-source package version ("0.2.0")
│   ├── analytics/     # Cost accounting & median-anchored anomaly detection
│   ├── api/           # RBAC-enforced REST API (/api/v1)
│   ├── cache/         # Scope-isolated exact-first + opt-in semantic cache
│   ├── cli/           # Click CLI commands
│   ├── config/        # Pydantic v2 settings & declarative YAML/JSON policy bundles
│   ├── core/          # SecretVault, RBAC, OIDC PKCE, alerts/quotas, Prometheus/OTel, logging
│   ├── dashboard/     # Web dashboard (FastAPI + Jinja2 templates)
│   ├── hitl/          # Async asyncio.Event pause-and-resume HITL manager
│   ├── optimization/  # Opt-in normalization & offline token estimation
│   ├── protection/    # Loop, frequency, token volume, budget & emergency-stop guards
│   ├── providers/     # Provider adapters, SSRF transport, circuit breaker & plugin loader
│   ├── proxy/         # OpenAI-compatible gateway router & CSP/size/rate middleware
│   ├── routing/       # Policy-based routing & circuit-aware fallback
│   └── storage/       # SQLAlchemy 2.x typed models & async SQLite database
├── tests/
│   ├── unit/          # Smoke, security/vault, adapter, phase 2–6 hardening & engine tests
│   └── integration/   # End-to-end pipeline + opt-in live-provider integration tests
├── alembic/           # Database migrations
├── docs/              # API, deployment, migrations, provider plugins, integrations, troubleshooting
├── .github/workflows/ # CI, CodeQL & dependency review workflows
├── pyproject.toml     # Dependencies, scripts & tooling config
└── run.py             # CLI launcher
```

## Documentation & Reports

- [docs/API.md](docs/API.md) — Complete proxy, management API, RBAC, OIDC, quota, and policy bundle reference
- [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) — Production, reverse-proxy TLS, and localhost deployment guide
- [docs/MIGRATION_GUIDE.md](docs/MIGRATION_GUIDE.md) — Upgrading from `0.1.x` to `0.2.0`
- [docs/PROVIDER_PLUGINS.md](docs/PROVIDER_PLUGINS.md) — Custom provider plugin specification
- [docs/RELEASE_CHECKLIST.md](docs/RELEASE_CHECKLIST.md) — Verification and release sign-off checklist
- [docs/INTEGRATIONS.md](docs/INTEGRATIONS.md) — Hermes, OpenClaw, OpenAI SDK, and custom agent setup
- [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md) — Windows 11/AppLocker, SQLAlchemy, auth, and streaming troubleshooting
- [UPGRADE_REPORT.md](UPGRADE_REPORT.md) — Consolidated `0.2.0` engineering, security & release upgrade report
- [AUDIT_REPORT.md](AUDIT_REPORT.md) — Engineering audit & remediation matrix
- [SECURITY_AUDIT.md](SECURITY_AUDIT.md) — Security controls, CSRF policy & AppLocker operational notes
- [IMPLEMENTATION_STATUS.md](IMPLEMENTATION_STATUS.md) — Module-by-module implementation & verification status
- [TEST_RESULTS.md](TEST_RESULTS.md) — Observed `pytest`, `mypy`, `ruff`, `pip-audit`, Alembic & live server results
- [CHANGELOG.md](CHANGELOG.md) — Versioned engineering changes
- [REMAINING_ROADMAP.md](REMAINING_ROADMAP.md) — Post-`0.2.0` future enhancements

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for setup and pull request guidelines.

## License

MIT License — see [LICENSE](LICENSE) for details.

## Security

See [SECURITY.md](SECURITY.md) and [SECURITY_AUDIT.md](SECURITY_AUDIT.md) for implemented controls and vulnerability reporting instructions.
