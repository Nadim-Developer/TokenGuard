# TokenGuard

**AI Agent Optimization & Protection Platform**

TokenGuard sits between AI applications/agents and model providers, helping developers observe, control, and optimize model traffic. It provides an OpenAI-compatible local proxy, intelligent model routing foundations, agent protection tracking, request/cost analytics, and a built-in web dashboard.

## Features

- **Universal OpenAI-Compatible Proxy** — Drop-in replacement for OpenAI API endpoints (`/v1/chat/completions`, `/v1/completions`, `/v1/embeddings`, `/v1/models`)
- **Built-in Web Dashboard** — Real-time UI for providers, models, routing policies, requests, analytics, protection, cache, settings, and logs
- **Intelligent Model Routing & Protection Schema** — SQLite-backed tracking for providers, models, routing policies, request records, usage estimates, protection events, cache entries, and agent sessions
- **Security First** — Localhost-only binding by default, structured logging with automatic secret redaction, no telemetry
- **Windows 11 & AppLocker Ready** — Uses SQLAlchemy 1.4 pure-Python patterns (`SQLALCHEMY_USE_CEXT=0`) and `aiosqlite` so it runs cleanly even when compiled C extensions are restricted

## Quick Start

### Prerequisites

- Python 3.11+ (verified on Python 3.14.9)
- Windows 10/11 (primary), Linux/macOS compatible

### Installation

```bash
# Clone repository
git clone https://github.com/Nadim-Developer/TokenGuard.git
cd TokenGuard

# Create virtual environment (optional)
python -m venv .venv
.venv\Scripts\activate  # Windows
# source .venv/bin/activate  # Linux/macOS

# Install dependencies
pip install -e ".[dev]"

# Initialize database
python run.py init-db

# Start TokenGuard (proxy + dashboard)
python run.py serve
```

### Accessing TokenGuard

- **Proxy Base URL**: `http://127.0.0.1:8080/v1`
- **Dashboard UI**: `http://127.0.0.1:8080/dashboard/` (or run `python run.py dashboard` separately on `http://127.0.0.1:8081/`)
- **Health Checks**: `http://127.0.0.1:8080/health`, `/health/ready`, `/health/live`
- **OpenAPI Docs** (dev mode): `http://127.0.0.1:8080/docs`

### CLI Commands

```bash
python run.py init-db          # Create SQLite tables
python run.py serve            # Start FastAPI proxy + dashboard server
python run.py dashboard        # Start standalone dashboard server
python run.py config           # Print resolved configuration
python run.py doctor           # Check proxy and dashboard health
python run.py migrate          # Run Alembic migrations
python run.py add-provider     # Register a model provider via CLI
```

## Architecture

```
AI Application / Agent
      │
      ▼
TokenGuard Local Proxy (FastAPI @ 127.0.0.1:8080)
      │
      ├── Middleware (Security Headers, Size Limit, Correlation ID, Request Logging)
      ├── Dashboard UI (/dashboard) & Management REST API (/api/v1)
      ├── OpenAI-Compatible Proxy (/v1/*)
      ├── Provider Adapters (OpenAI, Anthropic, Azure OpenAI, OpenRouter)
      └── Async SQLite Storage (SQLAlchemy 1.4 + aiosqlite)
            │
            ▼
      Upstream Model Providers
```

## Configuration

Copy `.env.example` to `.env` to customize settings:

```env
# Proxy
TG_PROXY_HOST=127.0.0.1
TG_PROXY_PORT=8080
TG_PROXY_PASS_THROUGH_MODE=true

# Dashboard
TG_DASHBOARD_HOST=127.0.0.1
TG_DASHBOARD_PORT=8081

# Database
TG_DB_URL=sqlite+aiosqlite:///./data/tokenguard.db

# Storage
TG_STORAGE_DATA_DIR=./data
TG_STORAGE_MAX_CACHE_SIZE_MB=500

# Security
TG_SECURITY_BIND_LOCALHOST_ONLY=true
TG_SECURITY_MASK_KEYS_IN_LOGS=true

# Logging
TG_LOG_LEVEL=INFO
TG_LOG_FORMAT=console
```

## API Endpoints

### Proxy (OpenAI-Compatible)
- `POST /v1/chat/completions` — Chat completions
- `POST /v1/completions` — Text completions
- `POST /v1/embeddings` — Embeddings
- `GET /v1/models` — List models
- `GET /health` — Health check

### Management API (`/api/v1`)
- `GET /api/v1/providers` — List providers
- `POST /api/v1/providers` — Create provider
- `GET /api/v1/providers/{id}` / `PATCH` / `DELETE` — Manage provider
- `POST /api/v1/providers/{id}/test` — Test provider health
- `GET /api/v1/models` — List models
- `GET /api/v1/routing-policies` / `POST /api/v1/routing-policies` — Manage routing policies
- `GET /api/v1/requests` — Request explorer
- `GET /api/v1/analytics/summary` — Usage and cost analytics summary
- `GET /api/v1/settings` / `PUT /api/v1/settings/{key}` — Manage runtime settings

## Development

```bash
# Run tests
pytest

# Lint & format
ruff check src/ tests/
ruff format src/ tests/

# Type check
mypy src/

# Run with auto-reload
python run.py serve --reload
```

## Project Structure

```
TokenGuard/
├── src/tokenguard/
│   ├── api/           # Management REST API routes (/api/v1)
│   ├── cli/           # Click CLI commands
│   ├── config/        # Pydantic v2 settings management
│   ├── core/          # Request context & redacted structlog setup
│   ├── dashboard/     # Web dashboard (FastAPI + Jinja2 templates)
│   ├── optimization/  # Token/prompt optimization (planned)
│   ├── cache/         # Caching engine (planned)
│   ├── protection/    # Agent loop protection (planned)
│   ├── providers/     # Provider adapters (OpenAI, Anthropic, Azure, OpenRouter)
│   ├── proxy/         # OpenAI-compatible proxy & middleware
│   ├── routing/       # Intelligent routing (planned)
│   ├── storage/       # SQLAlchemy 1.4 models & async database session management
│   └── hitl/          # Human-in-the-loop (planned)
├── tests/             # Test suite
├── alembic/           # Database migrations
├── .env.example       # Sample environment configuration
├── pyproject.toml     # Project metadata & dependencies
└── run.py             # CLI launcher
```

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for setup and pull request guidelines.

## License

MIT License — see [LICENSE](LICENSE) for details.

## Security

See [SECURITY.md](SECURITY.md) for our local-first security model and vulnerability reporting instructions.
