# TokenGuard (`v0.5.0`)

**The Open-Source, Local-First Control Plane for AI Agents**

> Run, trace, mock, replay, secure, optimize, evaluate, and govern AI agents — on your own machine, with zero mandatory cloud accounts.

TokenGuard sits between AI applications/agents (Cursor, Claude Code, LangGraph, CrewAI, AutoGen, and custom scripts) and LLM providers / MCP servers. It gives developers an OpenAI-compatible local gateway, deterministic zero-key mock provider, correlated trace timeline, offline replay, CLI evaluation harness, encrypted `SecretVault`, scoped budget & tool/MCP approvals, and secret-free project templates.

---

## Five-Minute Quick Start (Zero API Keys Required)

```bash
git clone https://github.com/Nadim-Developer/TokenGuard.git
cd TokenGuard

python -m venv .venv
.venv\Scripts\activate      # Windows
# source .venv/bin/activate  # Linux / macOS

pip install -e ".[dev]"

# 1. Initialize SQLite, local-mock provider ('tg-mock'), and tokenguard.yaml
python -m tokenguard init

# 2. Start local control plane (Proxy @ :8080/v1 + Dashboard @ :8080/dashboard/)
python -m tokenguard dev
```

Send your first traced request without a paid API key (`examples/quickstart/quickstart.py`):

```bash
python examples/quickstart/quickstart.py
```

Run deterministic offline evaluations locally or in CI:

```bash
python -m tokenguard eval examples/evaluation/tokenguard.eval.yaml --no-save
```

> **Demo Walkthrough:** See [docs/launch/demo-script.md](docs/launch/demo-script.md) and run `python scripts/demo_quickstart.py`.  
> **Windows AppLocker Note:** On restricted Windows hosts where generated `.exe` console wrappers (e.g., `.venv\Scripts\tokenguard.exe`) or `%TEMP%` `.pyd` binaries are blocked by Application Control policies, invoke via `python -m tokenguard ...` or `python run.py ...` inside `.venv`.

---

## Gateway & Control Plane Architecture

```text
AI Clients, IDEs, Agents & CI (Cursor · Claude Code · LangGraph · CrewAI · AutoGen)
        │
        ▼
TokenGuard Control Plane (FastAPI @ 127.0.0.1:8080)
  ├── Ingress Middleware (Rate Limit, Concurrency, Streaming Size Limit, Fail-Closed Content-Length, Strict Nonce CSP)
  ├── Deterministic Handlers (/health*, /metrics, /v1/models local catalog)
  ├── Virtual Keys, Prompts & DLP (tg-vk-* Budget/RPM/TPM Keys, Versioned {{var}} Prompts, Pre-Upstream Secret/PII Guard)
  ├── Governance & Protection (Scoped USD Quotas, Tool Allow/Deny, Prompt-Injection Guard, Async HITL, Audits)
  ├── Optimization & Cache (Opt-in Normalization, Exact-First & Opt-In Semantic Cache Isolated by Scope)
  ├── Trace, Replay & Eval Engine (Correlated Spans, Feedback Scores, Golden Datasets, Deterministic Replay, CLI Evals)
  ├── Intelligent Router & Adapters (Model Groups, Weighted Splitting, Fallback, Circuit Breaker)
  └── Unified MCP Gateway (POST /mcp JSON-RPC Aggregator, Stdio/HTTP Discovery, .mcp.json Config, Audited Tool Calls)
        │
        ▼
Local Deterministic Mock ('tg-mock') · Ollama · OpenAI · Anthropic · Azure · OpenRouter · Plugins
```

---

## Supported Providers & Adapters

| Provider Type | Protocol / Features | Auth Storage | Verification Scope |
| --- | --- | --- | --- |
| `mock` (`tg-mock`) | In-process deterministic completions, streaming SSE, tool calls, replay overrides | None needed | Executed offline in unit & E2E journey tests |
| `ollama` | Local Ollama OpenAI-compatible (`/v1`, default `127.0.0.1:11434/v1`) | Optional | Unit tested; opt-in live test (`TG_RUN_LIVE_TESTS=1`) |
| `openai` | `/v1/chat/completions`, `/completions`, `/embeddings`, `/models` discovery | Encrypted `SecretVault` | `MockTransport` in CI; opt-in live test |
| `anthropic` | Messages API (`tools`/`tool_choice` schema mapping, SSE chunk & non-streaming OpenAI normalization) | Encrypted `SecretVault` | Unit & proxy pipeline verified |
| `azure_openai` | Deployment-scoped Azure OpenAI URL + `api-key` header | Encrypted `SecretVault` | Unit adapter tested |
| `openrouter` | OpenAI-compatible + app attribution headers | Encrypted `SecretVault` | Adapter tested |
| `custom` / Plugins | Generic OpenAI-compatible + `tokenguard.providers` plugin protocol | Encrypted `SecretVault` | Sample plugin + protocol unit tests |

---

## Security & Privacy Defaults

- **Zero Default Telemetry & Opt-In Content Capture**: `TG_OBS_TELEMETRY_EXPORT_ENABLED=false` and `TG_OBS_CAPTURE_PROMPTS=false` by default — traces store redacted structural metadata and token/cost telemetry unless explicitly opted in (`x-tokenguard-capture-content: true` or env override).
- **Encrypted Secret Vault**: Provider keys, OIDC secrets, and RBAC tokens are stored encrypted with Fernet in `data/.secrets.enc` using atomic `fsync` + `replace`, fail-closed `SecretVaultError` semantics, and master-key rotation / encrypted backup-restore. Never included in `tokenguard project export`.
- **RBAC, Strict CSRF & JWKS-Verified OIDC PKCE**: Enforces `viewer` / `operator` / `admin` roles with tenant scoping, Bearer / `X-Admin-Token` / epoch-and-nonce `HttpOnly` cookies, reverse-proxy-aware `(scheme, hostname, port)` CSRF `Origin` checks, and OIDC `S256` PKCE with JWKS cryptographic signature and claim (`iss`/`aud`/`exp`/`nbf`) verification.
- **SSRF & DNS-Rebinding Defense**: Private LANs disabled by default (`allow_private_network_providers=false`, `allow_loopback_providers=true`), IPv6 `::1` precedence handled properly, `@` userinfo blocked, fail-closed DNS + `SafeHTTPTransport` connection-time IP verification preserving TLS SNI, and HTTP `3xx` redirects refused.

See [SECURITY_AUDIT.md](SECURITY_AUDIT.md) and [SECURITY.md](SECURITY.md) for details and known operational boundaries.

---

## Primary CLI Commands

```bash
python -m tokenguard init [--docker]      # Create DB, seed tg-mock, write tokenguard.yaml (+ compose)
python -m tokenguard dev                 # Start proxy, dashboard, DB, and local mock provider
python -m tokenguard mock-server         # Start standalone deterministic mock HTTP server (:8099)
python -m tokenguard eval <manifest>     # Run YAML/JSON assertions locally or in CI
python -m tokenguard keys create|list|revoke # Scoped virtual proxy keys & USD budgets
python -m tokenguard prompts create|list|render # Versioned prompts & release labels
python -m tokenguard trace list|replay      # List recorded traces or deterministically replay via tg-mock
python -m tokenguard add-mcp ...            # Register & discover stdio/HTTP MCP servers
python -m tokenguard project export|import  # Export/import secret-free portable bundles
python -m tokenguard backup-db|restore-db   # Consistent SQLite backup & verified restore
python -m tokenguard doctor|admin-token|config|migrate
```

---

## Starter Templates & Examples (`examples/`)

Every example runs cleanly without paid provider credentials using `tg-mock`:
- [examples/quickstart/](examples/quickstart/README.md) — Minimal zero-key OpenAI-compatible traced request
- [examples/mock-provider/](examples/mock-provider/README.md) — Deterministic tool calls & streaming SSE
- [examples/trace-replay/](examples/trace-replay/README.md) — Opt-in trace capture & deterministic response diff replay
- [examples/evaluation/](examples/evaluation/README.md) — Golden YAML assertions & CI GitHub Action (`.github/actions/tokenguard-eval/`)
- [examples/mcp/](examples/mcp/README.md) — Dependency-free starter stdio/HTTP MCP server + tool HITL governance
- [examples/langgraph/](examples/langgraph/README.md) — stateful Plan -> Tool -> Summarize workflow template
- [examples/crewai-or-autogen/](examples/crewai-or-autogen/README.md) — Researcher -> Reviewer two-agent attribution workflow
- [examples/generic-openai-agent/](examples/generic-openai-agent/README.md) — Agent + portable `tokenguard.project.yaml` bundle
- [examples/plugins/sample_provider_plugin/](examples/plugins/sample_provider_plugin/README.md) — Custom `ProviderPlugin` SDK reference

---

## Comparison & Benchmark Methodology

- **Positioning & Comparison**: See [docs/strategy/POSITIONING.md](docs/strategy/POSITIONING.md) for a factual capability comparison against gateway, observability, and MCP tools.
- **Benchmark Methodology**: See [docs/BENCHMARKS.md](docs/BENCHMARKS.md) — TokenGuard avoids unverified performance claims until reproducible multi-sample benchmarks are attached.
- **Project Maturity Statement**: `v0.5.0` is a single-worker (`TG_PROXY_WORKERS=1`) SQLite local-first control plane verified with offline deterministic mocks, local TCP `SafeHTTPTransport` sockets, stdio MCP subprocesses, threaded `SecretVault` & concurrent virtual-key/SQLite tests, SQLite WAL migrations across 6 revisions, and `ruff`/`mypy`/`pytest`/`pip-audit` gates. **Multi-worker scaling (`workers > 1`) fails closed by design** until distributed Redis coordination is wired and PostgreSQL + Redis + live-provider + headless-browser integration suites pass.

---

## Documentation & Community

- **Architecture & Strategy**: [ARCHITECTURE.md](docs/architecture/ARCHITECTURE.md) · [BACKLOG.md](docs/architecture/BACKLOG.md) · [PRODUCT_VISION.md](docs/strategy/PRODUCT_VISION.md) · [ROADMAP.md](docs/strategy/ROADMAP.md)
- **Guides & References**: [API.md](docs/API.md) · [DEPLOYMENT.md](docs/DEPLOYMENT.md) · [MIGRATION_GUIDE.md](docs/MIGRATION_GUIDE.md) · [PROVIDER_PLUGINS.md](docs/PROVIDER_PLUGINS.md) · [INTEGRATIONS.md](docs/INTEGRATIONS.md) · [TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md)
- **Audits & Verification**: [UPGRADE_REPORT.md](UPGRADE_REPORT.md) · [INDEPENDENT_AUDIT_REPORT.md](INDEPENDENT_AUDIT_REPORT.md) · [BUGS_AND_FIXES.md](BUGS_AND_FIXES.md) · [AUDIT_REPORT.md](AUDIT_REPORT.md) · [SECURITY_AUDIT.md](SECURITY_AUDIT.md) · [IMPLEMENTATION_STATUS.md](IMPLEMENTATION_STATUS.md) · [TEST_RESULTS.md](TEST_RESULTS.md) · [RELEASE_READINESS.md](RELEASE_READINESS.md)
- **Community & Governance**: [CONTRIBUTING.md](CONTRIBUTING.md) · [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) · [docs/rfcs/](docs/rfcs/README.md) · [CHANGELOG.md](CHANGELOG.md) · [LICENSE](LICENSE)
