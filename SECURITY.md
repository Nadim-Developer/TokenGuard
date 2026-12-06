# Security Policy

## Local-First Design

TokenGuard is designed to run locally (`127.0.0.1` by default) with no external telemetry:

- **Localhost Binding**: Proxy (`127.0.0.1:8080`) and standalone dashboard (`127.0.0.1:8081`) bind only to loopback unless explicitly overridden.
- **Secret Redaction**: Sensitive headers and fields (`authorization`, `api_key`, `api-key`, `x-api-key`, `password`, `secret`, `token`) are automatically masked in structured logs.
- **Local Storage**: SQLite databases, logs, and caches live under `./data` (excluded from Git via `.gitignore`).
- **No Credentials in Repo**: Never commit `.env` files, API keys, or SQLite `.db` files. Copy `.env.example` to `.env` for local overrides.

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 0.1.x   | Yes       |

## Reporting a Vulnerability

If you discover a security vulnerability, please **do not** open a public issue with exploit details or credentials. Instead:

1. Open a private security advisory on GitHub (`Security` -> `Advisories` -> `Report a vulnerability`), or
2. Contact the maintainer via GitHub (`@Nadim-Developer`).

Please include steps to reproduce, affected components, and potential impact.
