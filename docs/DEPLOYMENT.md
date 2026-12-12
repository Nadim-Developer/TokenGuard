# TokenGuard Deployment Guide

## Supported Platforms & Backends
- **Python**: `3.11`, `3.12`, `3.13`, `3.14` (GitHub Actions matrix across `ubuntu-latest`, `windows-latest`, and `macos-latest`).
- **OS**: Linux, macOS, Windows 11 (verified in workspace `.venv` with Windows AppLocker policies).
- **Default Supported Mode**: Runs single-worker (`TG_PROXY_WORKERS=1`) with SQLite (`sqlite+aiosqlite`, WAL mode, `busy_timeout=5000`, `foreign_keys=ON`) and in-process coordination (`InMemoryCoordinationBackend`).
- **Unsupported Multi-Worker Scaling (`workers > 1`)**: TokenGuard **fails closed at startup** whenever `TG_PROXY_WORKERS > 1` (even if `TG_REDIS_ENABLED=true` and PostgreSQL are configured), because distributed coordination across rate limiters, circuit breakers, virtual key RPM/TPM windows, HITL waiters, and session revocations is not yet wired for multi-worker runtime execution. Optional `[postgres,redis]` extras are preparatory only and remain **unverified** without live PostgreSQL and Redis infrastructure.

## Security Defaults & Local Providers
- **Localhost Binding**: `TG_SECURITY_BIND_LOCALHOST_ONLY=true` binds Proxy (`8080`) and Dashboard (`8081`) strictly to loopback interfaces.
- **Privacy Defaults**: `TG_OBS_CAPTURE_PROMPTS=false` and `TG_OBS_TELEMETRY_EXPORT_ENABLED=false` keep prompt contents unstored and external telemetry off unless explicitly opted in.
- **SSRF Policy**: `TG_SECURITY_ALLOW_PRIVATE_NETWORK_PROVIDERS=false`, `TG_SECURITY_ALLOW_LOOPBACK_PROVIDERS=true`, TCP connection-time `SafeHTTPTransport` IP verification, no HTTP `3xx` redirects, TLS SNI enforced.

## Docker Compose, Kubernetes & Prometheus
- **Local Docker Dev**: `docker compose -f deploy/docker/docker-compose.dev.yml up --build` (non-root user, `/health/ready` healthcheck, persistent volume).
- **Helm Chart**: `deploy/helm/tokenguard/` (`Chart.yaml`, `values.yaml`, Liveness `/health/live`, Readiness `/health/ready`).
- **Prometheus Alert Rules**: Scrape `GET /metrics` and import `deploy/monitoring/prometheus-alerts.yaml`.

## Backup, Restore & Disaster Recovery
```bash
# Consistent online SQLite backup with PRAGMA integrity_check
python -m tokenguard backup-db

# Verify and restore SQLite backup snapshot
python -m tokenguard restore-db ./data/backups/tokenguard-backup-YYYYMMDD-HHMMSS.db
```
- **SecretVault Rotation**: Protect `data/.master.key` and `data/.secrets.enc` with OS user-only permissions (`0600`). Back up `.secrets.enc` before rotating master keys via `SecretVault.rotate_master_key(new_key)`.
- **Session Revocation**: Call `POST /api/v1/auth/rotate-sessions` after rotating `TG_SECURITY_ADMIN_TOKEN`.
