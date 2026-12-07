# TokenGuard Deployment Guide

## Supported Platforms & Runtimes
- **Python**: `3.11`, `3.12`, `3.13`, `3.14` (tested continuously via GitHub Actions on Ubuntu and Windows).
- **OS**: Linux, macOS, Windows 11 (verified cleanly in workspace `.venv` with Windows AppLocker policies active).
- **Worker Topology**: Enforce `TG_PROXY_WORKERS=1` (`proxy.workers == 1`). Sliding-window rate limiters, per-provider circuit breakers, login lockouts, and async HITL pause waiters use process-local memory; horizontal scaling requires external shared state.

## Security Defaults & Local Providers
- **Localhost Binding**: `TG_SECURITY_BIND_LOCALHOST_ONLY=true` binds Proxy (`8080`) and Dashboard (`8081`) strictly to loopback interfaces.
- **SSRF Policy**:
  - `TG_SECURITY_ALLOW_PRIVATE_NETWORK_PROVIDERS=false` blocks RFC1918 private LANs (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), link-local metadata (`169.254.169.254`), and `.internal`/`.local` hostnames by default.
  - `TG_SECURITY_ALLOW_LOOPBACK_PROVIDERS=true` permits local loopback runtimes (Ollama/vLLM/LM Studio on `127.0.0.1` / `localhost` / `[::1]`) without opening private LANs.
  - All outbound provider TCP connections go through `SafeHTTPTransport` + `SafeNetworkBackend` with redirects disabled (`follow_redirects=False`) and TLS SNI/hostname verification enforced.

## Reverse Proxy & HTTPS Deployment
When placing TokenGuard behind Nginx, Caddy, or Traefik with TLS termination:
1. Set `TG_SECURITY_TRUSTED_PROXIES='["127.0.0.1"]'` (exact reverse proxy client IP).
2. Keep `TG_SECURITY_COOKIE_SECURE_MODE="auto"` (or `"always"`), which marks `tg_admin_session` cookies `Secure` whenever `X-Forwarded-Proto: https` or `TG_ENVIRONMENT=production`.
3. Forward `Host`, `X-Forwarded-Host`, and `X-Forwarded-Proto` accurately so strict `(scheme, hostname, port)` CSRF `Origin` validation matches your external URL.

## Backup, Restore & Secret Rotation
```bash
# Consistent online SQLite backup with PRAGMA integrity_check
python run.py backup-db

# Restore and verify a backup snapshot (replaces active SQLite file atomically)
python run.py restore-db ./data/backups/tokenguard-backup-YYYYMMDD-HHMMSS.db
```
- **SecretVault Rotation**: Protect `data/.master.key` and `data/.secrets.enc` with OS user-only permissions (`0600`). Back up `.secrets.enc` before calling `SecretVault.rotate_master_key(new_key)`.
- **Session Revocation**: Call `POST /api/v1/auth/rotate-sessions` after rotating `TG_SECURITY_ADMIN_TOKEN` to invalidate all active browser cookies immediately.
