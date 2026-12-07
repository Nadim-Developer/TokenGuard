# TokenGuard Migration Guide (0.1.x → 0.2.0)

## Database & SQLAlchemy 2.x Upgrade
- TokenGuard `0.2.0` upgrades ORM definitions to **SQLAlchemy 2.x** (`sqlalchemy>=2.0.36,<3.0`) and **Alembic `>=1.14.0`** while preserving SQLite `NullPool`, `WAL`, `busy_timeout=5000`, and `foreign_keys=ON`.
- Existing SQLite databases created under `0.1.x` remain compatible with the schema. Before upgrading in place:
  1. Take an online backup: `python run.py backup-db`
  2. Run Alembic upgrade: `python -m alembic upgrade head` (or `python run.py migrate`)

## Security Policy Breaking Changes (Fail-Closed Defaults)
- **Private LAN Providers**: `TG_SECURITY_ALLOW_PRIVATE_NETWORK_PROVIDERS` now defaults to `false`. Localhost Ollama (`127.0.0.1` / `localhost` / `[::1]`) continues working via `TG_SECURITY_ALLOW_LOOPBACK_PROVIDERS=true`. If you connect to a LAN IP (`192.168.x.x` / `10.x.x.x`), explicitly set `TG_SECURITY_ALLOW_PRIVATE_NETWORK_PROVIDERS=true`.
- **Session Cookies**: Cookie signing upgraded from 3-part tokens to 4-part epoch-bound tokens (`{expires}:{epoch}:{nonce}:{sig}`). Existing browser sessions must log in once after upgrading.
- **Unused Dependencies Removed**: `tiktoken` was removed (`optimization/engine.py` uses offline char/word-piece estimation). Re-running `pip install -e ".[dev]"` updates local metadata cleanly.
