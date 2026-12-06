# TokenGuard — Troubleshooting Guide

## 1. Windows 11 AppLocker Blocks SQLAlchemy 2.0 C Extensions
- **Symptom:** `ImportError` or `OSError` loading `sqlalchemy.cyextension` DLLs, or `ImportError: cannot import name 'DeclarativeBase' from 'sqlalchemy.orm'`.
- **Fix:** TokenGuard uses SQLAlchemy `1.4.x` (`>=1.4.54,<2.0`) pure-Python declarative models and sets `SQLALCHEMY_USE_CEXT=0` in `storage/database.py`. Verify your active Python has `SQLAlchemy<2.0`:
  ```powershell
  python -m pip install "sqlalchemy>=1.4.54,<2.0" "alembic>=1.13.3" aiosqlite greenlet
  ```

## 2. Dashboard Management APIs Return `401 Unauthorized`
- **Symptom:** Calling `/api/v1/*` returns `401 Unauthorized`, or the dashboard prompts for an Admin Token.
- **Fix:** Run `python run.py admin-token` in your terminal and paste the token into the dashboard prompt or pass `Authorization: Bearer <token>` in API calls.

## 3. `git push` Fails on Windows With `schannel: SEC_E_UNTRUSTED_ROOT`
- **Symptom:** `git push` fails TLS verification via Windows `schannel` while Python `httpx` succeeds.
- **Fix:** Use Git's OpenSSL backend with `certifi`'s CA bundle:
  ```powershell
  $ca = python -c "import certifi; print(certifi.where())"
  git -c http.sslBackend=openssl -c "http.sslCAInfo=$ca" push origin main
  ```

## 4. `python run.py serve` Refuses Non-Loopback `--host`
- **Symptom:** `Refusing to bind to non-loopback host '0.0.0.0' while security.bind_localhost_only=True`.
- **Fix:** Keep TokenGuard bound to `127.0.0.1` behind a TLS-terminating reverse proxy if remote access is needed, or explicitly set `TG_SECURITY_BIND_LOCALHOST_ONLY=false` in `.env` only on trusted networks.

## 5. Streaming Requests Show `usage_quality: "estimated"`
- **Symptom:** `response_metadata.usage_quality` is `"estimated"` instead of `"observed"`.
- **Explanation:** Some OpenAI-compatible upstream servers omit `usage` in SSE streams unless requested (or unsupported). TokenGuard falls back to deterministic local token estimation from the streamed chunks and explicitly labels the record as `estimated`.
