"""Exact-first isolated response cache engine."""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from pathlib import Path
from typing import Any

from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from tokenguard.config.settings import get_settings
from tokenguard.storage.models import CacheEntry


class CacheEngine:
    """Exact-match disk + SQLite metadata cache isolated by caller auth/session scope."""

    def _cache_dir(self) -> Path:
        cache_dir = get_settings().storage.cache_dir
        cache_dir.mkdir(parents=True, exist_ok=True)
        return cache_dir

    @staticmethod
    def is_cacheable(
        method: str,
        body: dict[str, Any] | None,
        headers: dict[str, str] | None = None,
    ) -> bool:
        if method.upper() != "POST" or not body:
            return False
        if body.get("stream"):
            return False
        headers_lower = {k.lower(): v for k, v in (headers or {}).items()}
        cache_ctrl = headers_lower.get("cache-control", "").lower()
        if "no-store" in cache_ctrl or "no-cache" in cache_ctrl:
            return False
        tg_cache = headers_lower.get("x-tokenguard-cache", "").lower()
        if tg_cache in ("false", "0", "bypass", "no"):
            return False
        if tg_cache in ("true", "1", "yes"):
            return True
        # Exact-first default: cache deterministic (temperature == 0) or embeddings requests
        temp = body.get("temperature")
        return temp == 0 or temp == 0.0 or "input" in body

    @staticmethod
    def compute_hashes(
        scope: str,
        method: str,
        path: str,
        model: str | None,
        body: dict[str, Any] | None,
    ) -> tuple[str, str, str]:
        canonical_body = json.dumps(body or {}, sort_keys=True, separators=(",", ":"), default=str)
        body_hash = hashlib.sha256(canonical_body.encode("utf-8")).hexdigest()
        params = {
            "model": model or (body or {}).get("model"),
            "temperature": (body or {}).get("temperature"),
            "top_p": (body or {}).get("top_p"),
            "max_tokens": (body or {}).get("max_tokens"),
            "seed": (body or {}).get("seed"),
            "tools": (body or {}).get("tools"),
            "response_format": (body or {}).get("response_format"),
        }
        params_hash = hashlib.sha256(
            json.dumps(params, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
        ).hexdigest()
        key_material = f"{scope}|{method.upper()}|{path}|{body_hash}|{params_hash}"
        key_hash = hashlib.sha256(key_material.encode("utf-8")).hexdigest()
        return key_hash, body_hash, params_hash

    async def lookup(
        self,
        session: AsyncSession,
        scope: str,
        method: str,
        path: str,
        model: str | None,
        body: dict[str, Any] | None,
    ) -> tuple[dict[str, Any] | None, str]:
        """Return (cached_payload, key_hash) if valid and unexpired for this scope."""
        key_hash, _, _ = self.compute_hashes(scope, method, path, model, body)
        res = await session.execute(
            select(CacheEntry).where(
                CacheEntry.key_hash == key_hash,
                CacheEntry.scope == scope,
                CacheEntry.invalidated_at.is_(None),
            )
        )
        entry = res.scalar_one_or_none()
        if not entry:
            return None, key_hash

        now = datetime.now(timezone.utc)
        if entry.expires_at is not None:
            exp = entry.expires_at
            if exp.tzinfo is None:
                exp = exp.replace(tzinfo=timezone.utc)
            if exp <= now:
                return None, key_hash

        payload_path = self._cache_dir() / f"{key_hash}.json"
        if not payload_path.exists():
            return None, key_hash

        try:
            payload = json.loads(payload_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None, key_hash

        entry.hit_count = (entry.hit_count or 0) + 1
        entry.last_hit_at = now
        await session.flush()
        return payload, key_hash

    async def store(
        self,
        session: AsyncSession,
        scope: str,
        method: str,
        path: str,
        model: str | None,
        model_id: str | None,
        body: dict[str, Any] | None,
        status_code: int,
        response_body: dict[str, Any],
        token_count: int | None = None,
        estimated_cost_usd: Decimal | None = None,
    ) -> str:
        """Persist response to disk cache and upsert CacheEntry metadata."""
        settings = get_settings()
        key_hash, body_hash, params_hash = self.compute_hashes(scope, method, path, model, body)
        resp_text = json.dumps(response_body, sort_keys=True, default=str)
        resp_hash = hashlib.sha256(resp_text.encode("utf-8")).hexdigest()

        payload = {
            "status_code": status_code,
            "body": response_body,
            "token_count": token_count,
            "estimated_cost_usd": float(estimated_cost_usd) if estimated_cost_usd is not None else None,
        }
        payload_path = self._cache_dir() / f"{key_hash}.json"
        payload_path.write_text(json.dumps(payload), encoding="utf-8")

        now = datetime.now(timezone.utc)
        expires_at = now + timedelta(seconds=settings.storage.default_cache_ttl_seconds)

        res = await session.execute(select(CacheEntry).where(CacheEntry.key_hash == key_hash))
        entry = res.scalar_one_or_none()
        if entry:
            entry.scope = scope
            entry.model_id = model_id
            entry.response_status = status_code
            entry.response_body_hash = resp_hash
            entry.token_count = token_count
            entry.estimated_cost_saved_usd = estimated_cost_usd
            entry.expires_at = expires_at
            entry.invalidated_at = None
            entry.invalidation_reason = None
        else:
            session.add(
                CacheEntry(
                    id=str(uuid.uuid4()),
                    key_hash=key_hash,
                    scope=scope,
                    model_id=model_id,
                    request_method=method.upper(),
                    request_path=path,
                    request_body_hash=body_hash,
                    relevant_params_hash=params_hash,
                    response_status=status_code,
                    response_body_hash=resp_hash,
                    token_count=token_count,
                    estimated_cost_saved_usd=estimated_cost_usd,
                    expires_at=expires_at,
                )
            )
        await session.flush()
        return key_hash

    async def invalidate(self, session: AsyncSession, key_hash: str, reason: str = "manual") -> bool:
        res = await session.execute(select(CacheEntry).where(CacheEntry.key_hash == key_hash))
        entry = res.scalar_one_or_none()
        if not entry:
            return False
        entry.invalidated_at = datetime.now(timezone.utc)
        entry.invalidation_reason = reason
        payload_path = self._cache_dir() / f"{key_hash}.json"
        if payload_path.exists():
            payload_path.unlink()
        await session.flush()
        return True

    async def clear_all(self, session: AsyncSession) -> int:
        res = await session.execute(delete(CacheEntry))
        for file in self._cache_dir().glob("*.json"):
            file.unlink(missing_ok=True)
        await session.flush()
        return res.rowcount or 0

    async def get_stats(self, session: AsyncSession) -> dict[str, Any]:
        total_entries = (
            await session.execute(
                select(func.count(CacheEntry.id)).where(CacheEntry.invalidated_at.is_(None))
            )
        ).scalar() or 0
        total_hits = (
            await session.execute(select(func.sum(CacheEntry.hit_count)))
        ).scalar() or 0
        savings_rows = (
            await session.execute(
                select(CacheEntry.hit_count, CacheEntry.estimated_cost_saved_usd).where(
                    CacheEntry.estimated_cost_saved_usd.isnot(None)
                )
            )
        ).all()
        estimated_savings = sum(
            float(cost) * max(1, hits) for hits, cost in savings_rows if cost is not None
        )
        total_size_bytes = sum(f.stat().st_size for f in self._cache_dir().glob("*.json") if f.is_file())
        denom = total_entries + total_hits
        return {
            "total_entries": total_entries,
            "total_hits": total_hits,
            "hit_rate": (total_hits / denom) if denom > 0 else 0.0,
            "estimated_savings_usd": round(estimated_savings, 6),
            "total_size_bytes": total_size_bytes,
        }


cache_engine = CacheEngine()
