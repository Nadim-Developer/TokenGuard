"""Exact-first isolated response cache engine with size limits and sensitive-data exclusion."""

from __future__ import annotations

import contextlib
import hashlib
import json
import re
import secrets
import uuid
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from typing import Any, cast

from sqlalchemy import asc, delete, func, select
from sqlalchemy.engine import CursorResult
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from tokenguard.config.settings import get_settings
from tokenguard.core.security import redact_secret_text
from tokenguard.storage.models import CacheEntry

_HEX_64_RE = re.compile(r"^[0-9a-f]{64}$")


class CacheEngine:
    """Exact-match disk + SQLite metadata cache isolated by caller auth/session/model scope."""

    def _cache_dir(self) -> Path:
        cache_dir = get_settings().storage.cache_dir.resolve()
        cache_dir.mkdir(parents=True, exist_ok=True)
        return cache_dir

    def _entry_path(self, key_hash: str) -> Path:
        if not _HEX_64_RE.fullmatch(key_hash):
            raise ValueError("Invalid cache key hash format")
        cache_dir = self._cache_dir()
        target = (cache_dir / f"{key_hash}.json").resolve()
        if target.parent != cache_dir:
            raise ValueError("Path traversal blocked in cache path")
        return target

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
        if "no-store" in cache_ctrl or "no-cache" in cache_ctrl or "private" in cache_ctrl:
            return False
        tg_cache = headers_lower.get("x-tokenguard-cache", "").lower()
        if tg_cache in ("false", "0", "bypass", "no"):
            return False
        if tg_cache in ("true", "1", "yes"):
            return True
        temp = body.get("temperature")
        return temp in (0, 0.0) or "input" in body

    @staticmethod
    def is_response_sensitive(response_headers: dict[str, str] | None, response_body: dict[str, Any]) -> bool:
        """Exclude responses carrying cookies, private cache headers, or secret tokens."""
        headers_lower = {k.lower(): v for k, v in (response_headers or {}).items()}
        if "set-cookie" in headers_lower:
            return True
        cc = headers_lower.get("cache-control", "").lower()
        if "no-store" in cc or "private" in cc:
            return True
        serialized = json.dumps(response_body, default=str)
        return redact_secret_text(serialized) != serialized

    @staticmethod
    def compute_hashes(
        scope: str,
        method: str,
        path: str,
        model: str | None,
        body: dict[str, Any] | None,
        optimization_applied: bool = False,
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
            "optimized": optimization_applied,
        }
        params_hash = hashlib.sha256(
            json.dumps(params, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
        ).hexdigest()
        key_material = f"{scope}|{method.upper()}|{path}|{params['model'] or ''}|{body_hash}|{params_hash}"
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
        optimization_applied: bool = False,
    ) -> tuple[dict[str, Any] | None, str]:
        """Return (cached_payload, key_hash) if valid and unexpired for this scope."""
        key_hash, _, _ = self.compute_hashes(
            scope, method, path, model, body, optimization_applied=optimization_applied
        )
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

        now = datetime.now(UTC)
        if entry.expires_at is not None:
            exp = entry.expires_at
            if exp.tzinfo is None:
                exp = exp.replace(tzinfo=UTC)
            if exp <= now:
                entry.invalidated_at = now
                entry.invalidation_reason = "expired"
                self._unlink_file(key_hash)
                await session.flush()
                return None, key_hash

        payload_path = self._entry_path(key_hash)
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
        response_headers: dict[str, str] | None = None,
        optimization_applied: bool = False,
    ) -> str | None:
        """Persist response atomically if non-sensitive, enforcing max_cache_size_mb."""
        if self.is_response_sensitive(response_headers, response_body):
            return None

        settings = get_settings()
        key_hash, body_hash, params_hash = self.compute_hashes(
            scope, method, path, model, body, optimization_applied=optimization_applied
        )
        resp_text = json.dumps(response_body, sort_keys=True, default=str)
        resp_hash = hashlib.sha256(resp_text.encode("utf-8")).hexdigest()

        payload = {
            "status_code": status_code,
            "body": response_body,
            "token_count": token_count,
            "estimated_cost_usd": float(estimated_cost_usd) if estimated_cost_usd is not None else None,
        }
        payload_path = self._entry_path(key_hash)
        tmp_path = payload_path.with_name(f".{key_hash}.{secrets.token_hex(4)}.tmp")
        try:
            tmp_path.write_text(json.dumps(payload), encoding="utf-8")
            tmp_path.replace(payload_path)
        finally:
            with contextlib.suppress(OSError):
                if tmp_path.exists():
                    tmp_path.unlink()

        now = datetime.now(UTC)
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
            try:
                async with session.begin_nested():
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
            except IntegrityError:
                res2 = await session.execute(select(CacheEntry).where(CacheEntry.key_hash == key_hash))
                existing = res2.scalar_one_or_none()
                if not existing:
                    raise
                existing.response_status = status_code
                existing.response_body_hash = resp_hash
                existing.expires_at = expires_at
                existing.invalidated_at = None
                existing.invalidation_reason = None
        await session.flush()
        await self.enforce_size_limit(session)
        return key_hash

    async def enforce_size_limit(self, session: AsyncSession) -> int:
        """Evict expired then oldest entries when disk usage exceeds max_cache_size_mb."""
        max_bytes = max(1, get_settings().storage.max_cache_size_mb) * 1024 * 1024
        cache_dir = self._cache_dir()
        now = datetime.now(UTC)
        evicted = 0

        # Purge expired entries first
        exp_res = await session.execute(
            select(CacheEntry).where(CacheEntry.invalidated_at.is_(None), CacheEntry.expires_at <= now)
        )
        for entry in exp_res.scalars().all():
            entry.invalidated_at = now
            entry.invalidation_reason = "expired"
            self._unlink_file(entry.key_hash)
            evicted += 1

        total_bytes = sum(f.stat().st_size for f in cache_dir.glob("*.json") if f.is_file())
        if total_bytes > max_bytes:
            oldest_res = await session.execute(
                select(CacheEntry)
                .where(CacheEntry.invalidated_at.is_(None))
                .order_by(asc(CacheEntry.last_hit_at), asc(CacheEntry.created_at))
            )
            for entry in oldest_res.scalars().all():
                if total_bytes <= max_bytes:
                    break
                try:
                    p = self._entry_path(entry.key_hash)
                    if p.exists():
                        total_bytes -= p.stat().st_size
                        p.unlink(missing_ok=True)
                except ValueError:
                    pass
                entry.invalidated_at = now
                entry.invalidation_reason = "lru_size_eviction"
                evicted += 1

        if evicted:
            await session.flush()
        return evicted

    def _unlink_file(self, key_hash: str) -> None:
        with contextlib.suppress(ValueError):
            self._entry_path(key_hash).unlink(missing_ok=True)

    async def invalidate(self, session: AsyncSession, key_hash: str, reason: str = "manual") -> bool:
        res = await session.execute(select(CacheEntry).where(CacheEntry.key_hash == key_hash))
        entry = res.scalar_one_or_none()
        if not entry:
            return False
        entry.invalidated_at = datetime.now(UTC)
        entry.invalidation_reason = reason
        self._unlink_file(key_hash)
        await session.flush()
        return True

    async def invalidate_all_active(self, session: AsyncSession, reason: str = "config_changed") -> int:
        """Invalidate all currently active cache entries after provider/model/routing changes."""
        res = await session.execute(select(CacheEntry).where(CacheEntry.invalidated_at.is_(None)))
        now = datetime.now(UTC)
        count = 0
        for entry in res.scalars().all():
            entry.invalidated_at = now
            entry.invalidation_reason = reason
            self._unlink_file(entry.key_hash)
            count += 1
        if count:
            await session.flush()
        return count

    async def clear_all(self, session: AsyncSession) -> int:
        res = cast(CursorResult[Any], await session.execute(delete(CacheEntry)))
        for file in self._cache_dir().glob("*.json"):
            file.unlink(missing_ok=True)
        await session.flush()
        return int(res.rowcount or 0)

    async def get_stats(self, session: AsyncSession) -> dict[str, Any]:
        total_entries = (
            await session.execute(select(func.count(CacheEntry.id)).where(CacheEntry.invalidated_at.is_(None)))
        ).scalar() or 0
        total_hits = (await session.execute(select(func.sum(CacheEntry.hit_count)))).scalar() or 0
        savings_rows = (
            await session.execute(
                select(CacheEntry.hit_count, CacheEntry.estimated_cost_saved_usd).where(
                    CacheEntry.estimated_cost_saved_usd.isnot(None)
                )
            )
        ).all()
        estimated_savings = sum(float(cost) * max(0, hits or 0) for hits, cost in savings_rows if cost is not None)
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
