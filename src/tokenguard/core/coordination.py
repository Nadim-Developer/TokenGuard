"""Shared coordination interface with local-first in-memory default and optional Redis backend."""

from __future__ import annotations

import threading
import time
from collections import defaultdict, deque
from typing import Any, Protocol

from tokenguard.config.settings import Settings, get_settings


class CoordinationBackend(Protocol):
    """Protocol for rate limiting and shared flag coordination across workers."""

    backend_name: str

    async def increment_window(self, key: str, window_seconds: int) -> int:
        """Record an event and return current count within sliding window."""

    async def get_flag(self, key: str) -> str | None:
        """Retrieve a string coordination flag or None."""

    async def set_flag(self, key: str, value: str, ttl_seconds: int | None = None) -> None:
        """Set a coordination flag optionally with TTL."""


class InMemoryCoordinationBackend:
    """Thread-safe local process coordination backend (default, zero external dependency)."""

    backend_name = "in_memory"

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._windows: dict[str, deque[float]] = defaultdict(lambda: deque(maxlen=2000))
        self._flags: dict[str, tuple[str, float | None]] = {}

    async def increment_window(self, key: str, window_seconds: int) -> int:
        now = time.monotonic()
        with self._lock:
            dq = self._windows[key]
            while dq and (now - dq[0]) > window_seconds:
                dq.popleft()
            dq.append(now)
            return len(dq)

    async def get_flag(self, key: str) -> str | None:
        now = time.monotonic()
        with self._lock:
            item = self._flags.get(key)
            if item is None:
                return None
            val, exp = item
            if exp is not None and now >= exp:
                self._flags.pop(key, None)
                return None
            return val

    async def set_flag(self, key: str, value: str, ttl_seconds: int | None = None) -> None:
        exp = (time.monotonic() + ttl_seconds) if ttl_seconds else None
        with self._lock:
            self._flags[key] = (value, exp)


class RedisCoordinationBackend:
    """Optional Redis coordination backend for multi-worker deployments."""

    backend_name = "redis"

    def __init__(self, url: str, prefix: str = "tokenguard:") -> None:
        try:
            import redis.asyncio as aioredis  # type: ignore[import-not-found]
        except ImportError as exc:  # pragma: no cover - optional dependency
            raise RuntimeError(
                "Redis coordination requires optional 'redis' dependency (pip install 'tokenguard[redis]')"
            ) from exc
        self._prefix = prefix
        self._client: Any = aioredis.from_url(url, decode_responses=True)

    async def increment_window(self, key: str, window_seconds: int) -> int:
        full_key = f"{self._prefix}win:{key}"
        val = await self._client.incr(full_key)
        if int(val) == 1:
            await self._client.expire(full_key, max(1, window_seconds))
        return int(val)

    async def get_flag(self, key: str) -> str | None:
        val = await self._client.get(f"{self._prefix}flag:{key}")
        return str(val) if val is not None else None

    async def set_flag(self, key: str, value: str, ttl_seconds: int | None = None) -> None:
        full_key = f"{self._prefix}flag:{key}"
        if ttl_seconds:
            await self._client.setex(full_key, max(1, ttl_seconds), value)
        else:
            await self._client.set(full_key, value)


_in_memory_backend = InMemoryCoordinationBackend()


def get_coordination_backend(settings: Settings | None = None) -> CoordinationBackend:
    """Return active coordination backend (in-memory by default, Redis when explicitly configured)."""
    cfg = settings or get_settings()
    if cfg.redis.enabled:
        return RedisCoordinationBackend(url=cfg.redis.url, prefix=cfg.redis.key_prefix)
    return _in_memory_backend
