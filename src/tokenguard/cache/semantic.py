"""Opt-in local-first semantic cache separated from exact caching and isolated by caller scope."""

from __future__ import annotations

import contextlib
import hashlib
import json
import math
import re
import secrets
import threading
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from typing import Any

from tokenguard.cache.engine import CacheEngine
from tokenguard.config.settings import get_settings

_TOKEN_RE = re.compile(r"[a-z0-9_]+")
_TRIGRAM_SIZE = 3


def _extract_prompt_text(body: dict[str, Any] | None) -> str:
    if not body:
        return ""
    parts: list[str] = []
    if isinstance(body.get("messages"), list):
        for msg in body["messages"]:
            if isinstance(msg, dict):
                role = str(msg.get("role", ""))
                content = msg.get("content")
                if isinstance(content, str):
                    parts.append(f"{role}:{content}")
                elif isinstance(content, list):
                    for item in content:
                        if isinstance(item, dict) and isinstance(item.get("text"), str):
                            parts.append(f"{role}:{item['text']}")
    elif isinstance(body.get("prompt"), str):
        parts.append(body["prompt"])
    elif isinstance(body.get("input"), str):
        parts.append(body["input"])
    return "\n".join(parts).strip()


def _text_to_vector(text: str) -> dict[str, float]:
    """Build a normalized sparse bag-of-words + character-trigram TF vector."""
    norm = re.sub(r"\s+", " ", text.lower()).strip()
    if not norm:
        return {}
    counts: dict[str, float] = {}
    for tok in _TOKEN_RE.findall(norm):
        key = f"w:{tok}"
        counts[key] = counts.get(key, 0.0) + 2.0
    padded = f" {norm} "
    if len(padded) >= _TRIGRAM_SIZE:
        for i in range(len(padded) - _TRIGRAM_SIZE + 1):
            tri = f"c:{padded[i : i + _TRIGRAM_SIZE]}"
            counts[tri] = counts.get(tri, 0.0) + 1.0
    norm_sq = sum(v * v for v in counts.values())
    if norm_sq <= 0:
        return {}
    inv = 1.0 / math.sqrt(norm_sq)
    return {k: v * inv for k, v in counts.items()}


def _cosine_similarity(v1: dict[str, float], v2: dict[str, float]) -> float:
    if len(v1) > len(v2):
        v1, v2 = v2, v1
    return sum(val * v2.get(k, 0.0) for k, val in v1.items())


def _param_signature(model: str | None, body: dict[str, Any] | None) -> str:
    params = {
        "model": model or (body or {}).get("model") or "",
        "tools": (body or {}).get("tools"),
        "response_format": (body or {}).get("response_format"),
    }
    return hashlib.sha256(json.dumps(params, sort_keys=True, default=str).encode("utf-8")).hexdigest()[:24]


class SemanticCacheEngine:
    """Isolated local-first approximate similarity cache behind exact caching (disabled by default)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._hits = 0
        self._cost_saved_usd = 0.0

    def _index_file(self) -> Path:
        base = get_settings().storage.cache_dir.resolve() / "semantic"
        base.mkdir(parents=True, exist_ok=True)
        return base / "semantic_index.json"

    def _load_entries(self) -> list[dict[str, Any]]:
        path = self._index_file()
        if not path.exists():
            return []
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            return data if isinstance(data, list) else []
        except (OSError, json.JSONDecodeError):
            return []

    def _save_entries(self, entries: list[dict[str, Any]]) -> None:
        path = self._index_file()
        tmp = path.with_name(f".semantic.{secrets.token_hex(4)}.tmp")
        try:
            tmp.write_text(json.dumps(entries), encoding="utf-8")
            tmp.replace(path)
        finally:
            with contextlib.suppress(OSError):
                if tmp.exists():
                    tmp.unlink()

    def is_eligible(self, method: str, body: dict[str, Any] | None, headers: dict[str, str] | None = None) -> bool:
        settings = get_settings()
        headers_lower = {k.lower(): v for k, v in (headers or {}).items()}
        sem_hdr = headers_lower.get("x-tokenguard-semantic-cache", "").strip().lower()
        if sem_hdr in ("false", "0", "off", "no"):
            return False
        enabled = settings.cache.semantic_enabled or sem_hdr in ("true", "1", "on", "yes")
        if not enabled:
            return False
        if not CacheEngine.is_cacheable(method, body, headers):
            return False
        return bool(_extract_prompt_text(body))

    def lookup(
        self,
        scope: str,
        method: str,
        path: str,
        model: str | None,
        body: dict[str, Any] | None,
    ) -> tuple[dict[str, Any] | None, float]:
        prompt_text = _extract_prompt_text(body)
        vec = _text_to_vector(prompt_text)
        if not vec:
            return None, 0.0

        sig = _param_signature(model, body)
        threshold = max(0.5, min(0.9999, get_settings().cache.semantic_similarity_threshold))
        now = datetime.now(UTC)

        with self._lock:
            entries = self._load_entries()
            best_entry: dict[str, Any] | None = None
            best_sim = 0.0
            active_entries: list[dict[str, Any]] = []
            dirty = False

            for item in entries:
                exp_str = item.get("expires_at")
                if exp_str:
                    try:
                        exp_dt = datetime.fromisoformat(exp_str)
                        if exp_dt <= now:
                            dirty = True
                            continue
                    except ValueError:
                        dirty = True
                        continue
                active_entries.append(item)
                if item.get("scope") != scope or item.get("path") != path or item.get("method") != method.upper():
                    continue
                if item.get("param_sig") != sig:
                    continue
                sim = _cosine_similarity(vec, item.get("vector", {}))
                if sim >= threshold and sim > best_sim:
                    best_sim = sim
                    best_entry = item

            if best_entry is not None:
                best_entry["hits"] = int(best_entry.get("hits", 0)) + 1
                self._hits += 1
                self._cost_saved_usd += float(best_entry.get("estimated_cost_usd") or 0.0)
                self._save_entries(active_entries)
                return {
                    "status_code": best_entry["status_code"],
                    "body": best_entry["response_body"],
                    "token_count": best_entry.get("token_count"),
                }, round(best_sim, 4)

            if dirty:
                self._save_entries(active_entries)
            return None, 0.0

    def store(
        self,
        scope: str,
        method: str,
        path: str,
        model: str | None,
        body: dict[str, Any] | None,
        status_code: int,
        response_body: dict[str, Any],
        token_count: int | None = None,
        estimated_cost_usd: Decimal | None = None,
        response_headers: dict[str, str] | None = None,
    ) -> None:
        if CacheEngine.is_response_sensitive(response_headers, response_body):
            return
        prompt_text = _extract_prompt_text(body)
        vec = _text_to_vector(prompt_text)
        if not vec:
            return
        settings = get_settings()
        now = datetime.now(UTC)
        expires_at = (now + timedelta(seconds=settings.storage.default_cache_ttl_seconds)).isoformat()
        sig = _param_signature(model, body)

        with self._lock:
            entries = self._load_entries()
            entries.append(
                {
                    "scope": scope,
                    "method": method.upper(),
                    "path": path,
                    "param_sig": sig,
                    "vector": vec,
                    "status_code": status_code,
                    "response_body": response_body,
                    "token_count": token_count,
                    "estimated_cost_usd": float(estimated_cost_usd) if estimated_cost_usd is not None else 0.0,
                    "created_at": now.isoformat(),
                    "expires_at": expires_at,
                    "hits": 0,
                }
            )
            max_scope = max(10, settings.cache.semantic_max_entries_per_scope)
            scope_items = [e for e in entries if e.get("scope") == scope]
            if len(scope_items) > max_scope:
                other = [e for e in entries if e.get("scope") != scope]
                entries = other + scope_items[-max_scope:]
            self._save_entries(entries)

    def clear(self, scope: str | None = None) -> int:
        with self._lock:
            entries = self._load_entries()
            if scope is None:
                removed = len(entries)
                self._save_entries([])
                return removed
            kept = [e for e in entries if e.get("scope") != scope]
            removed = len(entries) - len(kept)
            self._save_entries(kept)
            return removed

    def stats(self) -> dict[str, Any]:
        with self._lock:
            entries = self._load_entries()
            return {
                "enabled": get_settings().cache.semantic_enabled,
                "entries": len(entries),
                "hits": self._hits,
                "estimated_savings_usd": round(self._cost_saved_usd, 6),
            }


semantic_cache = SemanticCacheEngine()
