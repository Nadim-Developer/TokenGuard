"""Prometheus-compatible metrics and OpenTelemetry span helpers (zero sensitive data in labels)."""

from __future__ import annotations

import threading
from collections import defaultdict
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

from opentelemetry import trace

_tracer = trace.get_tracer("tokenguard")


def _safe_label(value: str | None, max_len: int = 64) -> str:
    if not value:
        return "unknown"
    cleaned = "".join(ch if ch.isalnum() or ch in "-_./:" else "_" for ch in str(value))
    return cleaned[:max_len] or "unknown"


class MetricsRegistry:
    """Thread-safe Prometheus exposition metrics registry."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._requests_total: dict[tuple[str, str, str], int] = defaultdict(int)
        self._duration_sum: dict[tuple[str, str], float] = defaultdict(float)
        self._duration_count: dict[tuple[str, str], int] = defaultdict(int)
        self._tokens_total: dict[tuple[str, str], int] = defaultdict(int)
        self._cost_usd_total: dict[str, float] = defaultdict(float)
        self._cache_hits_total: dict[str, int] = defaultdict(int)
        self._provider_retries_total: dict[str, int] = defaultdict(int)
        self._protected_requests_total: dict[str, int] = defaultdict(int)
        self._provider_healthy: dict[str, int] = {}

    def reset(self) -> None:
        with self._lock:
            self._requests_total.clear()
            self._duration_sum.clear()
            self._duration_count.clear()
            self._tokens_total.clear()
            self._cost_usd_total.clear()
            self._cache_hits_total.clear()
            self._provider_retries_total.clear()
            self._protected_requests_total.clear()
            self._provider_healthy.clear()

    def record_request(
        self,
        method: str,
        status_code: int,
        provider: str | None,
        model: str | None,
        duration_seconds: float,
    ) -> None:
        m = _safe_label(method.upper(), 12)
        sc = str(status_code)
        prov = _safe_label(provider or "none")
        mod = _safe_label(model or "none")
        with self._lock:
            self._requests_total[(m, sc, prov)] += 1
            self._duration_sum[(prov, mod)] += max(0.0, duration_seconds)
            self._duration_count[(prov, mod)] += 1

    def record_tokens(self, model: str | None, prompt_tokens: int, completion_tokens: int, cached_tokens: int) -> None:
        mod = _safe_label(model or "none")
        with self._lock:
            if prompt_tokens > 0:
                self._tokens_total[(mod, "input")] += prompt_tokens
            if completion_tokens > 0:
                self._tokens_total[(mod, "output")] += completion_tokens
            if cached_tokens > 0:
                self._tokens_total[(mod, "cached")] += cached_tokens

    def record_cost(self, provider: str | None, cost_usd: float) -> None:
        if cost_usd <= 0:
            return
        prov = _safe_label(provider or "none")
        with self._lock:
            self._cost_usd_total[prov] += cost_usd

    def record_cache_hit(self, cache_type: str = "exact") -> None:
        with self._lock:
            self._cache_hits_total[_safe_label(cache_type, 24)] += 1

    def record_retry(self, provider: str | None) -> None:
        with self._lock:
            self._provider_retries_total[_safe_label(provider or "none")] += 1

    def record_protection(self, action: str | None) -> None:
        with self._lock:
            self._protected_requests_total[_safe_label(action or "block", 32)] += 1

    def set_provider_health(self, provider: str, healthy: bool) -> None:
        with self._lock:
            self._provider_healthy[_safe_label(provider)] = 1 if healthy else 0

    def render_prometheus(self) -> str:
        """Render metrics in Prometheus text exposition format (0.0.4)."""
        lines: list[str] = []
        with self._lock:
            lines.append("# HELP tokenguard_requests_total Total proxied requests.")
            lines.append("# TYPE tokenguard_requests_total counter")
            for (method, sc, prov), val in sorted(self._requests_total.items()):
                lines.append(
                    f'tokenguard_requests_total{{method="{method}",status_code="{sc}",provider="{prov}"}} {val}'
                )

            lines.append("# HELP tokenguard_request_duration_seconds Request latency sum and count.")
            lines.append("# TYPE tokenguard_request_duration_seconds summary")
            for (prov, mod), total_s in sorted(self._duration_sum.items()):
                cnt = self._duration_count[(prov, mod)]
                lines.append(
                    f'tokenguard_request_duration_seconds_sum{{provider="{prov}",model="{mod}"}} {total_s:.6f}'
                )
                lines.append(f'tokenguard_request_duration_seconds_count{{provider="{prov}",model="{mod}"}} {cnt}')

            lines.append("# HELP tokenguard_tokens_total Total tokens processed by model and direction.")
            lines.append("# TYPE tokenguard_tokens_total counter")
            for (mod, direction), val in sorted(self._tokens_total.items()):
                lines.append(f'tokenguard_tokens_total{{model="{mod}",direction="{direction}"}} {val}')

            lines.append("# HELP tokenguard_cost_usd_total Estimated cumulative USD cost by provider.")
            lines.append("# TYPE tokenguard_cost_usd_total counter")
            for prov, cost_val in sorted(self._cost_usd_total.items()):
                lines.append(f'tokenguard_cost_usd_total{{provider="{prov}"}} {cost_val:.6f}')

            lines.append("# HELP tokenguard_cache_hits_total Total cache hits by cache tier.")
            lines.append("# TYPE tokenguard_cache_hits_total counter")
            for tier, val in sorted(self._cache_hits_total.items()):
                lines.append(f'tokenguard_cache_hits_total{{tier="{tier}"}} {val}')

            lines.append("# HELP tokenguard_provider_retries_total Total upstream retry attempts.")
            lines.append("# TYPE tokenguard_provider_retries_total counter")
            for prov, val in sorted(self._provider_retries_total.items()):
                lines.append(f'tokenguard_provider_retries_total{{provider="{prov}"}} {val}')

            lines.append("# HELP tokenguard_protected_requests_total Requests triggering protection policies.")
            lines.append("# TYPE tokenguard_protected_requests_total counter")
            for act, val in sorted(self._protected_requests_total.items()):
                lines.append(f'tokenguard_protected_requests_total{{action="{act}"}} {val}')

            lines.append("# HELP tokenguard_provider_healthy Provider health status (1=healthy, 0=unhealthy).")
            lines.append("# TYPE tokenguard_provider_healthy gauge")
            for prov, val in sorted(self._provider_healthy.items()):
                lines.append(f'tokenguard_provider_healthy{{provider="{prov}"}} {val}')
        return "\n".join(lines) + "\n"


@contextmanager
def start_trace_span(name: str, correlation_id: str | None = None, **attrs: Any) -> Iterator[trace.Span]:
    """Create an OpenTelemetry span carrying non-sensitive correlation metadata."""
    with _tracer.start_as_current_span(name) as span:
        if correlation_id:
            span.set_attribute("tokenguard.correlation_id", _safe_label(correlation_id, 64))
        for k, v in attrs.items():
            if v is not None:
                span.set_attribute(f"tokenguard.{_safe_label(k, 40)}", str(v)[:120])
        yield span


metrics_registry = MetricsRegistry()
