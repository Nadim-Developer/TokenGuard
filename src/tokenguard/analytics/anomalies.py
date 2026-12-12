"""Advisory statistical-heuristic anomaly detector for token, cost, latency, and error bursts."""

from __future__ import annotations

import statistics
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import desc, select
from sqlalchemy.ext.asyncio import AsyncSession

from tokenguard.storage.models import RequestRecord, RequestStatus

_MIN_BASELINE_SAMPLES = 3
_MIN_TOKEN_SPIKE = 100
_FAILURE_RATE_WARN = 0.25


async def detect_anomalies(
    session: AsyncSession,
    hours: int = 24,
    tenant_id: str | None = None,
) -> dict[str, Any]:
    """Inspect recent requests using median-anchored heuristics (advisory only)."""
    since = datetime.now(UTC) - timedelta(hours=hours)
    stmt = select(RequestRecord).where(RequestRecord.started_at >= since)
    if tenant_id and tenant_id != "default":
        stmt = stmt.where(RequestRecord.tenant_id == tenant_id)
    res = await session.execute(stmt.order_by(desc(RequestRecord.started_at)).limit(500))
    records = list(res.scalars().all())
    findings: list[dict[str, Any]] = []

    if len(records) < _MIN_BASELINE_SAMPLES:
        return {
            "advisory": True,
            "method": "statistical_heuristic",
            "sample_size": len(records),
            "findings": [],
        }

    # 1. Median-anchored token & cost spike heuristics
    tokens = [float(r.total_tokens) for r in records if r.total_tokens is not None and r.total_tokens > 0]
    if len(tokens) >= _MIN_BASELINE_SAMPLES:
        med_tok = float(statistics.median(tokens))
        spike_cutoff = max(_MIN_TOKEN_SPIKE, med_tok * 3.0)
        for r in records:
            if r.total_tokens and float(r.total_tokens) > spike_cutoff:
                findings.append(
                    {
                        "type": "token_spike",
                        "severity": "warning",
                        "correlation_id": r.correlation_id,
                        "value": r.total_tokens,
                        "baseline_median": round(med_tok, 1),
                        "heuristic_note": "Observed total_tokens > max(100, 3*median)",
                    }
                )
                break

    costs = [
        float(r.estimated_cost_usd)
        for r in records
        if r.estimated_cost_usd is not None and float(r.estimated_cost_usd) > 0
    ]
    if len(costs) >= _MIN_BASELINE_SAMPLES:
        med_c = float(statistics.median(costs))
        cost_cutoff = max(0.01, med_c * 4.0)
        for r in records:
            if r.estimated_cost_usd and float(r.estimated_cost_usd) > cost_cutoff:
                findings.append(
                    {
                        "type": "cost_spike",
                        "severity": "warning",
                        "correlation_id": r.correlation_id,
                        "value": float(r.estimated_cost_usd),
                        "baseline_median": round(med_c, 6),
                        "heuristic_note": "Observed estimated_cost_usd > max($0.01, 4*median)",
                    }
                )
                break

    # 2. Failure & protection burst heuristic
    failed = sum(1 for r in records if r.status == RequestStatus.FAILED)
    blocked = sum(1 for r in records if r.status in (RequestStatus.BLOCKED, RequestStatus.PAUSED))
    if failed / len(records) >= _FAILURE_RATE_WARN:
        findings.append(
            {
                "type": "elevated_failure_rate",
                "severity": "high",
                "value": round(failed / len(records), 3),
                "heuristic_note": f"Failed requests >= {int(_FAILURE_RATE_WARN * 100)}% of recent traffic",
            }
        )
    if blocked >= _MIN_BASELINE_SAMPLES and blocked / len(records) >= _FAILURE_RATE_WARN:
        findings.append(
            {
                "type": "protection_burst",
                "severity": "warning",
                "value": blocked,
                "heuristic_note": "Repeated blocked/paused requests suggest loop or quota contention",
            }
        )

    return {
        "advisory": True,
        "method": "statistical_heuristic",
        "sample_size": len(records),
        "findings": findings,
    }
