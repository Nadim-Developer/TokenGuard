"""Token and cost accounting engine."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from decimal import Decimal

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from tokenguard.storage.models import AgentSession, Model, UsageEstimate

# Fallback per-1M token USD pricing (input, output) when DB Model.pricing is unset
DEFAULT_MODEL_PRICING: dict[str, tuple[Decimal, Decimal]] = {
    "gpt-4o": (Decimal("2.50"), Decimal("10.00")),
    "gpt-4o-mini": (Decimal("0.15"), Decimal("0.60")),
    "gpt-4.1": (Decimal("2.00"), Decimal("8.00")),
    "gpt-4.1-mini": (Decimal("0.40"), Decimal("1.60")),
    "claude-3-5-sonnet": (Decimal("3.00"), Decimal("15.00")),
    "claude-3-5-haiku": (Decimal("0.80"), Decimal("4.00")),
}


class AnalyticsEngine:
    """Computes cost estimates and updates session usage aggregations."""

    async def record_usage(
        self,
        session: AsyncSession,
        request_id: str,
        provider_id: str | None,
        model_name: str | None,
        prompt_tokens: int,
        completion_tokens: int,
        session_tag: str | None = None,
        cache_hit: bool = False,
        quality: str = "observed",
        observed_cost_usd: float | Decimal | None = None,
    ) -> Decimal:
        """Compute or record provider-reported cost, insert UsageEstimate, and update AgentSession."""
        input_price, output_price, source = await self._resolve_pricing(session, provider_id, model_name)
        if observed_cost_usd is not None:
            total_cost = Decimal(str(observed_cost_usd)).quantize(Decimal("0.000001"))
            source = "provider_reported"
        else:
            in_cost = (Decimal(prompt_tokens) / Decimal(1_000_000)) * input_price
            out_cost = (Decimal(completion_tokens) / Decimal(1_000_000)) * output_price
            total_cost = (in_cost + out_cost).quantize(Decimal("0.000001"))

        session.add(
            UsageEstimate(
                id=str(uuid.uuid4()),
                request_id=request_id,
                input_tokens=prompt_tokens,
                output_tokens=completion_tokens,
                input_price_per_million=input_price,
                output_price_per_million=output_price,
                estimated_cost_usd=total_cost,
                pricing_source=source,
                pricing_date=datetime.now(UTC),
                estimate_quality=quality,
            )
        )

        if session_tag:
            res = await session.execute(select(AgentSession).where(AgentSession.session_tag == session_tag))
            agent_sess = res.scalar_one_or_none()
            if agent_sess is None:
                try:
                    async with session.begin_nested():
                        agent_sess = AgentSession(
                            id=str(uuid.uuid4()),
                            session_tag=session_tag,
                            total_requests=0,
                            total_prompt_tokens=0,
                            total_completion_tokens=0,
                            total_estimated_cost_usd=Decimal("0.000000"),
                            cache_hits=0,
                            protection_events=0,
                        )
                        session.add(agent_sess)
                        await session.flush()
                except IntegrityError:
                    res = await session.execute(select(AgentSession).where(AgentSession.session_tag == session_tag))
                    agent_sess = res.scalar_one_or_none()
            if agent_sess is not None:
                agent_sess.total_requests = (agent_sess.total_requests or 0) + 1
                agent_sess.total_prompt_tokens = (agent_sess.total_prompt_tokens or 0) + prompt_tokens
                agent_sess.total_completion_tokens = (agent_sess.total_completion_tokens or 0) + completion_tokens
                if cache_hit:
                    agent_sess.cache_hits = (agent_sess.cache_hits or 0) + 1
                else:
                    agent_sess.total_estimated_cost_usd = (
                        Decimal(str(agent_sess.total_estimated_cost_usd or 0)) + total_cost
                    )

        await session.flush()
        return total_cost

    async def _resolve_pricing(
        self,
        session: AsyncSession,
        provider_id: str | None,
        model_name: str | None,
    ) -> tuple[Decimal, Decimal, str]:
        if provider_id and model_name:
            res = await session.execute(
                select(Model).where(Model.provider_id == provider_id, Model.model_name == model_name)
            )
            model = res.scalar_one_or_none()
            if model and isinstance(model.pricing, dict):
                in_p = model.pricing.get("input_per_million")
                out_p = model.pricing.get("output_per_million")
                if in_p is not None and out_p is not None:
                    return Decimal(str(in_p)), Decimal(str(out_p)), "db_model_pricing"

        if model_name:
            lower = model_name.lower()
            for prefix, prices in DEFAULT_MODEL_PRICING.items():
                if lower.startswith(prefix):
                    return prices[0], prices[1], "builtin_fallback"

        return Decimal("0.50"), Decimal("1.50"), "generic_fallback"


analytics_engine = AnalyticsEngine()
