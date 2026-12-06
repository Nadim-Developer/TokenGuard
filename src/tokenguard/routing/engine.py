"""Intelligent policy-based model routing and fallback engine."""

from __future__ import annotations

from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from tokenguard.providers.base import circuit_breaker
from tokenguard.storage.models import Model, Provider, ProviderStatus, RoutingDecision, RoutingPolicy


class RoutingEngine:
    """Selects ordered (provider, model_override) candidates based on routing policies."""

    async def select_candidates(
        self,
        session: AsyncSession,
        requested_model: str | None,
        request_body: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
        estimated_tokens: int | None = None,
    ) -> tuple[list[tuple[Provider, str | None]], RoutingDecision]:
        """Return ordered candidate (Provider, selected_model_name) pairs and routing decision."""
        headers_lower = {k.lower(): v for k, v in (headers or {}).items()}
        providers_result = await session.execute(
            select(Provider).where(Provider.enabled == True).order_by(Provider.priority.desc(), Provider.created_at)  # noqa: E712
        )
        all_enabled = list(providers_result.scalars().all())
        if not all_enabled:
            return [], RoutingDecision.ERROR

        # Filter out circuit-broken providers when healthy alternatives exist
        healthy = [p for p in all_enabled if not circuit_breaker.is_open(p.id)]
        pool = healthy if healthy else all_enabled
        # Prefer ACTIVE providers over INACTIVE/ERROR when not pinned
        pool.sort(key=lambda p: (0 if p.status == ProviderStatus.ACTIVE else 1, -p.priority))

        # 1. Explicit provider pinning via header
        pinned_id = headers_lower.get("x-tokenguard-provider-id") or headers_lower.get("x-provider-id")
        pinned_name = headers_lower.get("x-tokenguard-provider") or headers_lower.get("x-provider-name")
        if pinned_id or pinned_name:
            for p in pool:
                if (pinned_id and p.id == pinned_id) or (pinned_name and p.name == pinned_name):
                    return [(p, requested_model)], RoutingDecision.PINNED

        # 2. Evaluate RoutingPolicy rules in priority order
        policies_result = await session.execute(
            select(RoutingPolicy).where(RoutingPolicy.enabled == True).order_by(RoutingPolicy.priority.desc())  # noqa: E712
        )
        policies = list(policies_result.scalars().all())

        by_id = {p.id: p for p in pool}
        by_name = {p.name: p for p in pool}

        for policy in policies:
            if self._matches_conditions(
                policy.conditions or {},
                requested_model=requested_model,
                request_body=request_body or {},
                headers_lower=headers_lower,
                estimated_tokens=estimated_tokens,
            ):
                candidates: list[tuple[Provider, str | None]] = []
                for cand in policy.candidates or []:
                    if not isinstance(cand, dict):
                        continue
                    prov = by_id.get(cand.get("provider_id", "")) or by_name.get(cand.get("provider", ""))
                    if prov is not None:
                        candidates.append((prov, cand.get("model") or requested_model))
                if candidates:
                    # Append remaining healthy providers if fallback_rules allow
                    fallback_rules = policy.fallback_rules or {}
                    if fallback_rules.get("allow_default_fallback", True):
                        seen = {p.id for p, _ in candidates}
                        for p in pool:
                            if p.id not in seen:
                                candidates.append((p, requested_model))
                    return candidates, RoutingDecision.ROUTED

        # 3. Model-catalog match, then priority passthrough
        ordered: list[tuple[Provider, str | None]] = []
        seen_ids: set[str] = set()
        if requested_model:
            for p in pool:
                model_res = await session.execute(
                    select(Model).where(
                        Model.provider_id == p.id,
                        Model.model_name == requested_model,
                        Model.enabled == True,  # noqa: E712
                    )
                )
                if model_res.scalar_one_or_none() is not None:
                    ordered.append((p, requested_model))
                    seen_ids.add(p.id)

        for p in pool:
            if p.id not in seen_ids:
                ordered.append((p, requested_model))

        return ordered, RoutingDecision.PASSTHROUGH

    @staticmethod
    def _matches_conditions(
        conditions: dict[str, Any],
        requested_model: str | None,
        request_body: dict[str, Any],
        headers_lower: dict[str, str],
        estimated_tokens: int | None,
    ) -> bool:
        if not conditions:
            return True

        cond_model = conditions.get("model")
        if cond_model and requested_model != cond_model:
            return False

        prefix = conditions.get("model_prefix")
        if prefix and not (requested_model or "").startswith(prefix):
            return False

        task_type = conditions.get("task_type")
        if task_type:
            req_task = headers_lower.get("x-task-type") or request_body.get("task_type")
            if req_task != task_type:
                return False

        if conditions.get("requires_tools") and not request_body.get("tools"):
            return False

        min_tokens = conditions.get("min_tokens")
        if min_tokens is not None and (estimated_tokens or 0) < int(min_tokens):
            return False

        max_tokens = conditions.get("max_tokens")
        if max_tokens is not None and (estimated_tokens or 0) > int(max_tokens):
            return False

        return True


routing_engine = RoutingEngine()
