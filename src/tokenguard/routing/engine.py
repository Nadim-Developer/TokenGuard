"""Intelligent policy-based, capability-aware model routing and fallback engine."""

from __future__ import annotations

import hashlib
import random
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from tokenguard.providers.base import circuit_breaker
from tokenguard.storage.models import Model, Provider, ProviderStatus, RequestRecord, RoutingDecision, RoutingPolicy


class RoutingEngine:
    """Selects ordered, capability-compatible (Provider, selected_model_name) pairs."""

    async def select_candidates(
        self,
        session: AsyncSession,
        requested_model: str | None,
        request_body: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
        estimated_tokens: int | None = None,
    ) -> tuple[list[tuple[Provider, str | None]], RoutingDecision]:
        headers_lower = {k.lower(): v for k, v in (headers or {}).items()}
        providers_result = await session.execute(
            select(Provider).where(Provider.enabled == True).order_by(Provider.priority.desc(), Provider.created_at)  # noqa: E712
        )
        all_enabled = list(providers_result.scalars().all())
        if not all_enabled:
            return [], RoutingDecision.ERROR

        healthy = [p for p in all_enabled if not circuit_breaker.is_open(p.id)]
        if not healthy:
            return [], RoutingDecision.ERROR
        pool = healthy
        pool.sort(key=lambda p: (0 if p.status == ProviderStatus.ACTIVE else 1, -p.priority))

        # Load enabled model catalog entries for capability & context-window checks
        models_res = await session.execute(select(Model).where(Model.enabled == True, Model.deprecated == False))  # noqa: E712
        catalog_by_key: dict[tuple[str, str], Model] = {
            (m.provider_id, m.model_name): m for m in models_res.scalars().all()
        }

        body = request_body or {}
        reqs = self._extract_requirements(body, estimated_tokens)

        # 1. Explicit provider pinning via header
        pinned_id = headers_lower.get("x-tokenguard-provider-id") or headers_lower.get("x-provider-id")
        pinned_name = headers_lower.get("x-tokenguard-provider") or headers_lower.get("x-provider-name")
        if pinned_id or pinned_name:
            for p in pool:
                if (pinned_id and p.id == pinned_id) or (pinned_name and p.name == pinned_name):
                    if self._is_compatible(catalog_by_key.get((p.id, requested_model or "")), reqs):
                        return [(p, requested_model)], RoutingDecision.PINNED
                    return [], RoutingDecision.ERROR

        # 2. Evaluate RoutingPolicy rules in priority order
        policies_result = await session.execute(
            select(RoutingPolicy).where(RoutingPolicy.enabled == True).order_by(RoutingPolicy.priority.desc())  # noqa: E712
        )
        policies = list(policies_result.scalars().all())

        by_id = {p.id: p for p in pool}
        by_name = {p.name: p for p in pool}

        for policy in policies:
            conds = policy.conditions or {}
            if self._matches_conditions(
                conds,
                requested_model=requested_model,
                request_body=body,
                headers_lower=headers_lower,
                estimated_tokens=estimated_tokens,
            ):
                candidates: list[tuple[Provider, str | None]] = []
                cand_weights: list[float] = []
                for cand in policy.candidates or []:
                    if not isinstance(cand, dict):
                        continue
                    prov = by_id.get(cand.get("provider_id", "")) or by_name.get(cand.get("provider", ""))
                    if prov is None:
                        continue
                    cand_model = cand.get("model") or requested_model
                    model_meta = catalog_by_key.get((prov.id, cand_model or ""))
                    if not self._is_compatible(model_meta, reqs):
                        continue
                    candidates.append((prov, cand_model))
                    cand_weights.append(max(0.01, float(cand.get("weight", 1.0))))

                strategy = conds.get("strategy") or (policy.fallback_rules or {}).get("strategy")
                if candidates and strategy in ("cost", "latency"):
                    candidates = await self._sort_by_strategy(session, candidates, strategy, catalog_by_key)
                elif len(candidates) > 1 and (
                    strategy == "weighted"
                    or any(isinstance(c, dict) and "weight" in c for c in policy.candidates or [])
                ):
                    candidates = self._weighted_order(
                        candidates, cand_weights, seed_str=headers_lower.get("x-tokenguard-route-seed")
                    )

                if candidates:
                    fallback_rules = policy.fallback_rules or {}
                    if fallback_rules.get("allow_default_fallback", True):
                        seen = {p.id for p, _ in candidates}
                        for p in pool:
                            if p.id not in seen and self._is_compatible(
                                catalog_by_key.get((p.id, requested_model or "")), reqs
                            ):
                                candidates.append((p, requested_model))
                    return candidates, RoutingDecision.ROUTED

        # 3. Model-catalog match, then compatible priority passthrough
        ordered: list[tuple[Provider, str | None]] = []
        seen_ids: set[str] = set()
        if requested_model:
            for p in pool:
                model_meta = catalog_by_key.get((p.id, requested_model))
                if model_meta is not None and self._is_compatible(model_meta, reqs):
                    ordered.append((p, requested_model))
                    seen_ids.add(p.id)

        for p in pool:
            if p.id not in seen_ids:
                model_meta = catalog_by_key.get((p.id, requested_model or ""))
                if self._is_compatible(model_meta, reqs):
                    ordered.append((p, requested_model))

        if not ordered:
            return [], RoutingDecision.ERROR
        return ordered, RoutingDecision.PASSTHROUGH

    @staticmethod
    def _extract_requirements(body: dict[str, Any], estimated_tokens: int | None) -> dict[str, Any]:
        needs_vision = False
        for msg in body.get("messages") or []:
            if isinstance(msg, dict) and isinstance(msg.get("content"), list):
                for part in msg["content"]:
                    if isinstance(part, dict) and part.get("type") in ("image_url", "image"):
                        needs_vision = True
                        break
        return {
            "tools": bool(body.get("tools") or body.get("tool_choice")),
            "vision": needs_vision,
            "json_mode": bool(body.get("response_format")),
            "streaming": bool(body.get("stream")),
            "min_context": estimated_tokens or 0,
        }

    @staticmethod
    def _is_compatible(model_meta: Model | None, reqs: dict[str, Any]) -> bool:
        if model_meta is None:
            return True  # No catalog metadata registered -> allow passthrough
        if reqs["tools"] and not model_meta.supports_tools:
            return False
        if reqs["vision"] and not model_meta.supports_vision:
            return False
        if reqs["json_mode"] and not model_meta.supports_json_mode:
            return False
        if reqs["streaming"] and not model_meta.supports_streaming:
            return False
        return not (
            reqs["min_context"] > 0 and model_meta.context_limit and reqs["min_context"] > model_meta.context_limit
        )

    async def _sort_by_strategy(
        self,
        session: AsyncSession,
        candidates: list[tuple[Provider, str | None]],
        strategy: str,
        catalog_by_key: dict[tuple[str, str], Model],
    ) -> list[tuple[Provider, str | None]]:
        if strategy == "cost":

            def _cost_key(item: tuple[Provider, str | None]) -> float:
                prov, mod_name = item
                meta = catalog_by_key.get((prov.id, mod_name or ""))
                if meta and isinstance(meta.pricing, dict):
                    return float(meta.pricing.get("input_per_million", 999)) + float(
                        meta.pricing.get("output_per_million", 999)
                    )
                return 9999.0

            return sorted(candidates, key=_cost_key)

        if strategy == "latency":
            res = await session.execute(
                select(RequestRecord.selected_provider_id, func.avg(RequestRecord.latency_ms))
                .where(RequestRecord.latency_ms.isnot(None))
                .group_by(RequestRecord.selected_provider_id)
            )
            avg_lat = {pid: float(lat) for pid, lat in res.all() if pid}
            return sorted(candidates, key=lambda item: avg_lat.get(item[0].id, 1e9))

        return candidates

    @staticmethod
    def _weighted_order(
        candidates: list[tuple[Provider, str | None]],
        weights: list[float],
        seed_str: str | None = None,
    ) -> list[tuple[Provider, str | None]]:
        """Pick primary candidate proportionally by weight, keeping remaining items as ordered fallbacks."""
        total = sum(weights)
        if total <= 0:
            return candidates
        if seed_str is not None:
            digest = hashlib.sha256(seed_str.encode("utf-8")).digest()
            pick_val = (int.from_bytes(digest[:8], "big") / float(1 << 64)) * total
        else:
            pick_val = random.uniform(0.0, total)
        cumulative = 0.0
        primary_idx = 0
        for idx, w in enumerate(weights):
            cumulative += w
            if pick_val <= cumulative:
                primary_idx = idx
                break
        return [candidates[primary_idx], *[c for i, c in enumerate(candidates) if i != primary_idx]]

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
        model_alias = conditions.get("model_alias")
        model_aliases = conditions.get("model_aliases")
        accepted_models: set[str] = set()
        if cond_model:
            accepted_models.add(str(cond_model))
        if model_alias:
            accepted_models.add(str(model_alias))
        if isinstance(model_aliases, list):
            accepted_models.update(str(m) for m in model_aliases if m)
        if accepted_models and (requested_model or "") not in accepted_models:
            return False

        prefix = conditions.get("model_prefix")
        if prefix and not (requested_model or "").startswith(prefix):
            return False

        task_type = conditions.get("task_type")
        if task_type:
            req_task = headers_lower.get("x-task-type") or request_body.get("task_type")
            if req_task != task_type:
                return False

        agent_tag = conditions.get("agent_tag")
        if agent_tag and headers_lower.get("x-agent-tag") != agent_tag:
            return False

        session_tag = conditions.get("session_tag")
        if session_tag and headers_lower.get("x-session-tag") != session_tag:
            return False

        if conditions.get("requires_tools") and not request_body.get("tools"):
            return False

        min_tokens = conditions.get("min_tokens")
        if min_tokens is not None and (estimated_tokens or 0) < int(min_tokens):
            return False

        max_tokens = conditions.get("max_tokens")
        return not (max_tokens is not None and (estimated_tokens or 0) > int(max_tokens))


routing_engine = RoutingEngine()
