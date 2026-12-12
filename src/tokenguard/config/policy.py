"""Configuration-driven YAML/JSON policy bundle validation, preview, apply, and versioned rollback."""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime
from typing import Any, Literal

import yaml
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from tokenguard.cache.engine import cache_engine
from tokenguard.config.settings import get_settings
from tokenguard.core.audit import record_audit_event
from tokenguard.protection.engine import protection_engine
from tokenguard.storage.models import RoutingPolicy, Setting

_POLICY_HISTORY_KEY = "policy_bundle_versions"


class PolicyRoutingRule(BaseModel):
    name: str = Field(..., min_length=1, max_length=100)
    description: str | None = Field(None, max_length=500)
    conditions: dict[str, Any] = Field(default_factory=dict)
    candidates: list[dict[str, Any]] = Field(default_factory=list, max_length=50)
    fallback_rules: dict[str, Any] = Field(default_factory=dict)
    enabled: bool = True
    priority: int = Field(0, ge=-1000, le=1000)


class PolicyProtectionRule(BaseModel):
    name: str = Field(..., min_length=1, max_length=100)
    signal_type: Literal[
        "loop", "frequency", "retry", "token_volume", "budget", "max_requests", "max_tokens", "max_duration"
    ]
    threshold: float = Field(..., gt=0)
    action: Literal["observe", "warn", "throttle", "pause", "block", "require_approval"] = "warn"
    enabled: bool = True


class PolicyCacheConfig(BaseModel):
    default_ttl_seconds: int | None = Field(None, ge=1, le=2_592_000)
    semantic_enabled: bool | None = None
    semantic_similarity_threshold: float | None = Field(None, ge=0.5, le=0.9999)


class PolicyOptimizationConfig(BaseModel):
    pass_through_mode: bool | None = None


class PolicyToolConfig(BaseModel):
    allowlist: list[str] = Field(default_factory=list)
    denylist: list[str] = Field(default_factory=list)
    require_approval: list[str] = Field(default_factory=list)
    prompt_injection_action: Literal["off", "warn", "block"] = "warn"
    pii_guard_mode: Literal["off", "redact", "block"] = "off"


class PolicyBundle(BaseModel):
    version: str = Field("1", min_length=1, max_length=32)
    routing_policies: list[PolicyRoutingRule] = Field(default_factory=list)
    protection_rules: list[PolicyProtectionRule] = Field(default_factory=list)
    cache: PolicyCacheConfig | None = None
    optimization: PolicyOptimizationConfig | None = None
    tool_policy: PolicyToolConfig | None = None


def parse_policy_document(raw_content: str, fmt: Literal["yaml", "json"] = "yaml") -> PolicyBundle:
    """Validate declarative YAML or JSON policy bundle strictly."""
    loaded = yaml.safe_load(raw_content) if fmt == "yaml" else json.loads(raw_content)
    if not isinstance(loaded, dict):
        raise TypeError("Policy document must deserialize to an object/mapping")
    return PolicyBundle.model_validate(loaded)


async def get_effective_policy(session: AsyncSession) -> dict[str, Any]:
    """Inspect current active routing, protection, cache, and optimization configuration."""
    settings = get_settings()
    rp_rows = (await session.execute(select(RoutingPolicy).order_by(RoutingPolicy.priority.desc()))).scalars().all()
    prot_rules = await protection_engine.list_rules(session)
    history = await _load_history(session)
    return {
        "active_bundle_version": history[-1]["bundle_version_id"] if history else None,
        "history_count": len(history),
        "routing_policies": [
            {
                "name": rp.name,
                "description": rp.description,
                "conditions": rp.conditions,
                "candidates": rp.candidates,
                "fallback_rules": rp.fallback_rules,
                "enabled": rp.enabled,
                "priority": rp.priority,
            }
            for rp in rp_rows
        ],
        "protection_rules": prot_rules,
        "cache": {
            "default_ttl_seconds": settings.storage.default_cache_ttl_seconds,
            "semantic_enabled": settings.cache.semantic_enabled,
            "semantic_similarity_threshold": settings.cache.semantic_similarity_threshold,
        },
        "optimization": {
            "pass_through_mode": settings.proxy.pass_through_mode,
        },
        "tool_policy": await protection_engine.get_tool_policy(session),
    }


async def preview_policy(session: AsyncSession, bundle: PolicyBundle) -> dict[str, Any]:
    """Dry-run policy application without mutating database or settings."""
    current = await get_effective_policy(session)
    existing_names = {r["name"] for r in current["routing_policies"]}
    incoming_names = {r.name for r in bundle.routing_policies}
    return {
        "valid": True,
        "schema_version": bundle.version,
        "routing_policies_add_or_update": sorted(incoming_names),
        "routing_policies_existing_unaffected": sorted(existing_names - incoming_names),
        "protection_rules_count": len(bundle.protection_rules),
        "cache_changes": bundle.cache.model_dump(exclude_none=True) if bundle.cache else {},
        "optimization_changes": bundle.optimization.model_dump(exclude_none=True) if bundle.optimization else {},
    }


async def apply_policy(session: AsyncSession, bundle: PolicyBundle, record_history: bool = True) -> dict[str, Any]:
    """Apply validated policy bundle with versioned snapshot for rollback."""
    settings = get_settings()
    if record_history:
        snapshot = await get_effective_policy(session)
        history = await _load_history(session)
        version_id = f"v{len(history) + 1}-{uuid.uuid4().hex[:6]}"
        history.append(
            {
                "bundle_version_id": version_id,
                "applied_at": datetime.now(UTC).isoformat(),
                "snapshot": snapshot,
            }
        )
        await _save_history(session, history[-20:])
    else:
        version_id = "rollback"

    for rule in bundle.routing_policies:
        res = await session.execute(select(RoutingPolicy).where(RoutingPolicy.name == rule.name))
        existing = res.scalar_one_or_none()
        if existing:
            existing.description = rule.description
            existing.conditions = rule.conditions
            existing.candidates = rule.candidates
            existing.fallback_rules = rule.fallback_rules
            existing.enabled = rule.enabled
            existing.priority = rule.priority
        else:
            session.add(
                RoutingPolicy(
                    id=str(uuid.uuid4()),
                    name=rule.name,
                    description=rule.description,
                    conditions=rule.conditions,
                    candidates=rule.candidates,
                    fallback_rules=rule.fallback_rules,
                    enabled=rule.enabled,
                    priority=rule.priority,
                )
            )

    if bundle.protection_rules:
        serialized_prot = [{"id": str(uuid.uuid4()), **pr.model_dump()} for pr in bundle.protection_rules]
        await protection_engine.save_rules(session, serialized_prot)

    if bundle.cache is not None:
        if bundle.cache.default_ttl_seconds is not None:
            settings.storage.default_cache_ttl_seconds = bundle.cache.default_ttl_seconds
        if bundle.cache.semantic_enabled is not None:
            settings.cache.semantic_enabled = bundle.cache.semantic_enabled
        if bundle.cache.semantic_similarity_threshold is not None:
            settings.cache.semantic_similarity_threshold = bundle.cache.semantic_similarity_threshold

    if bundle.optimization is not None and bundle.optimization.pass_through_mode is not None:
        settings.proxy.pass_through_mode = bundle.optimization.pass_through_mode

    if bundle.tool_policy is not None:
        await protection_engine.save_tool_policy(session, bundle.tool_policy.model_dump())

    await cache_engine.invalidate_all_active(session, reason="policy_bundle_applied")
    await record_audit_event(
        session,
        event_type="policy_change",
        resource_type="policy_bundle",
        resource_id=version_id,
        action="apply" if record_history else "rollback",
        outcome="applied",
        details={"routing_count": len(bundle.routing_policies), "protection_count": len(bundle.protection_rules)},
    )
    await session.flush()
    return {"applied": True, "bundle_version_id": version_id}


async def rollback_policy(session: AsyncSession, version_id: str) -> dict[str, Any]:
    """Restore effective configuration from a previously recorded policy snapshot."""
    history = await _load_history(session)
    match = next((h for h in history if h.get("bundle_version_id") == version_id), None)
    if match is None:
        raise ValueError(f"Policy version '{version_id}' not found")
    snap = match["snapshot"]
    bundle = PolicyBundle(
        version="rollback",
        routing_policies=[PolicyRoutingRule.model_validate(rp) for rp in snap.get("routing_policies", [])],
        protection_rules=[
            PolicyProtectionRule.model_validate(
                {
                    "name": pr["name"],
                    "signal_type": pr["signal_type"],
                    "threshold": pr["threshold"],
                    "action": pr["action"],
                    "enabled": pr.get("enabled", True),
                }
            )
            for pr in snap.get("protection_rules", [])
        ],
        cache=PolicyCacheConfig.model_validate(snap.get("cache", {})),
        optimization=PolicyOptimizationConfig.model_validate(snap.get("optimization", {})),
        tool_policy=PolicyToolConfig.model_validate(snap.get("tool_policy", {})),
    )
    await apply_policy(session, bundle, record_history=False)
    await protection_engine.save_rules(session, snap.get("protection_rules", []))
    return {"rolled_back_to": version_id}


async def _load_history(session: AsyncSession) -> list[dict[str, Any]]:
    setting = await session.get(Setting, _POLICY_HISTORY_KEY)
    if not setting:
        return []
    try:
        data = json.loads(setting.value)
        return data if isinstance(data, list) else []
    except json.JSONDecodeError:
        return []


async def _save_history(session: AsyncSession, history: list[dict[str, Any]]) -> None:
    payload = json.dumps(history)
    setting = await session.get(Setting, _POLICY_HISTORY_KEY)
    if setting:
        setting.value = payload
        setting.value_type = "json"
    else:
        session.add(
            Setting(
                key=_POLICY_HISTORY_KEY,
                value=payload,
                value_type="json",
                description="Versioned configuration policy snapshots",
                is_secret=False,
            )
        )
    await session.flush()
