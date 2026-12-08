"""Portable project bundle export and secret-safe import."""

from __future__ import annotations

import json
import uuid
from typing import Any, Literal

import yaml
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from tokenguard.core.alerts import alert_manager
from tokenguard.core.audit import record_audit_event
from tokenguard.core.security import validate_provider_url
from tokenguard.mcp.manager import validate_mcp_endpoint
from tokenguard.protection.engine import protection_engine
from tokenguard.storage.models import MCPServer, Model, Provider, ProviderStatus, ProviderType, RoutingPolicy


async def export_project_bundle(session: AsyncSession, project_name: str = "tokenguard-project") -> dict[str, Any]:
    """Export project topology (providers without plaintext secrets, models, routing, tool policy, quotas, MCPs)."""
    providers = (await session.execute(select(Provider).order_by(Provider.name))).scalars().all()
    models = (await session.execute(select(Model).order_by(Model.model_name))).scalars().all()
    policies = (await session.execute(select(RoutingPolicy).order_by(RoutingPolicy.priority.desc()))).scalars().all()
    mcps = (await session.execute(select(MCPServer).order_by(MCPServer.name))).scalars().all()
    tool_policy = await protection_engine.get_tool_policy(session)
    prot_rules = await protection_engine.list_rules(session)
    quotas = await alert_manager.list_quotas(session)

    prov_by_id = {p.id: p.name for p in providers}
    return {
        "schema": "tokenguard.project/v1",
        "name": project_name,
        "providers": [
            {
                "name": p.name,
                "type": p.type.value if hasattr(p.type, "value") else str(p.type),
                "base_url": p.base_url,
                "enabled": p.enabled,
                "priority": p.priority,
                "secret_required": bool(p.auth_ref),
            }
            for p in providers
        ],
        "models": [
            {
                "provider_name": prov_by_id.get(m.provider_id, "local-mock"),
                "model_name": m.model_name,
                "display_name": m.display_name,
                "enabled": m.enabled,
                "context_limit": m.context_limit,
                "supports_tools": m.supports_tools,
                "supports_vision": m.supports_vision,
                "supports_json_mode": m.supports_json_mode,
            }
            for m in models
        ],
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
            for rp in policies
        ],
        "protection_rules": prot_rules,
        "tool_policy": tool_policy,
        "budget_quotas": quotas,
        "mcp_servers": [
            {
                "name": m.name,
                "transport": m.transport,
                "endpoint": m.endpoint,
                "enabled": m.enabled,
            }
            for m in mcps
        ],
    }


def parse_project_bundle(raw: str, fmt: Literal["yaml", "json"] = "yaml") -> dict[str, Any]:
    data = yaml.safe_load(raw) if fmt == "yaml" else json.loads(raw)
    if not isinstance(data, dict) or data.get("schema") != "tokenguard.project/v1":
        raise TypeError("Project bundle must be an object with schema='tokenguard.project/v1'")
    return data


async def import_project_bundle(
    session: AsyncSession, bundle: dict[str, Any], *, actor_subject: str = "cli"
) -> dict[str, Any]:
    """Import project topology idempotently without overwriting stored SecretVault keys."""
    created = {"providers": 0, "models": 0, "policies": 0, "mcp_servers": 0}
    prov_map: dict[str, str] = {}
    for pdef in bundle.get("providers") or []:
        if not isinstance(pdef, dict):
            continue
        pname = str(pdef["name"])
        ptype = ProviderType(str(pdef.get("type", "mock")))
        raw_url = str(pdef.get("base_url") or "mock://local")
        clean_url = (
            "mock://local"
            if ptype == ProviderType.MOCK and raw_url == "mock://local"
            else validate_provider_url(raw_url)
        )
        existing = (await session.execute(select(Provider).where(Provider.name == pname))).scalar_one_or_none()
        if existing:
            prov_map[pname] = existing.id
            continue
        pid = str(uuid.uuid4())
        session.add(
            Provider(
                id=pid,
                name=pname,
                type=ptype,
                base_url=clean_url,
                auth_ref=None,
                enabled=bool(pdef.get("enabled", True)),
                status=ProviderStatus.ACTIVE if ptype == ProviderType.MOCK else ProviderStatus.INACTIVE,
                priority=int(pdef.get("priority", 0)),
            )
        )
        prov_map[pname] = pid
        created["providers"] += 1
    await session.flush()

    for mdef in bundle.get("models") or []:
        if not isinstance(mdef, dict):
            continue
        pid_opt = prov_map.get(str(mdef.get("provider_name", "")))
        if not pid_opt:
            continue
        mname = str(mdef["model_name"])
        exists_m = (
            await session.execute(select(Model).where(Model.provider_id == pid_opt, Model.model_name == mname))
        ).scalar_one_or_none()
        if not exists_m:
            session.add(
                Model(
                    id=str(uuid.uuid4()),
                    provider_id=pid_opt,
                    model_name=mname,
                    display_name=mdef.get("display_name") or mname,
                    enabled=bool(mdef.get("enabled", True)),
                    context_limit=mdef.get("context_limit"),
                    supports_tools=bool(mdef.get("supports_tools", True)),
                    supports_vision=bool(mdef.get("supports_vision", False)),
                    supports_json_mode=bool(mdef.get("supports_json_mode", True)),
                    supports_streaming=True,
                )
            )
            created["models"] += 1

    for rdef in bundle.get("routing_policies") or []:
        if not isinstance(rdef, dict):
            continue
        rname = str(rdef["name"])
        exists_r = (
            await session.execute(select(RoutingPolicy).where(RoutingPolicy.name == rname))
        ).scalar_one_or_none()
        if not exists_r:
            session.add(
                RoutingPolicy(
                    id=str(uuid.uuid4()),
                    name=rname,
                    description=rdef.get("description"),
                    conditions=dict(rdef.get("conditions") or {}),
                    candidates=list(rdef.get("candidates") or []),
                    fallback_rules=dict(rdef.get("fallback_rules") or {}),
                    enabled=bool(rdef.get("enabled", True)),
                    priority=int(rdef.get("priority", 0)),
                )
            )
            created["policies"] += 1

    if isinstance(bundle.get("tool_policy"), dict):
        await protection_engine.save_tool_policy(session, bundle["tool_policy"])

    for qdef in bundle.get("budget_quotas") or []:
        if isinstance(qdef, dict) and qdef.get("scope_type") and qdef.get("scope_id"):
            await alert_manager.upsert_quota(
                session,
                scope_type=qdef["scope_type"],
                scope_id=str(qdef["scope_id"]),
                soft_limit_usd=qdef.get("soft_limit_usd"),
                hard_limit_usd=qdef.get("hard_limit_usd"),
            )

    for sdef in bundle.get("mcp_servers") or []:
        if not isinstance(sdef, dict):
            continue
        sname = str(sdef["name"])
        transport = str(sdef.get("transport", "http"))
        ep = validate_mcp_endpoint(transport, str(sdef["endpoint"]))
        exists_s = (await session.execute(select(MCPServer).where(MCPServer.name == sname))).scalar_one_or_none()
        if not exists_s:
            session.add(
                MCPServer(
                    id=str(uuid.uuid4()),
                    name=sname,
                    transport=transport,
                    endpoint=ep,
                    enabled=bool(sdef.get("enabled", True)),
                    status="inactive",
                    discovered_tools=[],
                )
            )
            created["mcp_servers"] += 1

    await record_audit_event(
        session,
        event_type="policy_change",
        resource_type="project_bundle",
        resource_id=str(bundle.get("name", "imported")),
        action="import",
        outcome="applied",
        actor_subject=actor_subject,
        details=created,
    )
    await session.flush()
    return {"imported": True, "project": bundle.get("name"), "created": created}
