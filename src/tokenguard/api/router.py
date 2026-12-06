"""TokenGuard REST API router for dashboard and management."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy import select, func, desc
from sqlalchemy.ext.asyncio import AsyncSession

from tokenguard.config.settings import get_settings
from tokenguard.core.logging import get_logger
from tokenguard.storage.database import get_db
from tokenguard.storage.models import (
    Provider,
    Model,
    RoutingPolicy,
    RequestRecord,
    ProtectionEvent,
    CacheEntry,
    CacheStatus,
    Setting,
    AgentSession,
    ProviderStatus,
    ProviderType,
    RequestStatus,
)

logger = get_logger(__name__)

router = APIRouter()


# Pydantic models for API
class ProviderCreate(BaseModel):
    name: str
    type: ProviderType
    base_url: str
    api_key: str | None = None
    enabled: bool = True
    timeout_seconds: int = 60
    max_retries: int = 2
    priority: int = 0
    config: dict[str, Any] = {}


class ProviderUpdate(BaseModel):
    name: str | None = None
    base_url: str | None = None
    api_key: str | None = None
    enabled: bool | None = None
    timeout_seconds: int | None = None
    max_retries: int | None = None
    priority: int | None = None
    config: dict[str, Any] | None = None


class ProviderResponse(BaseModel):
    id: str
    name: str
    type: ProviderType
    base_url: str
    enabled: bool
    status: str
    capabilities: dict[str, Any]
    timeout_seconds: int
    max_retries: int
    priority: int
    created_at: str
    updated_at: str
    last_tested_at: str | None
    last_error: str | None


class ModelResponse(BaseModel):
    id: str
    provider_id: str
    model_name: str
    display_name: str | None
    capabilities: dict[str, Any]
    context_limit: int
    max_output_tokens: int | None
    supports_streaming: bool
    supports_tools: bool
    supports_vision: bool
    supports_json_mode: bool
    pricing: dict[str, Any]
    enabled: bool
    deprecated: bool


class RoutingPolicyCreate(BaseModel):
    name: str
    description: str | None = None
    conditions: dict[str, Any] = {}
    candidates: list[dict[str, Any]] = []
    fallback_rules: dict[str, Any] = {}
    enabled: bool = True
    priority: int = 0


class RoutingPolicyResponse(BaseModel):
    id: str
    name: str
    description: str | None
    conditions: dict[str, Any]
    candidates: list[dict[str, Any]]
    fallback_rules: dict[str, Any]
    enabled: bool
    priority: int
    created_at: str
    updated_at: str


class RequestRecordResponse(BaseModel):
    id: str
    correlation_id: str
    session_tag: str | None
    agent_tag: str | None
    requested_model: str | None
    selected_model: str | None
    request_path: str
    request_method: str
    status: str
    routing_decision: str | None
    started_at: str
    completed_at: str | None
    latency_ms: int | None
    upstream_latency_ms: int | None
    prompt_tokens: int | None
    completion_tokens: int | None
    total_tokens: int | None
    cached_tokens: int | None
    estimated_cost_usd: float | None
    cache_status: str | None
    protection_triggered: bool
    protection_action: str | None
    error_code: str | None
    error_message: str | None


# Provider endpoints
@router.get("/providers", response_model=list[ProviderResponse])
async def list_providers(
    enabled: bool | None = Query(None),
    session: AsyncSession = Depends(get_db),
) -> list[ProviderResponse]:
    """List all providers."""
    query = select(Provider)
    if enabled is not None:
        query = query.where(Provider.enabled == enabled)
    query = query.order_by(Provider.priority.desc(), Provider.created_at)

    result = await session.execute(query)
    providers = result.scalars().all()

    return [
        ProviderResponse(
            id=p.id,
            name=p.name,
            type=p.type,
            base_url=p.base_url,
            enabled=p.enabled,
            status=p.status.value,
            capabilities=p.capabilities,
            timeout_seconds=p.timeout_seconds,
            max_retries=p.max_retries,
            priority=p.priority,
            created_at=p.created_at.isoformat(),
            updated_at=p.updated_at.isoformat(),
            last_tested_at=p.last_tested_at.isoformat() if p.last_tested_at else None,
            last_error=p.last_error,
        )
        for p in providers
    ]


@router.post("/providers", response_model=ProviderResponse, status_code=201)
async def create_provider(
    data: ProviderCreate,
    session: AsyncSession = Depends(get_db),
) -> ProviderResponse:
    """Create a new provider."""
    # Check name uniqueness
    existing = await session.execute(select(Provider).where(Provider.name == data.name))
    if existing.scalar_one_or_none():
        raise HTTPException(status_code=400, detail="Provider name already exists")

    provider = Provider(
        name=data.name,
        type=data.type,
        base_url=data.base_url,
        enabled=data.enabled,
        timeout_seconds=data.timeout_seconds,
        max_retries=data.max_retries,
        priority=data.priority,
        config=data.config,
        status=ProviderStatus.INACTIVE,
    )

    session.add(provider)
    await session.commit()
    await session.refresh(provider)

    # TODO: Store API key securely

    return ProviderResponse(
        id=provider.id,
        name=provider.name,
        type=provider.type,
        base_url=provider.base_url,
        enabled=provider.enabled,
        status=provider.status.value,
        capabilities=provider.capabilities,
        timeout_seconds=provider.timeout_seconds,
        max_retries=provider.max_retries,
        priority=provider.priority,
        created_at=provider.created_at.isoformat(),
        updated_at=provider.updated_at.isoformat(),
        last_tested_at=None,
        last_error=None,
    )


@router.get("/providers/{provider_id}", response_model=ProviderResponse)
async def get_provider(
    provider_id: str,
    session: AsyncSession = Depends(get_db),
) -> ProviderResponse:
    """Get provider by ID."""
    provider = await session.get(Provider, provider_id)
    if not provider:
        raise HTTPException(status_code=404, detail="Provider not found")

    return ProviderResponse(
        id=provider.id,
        name=provider.name,
        type=provider.type,
        base_url=provider.base_url,
        enabled=provider.enabled,
        status=provider.status.value,
        capabilities=provider.capabilities,
        timeout_seconds=provider.timeout_seconds,
        max_retries=provider.max_retries,
        priority=provider.priority,
        created_at=provider.created_at.isoformat(),
        updated_at=provider.updated_at.isoformat(),
        last_tested_at=provider.last_tested_at.isoformat() if provider.last_tested_at else None,
        last_error=provider.last_error,
    )


@router.patch("/providers/{provider_id}", response_model=ProviderResponse)
async def update_provider(
    provider_id: str,
    data: ProviderUpdate,
    session: AsyncSession = Depends(get_db),
) -> ProviderResponse:
    """Update provider."""
    provider = await session.get(Provider, provider_id)
    if not provider:
        raise HTTPException(status_code=404, detail="Provider not found")

    update_data = data.model_dump(exclude_unset=True)
    for key, value in update_data.items():
        setattr(provider, key, value)

    await session.commit()
    await session.refresh(provider)

    return ProviderResponse(
        id=provider.id,
        name=provider.name,
        type=provider.type,
        base_url=provider.base_url,
        enabled=provider.enabled,
        status=provider.status.value,
        capabilities=provider.capabilities,
        timeout_seconds=provider.timeout_seconds,
        max_retries=provider.max_retries,
        priority=provider.priority,
        created_at=provider.created_at.isoformat(),
        updated_at=provider.updated_at.isoformat(),
        last_tested_at=provider.last_tested_at.isoformat() if provider.last_tested_at else None,
        last_error=provider.last_error,
    )


@router.delete("/providers/{provider_id}", status_code=204)
async def delete_provider(
    provider_id: str,
    session: AsyncSession = Depends(get_db),
) -> None:
    """Delete provider."""
    provider = await session.get(Provider, provider_id)
    if not provider:
        raise HTTPException(status_code=404, detail="Provider not found")

    await session.delete(provider)
    await session.commit()


@router.post("/providers/{provider_id}/test")
async def test_provider(
    provider_id: str,
    session: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Test provider connection."""
    from tokenguard.providers.base import adapter_registry

    provider = await session.get(Provider, provider_id)
    if not provider:
        raise HTTPException(status_code=404, detail="Provider not found")

    adapter = adapter_registry.create_adapter(provider)
    if not adapter:
        raise HTTPException(status_code=400, detail=f"No adapter for provider type: {provider.type}")

    provider.status = ProviderStatus.TESTING
    await session.commit()

    try:
        healthy, error = await adapter.health_check()
        if healthy:
            provider.status = ProviderStatus.ACTIVE
            provider.last_error = None
        else:
            provider.status = ProviderStatus.ERROR
            provider.last_error = error
        provider.last_tested_at = func.now()
        await session.commit()

        return {"healthy": healthy, "error": error}
    finally:
        await adapter.close()


# Model endpoints
@router.get("/models", response_model=list[ModelResponse])
async def list_models(
    provider_id: str | None = Query(None),
    enabled: bool | None = Query(None),
    session: AsyncSession = Depends(get_db),
) -> list[ModelResponse]:
    """List all models."""
    query = select(Model).join(Provider)

    if provider_id:
        query = query.where(Model.provider_id == provider_id)
    if enabled is not None:
        query = query.where(Model.enabled == enabled)

    query = query.order_by(Provider.priority.desc(), Model.model_name)
    result = await session.execute(query)
    models = result.scalars().all()

    return [
        ModelResponse(
            id=m.id,
            provider_id=m.provider_id,
            model_name=m.model_name,
            display_name=m.display_name,
            capabilities=m.capabilities,
            context_limit=m.context_limit,
            max_output_tokens=m.max_output_tokens,
            supports_streaming=m.supports_streaming,
            supports_tools=m.supports_tools,
            supports_vision=m.supports_vision,
            supports_json_mode=m.supports_json_mode,
            pricing=m.pricing,
            enabled=m.enabled,
            deprecated=m.deprecated,
        )
        for m in models
    ]


# Routing policy endpoints
@router.get("/routing-policies", response_model=list[RoutingPolicyResponse])
async def list_routing_policies(
    session: AsyncSession = Depends(get_db),
) -> list[RoutingPolicyResponse]:
    """List routing policies."""
    result = await session.execute(select(RoutingPolicy).order_by(RoutingPolicy.priority.desc()))
    policies = result.scalars().all()

    return [
        RoutingPolicyResponse(
            id=p.id,
            name=p.name,
            description=p.description,
            conditions=p.conditions,
            candidates=p.candidates,
            fallback_rules=p.fallback_rules,
            enabled=p.enabled,
            priority=p.priority,
            created_at=p.created_at.isoformat(),
            updated_at=p.updated_at.isoformat(),
        )
        for p in policies
    ]


@router.post("/routing-policies", response_model=RoutingPolicyResponse, status_code=201)
async def create_routing_policy(
    data: RoutingPolicyCreate,
    session: AsyncSession = Depends(get_db),
) -> RoutingPolicyResponse:
    """Create routing policy."""
    existing = await session.execute(select(RoutingPolicy).where(RoutingPolicy.name == data.name))
    if existing.scalar_one_or_none():
        raise HTTPException(status_code=400, detail="Policy name already exists")

    policy = RoutingPolicy(**data.model_dump())
    session.add(policy)
    await session.commit()
    await session.refresh(policy)

    return RoutingPolicyResponse(
        id=policy.id,
        name=policy.name,
        description=policy.description,
        conditions=policy.conditions,
        candidates=policy.candidates,
        fallback_rules=policy.fallback_rules,
        enabled=policy.enabled,
        priority=policy.priority,
        created_at=policy.created_at.isoformat(),
        updated_at=policy.updated_at.isoformat(),
    )


# Request records / analytics
@router.get("/requests", response_model=list[RequestRecordResponse])
async def list_requests(
    limit: int = Query(100, le=1000),
    offset: int = Query(0, ge=0),
    status: str | None = Query(None),
    session_tag: str | None = Query(None),
    model: str | None = Query(None),
    session: AsyncSession = Depends(get_db),
) -> list[RequestRecordResponse]:
    """List request records."""
    query = select(RequestRecord).order_by(desc(RequestRecord.started_at))

    if status:
        query = query.where(RequestRecord.status == status)
    if session_tag:
        query = query.where(RequestRecord.session_tag == session_tag)
    if model:
        query = query.where(RequestRecord.selected_model == model)

    query = query.limit(limit).offset(offset)
    result = await session.execute(query)
    records = result.scalars().all()

    return [
        RequestRecordResponse(
            id=r.id,
            correlation_id=r.correlation_id,
            session_tag=r.session_tag,
            agent_tag=r.agent_tag,
            requested_model=r.requested_model,
            selected_model=r.selected_model,
            request_path=r.request_path,
            request_method=r.request_method,
            status=r.status.value,
            routing_decision=r.routing_decision.value if r.routing_decision else None,
            started_at=r.started_at.isoformat(),
            completed_at=r.completed_at.isoformat() if r.completed_at else None,
            latency_ms=r.latency_ms,
            upstream_latency_ms=r.upstream_latency_ms,
            prompt_tokens=r.prompt_tokens,
            completion_tokens=r.completion_tokens,
            total_tokens=r.total_tokens,
            cached_tokens=r.cached_tokens,
            estimated_cost_usd=float(r.estimated_cost_usd) if r.estimated_cost_usd else None,
            cache_status=r.cache_status.value if r.cache_status else None,
            protection_triggered=r.protection_triggered,
            protection_action=r.protection_action.value if r.protection_action else None,
            error_code=r.error_code,
            error_message=r.error_message,
        )
        for r in records
    ]


@router.get("/analytics/summary")
async def get_analytics_summary(
    hours: int = Query(24, ge=1, le=168),
    session: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Get analytics summary for the specified time window."""
    from datetime import datetime, timedelta

    since = datetime.utcnow() - timedelta(hours=hours)

    # Total requests
    total_query = select(func.count(RequestRecord.id)).where(RequestRecord.started_at >= since)
    total_requests = (await session.execute(total_query)).scalar() or 0

    # Completed requests
    completed_query = select(func.count(RequestRecord.id)).where(
        RequestRecord.started_at >= since,
        RequestRecord.status == RequestStatus.COMPLETED,
    )
    completed_requests = (await session.execute(completed_query)).scalar() or 0

    # Token totals
    token_query = select(
        func.sum(RequestRecord.prompt_tokens),
        func.sum(RequestRecord.completion_tokens),
        func.sum(RequestRecord.total_tokens),
    ).where(RequestRecord.started_at >= since)
    token_result = await session.execute(token_query)
    prompt_tokens, completion_tokens, total_tokens = token_result.first() or (0, 0, 0)

    # Cost estimate
    cost_query = select(func.sum(RequestRecord.estimated_cost_usd)).where(RequestRecord.started_at >= since)
    total_cost = (await session.execute(cost_query)).scalar() or 0

    # Cache hits
    cache_hits_query = select(func.count(RequestRecord.id)).where(
        RequestRecord.started_at >= since,
        RequestRecord.cache_status == CacheStatus.HIT,
    )
    cache_hits = (await session.execute(cache_hits_query)).scalar() or 0

    # Protection events
    protection_query = select(func.count(ProtectionEvent.id)).where(ProtectionEvent.created_at >= since)
    protection_events = (await session.execute(protection_query)).scalar() or 0

    # By provider
    provider_query = select(
        Provider.name,
        func.count(RequestRecord.id).label("request_count"),
        func.sum(RequestRecord.total_tokens).label("total_tokens"),
        func.sum(RequestRecord.estimated_cost_usd).label("total_cost"),
    ).join(RequestRecord, RequestRecord.selected_provider_id == Provider.id, isouter=True).where(
        RequestRecord.started_at >= since,
    ).group_by(Provider.name)
    provider_result = await session.execute(provider_query)
    by_provider = [
        {
            "provider": row.name,
            "requests": row.request_count,
            "tokens": row.total_tokens or 0,
            "cost": float(row.total_cost or 0),
        }
        for row in provider_result
    ]

    # By model
    model_query = select(
        RequestRecord.selected_model,
        func.count(RequestRecord.id).label("request_count"),
        func.sum(RequestRecord.total_tokens).label("total_tokens"),
        func.sum(RequestRecord.estimated_cost_usd).label("total_cost"),
    ).where(
        RequestRecord.started_at >= since,
        RequestRecord.selected_model.isnot(None),
    ).group_by(RequestRecord.selected_model)
    model_result = await session.execute(model_query)
    by_model = [
        {
            "model": row.selected_model,
            "requests": row.request_count,
            "tokens": row.total_tokens or 0,
            "cost": float(row.total_cost or 0),
        }
        for row in model_result
    ]

    return {
        "time_window_hours": hours,
        "total_requests": total_requests,
        "completed_requests": completed_requests,
        "success_rate": completed_requests / total_requests if total_requests > 0 else 0,
        "prompt_tokens": prompt_tokens or 0,
        "completion_tokens": completion_tokens or 0,
        "total_tokens": total_tokens or 0,
        "estimated_cost_usd": float(total_cost or 0),
        "cache_hits": cache_hits,
        "cache_hit_rate": cache_hits / completed_requests if completed_requests > 0 else 0,
        "protection_events": protection_events,
        "by_provider": by_provider,
        "by_model": by_model,
    }


# Settings endpoints
@router.get("/settings")
async def get_settings_api(
    session: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Get all settings."""
    result = await session.execute(select(Setting))
    settings = result.scalars().all()

    return {s.key: s.value for s in settings}


@router.get("/settings/{key}")
async def get_setting(
    key: str,
    session: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Get a specific setting."""
    setting = await session.get(Setting, key)
    if not setting:
        raise HTTPException(status_code=404, detail="Setting not found")
    return {"key": setting.key, "value": setting.value, "type": setting.value_type}


@router.put("/settings/{key}")
async def set_setting(
    key: str,
    value: str,
    value_type: str = "string",
    session: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Set a setting."""
    setting = await session.get(Setting, key)
    if setting:
        setting.value = value
        setting.value_type = value_type
    else:
        setting = Setting(key=key, value=value, value_type=value_type)
        session.add(setting)

    await session.commit()
    return {"key": key, "value": value, "type": value_type}