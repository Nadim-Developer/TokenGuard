"""TokenGuard REST API router for dashboard, HITL, and management."""

from __future__ import annotations

import contextlib
import json
import os
import sys
import time
import uuid
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from typing import Any, Literal

try:
    import psutil
except ImportError:  # pragma: no cover
    psutil = None
from fastapi import APIRouter, Body, Depends, HTTPException, Query, Request, Response
from fastapi.responses import RedirectResponse
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import delete, desc, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from tokenguard.analytics.anomalies import detect_anomalies
from tokenguard.cache.engine import cache_engine
from tokenguard.cache.semantic import semantic_cache
from tokenguard.config.policy import (
    apply_policy,
    get_effective_policy,
    parse_policy_document,
    preview_policy,
    rollback_policy,
)
from tokenguard.config.settings import _is_loopback_host, get_settings
from tokenguard.core.alerts import ScopeType, alert_manager
from tokenguard.core.audit import list_audit_events, record_audit_event
from tokenguard.core.logging import get_logger
from tokenguard.core.oidc import OIDCError, oidc_client
from tokenguard.core.onboarding import ensure_mock_provider_seeded
from tokenguard.core.projects import export_project_bundle, import_project_bundle, parse_project_bundle
from tokenguard.core.prompts import prompt_manager
from tokenguard.core.rbac import RoleType, create_rbac_token, delete_rbac_token, list_rbac_tokens, verify_rbac_token
from tokenguard.core.security import (
    Principal,
    SecretVaultError,
    create_session_cookie,
    extract_session_principal,
    get_current_principal,
    get_vault,
    login_rate_limiter,
    redact_secret_text,
    require_role,
    revoke_session_cookie,
    rotate_session_epoch,
    sanitize_log_text,
    should_use_secure_cookie,
    validate_provider_url,
    verify_admin_token,
    verify_session_cookie,
)
from tokenguard.core.virtual_keys import virtual_key_manager
from tokenguard.evals.runner import run_eval_manifest
from tokenguard.hitl.manager import HITLConflictError, HITLExpiredError, HITLOwnershipError, hitl_manager
from tokenguard.mcp.gateway import build_mcp_client_config
from tokenguard.mcp.manager import mcp_manager
from tokenguard.protection.engine import protection_engine
from tokenguard.providers.base import adapter_registry
from tokenguard.providers.mock import mock_engine
from tokenguard.providers.openai_compatible import CustomOpenAIAdapter  # noqa: F401
from tokenguard.providers.plugin import plugin_manager
from tokenguard.storage.database import backup_database, get_db
from tokenguard.storage.models import (
    AgentSession,
    CacheEntry,
    CacheStatus,
    EvalRun,
    MCPServer,
    Model,
    ProtectionEvent,
    Provider,
    ProviderStatus,
    ProviderType,
    RequestRecord,
    RequestStatus,
    RoutingPolicy,
    Setting,
    TraceRecord,
    UsageEstimate,
)
from tokenguard.traces.datasets import (
    add_trace_score,
    add_trace_to_dataset,
    create_dataset,
    list_datasets,
    list_trace_scores,
    run_dataset_evaluation,
)
from tokenguard.traces.engine import replay_trace_deterministic, serialize_trace

logger = get_logger(__name__)
_PROCESS_START_TIME = time.monotonic()

# Separate public auth router and RBAC-protected management router
router = APIRouter()
admin_router = APIRouter(dependencies=[Depends(require_role("viewer"))])
_OP_DEP = [Depends(require_role("operator"))]
_ADMIN_DEP = [Depends(require_role("admin"))]

_DYNAMIC_SETTINGS_HELP: dict[str, str] = {
    "pass_through_mode": "proxy.pass_through_mode",
    "request_timeout_seconds": "proxy.request_timeout_seconds",
    "max_request_body_log_chars": "security.max_request_body_log_chars",
    "max_cache_size_mb": "storage.max_cache_size_mb",
    "default_cache_ttl_seconds": "storage.default_cache_ttl_seconds",
}

_RESTART_REQUIRED_SETTINGS = frozenset(
    {
        "proxy_host",
        "proxy_port",
        "dashboard_host",
        "dashboard_port",
        "bind_localhost_only",
        "max_request_size_mb",
        "data_dir",
        "retention_days",
    }
)


_MAX_TIMEOUT_SECONDS = 3600
_MAX_LOG_CHARS = 100_000
_MAX_CACHE_SIZE_MB = 100_000
_MAX_CACHE_TTL_SECONDS = 31_536_000


def _scoped_tenant(principal: Principal) -> str | None:
    """Return non-default tenant scope for tenant-isolated queries, else None for default admin."""
    return principal.tenant_id if principal.tenant_id != "default" else None


def _apply_dynamic_setting(key: str, raw_val: str) -> tuple[bool, bool]:
    """Apply safe live runtime settings in-memory; return (runtime_applied, restart_required)."""
    settings = get_settings()
    if key == "pass_through_mode":
        settings.proxy.pass_through_mode = raw_val.strip().lower() in ("true", "1", "yes")
        return True, False
    if key == "request_timeout_seconds":
        parsed = int(raw_val)
        if parsed < 1 or parsed > _MAX_TIMEOUT_SECONDS:
            raise HTTPException(status_code=422, detail="request_timeout_seconds must be between 1 and 3600")
        settings.proxy.request_timeout_seconds = parsed
        return True, False
    if key == "max_request_body_log_chars":
        parsed = int(raw_val)
        if parsed < 0 or parsed > _MAX_LOG_CHARS:
            raise HTTPException(status_code=422, detail="max_request_body_log_chars must be between 0 and 100000")
        settings.security.max_request_body_log_chars = parsed
        return True, False
    if key == "max_cache_size_mb":
        parsed = int(raw_val)
        if parsed < 1 or parsed > _MAX_CACHE_SIZE_MB:
            raise HTTPException(status_code=422, detail="max_cache_size_mb must be between 1 and 100000")
        settings.storage.max_cache_size_mb = parsed
        return True, False
    if key == "default_cache_ttl_seconds":
        parsed = int(raw_val)
        if parsed < 1 or parsed > _MAX_CACHE_TTL_SECONDS:
            raise HTTPException(status_code=422, detail="default_cache_ttl_seconds must be between 1 and 31536000")
        settings.storage.default_cache_ttl_seconds = parsed
        return True, False
    if key in _RESTART_REQUIRED_SETTINGS:
        return False, True
    return False, True


# --- Auth models & endpoints ---
class AdminLoginRequest(BaseModel):
    token: str


@router.post("/auth/login")
async def admin_login(data: AdminLoginRequest, request: Request, response: Response) -> dict[str, Any]:
    """Authenticate dashboard session via HttpOnly cookie with brute-force & credential-stuffing protection."""
    settings = get_settings()
    client_ip = request.client.host if request.client else "unknown"
    login_rate_limiter.check_allowed(
        client_ip,
        settings.security.auth_max_failures_per_minute,
        settings.security.auth_max_failures_global_per_minute,
    )
    if not verify_admin_token(data.token, settings):
        login_rate_limiter.record_failure(client_ip)
        raise HTTPException(status_code=401, detail="Invalid admin token")
    login_rate_limiter.record_success(client_ip)
    cookie_val = create_session_cookie(settings)
    response.set_cookie(
        key="tg_admin_session",
        value=cookie_val,
        httponly=True,
        samesite="strict",
        secure=should_use_secure_cookie(request, settings),
        path="/",
        max_age=settings.security.session_ttl_seconds,
    )
    return {"authenticated": True}


@router.post("/auth/logout")
async def admin_logout(request: Request, response: Response) -> dict[str, Any]:
    """Revoke active session cookie and clear browser cookie."""
    revoke_session_cookie(request.cookies.get("tg_admin_session"))
    response.delete_cookie("tg_admin_session", path="/")
    return {"authenticated": False}


@admin_router.post("/auth/rotate-sessions", dependencies=_ADMIN_DEP)
async def rotate_sessions() -> dict[str, Any]:
    """Invalidate all previously issued admin session cookies."""
    new_epoch = rotate_session_epoch(get_settings())
    return {"rotated": True, "session_epoch": new_epoch}


@admin_router.get("/auth/me")
async def get_auth_me(request: Request) -> dict[str, Any]:
    """Return authenticated principal identity metadata."""
    p = get_current_principal(request)
    return {"subject": p.subject, "role": p.role, "tenant_id": p.tenant_id, "auth_method": p.auth_method}


@router.get("/auth/oidc/login")
async def oidc_login() -> RedirectResponse:
    """Initiate OIDC PKCE redirect flow when OIDC is enabled."""
    try:
        auth_url, _state = oidc_client.build_authorization_redirect(get_settings())
    except (OIDCError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return RedirectResponse(url=auth_url, status_code=302)


@router.get("/auth/oidc/callback")
async def oidc_callback(code: str, state: str, request: Request, response: Response) -> dict[str, Any]:
    """Complete OIDC callback, map claims to role, and set signed identity-only session cookie."""
    settings = get_settings()
    try:
        ident = await oidc_client.exchange_code(code=code, state=state, settings=settings)
    except (OIDCError, ValueError) as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc
    role_val = ident["role"]
    if role_val == "admin":
        typed_role: RoleType = "admin"
    elif role_val == "operator":
        typed_role = "operator"
    else:
        typed_role = "viewer"
    cookie_val = create_session_cookie(
        settings,
        subject=ident["subject"],
        role=typed_role,
        tenant_id=ident["tenant_id"],
    )
    response.set_cookie(
        key="tg_admin_session",
        value=cookie_val,
        httponly=True,
        samesite="strict",
        secure=should_use_secure_cookie(request, settings),
        path="/",
        max_age=settings.security.session_ttl_seconds,
    )
    return {"authenticated": True, **ident}


@router.get("/auth/status")
async def admin_auth_status(request: Request) -> dict[str, Any]:
    """Return whether current caller holds a valid credential or session."""
    settings = get_settings()
    if not settings.security.require_admin_auth:
        return {"authenticated": True, "auth_required": False, "role": "admin"}
    auth_header = request.headers.get("authorization", "")
    bearer = auth_header[7:].strip() if auth_header.lower().startswith("bearer ") else None
    header_tok = request.headers.get("x-admin-token")
    cookie_val = request.cookies.get("tg_admin_session")
    if verify_admin_token(bearer, settings) or verify_admin_token(header_tok, settings):
        return {"authenticated": True, "auth_required": True, "role": "admin", "subject": "admin"}
    rbac_match = verify_rbac_token(bearer, settings) or verify_rbac_token(header_tok, settings)
    if rbac_match is not None:
        return {"authenticated": True, "auth_required": True, "role": rbac_match[1], "subject": rbac_match[0]}
    cookie_p = extract_session_principal(cookie_val, settings)
    if cookie_p is not None and verify_session_cookie(cookie_val, settings):
        return {"authenticated": True, "auth_required": True, "role": cookie_p[1], "subject": cookie_p[0]}
    return {"authenticated": False, "auth_required": True}


# --- Pydantic models for API ---
class ProviderCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=100)
    type: ProviderType
    base_url: str = Field(..., min_length=1, max_length=500)
    api_key: str | None = Field(None, max_length=2000)
    enabled: bool = True
    timeout_seconds: int = Field(60, ge=1, le=300)
    max_retries: int = Field(2, ge=0, le=3)
    priority: int = Field(0, ge=-1000, le=1000)
    config: dict[str, Any] = Field(default_factory=dict)

    @field_validator("name")
    @classmethod
    def _clean_name(cls, v: str) -> str:
        cleaned = sanitize_log_text(v.strip(), max_len=100) or ""
        if not cleaned:
            raise ValueError("Provider name cannot be empty")
        return cleaned


class ProviderUpdate(BaseModel):
    name: str | None = Field(None, min_length=1, max_length=100)
    base_url: str | None = Field(None, min_length=1, max_length=500)
    api_key: str | None = Field(None, max_length=2000)
    enabled: bool | None = None
    timeout_seconds: int | None = Field(None, ge=1, le=300)
    max_retries: int | None = Field(None, ge=0, le=3)
    priority: int | None = Field(None, ge=-1000, le=1000)
    config: dict[str, Any] | None = None


class ProviderResponse(BaseModel):
    id: str
    name: str
    type: ProviderType
    base_url: str
    has_api_key: bool = False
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


class ModelUpdate(BaseModel):
    enabled: bool | None = None
    deprecated: bool | None = None
    pricing: dict[str, Any] | None = None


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
    name: str = Field(..., min_length=1, max_length=100)
    description: str | None = Field(None, max_length=1000)
    conditions: dict[str, Any] = Field(default_factory=dict)
    candidates: list[dict[str, Any]] = Field(default_factory=list, max_length=50)
    fallback_rules: dict[str, Any] = Field(default_factory=dict)
    enabled: bool = True
    priority: int = Field(0, ge=-1000, le=1000)


class RoutingPolicyUpdate(BaseModel):
    name: str | None = Field(None, min_length=1, max_length=100)
    description: str | None = Field(None, max_length=1000)
    conditions: dict[str, Any] | None = None
    candidates: list[dict[str, Any]] | None = Field(None, max_length=50)
    fallback_rules: dict[str, Any] | None = None
    enabled: bool | None = None
    priority: int | None = Field(None, ge=-1000, le=1000)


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


class ProtectionRuleCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=100)
    signal_type: Literal[
        "loop", "frequency", "retry", "token_volume", "budget", "max_requests", "max_tokens", "max_duration"
    ]
    threshold: float = Field(..., gt=0)
    action: Literal["observe", "warn", "throttle", "pause", "block", "require_approval"] = "warn"
    enabled: bool = True


class ProtectionRuleUpdate(BaseModel):
    enabled: bool | None = None
    threshold: float | None = Field(None, gt=0)
    action: Literal["observe", "warn", "throttle", "pause", "block", "require_approval"] | None = None


class HITLEventResolveRequest(BaseModel):
    decision: Literal["approved", "rejected", "dismissed"]
    resolved_by: str = Field("admin", min_length=1, max_length=100)
    expected_session_tag: str | None = Field(None, max_length=100)
    ttl_seconds: int = Field(3600, ge=1, le=604800)


class CacheInvalidateRequest(BaseModel):
    key_hash: str = Field(..., pattern=r"^[0-9a-f]{64}$")
    reason: str = Field("manual", min_length=1, max_length=100)


class SettingUpdateRequest(BaseModel):
    value: str = Field(..., max_length=10000)
    value_type: Literal["string", "int", "float", "bool", "json"] = "string"
    is_secret: bool = False


class SessionBudgetRequest(BaseModel):
    budget_limit_usd: float | None = Field(None, ge=0, le=1_000_000)


def _provider_to_response(p: Provider) -> ProviderResponse:
    return ProviderResponse(
        id=p.id,
        name=p.name,
        type=p.type,
        base_url=p.base_url,
        has_api_key=bool(p.auth_ref),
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


def _validate_url_for_provider(provider_type: ProviderType, base_url: str) -> str:
    """Validate provider URL fail-closed while allowing sentinel 'mock://local' strictly for mock providers."""
    if provider_type == ProviderType.MOCK and base_url.strip() in ("", "mock://local"):
        return "mock://local"
    return validate_provider_url(base_url)


# --- Provider endpoints ---
@admin_router.get("/providers", response_model=list[ProviderResponse])
async def list_providers(
    enabled: bool | None = Query(None),
    session: AsyncSession = Depends(get_db),
) -> list[ProviderResponse]:
    """List all providers (never returning stored API keys)."""
    query = select(Provider)
    if enabled is not None:
        query = query.where(Provider.enabled == enabled)
    query = query.order_by(Provider.priority.desc(), Provider.created_at)
    result = await session.execute(query)
    return [_provider_to_response(p) for p in result.scalars().all()]


@admin_router.post("/providers", response_model=ProviderResponse, status_code=201, dependencies=_ADMIN_DEP)
async def create_provider(
    data: ProviderCreate,
    session: AsyncSession = Depends(get_db),
) -> ProviderResponse:
    """Create a new provider with validated URL and encrypted API key storage."""
    try:
        clean_url = _validate_url_for_provider(data.type, data.base_url)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    existing = await session.execute(select(Provider).where(Provider.name == data.name))
    if existing.scalar_one_or_none():
        raise HTTPException(status_code=400, detail="Provider name already exists")

    provider_id = str(uuid.uuid4())
    auth_ref = None
    if data.api_key and data.api_key.strip():
        auth_ref = f"prov:{provider_id}"
        try:
            get_vault().store_secret(auth_ref, data.api_key.strip())
        except SecretVaultError as exc:
            raise HTTPException(status_code=500, detail=str(exc)) from exc

    provider = Provider(
        id=provider_id,
        name=data.name,
        type=data.type,
        base_url=clean_url,
        auth_ref=auth_ref,
        enabled=data.enabled,
        timeout_seconds=max(1, min(data.timeout_seconds, 300)),
        max_retries=max(0, min(data.max_retries, 3)),
        priority=data.priority,
        config=data.config,
        status=ProviderStatus.INACTIVE,
    )
    session.add(provider)
    await session.commit()
    await session.refresh(provider)
    return _provider_to_response(provider)


@admin_router.get("/providers/{provider_id}", response_model=ProviderResponse)
async def get_provider(
    provider_id: str,
    session: AsyncSession = Depends(get_db),
) -> ProviderResponse:
    provider = await session.get(Provider, provider_id)
    if not provider:
        raise HTTPException(status_code=404, detail="Provider not found")
    return _provider_to_response(provider)


@admin_router.patch("/providers/{provider_id}", response_model=ProviderResponse, dependencies=_ADMIN_DEP)
async def update_provider(
    provider_id: str,
    data: ProviderUpdate,
    session: AsyncSession = Depends(get_db),
) -> ProviderResponse:
    provider = await session.get(Provider, provider_id)
    if not provider:
        raise HTTPException(status_code=404, detail="Provider not found")

    update_data = data.model_dump(exclude_unset=True)
    api_key = update_data.pop("api_key", None)
    if "base_url" in update_data and update_data["base_url"] is not None:
        try:
            update_data["base_url"] = _validate_url_for_provider(provider.type, update_data["base_url"])
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    if "max_retries" in update_data and update_data["max_retries"] is not None:
        update_data["max_retries"] = max(0, min(update_data["max_retries"], 3))

    if api_key is not None and api_key.strip():
        auth_ref = provider.auth_ref or f"prov:{provider.id}"
        try:
            get_vault().store_secret(auth_ref, api_key.strip())
        except SecretVaultError as exc:
            raise HTTPException(status_code=500, detail=str(exc)) from exc
        provider.auth_ref = auth_ref

    for key, value in update_data.items():
        setattr(provider, key, value)

    await cache_engine.invalidate_all_active(session, reason="provider_updated")
    await session.commit()
    await session.refresh(provider)
    return _provider_to_response(provider)


@admin_router.delete("/providers/{provider_id}", status_code=204, dependencies=_ADMIN_DEP)
async def delete_provider(
    provider_id: str,
    session: AsyncSession = Depends(get_db),
) -> None:
    provider = await session.get(Provider, provider_id)
    if not provider:
        raise HTTPException(status_code=404, detail="Provider not found")
    if provider.auth_ref:
        try:
            get_vault().delete_secret(provider.auth_ref)
        except SecretVaultError as exc:
            raise HTTPException(status_code=500, detail=str(exc)) from exc
    await session.delete(provider)
    await session.commit()


_MAX_MODEL_NAME_LEN = 200
_DEFAULT_CONTEXT_LIMIT = 4096


async def _sync_discovered_models(
    session: AsyncSession,
    provider: Provider,
    discovered: list[dict[str, Any]],
) -> int:
    """Upsert discovered upstream models without overwriting or deleting manually configured models."""
    existing_res = await session.execute(select(Model).where(Model.provider_id == provider.id))
    existing_by_name = {m.model_name: m for m in existing_res.scalars().all()}
    synced = 0
    for raw in discovered:
        if not isinstance(raw, dict):
            continue
        model_name = str(raw.get("id") or raw.get("model") or raw.get("name") or "").strip()
        if not model_name or len(model_name) > _MAX_MODEL_NAME_LEN:
            continue

        ctx_limit = raw.get("context_length") or raw.get("context_limit") or 8192
        try:
            ctx_val = max(512, int(ctx_limit))
        except (TypeError, ValueError):
            ctx_val = 8192

        pricing_norm: dict[str, Any] = {}
        raw_pricing = raw.get("pricing")
        if isinstance(raw_pricing, dict):
            if "input_per_million" in raw_pricing:
                pricing_norm["input_per_million"] = raw_pricing["input_per_million"]
            elif raw_pricing.get("prompt") is not None:
                with contextlib.suppress(TypeError, ValueError):
                    pricing_norm["input_per_million"] = round(float(raw_pricing["prompt"]) * 1_000_000, 4)
            if "output_per_million" in raw_pricing:
                pricing_norm["output_per_million"] = raw_pricing["output_per_million"]
            elif raw_pricing.get("completion") is not None:
                with contextlib.suppress(TypeError, ValueError):
                    pricing_norm["output_per_million"] = round(float(raw_pricing["completion"]) * 1_000_000, 4)

        raw_caps = raw.get("capabilities")
        caps: dict[str, Any] = raw_caps if isinstance(raw_caps, dict) else {}
        if model_name in existing_by_name:
            m = existing_by_name[model_name]
            if not m.pricing and pricing_norm:
                m.pricing = pricing_norm
            if m.context_limit == _DEFAULT_CONTEXT_LIMIT and ctx_val != _DEFAULT_CONTEXT_LIMIT:
                m.context_limit = ctx_val
            continue

        new_model = Model(
            id=str(uuid.uuid4()),
            provider_id=provider.id,
            model_name=model_name,
            display_name=str(raw.get("name") or model_name)[:_MAX_MODEL_NAME_LEN],
            capabilities=caps,
            context_limit=ctx_val,
            supports_streaming=bool(caps.get("streaming", True)),
            supports_tools=bool(caps.get("tools", False)),
            supports_vision=bool(caps.get("vision", False)),
            supports_json_mode=bool(caps.get("json_mode", False)),
            pricing=pricing_norm,
            enabled=True,
        )
        session.add(new_model)
        existing_by_name[model_name] = new_model
        synced += 1
    return synced


@admin_router.post("/providers/{provider_id}/test", dependencies=_OP_DEP)
async def test_provider(
    provider_id: str,
    session: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    provider = await session.get(Provider, provider_id)
    if not provider:
        raise HTTPException(status_code=404, detail="Provider not found")

    try:
        adapter = adapter_registry.create_adapter(provider)
    except SecretVaultError as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc
    if not adapter:
        raise HTTPException(status_code=400, detail=f"No adapter for provider type: {provider.type}")

    provider.status = ProviderStatus.TESTING
    await session.commit()

    discovered_count = 0
    try:
        healthy, error = await adapter.health_check()
        if healthy:
            provider.status = ProviderStatus.ACTIVE
            provider.last_error = None
            raw_models = await adapter.fetch_models()
            discovered_count = await _sync_discovered_models(session, provider, raw_models)
        else:
            provider.status = ProviderStatus.ERROR
            provider.last_error = redact_secret_text(error or "Health check failed")
        provider.last_tested_at = datetime.now(UTC)
        await session.commit()
        return {
            "healthy": healthy,
            "error": provider.last_error,
            "discovered_models": discovered_count,
        }
    finally:
        await adapter.close()


@admin_router.post("/providers/{provider_id}/discover-models", dependencies=_OP_DEP)
async def discover_provider_models(
    provider_id: str,
    session: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Explicitly trigger upstream /models discovery and non-destructive catalog upsert."""
    provider = await session.get(Provider, provider_id)
    if not provider:
        raise HTTPException(status_code=404, detail="Provider not found")
    try:
        adapter = adapter_registry.create_adapter(provider)
    except SecretVaultError as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc
    if not adapter:
        raise HTTPException(status_code=400, detail=f"No adapter for provider type: {provider.type}")

    try:
        raw_models = await adapter.fetch_models()
        discovered_count = await _sync_discovered_models(session, provider, raw_models)
        await session.commit()
        return {"provider_id": provider.id, "discovered_models": discovered_count, "fetched_total": len(raw_models)}
    finally:
        await adapter.close()


# --- Model endpoints ---
@admin_router.get("/models", response_model=list[ModelResponse])
async def list_models(
    provider_id: str | None = Query(None),
    enabled: bool | None = Query(None),
    session: AsyncSession = Depends(get_db),
) -> list[ModelResponse]:
    query = select(Model).join(Provider)
    if provider_id:
        query = query.where(Model.provider_id == provider_id)
    if enabled is not None:
        query = query.where(Model.enabled == enabled)
    query = query.order_by(Provider.priority.desc(), Model.model_name)
    result = await session.execute(query)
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
        for m in result.scalars().all()
    ]


@admin_router.patch("/models/{model_id}", response_model=ModelResponse, dependencies=_ADMIN_DEP)
async def update_model(
    model_id: str,
    data: ModelUpdate,
    session: AsyncSession = Depends(get_db),
) -> ModelResponse:
    model = await session.get(Model, model_id)
    if not model:
        raise HTTPException(status_code=404, detail="Model not found")
    for k, v in data.model_dump(exclude_unset=True).items():
        setattr(model, k, v)
    await cache_engine.invalidate_all_active(session, reason="model_updated")
    await session.commit()
    await session.refresh(model)
    return ModelResponse(
        id=model.id,
        provider_id=model.provider_id,
        model_name=model.model_name,
        display_name=model.display_name,
        capabilities=model.capabilities,
        context_limit=model.context_limit,
        max_output_tokens=model.max_output_tokens,
        supports_streaming=model.supports_streaming,
        supports_tools=model.supports_tools,
        supports_vision=model.supports_vision,
        supports_json_mode=model.supports_json_mode,
        pricing=model.pricing,
        enabled=model.enabled,
        deprecated=model.deprecated,
    )


# --- Routing policy endpoints ---
@admin_router.get("/routing-policies", response_model=list[RoutingPolicyResponse])
async def list_routing_policies(session: AsyncSession = Depends(get_db)) -> list[RoutingPolicyResponse]:
    result = await session.execute(select(RoutingPolicy).order_by(RoutingPolicy.priority.desc()))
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
        for p in result.scalars().all()
    ]


@admin_router.post("/routing-policies", response_model=RoutingPolicyResponse, status_code=201, dependencies=_ADMIN_DEP)
async def create_routing_policy(
    data: RoutingPolicyCreate,
    session: AsyncSession = Depends(get_db),
) -> RoutingPolicyResponse:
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


@admin_router.patch("/routing-policies/{policy_id}", response_model=RoutingPolicyResponse, dependencies=_ADMIN_DEP)
async def update_routing_policy(
    policy_id: str,
    data: RoutingPolicyUpdate,
    session: AsyncSession = Depends(get_db),
) -> RoutingPolicyResponse:
    policy = await session.get(RoutingPolicy, policy_id)
    if not policy:
        raise HTTPException(status_code=404, detail="Routing policy not found")
    for k, v in data.model_dump(exclude_unset=True).items():
        setattr(policy, k, v)
    await cache_engine.invalidate_all_active(session, reason="routing_policy_updated")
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


@admin_router.delete("/routing-policies/{policy_id}", status_code=204, dependencies=_ADMIN_DEP)
async def delete_routing_policy(policy_id: str, session: AsyncSession = Depends(get_db)) -> None:
    policy = await session.get(RoutingPolicy, policy_id)
    if not policy:
        raise HTTPException(status_code=404, detail="Routing policy not found")
    await session.delete(policy)
    await session.commit()


# --- Request records & analytics ---
@admin_router.get("/requests", response_model=list[RequestRecordResponse])
async def list_requests(
    request: Request,
    limit: int = Query(100, le=1000),
    offset: int = Query(0, ge=0),
    status: str | None = Query(None),
    session_tag: str | None = Query(None),
    model: str | None = Query(None),
    correlation_id: str | None = Query(None),
    search: str | None = Query(None, max_length=120),
    start_date: str | None = Query(None, max_length=40),
    end_date: str | None = Query(None, max_length=40),
    session: AsyncSession = Depends(get_db),
) -> list[RequestRecordResponse]:
    principal = get_current_principal(request)
    scoped_tenant = _scoped_tenant(principal)
    query = select(RequestRecord).order_by(desc(RequestRecord.started_at))
    if scoped_tenant:
        query = query.where(RequestRecord.tenant_id == scoped_tenant)
    if correlation_id:
        query = query.where(RequestRecord.correlation_id == correlation_id)
    if status:
        try:
            query = query.where(RequestRecord.status == RequestStatus(status))
        except ValueError:
            return []
    if session_tag:
        query = query.where(RequestRecord.session_tag == session_tag)
    if model:
        query = query.where(RequestRecord.selected_model == model)
    if search:
        pat = f"%{search.strip()}%"
        query = query.where(
            or_(
                RequestRecord.correlation_id.ilike(pat),
                RequestRecord.session_tag.ilike(pat),
                RequestRecord.agent_tag.ilike(pat),
                RequestRecord.selected_model.ilike(pat),
            )
        )
    if start_date:
        with contextlib.suppress(ValueError):
            query = query.where(RequestRecord.started_at >= datetime.fromisoformat(start_date.replace("Z", "+00:00")))
    if end_date:
        with contextlib.suppress(ValueError):
            query = query.where(RequestRecord.started_at <= datetime.fromisoformat(end_date.replace("Z", "+00:00")))
    query = query.limit(limit).offset(offset)
    result = await session.execute(query)
    rows = list(result.scalars().all())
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
            estimated_cost_usd=float(r.estimated_cost_usd) if r.estimated_cost_usd is not None else None,
            cache_status=r.cache_status.value if r.cache_status else None,
            protection_triggered=r.protection_triggered,
            protection_action=r.protection_action.value if r.protection_action else None,
            error_code=r.error_code,
            error_message=r.error_message,
        )
        for r in rows
    ]


@admin_router.get("/analytics/summary")
async def get_analytics_summary(
    request: Request,
    hours: int = Query(24, ge=1, le=168),
    session: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    scoped_tenant = _scoped_tenant(get_current_principal(request))
    since = datetime.now(UTC) - timedelta(hours=hours)
    req_filters: list[Any] = [RequestRecord.started_at >= since]
    pe_filters: list[Any] = [ProtectionEvent.created_at >= since]
    if scoped_tenant:
        req_filters.append(RequestRecord.tenant_id == scoped_tenant)
        pe_filters.append(ProtectionEvent.tenant_id == scoped_tenant)

    total_requests = (await session.execute(select(func.count(RequestRecord.id)).where(*req_filters))).scalar() or 0

    completed_requests = (
        await session.execute(
            select(func.count(RequestRecord.id)).where(
                *req_filters,
                RequestRecord.status.in_([RequestStatus.COMPLETED, RequestStatus.CACHED]),
            )
        )
    ).scalar() or 0

    token_result = await session.execute(
        select(
            func.sum(RequestRecord.prompt_tokens),
            func.sum(RequestRecord.completion_tokens),
            func.sum(RequestRecord.total_tokens),
        ).where(*req_filters)
    )
    prompt_tokens, completion_tokens, total_tokens = token_result.first() or (0, 0, 0)

    total_cost = (
        await session.execute(select(func.sum(RequestRecord.estimated_cost_usd)).where(*req_filters))
    ).scalar() or 0

    cache_hits = (
        await session.execute(
            select(func.count(RequestRecord.id)).where(
                *req_filters,
                RequestRecord.cache_status == CacheStatus.HIT,
            )
        )
    ).scalar() or 0

    protection_events = (await session.execute(select(func.count(ProtectionEvent.id)).where(*pe_filters))).scalar() or 0

    provider_result = await session.execute(
        select(
            Provider.name,
            func.count(RequestRecord.id).label("request_count"),
            func.sum(RequestRecord.total_tokens).label("total_tokens"),
            func.sum(RequestRecord.estimated_cost_usd).label("total_cost"),
        )
        .join(RequestRecord, RequestRecord.selected_provider_id == Provider.id, isouter=True)
        .where(*req_filters)
        .group_by(Provider.name)
    )
    by_provider = [
        {
            "provider": row.name,
            "requests": row.request_count,
            "tokens": row.total_tokens or 0,
            "cost": float(row.total_cost or 0),
        }
        for row in provider_result
    ]

    model_result = await session.execute(
        select(
            RequestRecord.selected_model,
            func.count(RequestRecord.id).label("request_count"),
            func.sum(RequestRecord.total_tokens).label("total_tokens"),
            func.sum(RequestRecord.estimated_cost_usd).label("total_cost"),
        )
        .where(*req_filters, RequestRecord.selected_model.isnot(None))
        .group_by(RequestRecord.selected_model)
    )
    by_model = [
        {
            "model": row.selected_model,
            "requests": row.request_count,
            "tokens": row.total_tokens or 0,
            "cost": float(row.total_cost or 0),
        }
        for row in model_result
    ]

    status_rows = await session.execute(
        select(RequestRecord.status, func.count(RequestRecord.id)).where(*req_filters).group_by(RequestRecord.status)
    )
    status_counts = {(st.value if hasattr(st, "value") else str(st)): cnt for st, cnt in status_rows}

    hourly_rows = await session.execute(
        select(RequestRecord.started_at).where(*req_filters).order_by(RequestRecord.started_at)
    )
    hourly_buckets: dict[str, int] = {}
    for (ts,) in hourly_rows:
        if ts is not None:
            label = ts.strftime("%H:00")
            hourly_buckets[label] = hourly_buckets.get(label, 0) + 1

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
        "status_counts": status_counts,
        "time_series": [{"label": k, "requests": v} for k, v in hourly_buckets.items()],
    }


@admin_router.get("/analytics/anomalies")
async def get_analytics_anomalies(
    request: Request,
    hours: int = Query(24, ge=1, le=168),
    session: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Advisory heuristic anomaly findings over recent traffic."""
    return await detect_anomalies(session, hours=hours, tenant_id=_scoped_tenant(get_current_principal(request)))


# --- Protection & HITL endpoints ---
@admin_router.get("/protection/rules")
async def list_protection_rules(session: AsyncSession = Depends(get_db)) -> list[dict[str, Any]]:
    return await protection_engine.list_rules(session)


@admin_router.post("/protection/rules", status_code=201, dependencies=_ADMIN_DEP)
async def create_protection_rule(
    data: ProtectionRuleCreate,
    session: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    rules = await protection_engine.list_rules(session)
    rule = {
        "id": str(uuid.uuid4()),
        "name": data.name,
        "signal_type": data.signal_type,
        "threshold": data.threshold,
        "action": data.action,
        "enabled": data.enabled,
    }
    rules.append(rule)
    await protection_engine.save_rules(session, rules)
    await session.commit()
    return rule


@admin_router.patch("/protection/rules/{rule_id}", dependencies=_ADMIN_DEP)
async def update_protection_rule(
    rule_id: str,
    data: ProtectionRuleUpdate,
    session: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    rules = await protection_engine.list_rules(session)
    for rule in rules:
        if rule.get("id") == rule_id:
            for k, v in data.model_dump(exclude_unset=True).items():
                rule[k] = v
            await protection_engine.save_rules(session, rules)
            await session.commit()
            return rule
    raise HTTPException(status_code=404, detail="Protection rule not found")


@admin_router.delete("/protection/rules/{rule_id}", status_code=204, dependencies=_ADMIN_DEP)
async def delete_protection_rule(rule_id: str, session: AsyncSession = Depends(get_db)) -> None:
    rules = await protection_engine.list_rules(session)
    new_rules = [r for r in rules if r.get("id") != rule_id]
    if len(new_rules) == len(rules):
        raise HTTPException(status_code=404, detail="Protection rule not found")
    await protection_engine.save_rules(session, new_rules)
    await session.commit()


@admin_router.get("/protection/events")
async def list_protection_events(
    request: Request,
    hours: int = Query(24, ge=1, le=720),
    limit: int = Query(100, ge=1, le=500),
    resolved: bool | None = Query(None),
    session: AsyncSession = Depends(get_db),
) -> list[dict[str, Any]]:
    scoped_tenant = _scoped_tenant(get_current_principal(request))
    since = datetime.now(UTC) - timedelta(hours=hours)
    query = select(ProtectionEvent).where(ProtectionEvent.created_at >= since)
    if scoped_tenant:
        query = query.where(ProtectionEvent.tenant_id == scoped_tenant)
    if resolved is not None:
        query = query.where(ProtectionEvent.resolved == resolved)
    query = query.order_by(desc(ProtectionEvent.created_at)).limit(limit)
    res = await session.execute(query)
    return [
        {
            "id": e.id,
            "request_id": e.request_id,
            "session_tag": e.session_tag,
            "agent_tag": e.agent_tag,
            "tenant_id": e.tenant_id,
            "signal_type": e.signal_type,
            "threshold_value": float(e.threshold_value),
            "actual_value": float(e.actual_value),
            "action": e.action.value,
            "reason": e.reason,
            "resolved": e.resolved,
            "resolved_by": e.resolved_by,
            "resolution_action": e.resolution_action,
            "created_at": e.created_at.isoformat(),
        }
        for e in res.scalars().all()
    ]


@admin_router.get("/protection/pending")
async def list_pending_hitl(
    request: Request,
    limit: int = Query(50, ge=1, le=200),
    session: AsyncSession = Depends(get_db),
) -> list[dict[str, Any]]:
    scoped_tenant = _scoped_tenant(get_current_principal(request))
    pending = await hitl_manager.list_pending(session, limit=limit, tenant_id=scoped_tenant)
    await session.commit()
    return [
        {
            "id": e.id,
            "request_id": e.request_id,
            "session_tag": e.session_tag,
            "agent_tag": e.agent_tag,
            "tenant_id": e.tenant_id,
            "signal_type": e.signal_type,
            "action": e.action.value,
            "reason": e.reason,
            "created_at": e.created_at.isoformat(),
        }
        for e in pending
    ]


@admin_router.post("/protection/events/{event_id}/resolve", dependencies=_OP_DEP)
async def resolve_protection_event(
    event_id: str,
    data: HITLEventResolveRequest,
    request: Request,
    session: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    principal = get_current_principal(request)
    scoped_tenant = _scoped_tenant(principal)
    existing = await session.get(ProtectionEvent, event_id)
    if existing and scoped_tenant and existing.tenant_id != scoped_tenant:
        raise HTTPException(status_code=403, detail="Cross-tenant protection event resolution forbidden")
    try:
        resolved = await hitl_manager.resolve_event(
            session,
            event_id,
            data.decision,
            data.resolved_by,
            expected_session_tag=data.expected_session_tag,
            ttl_seconds=data.ttl_seconds,
        )
    except HITLConflictError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except HITLExpiredError as exc:
        await session.commit()
        raise HTTPException(status_code=410, detail=str(exc)) from exc
    except HITLOwnershipError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if not resolved:
        raise HTTPException(status_code=404, detail="Protection event not found")
    await record_audit_event(
        session,
        event_type="hitl_resolution",
        resource_type="protection_event",
        resource_id=event_id,
        action=data.decision,
        outcome="allowed" if data.decision == "approved" else "denied",
        actor_subject=principal.subject or data.resolved_by or "operator",
        actor_role=principal.role,
        tenant_id=existing.tenant_id if existing else principal.tenant_id,
        details={"session_tag": resolved.get("session_tag")},
    )
    await session.commit()
    return resolved


@admin_router.post("/protection/emergency-stop", dependencies=_OP_DEP)
async def trigger_emergency_stop(session: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    await protection_engine.set_emergency_stop(session, True)
    await record_audit_event(
        session,
        event_type="policy_change",
        resource_type="emergency_stop",
        action="enable",
        outcome="applied",
    )
    await session.commit()
    return {"emergency_stop": True}


@admin_router.post("/protection/emergency-resume", dependencies=_OP_DEP)
async def resume_emergency_stop(session: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    await protection_engine.set_emergency_stop(session, False)
    await record_audit_event(
        session,
        event_type="policy_change",
        resource_type="emergency_stop",
        action="disable",
        outcome="applied",
    )
    await session.commit()
    return {"emergency_stop": False}


# --- Agent sessions & budgets ---
@admin_router.get("/sessions")
async def list_agent_sessions(session: AsyncSession = Depends(get_db)) -> list[dict[str, Any]]:
    res = await session.execute(select(AgentSession).order_by(desc(AgentSession.started_at)))
    return [
        {
            "id": s.id,
            "session_tag": s.session_tag,
            "total_requests": s.total_requests,
            "total_prompt_tokens": s.total_prompt_tokens,
            "total_completion_tokens": s.total_completion_tokens,
            "total_estimated_cost_usd": float(s.total_estimated_cost_usd or 0),
            "cache_hits": s.cache_hits,
            "protection_events": s.protection_events,
            "budget_limit_usd": float(s.budget_limit_usd) if s.budget_limit_usd is not None else None,
            "budget_exceeded": s.budget_exceeded,
        }
        for s in res.scalars().all()
    ]


@admin_router.put("/sessions/{session_tag}/budget", dependencies=_OP_DEP)
async def set_session_budget(
    session_tag: str,
    data: SessionBudgetRequest,
    session: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    res = await session.execute(select(AgentSession).where(AgentSession.session_tag == session_tag))
    agent_sess = res.scalar_one_or_none()
    if agent_sess is None:
        agent_sess = AgentSession(
            id=str(uuid.uuid4()),
            session_tag=session_tag,
            total_estimated_cost_usd=Decimal("0.000000"),
        )
        session.add(agent_sess)
    agent_sess.budget_limit_usd = Decimal(str(data.budget_limit_usd)) if data.budget_limit_usd is not None else None
    agent_sess.budget_exceeded = False
    await session.commit()
    return {
        "session_tag": session_tag,
        "budget_limit_usd": float(agent_sess.budget_limit_usd) if agent_sess.budget_limit_usd is not None else None,
    }


# --- Cache endpoints ---
@admin_router.get("/cache/stats")
async def get_cache_stats(session: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    stats = await cache_engine.get_stats(session)
    stats["semantic"] = semantic_cache.stats()
    return stats


@admin_router.get("/cache/entries")
async def list_cache_entries(
    limit: int = Query(100, ge=1, le=500),
    scope: str | None = Query(None, max_length=120),
    search: str | None = Query(None, max_length=64),
    session: AsyncSession = Depends(get_db),
) -> list[dict[str, Any]]:
    query = select(CacheEntry).where(CacheEntry.invalidated_at.is_(None))
    if scope:
        s_clean = scope.strip().lower()
        if s_clean == "global":
            query = query.where(
                or_(
                    CacheEntry.scope == "global",
                    CacheEntry.scope.ilike("%sess:-%"),
                    CacheEntry.scope.ilike("%sess:none%"),
                )
            )
        elif s_clean == "session":
            query = query.where(
                or_(
                    CacheEntry.scope == "session",
                    CacheEntry.scope.ilike("session:%"),
                    (
                        CacheEntry.scope.ilike("%sess:%")
                        & ~CacheEntry.scope.ilike("%sess:-%")
                        & ~CacheEntry.scope.ilike("%sess:none%")
                    ),
                )
            )
        elif s_clean == "user":
            query = query.where(
                or_(
                    CacheEntry.scope == "user",
                    CacheEntry.scope.ilike("user:%"),
                    CacheEntry.scope.ilike("%auth:%"),
                )
            )
        else:
            query = query.where(CacheEntry.scope == scope.strip())
    if search and search.strip():
        query = query.where(CacheEntry.key_hash.ilike(f"%{search.strip()}%"))
    query = query.order_by(desc(CacheEntry.created_at)).limit(limit)
    res = await session.execute(query)
    return [
        {
            "id": e.id,
            "key_hash": e.key_hash,
            "scope": e.scope,
            "model_id": e.model_id,
            "hit_count": e.hit_count,
            "token_count": e.token_count,
            "estimated_cost_saved_usd": float(e.estimated_cost_saved_usd)
            if e.estimated_cost_saved_usd is not None
            else None,
            "created_at": e.created_at.isoformat(),
            "expires_at": e.expires_at.isoformat() if e.expires_at else None,
        }
        for e in res.scalars().all()
    ]


@admin_router.post("/cache/clear", dependencies=_OP_DEP)
async def clear_cache(session: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    removed = await cache_engine.clear_all(session)
    sem_removed = semantic_cache.clear()
    await session.commit()
    return {"cleared": removed, "semantic_cleared": sem_removed}


@admin_router.post("/cache/invalidate", dependencies=_OP_DEP)
async def invalidate_cache_entry(
    data: CacheInvalidateRequest,
    session: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    ok = await cache_engine.invalidate(session, data.key_hash, data.reason)
    if not ok:
        raise HTTPException(status_code=404, detail="Cache entry not found")
    await session.commit()
    return {"invalidated": True, "key_hash": data.key_hash}


# --- Logs & diagnostics endpoints ---
def _read_log_lines(limit: int = 200, level: str = "ALL", search: str | None = None) -> list[str]:
    log_path = get_settings().storage.logs_dir / "tokenguard.log"
    if not log_path.exists():
        return []
    lines = log_path.read_text(encoding="utf-8", errors="replace").splitlines()
    if level and level.upper() != "ALL":
        lvl = level.lower()
        lines = [line for line in lines if lvl in line.lower()]
    if search:
        q = search.lower()
        lines = [line for line in lines if q in line.lower()]
    return [redact_secret_text(line) for line in lines[-limit:]]


@admin_router.get("/logs")
async def get_logs(
    level: str = Query("ALL"),
    lines: int = Query(200, ge=1, le=2000),
    search: str | None = Query(None),
) -> dict[str, Any]:
    selected = _read_log_lines(limit=lines, level=level, search=search)
    return {"logs": "\n".join(selected), "count": len(selected)}


@admin_router.get("/logs/download")
async def download_logs() -> dict[str, Any]:
    selected = _read_log_lines(limit=5000)
    return {"logs": "\n".join(selected), "count": len(selected)}


@admin_router.get("/diagnostics")
async def get_diagnostics() -> dict[str, Any]:
    settings = get_settings()
    memory_bytes = psutil.Process(os.getpid()).memory_info().rss if psutil else 0
    return {
        "version": settings.app_version,
        "environment": settings.environment,
        "uptime_seconds": round(time.monotonic() - _PROCESS_START_TIME, 2),
        "python_version": sys.version.split()[0],
        "memory_bytes": memory_bytes,
        "bind_localhost_only": settings.security.bind_localhost_only,
        "admin_auth_required": settings.security.require_admin_auth,
        "storage_backend": "sqlite" if "sqlite" in settings.database.url else "postgresql",
        "coordination_backend": "redis" if settings.redis.enabled else "in_memory",
        "capture_prompts_enabled": settings.observability.capture_prompts,
        "telemetry_export_enabled": settings.observability.telemetry_export_enabled,
    }


@admin_router.get("/workspaces")
async def api_list_workspaces(
    request: Request,
    session: AsyncSession = Depends(get_db),
) -> list[dict[str, Any]]:
    """Aggregate traced activity across workspaces/tenants, isolated for non-admin callers."""
    principal = get_current_principal(request)
    query = select(
        TraceRecord.tenant_id,
        func.count(TraceRecord.id),
        func.coalesce(func.sum(TraceRecord.total_tokens), 0),
        func.coalesce(func.sum(TraceRecord.estimated_cost_usd), 0),
    ).group_by(TraceRecord.tenant_id)
    if principal.role != "admin":
        query = query.where(TraceRecord.tenant_id == principal.tenant_id)
    rows = (await session.execute(query)).all()
    return [
        {
            "tenant_id": str(r[0]),
            "trace_count": int(r[1]),
            "total_tokens": int(r[2] or 0),
            "estimated_cost_usd": float(r[3] or 0.0),
        }
        for r in rows
    ]


@admin_router.get("/health/providers")
async def get_providers_health(session: AsyncSession = Depends(get_db)) -> list[dict[str, Any]]:
    res = await session.execute(select(Provider).order_by(Provider.priority.desc()))
    return [
        {
            "id": p.id,
            "name": p.name,
            "type": p.type.value,
            "base_url": p.base_url,
            "enabled": p.enabled,
            "healthy": p.status == ProviderStatus.ACTIVE,
            "status": p.status.value,
            "last_error": p.last_error,
            "last_tested_at": p.last_tested_at.isoformat() if p.last_tested_at else None,
        }
        for p in res.scalars().all()
    ]


# --- Settings endpoints (with secret masking & bind-localhost enforcement) ---
@admin_router.get("/settings")
async def get_settings_api(session: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    result = await session.execute(select(Setting))
    return {s.key: ("***REDACTED***" if s.is_secret else s.value) for s in result.scalars().all()}


@admin_router.get("/settings/{key}")
async def get_setting(key: str, session: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    setting = await session.get(Setting, key)
    if not setting:
        raise HTTPException(status_code=404, detail="Setting not found")
    return {
        "key": setting.key,
        "value": "***REDACTED***" if setting.is_secret else setting.value,
        "type": setting.value_type,
        "is_secret": setting.is_secret,
    }


@admin_router.put("/settings/{key}", dependencies=_ADMIN_DEP)
async def set_setting(
    key: str,
    payload: SettingUpdateRequest | None = Body(None),
    value: str | None = Query(None),
    value_type: Literal["string", "int", "float", "bool", "json"] = Query("string"),
    is_secret: bool = Query(False),
    session: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Update a runtime setting (supports JSON body or query params), enforcing host/security guardrails."""
    settings = get_settings()
    if payload is not None:
        val = payload.value
        vtype = payload.value_type
        secret_flag = payload.is_secret
    elif value is not None:
        val = value
        vtype = value_type
        secret_flag = is_secret
    else:
        raise HTTPException(status_code=422, detail="Setting value is required")

    # Security guardrail #7: prevent accidentally exposing proxy/dashboard via admin settings
    if (
        key == "bind_localhost_only"
        and val.strip().lower() in ("false", "0", "no")
        and not settings.security.allow_public_bind_override
    ):
        raise HTTPException(
            status_code=403,
            detail="Disabling bind_localhost_only via API is blocked by security policy",
        )
    if key in ("proxy_host", "dashboard_host") and settings.security.bind_localhost_only and not _is_loopback_host(val):
        raise HTTPException(
            status_code=400,
            detail=f"Cannot set {key} to non-loopback address '{val}' while bind_localhost_only is enabled",
        )

    try:
        runtime_applied, restart_required = _apply_dynamic_setting(key, val)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=f"Invalid value for '{key}': {exc}") from exc

    stored_val = val
    if secret_flag:
        ref = f"setting:{key}"
        try:
            get_vault().store_secret(ref, val)
        except SecretVaultError as exc:
            raise HTTPException(status_code=500, detail=str(exc)) from exc
        stored_val = ref

    setting = await session.get(Setting, key)
    if setting:
        setting.value = stored_val
        setting.value_type = vtype
        setting.is_secret = secret_flag
    else:
        session.add(Setting(key=key, value=stored_val, value_type=vtype, is_secret=secret_flag))

    await session.commit()
    return {
        "key": key,
        "value": "***REDACTED***" if secret_flag else val,
        "type": vtype,
        "is_secret": secret_flag,
        "runtime_applied": runtime_applied,
        "restart_required": restart_required,
    }


# --- Admin export & data deletion ---
@admin_router.post("/admin/export", dependencies=_ADMIN_DEP)
async def export_admin_data(session: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    """Export non-secret providers, policies, requests, and protection events to exports_dir."""
    settings = get_settings()
    settings.storage.exports_dir.mkdir(parents=True, exist_ok=True)
    export_path = settings.storage.exports_dir / f"tokenguard-export-{datetime.now(UTC).strftime('%Y%m%d-%H%M%S')}.json"

    providers = (await session.execute(select(Provider))).scalars().all()
    policies = (await session.execute(select(RoutingPolicy))).scalars().all()
    requests = (
        (await session.execute(select(RequestRecord).order_by(desc(RequestRecord.started_at)).limit(1000)))
        .scalars()
        .all()
    )
    events = (
        (await session.execute(select(ProtectionEvent).order_by(desc(ProtectionEvent.created_at)).limit(1000)))
        .scalars()
        .all()
    )

    payload = {
        "exported_at": datetime.now(UTC).isoformat(),
        "providers": [
            {"id": p.id, "name": p.name, "type": p.type.value, "base_url": p.base_url, "enabled": p.enabled}
            for p in providers
        ],
        "routing_policies": [{"id": rp.id, "name": rp.name, "enabled": rp.enabled} for rp in policies],
        "request_count": len(requests),
        "protection_event_count": len(events),
    }
    export_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return {"exported": True, "file": export_path.name}


@admin_router.post("/admin/backup", dependencies=_ADMIN_DEP)
async def backup_admin_db() -> dict[str, Any]:
    """Create a consistent SQLite backup file in data/backups."""
    backup_path = await backup_database()
    return {"backed_up": True, "file": backup_path.name}


@admin_router.post("/admin/delete-all-data", dependencies=_ADMIN_DEP)
async def delete_all_data(session: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    """Delete local database records, cached responses, and encrypted provider secrets."""
    await session.execute(delete(UsageEstimate))
    await session.execute(delete(ProtectionEvent))
    await session.execute(delete(CacheEntry))
    await session.execute(delete(RequestRecord))
    await session.execute(delete(Model))
    await session.execute(delete(RoutingPolicy))
    await session.execute(delete(Provider))
    await session.execute(delete(AgentSession))
    await session.execute(delete(Setting))
    await cache_engine.clear_all(session)
    semantic_cache.clear()
    get_vault().clear_all()
    protection_engine.reset_runtime_state()
    await session.commit()
    return {"deleted": True}


# --- Phase 6: RBAC tokens, scoped budget quotas, alert webhooks, declarative policies & plugins ---
class RBACTokenCreateRequest(BaseModel):
    subject: str = Field(..., min_length=1, max_length=100)
    role: RoleType
    tenant_id: str = Field("default", min_length=1, max_length=64)


class BudgetQuotaUpsertRequest(BaseModel):
    scope_type: ScopeType
    scope_id: str = Field(..., min_length=1, max_length=128)
    soft_limit_usd: float | None = Field(None, ge=0, le=1_000_000)
    hard_limit_usd: float | None = Field(None, ge=0, le=1_000_000)


class AlertWebhookCreateRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=100)
    url: str = Field(..., min_length=8, max_length=500)


class PolicyDocumentRequest(BaseModel):
    content: str = Field(..., min_length=2, max_length=200_000)
    format: Literal["yaml", "json"] = "yaml"


@admin_router.get("/rbac/tokens", dependencies=_ADMIN_DEP)
async def api_list_rbac_tokens() -> list[dict[str, Any]]:
    try:
        return list_rbac_tokens(get_settings())
    except SecretVaultError as exc:
        raise HTTPException(status_code=500, detail=f"RBAC token store failure: {exc}") from exc


@admin_router.post("/rbac/tokens", status_code=201, dependencies=_ADMIN_DEP)
async def api_create_rbac_token(data: RBACTokenCreateRequest) -> dict[str, Any]:
    try:
        return create_rbac_token(data.subject, data.role, data.tenant_id, get_settings())
    except SecretVaultError as exc:
        raise HTTPException(status_code=500, detail=f"RBAC token store failure: {exc}") from exc


@admin_router.delete("/rbac/tokens/{token_id}", status_code=204, dependencies=_ADMIN_DEP)
async def api_delete_rbac_token(token_id: str) -> None:
    try:
        deleted = delete_rbac_token(token_id, get_settings())
    except SecretVaultError as exc:
        raise HTTPException(status_code=500, detail=f"RBAC token store failure: {exc}") from exc
    if not deleted:
        raise HTTPException(status_code=404, detail="RBAC token not found")


@admin_router.get("/budgets/quotas")
async def api_list_budget_quotas(session: AsyncSession = Depends(get_db)) -> list[dict[str, Any]]:
    return await alert_manager.list_quotas(session)


@admin_router.put("/budgets/quotas", dependencies=_ADMIN_DEP)
async def api_upsert_budget_quota(
    data: BudgetQuotaUpsertRequest,
    session: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    res = await alert_manager.upsert_quota(
        session,
        scope_type=data.scope_type,
        scope_id=data.scope_id,
        soft_limit_usd=data.soft_limit_usd,
        hard_limit_usd=data.hard_limit_usd,
    )
    await session.commit()
    return res


@admin_router.get("/alerts/webhooks", dependencies=_ADMIN_DEP)
async def api_list_alert_webhooks(session: AsyncSession = Depends(get_db)) -> list[dict[str, Any]]:
    return await alert_manager.list_webhooks(session)


@admin_router.post("/alerts/webhooks", status_code=201, dependencies=_ADMIN_DEP)
async def api_create_alert_webhook(
    data: AlertWebhookCreateRequest,
    session: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    try:
        hook = await alert_manager.register_webhook(session, data.name, data.url)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    await session.commit()
    return hook


@admin_router.get("/policies/effective")
async def api_effective_policy(session: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    return await get_effective_policy(session)


@admin_router.post("/policies/preview", dependencies=_ADMIN_DEP)
async def api_preview_policy(
    data: PolicyDocumentRequest,
    session: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    try:
        bundle = parse_policy_document(data.content, fmt=data.format)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return await preview_policy(session, bundle)


@admin_router.post("/policies/apply", dependencies=_ADMIN_DEP)
async def api_apply_policy(
    data: PolicyDocumentRequest,
    session: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    try:
        bundle = parse_policy_document(data.content, fmt=data.format)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    res = await apply_policy(session, bundle)
    await session.commit()
    return res


@admin_router.post("/policies/rollback/{version_id}", dependencies=_ADMIN_DEP)
async def api_rollback_policy(version_id: str, session: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    try:
        res = await rollback_policy(session, version_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    await session.commit()
    return res


@admin_router.get("/plugins")
async def api_list_plugins() -> list[dict[str, str]]:
    return plugin_manager.list_plugins()


class MockConfigUpdateRequest(BaseModel):
    default_response: str | None = Field(None, max_length=20000)
    rules: list[dict[str, Any]] | None = None
    latency_ms: int | None = Field(None, ge=0, le=5000)


@admin_router.get("/mock/config")
async def api_get_mock_config() -> dict[str, Any]:
    """Return active deterministic mock engine configuration."""
    return mock_engine.get_config()


@admin_router.put("/mock/config", dependencies=_OP_DEP)
async def api_update_mock_config(data: MockConfigUpdateRequest) -> dict[str, Any]:
    """Update deterministic mock response/rules without altering external credentials."""
    return mock_engine.configure(
        default_response=data.default_response,
        rules=data.rules,
        latency_ms=data.latency_ms,
    )


@admin_router.post("/mock/reset", dependencies=_OP_DEP)
async def api_reset_mock_config() -> dict[str, Any]:
    """Reset runtime mock response overrides to deterministic defaults."""
    return mock_engine.reset()


@admin_router.post("/onboarding/seed-mock", dependencies=_OP_DEP)
async def api_seed_mock_provider() -> dict[str, Any]:
    """Idempotently seed local-mock provider and starter models."""
    return await ensure_mock_provider_seeded()


# --- Traces, Deterministic Replay & Evaluations ---
class TraceReplayRequest(BaseModel):
    target_model: str | None = Field("tg-mock", max_length=120)
    override_body: dict[str, Any] | None = None


class EvalRunRequest(BaseModel):
    suite: str = Field("inline-eval", min_length=1, max_length=120)
    target_model: str = Field("tg-mock", min_length=1, max_length=120)
    cases: list[dict[str, Any]] = Field(..., min_length=1)


@admin_router.get("/traces")
async def api_list_traces(
    request: Request,
    limit: int = Query(50, ge=1, le=200),
    session_tag: str | None = Query(None),
    agent_tag: str | None = Query(None),
    model: str | None = Query(None),
    status: str | None = Query(None),
    session: AsyncSession = Depends(get_db),
) -> list[dict[str, Any]]:
    scoped_tenant = _scoped_tenant(get_current_principal(request))
    query = select(TraceRecord)
    if scoped_tenant:
        query = query.where(TraceRecord.tenant_id == scoped_tenant)
    if session_tag:
        query = query.where(TraceRecord.session_tag == session_tag)
    if agent_tag:
        query = query.where(TraceRecord.agent_tag == agent_tag)
    if model:
        query = query.where(or_(TraceRecord.requested_model == model, TraceRecord.selected_model == model))
    if status:
        query = query.where(TraceRecord.status == status)
    query = query.order_by(desc(TraceRecord.created_at)).limit(limit)
    res = await session.execute(query)
    return [serialize_trace(t, include_spans=False) for t in res.scalars().all()]


@admin_router.get("/traces/{trace_id}")
async def api_get_trace(trace_id: str, request: Request, session: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    from sqlalchemy.orm import selectinload

    scoped_tenant = _scoped_tenant(get_current_principal(request))
    res = await session.execute(
        select(TraceRecord).where(TraceRecord.id == trace_id).options(selectinload(TraceRecord.spans))
    )
    trace = res.scalar_one_or_none()
    if not trace or (scoped_tenant and trace.tenant_id != scoped_tenant):
        raise HTTPException(status_code=404, detail="Trace not found")
    return serialize_trace(trace, include_spans=True)


@admin_router.post("/traces/{trace_id}/replay", dependencies=_OP_DEP)
async def api_replay_trace(
    trace_id: str,
    request: Request,
    data: TraceReplayRequest | None = Body(default=None),
    session: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    req = data or TraceReplayRequest(target_model="tg-mock")
    scoped_tenant = _scoped_tenant(get_current_principal(request))
    try:
        return await replay_trace_deterministic(
            session,
            trace_id,
            override_body=req.override_body,
            target_model=req.target_model,
            tenant_id=scoped_tenant,
        )
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@admin_router.get("/evals")
async def api_list_eval_runs(
    limit: int = Query(30, ge=1, le=200),
    session: AsyncSession = Depends(get_db),
) -> list[dict[str, Any]]:
    res = await session.execute(select(EvalRun).order_by(desc(EvalRun.created_at)).limit(limit))
    return [
        {
            "id": e.id,
            "suite_name": e.suite_name,
            "manifest_path": e.manifest_path,
            "target_model": e.target_model,
            "total_cases": e.total_cases,
            "passed_cases": e.passed_cases,
            "failed_cases": e.failed_cases,
            "total_tokens": e.total_tokens,
            "total_cost_usd": float(e.total_cost_usd),
            "duration_ms": e.duration_ms,
            "status": e.status,
            "results": e.results,
            "created_at": e.created_at.isoformat() if e.created_at else None,
        }
        for e in res.scalars().all()
    ]


@admin_router.get("/evals/{run_id}")
async def api_get_eval_run(run_id: str, session: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    run = await session.get(EvalRun, run_id)
    if not run:
        raise HTTPException(status_code=404, detail="Eval run not found")
    return {
        "id": run.id,
        "suite_name": run.suite_name,
        "manifest_path": run.manifest_path,
        "target_model": run.target_model,
        "total_cases": run.total_cases,
        "passed_cases": run.passed_cases,
        "failed_cases": run.failed_cases,
        "total_tokens": run.total_tokens,
        "total_cost_usd": float(run.total_cost_usd),
        "duration_ms": run.duration_ms,
        "status": run.status,
        "results": run.results,
        "created_at": run.created_at.isoformat() if run.created_at else None,
    }


@admin_router.post("/evals/run", dependencies=_OP_DEP)
async def api_run_eval(
    data: EvalRunRequest,
    session: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    res = await run_eval_manifest(data.model_dump(), manifest_path="api", session=session)
    await session.commit()
    return res


# --- Phase 3: Tool Permissions Policy & Audit Events ---
class ToolPolicyUpdateRequest(BaseModel):
    allowlist: list[str] = Field(default_factory=list)
    denylist: list[str] = Field(default_factory=list)
    require_approval: list[str] = Field(default_factory=list)
    prompt_injection_action: Literal["off", "warn", "block"] = "warn"
    pii_guard_mode: Literal["off", "redact", "block"] = "off"


@admin_router.get("/governance/tool-policy")
async def api_get_tool_policy(session: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    return await protection_engine.get_tool_policy(session)


@admin_router.put("/governance/tool-policy", dependencies=_ADMIN_DEP)
async def api_update_tool_policy(
    data: ToolPolicyUpdateRequest,
    request: Request,
    session: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    saved = await protection_engine.save_tool_policy(session, data.model_dump())
    principal = get_current_principal(request)
    await record_audit_event(
        session,
        event_type="policy_change",
        resource_type="tool_policy",
        action="update",
        outcome="applied",
        actor_subject=principal.subject,
        actor_role=principal.role,
        tenant_id=principal.tenant_id,
        details=saved,
    )
    await session.commit()
    return saved


@admin_router.get("/audit-events")
async def api_list_audit_events(
    request: Request,
    event_type: str | None = Query(None),
    tenant_id: str | None = Query(None),
    limit: int = Query(100, ge=1, le=500),
    session: AsyncSession = Depends(get_db),
) -> list[dict[str, Any]]:
    scoped_tenant = _scoped_tenant(get_current_principal(request))
    if scoped_tenant and tenant_id and tenant_id != scoped_tenant:
        raise HTTPException(status_code=403, detail="Cross-tenant audit query forbidden")
    effective_tenant = scoped_tenant or tenant_id
    return await list_audit_events(session, event_type=event_type, tenant_id=effective_tenant, limit=limit)


# --- Phase 4: MCP Registry, Discovery, Governed Execution & Project Import/Export ---
class MCPServerCreateRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=100)
    transport: Literal["http", "stdio"] = "http"
    endpoint: str = Field(..., min_length=1, max_length=500)
    enabled: bool = True


class MCPToolCallRequest(BaseModel):
    tool_name: str = Field(..., min_length=1, max_length=120)
    arguments: dict[str, Any] = Field(default_factory=dict)
    session_tag: str | None = Field(None, max_length=100)
    hitl_wait_seconds: float = Field(0.0, ge=0.0, le=300.0)


class ProjectImportRequest(BaseModel):
    content: str = Field(..., min_length=2, max_length=500_000)
    format: Literal["yaml", "json"] = "yaml"


@admin_router.get("/mcp/servers")
async def api_list_mcp_servers(session: AsyncSession = Depends(get_db)) -> list[dict[str, Any]]:
    return await mcp_manager.list_servers(session)


@admin_router.post("/mcp/servers", status_code=201, dependencies=_ADMIN_DEP)
async def api_create_mcp_server(
    data: MCPServerCreateRequest,
    request: Request,
    session: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    try:
        srv = await mcp_manager.register_server(
            session, name=data.name.strip(), transport=data.transport, endpoint=data.endpoint, enabled=data.enabled
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    principal = get_current_principal(request)
    await record_audit_event(
        session,
        event_type="policy_change",
        resource_type="mcp_server",
        resource_id=srv.id,
        action="register",
        outcome="applied",
        actor_subject=principal.subject,
        actor_role=principal.role,
        details={"name": srv.name, "transport": srv.transport},
    )
    await session.commit()
    return mcp_manager.serialize_server(srv)


@admin_router.delete("/mcp/servers/{server_id}", status_code=204, dependencies=_ADMIN_DEP)
async def api_delete_mcp_server(server_id: str, session: AsyncSession = Depends(get_db)) -> None:
    srv = await session.get(MCPServer, server_id)
    if not srv:
        raise HTTPException(status_code=404, detail="MCP server not found")
    await session.delete(srv)
    await session.commit()


@admin_router.post("/mcp/servers/{server_id}/discover", dependencies=_OP_DEP)
async def api_discover_mcp_server(server_id: str, session: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    try:
        res = await mcp_manager.discover_server(session, server_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    await session.commit()
    return res


@admin_router.post("/mcp/servers/{server_id}/call", dependencies=_OP_DEP)
async def api_call_mcp_tool(
    server_id: str,
    data: MCPToolCallRequest,
    request: Request,
    session: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    principal = get_current_principal(request)
    try:
        res = await mcp_manager.call_tool(
            session,
            server_id=server_id,
            tool_name=data.tool_name,
            arguments=data.arguments,
            actor_subject=principal.subject,
            session_tag=data.session_tag,
            tenant_id=principal.tenant_id,
            hitl_wait_seconds=data.hitl_wait_seconds,
        )
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except PermissionError as exc:
        await session.commit()
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    await session.commit()
    return res


@admin_router.get("/projects/export", dependencies=_ADMIN_DEP)
async def api_export_project(
    name: str = Query("tokenguard-project"),
    session: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    return await export_project_bundle(session, project_name=name)


@admin_router.post("/projects/import", dependencies=_ADMIN_DEP)
async def api_import_project(
    data: ProjectImportRequest,
    request: Request,
    session: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    principal = get_current_principal(request)
    try:
        bundle = parse_project_bundle(data.content, fmt=data.format)
        res = await import_project_bundle(session, bundle, actor_subject=principal.subject)
    except (TypeError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    await session.commit()
    return res


# --- Phase 7 (0.4.0): Virtual Keys, Prompt Registry, Trace Scores/Datasets & Unified MCP Config ---
class VirtualKeyCreateRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=120)
    tenant_id: str = Field("default", min_length=1, max_length=100)
    allowed_models: list[str] = Field(default_factory=list)
    max_budget_usd: float | None = Field(None, ge=0.0)
    budget_fallback_model: str | None = Field(None, max_length=120)
    rpm_limit: int | None = Field(None, ge=1, le=100000)
    tpm_limit: int | None = Field(None, ge=1, le=10000000)
    expires_in_days: int | None = Field(None, ge=1, le=3650)


class PromptCreateRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=120)
    template_text: str = Field(..., min_length=1, max_length=65536)
    system_text: str | None = Field(None, max_length=32768)
    label: str | None = Field(None, max_length=60)
    commit_message: str | None = Field(None, max_length=300)


class PromptRenderRequest(BaseModel):
    label: str | None = Field(None, max_length=60)
    version: int | None = Field(None, ge=1)
    variables: dict[str, Any] = Field(default_factory=dict)


class TraceScoreCreateRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=100)
    value: float = Field(..., ge=-1000.0, le=1000.0)
    label: str | None = Field(None, max_length=60)
    comment: str | None = Field(None, max_length=1000)


class DatasetCreateRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=120)
    description: str | None = Field(None, max_length=500)


class TraceToDatasetRequest(BaseModel):
    dataset_name: str = Field(..., min_length=1, max_length=120)
    assertions: dict[str, Any] = Field(default_factory=dict)


class DatasetRunRequest(BaseModel):
    target_model: str = Field("tg-mock", min_length=1, max_length=120)


@admin_router.get("/virtual-keys")
async def api_list_virtual_keys(request: Request, session: AsyncSession = Depends(get_db)) -> list[dict[str, Any]]:
    scoped_tenant = _scoped_tenant(get_current_principal(request))
    return await virtual_key_manager.list_keys(session, tenant_id=scoped_tenant)


@admin_router.post("/virtual-keys", status_code=201, dependencies=_ADMIN_DEP)
async def api_create_virtual_key(
    data: VirtualKeyCreateRequest,
    request: Request,
    session: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    principal = get_current_principal(request)
    scoped_tenant = _scoped_tenant(principal)
    if scoped_tenant and data.tenant_id not in ("default", scoped_tenant):
        raise HTTPException(status_code=403, detail="Cannot create virtual key for another tenant")
    effective_tenant = scoped_tenant or data.tenant_id
    created = await virtual_key_manager.create_key(
        session,
        name=data.name,
        tenant_id=effective_tenant,
        allowed_models=data.allowed_models,
        max_budget_usd=data.max_budget_usd,
        budget_fallback_model=data.budget_fallback_model,
        rpm_limit=data.rpm_limit,
        tpm_limit=data.tpm_limit,
        expires_in_days=data.expires_in_days,
    )
    await record_audit_event(
        session,
        event_type="virtual_key",
        resource_type="virtual_key",
        resource_id=str(created["id"]),
        action="create",
        outcome="created",
        actor_subject=principal.subject,
        actor_role=principal.role,
        tenant_id=effective_tenant,
        details={"name": data.name, "key_prefix": created["key_prefix"]},
    )
    await session.commit()
    return created


@admin_router.post("/virtual-keys/{key_id}/revoke", dependencies=_ADMIN_DEP)
async def api_revoke_virtual_key(
    key_id: str,
    request: Request,
    session: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    principal = get_current_principal(request)
    try:
        ok = await virtual_key_manager.revoke_key(session, key_id, tenant_id=_scoped_tenant(principal))
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    if not ok:
        raise HTTPException(status_code=404, detail="Virtual key not found")
    await record_audit_event(
        session,
        event_type="virtual_key",
        resource_type="virtual_key",
        resource_id=key_id,
        action="revoke",
        outcome="revoked",
        actor_subject=principal.subject,
        actor_role=principal.role,
        tenant_id=principal.tenant_id,
    )
    await session.commit()
    return {"id": key_id, "revoked": True}


@admin_router.delete("/virtual-keys/{key_id}", status_code=204, dependencies=_ADMIN_DEP)
async def api_delete_virtual_key(
    key_id: str,
    request: Request,
    session: AsyncSession = Depends(get_db),
) -> None:
    principal = get_current_principal(request)
    try:
        ok = await virtual_key_manager.delete_key(session, key_id, tenant_id=_scoped_tenant(principal))
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    if not ok:
        raise HTTPException(status_code=404, detail="Virtual key not found")
    await session.commit()


@admin_router.get("/prompts")
async def api_list_prompts(
    name: str | None = Query(None),
    session: AsyncSession = Depends(get_db),
) -> list[dict[str, Any]]:
    return await prompt_manager.list_prompts(session, name=name)


@admin_router.post("/prompts", status_code=201, dependencies=_OP_DEP)
async def api_create_prompt(
    data: PromptCreateRequest,
    session: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    created = await prompt_manager.create_version(
        session,
        name=data.name,
        template_text=data.template_text,
        system_text=data.system_text,
        label=data.label,
        commit_message=data.commit_message,
    )
    await session.commit()
    return created


@admin_router.post("/prompts/{name}/render", dependencies=_OP_DEP)
async def api_render_prompt(
    name: str,
    data: PromptRenderRequest,
    session: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    try:
        messages, pt = await prompt_manager.render_messages(
            session,
            name=name,
            variables=data.variables,
            label=data.label,
            version=data.version,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {
        "name": pt.name,
        "version": pt.version,
        "label": pt.label,
        "messages": messages,
    }


@admin_router.get("/traces/{trace_id}/scores")
async def api_list_trace_scores(
    trace_id: str,
    request: Request,
    session: AsyncSession = Depends(get_db),
) -> list[dict[str, Any]]:
    scoped_tenant = _scoped_tenant(get_current_principal(request))
    try:
        return await list_trace_scores(session, trace_id, tenant_id=scoped_tenant)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@admin_router.post("/traces/{trace_id}/scores", status_code=201, dependencies=_OP_DEP)
async def api_add_trace_score(
    trace_id: str,
    data: TraceScoreCreateRequest,
    request: Request,
    session: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    principal = get_current_principal(request)
    try:
        sc = await add_trace_score(
            session,
            trace_id=trace_id,
            name=data.name,
            value=data.value,
            label=data.label,
            comment=data.comment,
            source=principal.subject,
            tenant_id=_scoped_tenant(principal),
        )
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    await session.commit()
    return sc


@admin_router.get("/datasets")
async def api_list_datasets(request: Request, session: AsyncSession = Depends(get_db)) -> list[dict[str, Any]]:
    return await list_datasets(session, tenant_id=_scoped_tenant(get_current_principal(request)))


@admin_router.post("/datasets", status_code=201, dependencies=_OP_DEP)
async def api_create_dataset(
    data: DatasetCreateRequest,
    request: Request,
    session: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    principal = get_current_principal(request)
    try:
        ds = await create_dataset(
            session,
            name=data.name,
            description=data.description,
            tenant_id=principal.tenant_id,
        )
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    await session.commit()
    return ds


@admin_router.post("/traces/{trace_id}/dataset", status_code=201, dependencies=_OP_DEP)
async def api_add_trace_to_dataset(
    trace_id: str,
    data: TraceToDatasetRequest,
    request: Request,
    session: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    principal = get_current_principal(request)
    try:
        added = await add_trace_to_dataset(
            session,
            trace_id=trace_id,
            dataset_name=data.dataset_name,
            assertions=data.assertions,
            tenant_id=principal.tenant_id,
        )
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    await session.commit()
    return added


@admin_router.post("/datasets/{dataset_id}/run", dependencies=_OP_DEP)
async def api_run_dataset_eval(
    dataset_id: str,
    request: Request,
    data: DatasetRunRequest | None = Body(default=None),
    session: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    req = data or DatasetRunRequest(target_model="tg-mock")
    try:
        res = await run_dataset_evaluation(
            session,
            dataset_id=dataset_id,
            target_model=req.target_model,
            tenant_id=_scoped_tenant(get_current_principal(request)),
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    await session.commit()
    return res


@admin_router.get("/mcp/client-config")
async def api_mcp_client_config(request: Request) -> dict[str, Any]:
    base_url = str(request.base_url).rstrip("/")
    return build_mcp_client_config(base_url=base_url)


router.include_router(admin_router)
