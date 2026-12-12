"""TokenGuard database models (SQLAlchemy 2.x DeclarativeBase ORM)."""

from __future__ import annotations

import enum
import uuid
from datetime import datetime
from decimal import Decimal
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Enum,
    ForeignKey,
    Index,
    Integer,
    Numeric,
    String,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


class Base(DeclarativeBase):
    """Base class for all ORM models."""


class ProviderStatus(str, enum.Enum):
    """Provider connection status."""

    ACTIVE = "active"
    INACTIVE = "inactive"
    ERROR = "error"
    TESTING = "testing"


class ProviderType(str, enum.Enum):
    """Supported provider types."""

    OPENAI = "openai"
    ANTHROPIC = "anthropic"
    AZURE_OPENAI = "azure_openai"
    OPENROUTER = "openrouter"
    OLLAMA = "ollama"
    MOCK = "mock"
    CUSTOM = "custom"


class RequestStatus(str, enum.Enum):
    """Request processing status."""

    RECEIVED = "received"
    VALIDATING = "validating"
    ROUTING = "routing"
    OPTIMIZING = "optimizing"
    CACHE_CHECK = "cache_check"
    FORWARDING = "forwarding"
    CACHED = "cached"
    DETERMINISTIC = "deterministic"
    STREAMING = "streaming"
    COMPLETED = "completed"
    FAILED = "failed"
    BLOCKED = "blocked"
    PAUSED = "paused"
    TIMEOUT = "timeout"


class ProtectionAction(str, enum.Enum):
    """Protection engine actions."""

    OBSERVE = "observe"
    WARN = "warn"
    THROTTLE = "throttle"
    PAUSE = "pause"
    BLOCK = "block"
    REQUIRE_APPROVAL = "require_approval"


class CacheStatus(str, enum.Enum):
    """Cache operation status."""

    HIT = "hit"
    MISS = "miss"
    BYPASS = "bypass"
    INELIGIBLE = "ineligible"
    EXPIRED = "expired"
    ERROR = "error"


class RoutingDecision(str, enum.Enum):
    """Routing decision types."""

    PASSTHROUGH = "passthrough"
    ROUTED = "routed"
    FALLBACK = "fallback"
    PINNED = "pinned"
    ERROR = "error"


class Provider(Base):
    """Model provider configuration."""

    __tablename__ = "providers"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    name: Mapped[str] = mapped_column(String(100), unique=True, nullable=False, index=True)
    type: Mapped[ProviderType] = mapped_column(Enum(ProviderType), nullable=False, default=ProviderType.CUSTOM)
    base_url: Mapped[str] = mapped_column(String(500), nullable=False)
    auth_ref: Mapped[str | None] = mapped_column(String(100), nullable=True, comment="Reference to secure key storage")
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    status: Mapped[ProviderStatus] = mapped_column(
        Enum(ProviderStatus), default=ProviderStatus.INACTIVE, nullable=False
    )
    capabilities: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    timeout_seconds: Mapped[int] = mapped_column(Integer, default=60, nullable=False)
    max_retries: Mapped[int] = mapped_column(Integer, default=2, nullable=False)
    priority: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    config: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False
    )
    last_tested_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)

    models: Mapped[list[Model]] = relationship("Model", back_populates="provider", cascade="all, delete-orphan")

    __table_args__ = (Index("ix_providers_enabled_status", "enabled", "status"),)


class Model(Base):
    """Model metadata and capabilities."""

    __tablename__ = "models"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    provider_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("providers.id", ondelete="CASCADE"), nullable=False, index=True
    )
    model_name: Mapped[str] = mapped_column(String(200), nullable=False)
    display_name: Mapped[str | None] = mapped_column(String(200), nullable=True)
    capabilities: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    context_limit: Mapped[int] = mapped_column(Integer, default=4096, nullable=False)
    max_output_tokens: Mapped[int | None] = mapped_column(Integer, nullable=True)
    supports_streaming: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    supports_tools: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    supports_vision: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    supports_json_mode: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    pricing: Mapped[dict[str, Any]] = mapped_column(
        JSON, default=dict, nullable=False, comment="Input/output pricing per 1M tokens"
    )
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    deprecated: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False
    )

    provider: Mapped[Provider] = relationship("Provider", back_populates="models")

    __table_args__ = (
        UniqueConstraint("provider_id", "model_name", name="uq_provider_model"),
        Index("ix_models_enabled_provider", "enabled", "provider_id"),
    )


class RoutingPolicy(Base):
    """Routing policy configuration."""

    __tablename__ = "routing_policies"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    name: Mapped[str] = mapped_column(String(100), unique=True, nullable=False, index=True)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    conditions: Mapped[dict[str, Any]] = mapped_column(
        JSON, default=dict, nullable=False, comment="Routing conditions (task_type, context_length, etc.)"
    )
    candidates: Mapped[list[dict[str, Any]]] = mapped_column(
        JSON, default=list, nullable=False, comment="Ordered list of model/provider candidates"
    )
    fallback_rules: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    priority: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False
    )


class RequestRecord(Base):
    """Request processing record for analytics."""

    __tablename__ = "request_records"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    correlation_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    session_tag: Mapped[str | None] = mapped_column(String(100), nullable=True, index=True)
    agent_tag: Mapped[str | None] = mapped_column(String(100), nullable=True, index=True)
    tenant_id: Mapped[str] = mapped_column(
        String(64), default="default", server_default="default", nullable=False, index=True
    )

    # Request info
    requested_model: Mapped[str | None] = mapped_column(String(200), nullable=True)
    selected_model: Mapped[str | None] = mapped_column(String(200), nullable=True)
    selected_provider_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("providers.id", ondelete="SET NULL"), nullable=True, index=True
    )
    request_path: Mapped[str] = mapped_column(String(200), nullable=False)
    request_method: Mapped[str] = mapped_column(String(10), nullable=False)

    # Status and timing
    status: Mapped[RequestStatus] = mapped_column(
        Enum(RequestStatus), default=RequestStatus.RECEIVED, nullable=False, index=True
    )
    routing_decision: Mapped[RoutingDecision | None] = mapped_column(Enum(RoutingDecision), nullable=True)
    started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False, index=True
    )
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    latency_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)
    upstream_latency_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)

    # Token usage
    prompt_tokens: Mapped[int | None] = mapped_column(Integer, nullable=True)
    completion_tokens: Mapped[int | None] = mapped_column(Integer, nullable=True)
    total_tokens: Mapped[int | None] = mapped_column(Integer, nullable=True)
    cached_tokens: Mapped[int | None] = mapped_column(Integer, nullable=True)

    # Cost estimation
    estimated_cost_usd: Mapped[Decimal | None] = mapped_column(Numeric(10, 6), nullable=True)
    pricing_version: Mapped[str | None] = mapped_column(String(50), nullable=True)

    # Cache
    cache_status: Mapped[CacheStatus | None] = mapped_column(Enum(CacheStatus), nullable=True)
    cache_key_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)

    # Optimization
    optimization_applied: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    optimization_details: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)

    # Protection
    protection_triggered: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    protection_action: Mapped[ProtectionAction | None] = mapped_column(Enum(ProtectionAction), nullable=True)
    protection_details: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)

    # Error info
    error_code: Mapped[str | None] = mapped_column(String(50), nullable=True)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)

    # Metadata
    request_metadata: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    response_metadata: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)

    selected_provider: Mapped[Provider | None] = relationship("Provider")

    __table_args__ = (
        Index("ix_request_records_started_status", "started_at", "status"),
        Index("ix_request_records_session_model", "session_tag", "selected_model"),
        Index("ix_request_records_provider_started", "selected_provider_id", "started_at"),
    )


class UsageEstimate(Base):
    """Cost estimation records."""

    __tablename__ = "usage_estimates"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    request_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("request_records.id", ondelete="CASCADE"), nullable=False, index=True
    )
    input_tokens: Mapped[int] = mapped_column(Integer, nullable=False)
    output_tokens: Mapped[int] = mapped_column(Integer, nullable=False)
    input_price_per_million: Mapped[Decimal] = mapped_column(Numeric(10, 4), nullable=False)
    output_price_per_million: Mapped[Decimal] = mapped_column(Numeric(10, 4), nullable=False)
    estimated_cost_usd: Mapped[Decimal] = mapped_column(Numeric(10, 6), nullable=False)
    pricing_source: Mapped[str] = mapped_column(String(100), nullable=False, comment="Source of pricing data")
    pricing_date: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, comment="Date pricing was retrieved"
    )
    estimate_quality: Mapped[str] = mapped_column(
        String(20), default="estimated", nullable=False, comment="observed|estimated|approximate"
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)

    __table_args__ = (Index("ix_usage_estimates_request", "request_id"),)


class ProtectionEvent(Base):
    """Agent protection events."""

    __tablename__ = "protection_events"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    request_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("request_records.id", ondelete="SET NULL"), nullable=True, index=True
    )
    session_tag: Mapped[str | None] = mapped_column(String(100), nullable=True, index=True)
    agent_tag: Mapped[str | None] = mapped_column(String(100), nullable=True, index=True)
    tenant_id: Mapped[str] = mapped_column(
        String(64), default="default", server_default="default", nullable=False, index=True
    )

    signal_type: Mapped[str] = mapped_column(
        String(50), nullable=False, comment="loop|retry|token_volume|budget|frequency"
    )
    threshold_value: Mapped[Decimal] = mapped_column(Numeric(10, 2), nullable=False)
    actual_value: Mapped[Decimal] = mapped_column(Numeric(10, 2), nullable=False)
    action: Mapped[ProtectionAction] = mapped_column(Enum(ProtectionAction), nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    details: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)

    resolved: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    resolved_by: Mapped[str | None] = mapped_column(String(100), nullable=True)
    resolution_action: Mapped[str | None] = mapped_column(String(50), nullable=True)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False, index=True
    )

    __table_args__ = (Index("ix_protection_events_session_created", "session_tag", "created_at"),)


class CacheEntry(Base):
    """Cache metadata entries."""

    __tablename__ = "cache_entries"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    key_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    scope: Mapped[str] = mapped_column(String(100), nullable=False, default="global", index=True)
    model_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("models.id", ondelete="SET NULL"), nullable=True, index=True
    )
    policy_version: Mapped[str | None] = mapped_column(String(50), nullable=True)

    # Request fingerprint components
    request_method: Mapped[str] = mapped_column(String(10), nullable=False)
    request_path: Mapped[str] = mapped_column(String(200), nullable=False)
    request_body_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    relevant_params_hash: Mapped[str] = mapped_column(String(64), nullable=False)

    # Response reference
    response_status: Mapped[int] = mapped_column(Integer, nullable=False)
    response_body_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    response_headers_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)

    # Metrics
    hit_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    last_hit_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    token_count: Mapped[int | None] = mapped_column(Integer, nullable=True)
    estimated_cost_saved_usd: Mapped[Decimal | None] = mapped_column(Numeric(10, 6), nullable=True)

    # Lifecycle
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True, index=True)
    invalidated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    invalidation_reason: Mapped[str | None] = mapped_column(String(100), nullable=True)

    __table_args__ = (
        Index("ix_cache_entries_scope_expires", "scope", "expires_at"),
        Index("ix_cache_entries_model_created", "model_id", "created_at"),
    )


class Setting(Base):
    """Application settings."""

    __tablename__ = "settings"

    key: Mapped[str] = mapped_column(String(100), primary_key=True)
    value: Mapped[str] = mapped_column(Text, nullable=False)
    value_type: Mapped[str] = mapped_column(
        String(20), default="string", nullable=False, comment="string|int|float|bool|json"
    )
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    is_secret: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False
    )


class AgentSession(Base):
    """Agent session tracking."""

    __tablename__ = "agent_sessions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    session_tag: Mapped[str] = mapped_column(String(100), unique=True, nullable=False, index=True)
    source_adapter: Mapped[str | None] = mapped_column(String(100), nullable=True)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    ended_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    # Aggregated metrics
    total_requests: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    total_prompt_tokens: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    total_completion_tokens: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    total_estimated_cost_usd: Mapped[Decimal] = mapped_column(Numeric(10, 6), default=0, nullable=False)
    cache_hits: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    protection_events: Mapped[int] = mapped_column(Integer, default=0, nullable=False)

    # Policy state
    active_policy: Mapped[str | None] = mapped_column(String(100), nullable=True)
    budget_limit_usd: Mapped[Decimal | None] = mapped_column(Numeric(10, 6), nullable=True)
    budget_warned: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    budget_exceeded: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)

    session_metadata: Mapped[dict[str, Any]] = mapped_column("metadata", JSON, default=dict, nullable=False)


class TraceRecord(Base):
    """Correlated request trace metadata and optional redacted capture."""

    __tablename__ = "traces"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    correlation_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    session_tag: Mapped[str | None] = mapped_column(String(100), nullable=True, index=True)
    agent_tag: Mapped[str | None] = mapped_column(String(100), nullable=True, index=True)
    tenant_id: Mapped[str] = mapped_column(String(64), default="default", nullable=False, index=True)
    parent_trace_id: Mapped[str | None] = mapped_column(String(36), nullable=True, index=True)
    replay_source_trace_id: Mapped[str | None] = mapped_column(String(36), nullable=True, index=True)

    request_method: Mapped[str] = mapped_column(String(10), default="POST", nullable=False)
    request_path: Mapped[str] = mapped_column(String(500), default="/v1/chat/completions", nullable=False)
    requested_model: Mapped[str | None] = mapped_column(String(200), nullable=True, index=True)
    selected_model: Mapped[str | None] = mapped_column(String(200), nullable=True)
    provider_name: Mapped[str | None] = mapped_column(String(100), nullable=True)
    routing_decision: Mapped[str | None] = mapped_column(String(50), nullable=True)
    status: Mapped[str] = mapped_column(String(30), default="completed", nullable=False, index=True)
    status_code: Mapped[int] = mapped_column(Integer, default=200, nullable=False)
    latency_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)
    prompt_tokens: Mapped[int | None] = mapped_column(Integer, nullable=True)
    completion_tokens: Mapped[int | None] = mapped_column(Integer, nullable=True)
    total_tokens: Mapped[int | None] = mapped_column(Integer, nullable=True)
    estimated_cost_usd: Mapped[Decimal] = mapped_column(Numeric(10, 6), default=0, nullable=False)

    capture_mode: Mapped[str] = mapped_column(String(32), default="redacted_metadata", nullable=False)
    redacted_request: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    redacted_response: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False, index=True
    )

    spans: Mapped[list[TraceSpan]] = relationship(
        "TraceSpan", back_populates="trace", cascade="all, delete-orphan", order_by="TraceSpan.started_at"
    )


class TraceSpan(Base):
    """Individual span inside a TraceRecord (ingress, protection, cache, routing, provider, tool, mcp)."""

    __tablename__ = "trace_spans"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    trace_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("traces.id", ondelete="CASCADE"), nullable=False, index=True
    )
    parent_span_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    span_type: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    status: Mapped[str] = mapped_column(String(20), default="ok", nullable=False)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    ended_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    duration_ms: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    attributes: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)

    trace: Mapped[TraceRecord] = relationship("TraceRecord", back_populates="spans")


class EvalRun(Base):
    """Stored evaluation run outcome and assertion breakdown."""

    __tablename__ = "eval_runs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    suite_name: Mapped[str] = mapped_column(String(120), nullable=False, index=True)
    manifest_path: Mapped[str | None] = mapped_column(String(500), nullable=True)
    target_model: Mapped[str] = mapped_column(String(120), default="tg-mock", nullable=False)
    total_cases: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    passed_cases: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    failed_cases: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    total_tokens: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    total_cost_usd: Mapped[Decimal] = mapped_column(Numeric(10, 6), default=0, nullable=False)
    duration_ms: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    status: Mapped[str] = mapped_column(String(20), default="passed", nullable=False, index=True)
    results: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False, index=True
    )


class AuditEvent(Base):
    """Immutable security & governance audit log (zero plaintext secrets)."""

    __tablename__ = "audit_events"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    event_type: Mapped[str] = mapped_column(String(50), nullable=False, index=True)
    actor_subject: Mapped[str] = mapped_column(String(120), default="system", nullable=False)
    actor_role: Mapped[str] = mapped_column(String(32), default="admin", nullable=False)
    tenant_id: Mapped[str] = mapped_column(String(64), default="default", nullable=False, index=True)
    resource_type: Mapped[str] = mapped_column(String(64), nullable=False)
    resource_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    outcome: Mapped[str] = mapped_column(String(32), default="allowed", nullable=False, index=True)
    details: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False, index=True
    )


class MCPServer(Base):
    """Registered MCP server configuration, health, and discovered tools."""

    __tablename__ = "mcp_servers"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    name: Mapped[str] = mapped_column(String(100), unique=True, nullable=False, index=True)
    transport: Mapped[str] = mapped_column(String(20), default="http", nullable=False, comment="http|stdio")
    endpoint: Mapped[str] = mapped_column(String(500), nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    status: Mapped[str] = mapped_column(String(20), default="inactive", nullable=False)
    protocol_version: Mapped[str | None] = mapped_column(String(32), nullable=True)
    discovered_tools: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list, nullable=False)
    last_checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)


class VirtualKey(Base):
    """Scoped virtual proxy API key with spend cap, RPM/TPM limits, allowed models & fallback."""

    __tablename__ = "virtual_keys"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    name: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    key_prefix: Mapped[str] = mapped_column(String(24), nullable=False)
    key_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    tenant_id: Mapped[str] = mapped_column(String(64), default="default", nullable=False, index=True)
    allowed_models: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    max_budget_usd: Mapped[Decimal | None] = mapped_column(Numeric(10, 6), nullable=True)
    spend_usd: Mapped[Decimal] = mapped_column(Numeric(10, 6), default=0, nullable=False)
    budget_fallback_model: Mapped[str | None] = mapped_column(String(120), nullable=True)
    rpm_limit: Mapped[int | None] = mapped_column(Integer, nullable=True)
    tpm_limit: Mapped[int | None] = mapped_column(Integer, nullable=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    key_metadata: Mapped[dict[str, Any]] = mapped_column("metadata", JSON, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)


class PromptTemplate(Base):
    """Versioned prompt template with release labels and {{variable}} substitution."""

    __tablename__ = "prompt_templates"
    __table_args__ = (UniqueConstraint("name", "version", name="uq_prompt_name_version"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    name: Mapped[str] = mapped_column(String(120), nullable=False, index=True)
    version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    label: Mapped[str | None] = mapped_column(String(50), nullable=True, index=True)
    system_text: Mapped[str | None] = mapped_column(Text, nullable=True)
    template_text: Mapped[str] = mapped_column(Text, nullable=False)
    variables: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    commit_message: Mapped[str | None] = mapped_column(String(255), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)


class TraceScore(Base):
    """User feedback or automated evaluation score attached to a trace."""

    __tablename__ = "trace_scores"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    trace_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("traces.id", ondelete="CASCADE"), nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(String(80), nullable=False, index=True)
    value: Mapped[Decimal] = mapped_column(Numeric(8, 4), nullable=False)
    label: Mapped[str | None] = mapped_column(String(50), nullable=True)
    comment: Mapped[str | None] = mapped_column(Text, nullable=True)
    source: Mapped[str] = mapped_column(String(30), default="user", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)


class Dataset(Base):
    """Golden evaluation dataset curated from traces or uploaded test cases."""

    __tablename__ = "datasets"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    name: Mapped[str] = mapped_column(String(120), unique=True, nullable=False, index=True)
    tenant_id: Mapped[str] = mapped_column(
        String(64), default="default", server_default="default", nullable=False, index=True
    )
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)

    items: Mapped[list[DatasetItem]] = relationship(
        "DatasetItem", back_populates="dataset", cascade="all, delete-orphan"
    )


class DatasetItem(Base):
    """Individual golden test item inside a Dataset."""

    __tablename__ = "dataset_items"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    dataset_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("datasets.id", ondelete="CASCADE"), nullable=False, index=True
    )
    source_trace_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    input_messages: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list, nullable=False)
    expected_output: Mapped[str | None] = mapped_column(Text, nullable=True)
    assertions: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)

    dataset: Mapped[Dataset] = relationship("Dataset", back_populates="items")
