"""TokenGuard database models."""

from __future__ import annotations

import enum
import uuid

from sqlalchemy import (
    JSON,
    Boolean,
    Column,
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
from sqlalchemy.orm import declarative_base, relationship

Base = declarative_base()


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

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    name = Column(String(100), unique=True, nullable=False, index=True)
    type = Column(Enum(ProviderType), nullable=False, default=ProviderType.CUSTOM)
    base_url = Column(String(500), nullable=False)
    auth_ref = Column(String(100), nullable=True, comment="Reference to secure key storage")
    enabled = Column(Boolean, default=True, nullable=False)
    status = Column(Enum(ProviderStatus), default=ProviderStatus.INACTIVE, nullable=False)
    capabilities = Column(JSON, default=dict, nullable=False)
    timeout_seconds = Column(Integer, default=60, nullable=False)
    max_retries = Column(Integer, default=2, nullable=False)
    priority = Column(Integer, default=0, nullable=False)
    config = Column(JSON, default=dict, nullable=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False)
    last_tested_at = Column(DateTime(timezone=True), nullable=True)
    last_error = Column(Text, nullable=True)

    models = relationship("Model", back_populates="provider", cascade="all, delete-orphan")

    __table_args__ = (Index("ix_providers_enabled_status", "enabled", "status"),)


class Model(Base):
    """Model metadata and capabilities."""

    __tablename__ = "models"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    provider_id = Column(String(36), ForeignKey("providers.id", ondelete="CASCADE"), nullable=False, index=True)
    model_name = Column(String(200), nullable=False)
    display_name = Column(String(200), nullable=True)
    capabilities = Column(JSON, default=dict, nullable=False)
    context_limit = Column(Integer, default=4096, nullable=False)
    max_output_tokens = Column(Integer, nullable=True)
    supports_streaming = Column(Boolean, default=True, nullable=False)
    supports_tools = Column(Boolean, default=False, nullable=False)
    supports_vision = Column(Boolean, default=False, nullable=False)
    supports_json_mode = Column(Boolean, default=False, nullable=False)
    pricing = Column(JSON, default=dict, nullable=False, comment="Input/output pricing per 1M tokens")
    enabled = Column(Boolean, default=True, nullable=False)
    deprecated = Column(Boolean, default=False, nullable=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False)

    provider = relationship("Provider", back_populates="models")

    __table_args__ = (
        UniqueConstraint("provider_id", "model_name", name="uq_provider_model"),
        Index("ix_models_enabled_provider", "enabled", "provider_id"),
    )


class RoutingPolicy(Base):
    """Routing policy configuration."""

    __tablename__ = "routing_policies"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    name = Column(String(100), unique=True, nullable=False, index=True)
    description = Column(Text, nullable=True)
    conditions = Column(
        JSON, default=dict, nullable=False, comment="Routing conditions (task_type, context_length, etc.)"
    )
    candidates = Column(JSON, default=list, nullable=False, comment="Ordered list of model/provider candidates")
    fallback_rules = Column(JSON, default=dict, nullable=False)
    enabled = Column(Boolean, default=True, nullable=False)
    priority = Column(Integer, default=0, nullable=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False)


class RequestRecord(Base):
    """Request processing record for analytics."""

    __tablename__ = "request_records"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    correlation_id = Column(String(64), unique=True, nullable=False, index=True)
    session_tag = Column(String(100), nullable=True, index=True)
    agent_tag = Column(String(100), nullable=True, index=True)

    # Request info
    requested_model = Column(String(200), nullable=True)
    selected_model = Column(String(200), nullable=True)
    selected_provider_id = Column(
        String(36), ForeignKey("providers.id", ondelete="SET NULL"), nullable=True, index=True
    )
    request_path = Column(String(200), nullable=False)
    request_method = Column(String(10), nullable=False)

    # Status and timing
    status = Column(Enum(RequestStatus), default=RequestStatus.RECEIVED, nullable=False, index=True)
    routing_decision = Column(Enum(RoutingDecision), nullable=True)
    started_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False, index=True)
    completed_at = Column(DateTime(timezone=True), nullable=True)
    latency_ms = Column(Integer, nullable=True)
    upstream_latency_ms = Column(Integer, nullable=True)

    # Token usage
    prompt_tokens = Column(Integer, nullable=True)
    completion_tokens = Column(Integer, nullable=True)
    total_tokens = Column(Integer, nullable=True)
    cached_tokens = Column(Integer, nullable=True)

    # Cost estimation
    estimated_cost_usd = Column(Numeric(10, 6), nullable=True)
    pricing_version = Column(String(50), nullable=True)

    # Cache
    cache_status = Column(Enum(CacheStatus), nullable=True)
    cache_key_hash = Column(String(64), nullable=True)

    # Optimization
    optimization_applied = Column(Boolean, default=False, nullable=False)
    optimization_details = Column(JSON, default=dict, nullable=False)

    # Protection
    protection_triggered = Column(Boolean, default=False, nullable=False)
    protection_action = Column(Enum(ProtectionAction), nullable=True)
    protection_details = Column(JSON, default=dict, nullable=False)

    # Error info
    error_code = Column(String(50), nullable=True)
    error_message = Column(Text, nullable=True)

    # Metadata
    request_metadata = Column(JSON, default=dict, nullable=False)
    response_metadata = Column(JSON, default=dict, nullable=False)

    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)

    selected_provider = relationship("Provider")

    __table_args__ = (
        Index("ix_request_records_started_status", "started_at", "status"),
        Index("ix_request_records_session_model", "session_tag", "selected_model"),
        Index("ix_request_records_provider_started", "selected_provider_id", "started_at"),
    )


class UsageEstimate(Base):
    """Cost estimation records."""

    __tablename__ = "usage_estimates"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    request_id = Column(String(36), ForeignKey("request_records.id", ondelete="CASCADE"), nullable=False, index=True)
    input_tokens = Column(Integer, nullable=False)
    output_tokens = Column(Integer, nullable=False)
    input_price_per_million = Column(Numeric(10, 4), nullable=False)
    output_price_per_million = Column(Numeric(10, 4), nullable=False)
    estimated_cost_usd = Column(Numeric(10, 6), nullable=False)
    pricing_source = Column(String(100), nullable=False, comment="Source of pricing data")
    pricing_date = Column(DateTime(timezone=True), nullable=False, comment="Date pricing was retrieved")
    estimate_quality = Column(String(20), default="estimated", nullable=False, comment="observed|estimated|approximate")
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)

    __table_args__ = (Index("ix_usage_estimates_request", "request_id"),)


class ProtectionEvent(Base):
    """Agent protection events."""

    __tablename__ = "protection_events"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    request_id = Column(String(36), ForeignKey("request_records.id", ondelete="SET NULL"), nullable=True, index=True)
    session_tag = Column(String(100), nullable=True, index=True)
    agent_tag = Column(String(100), nullable=True, index=True)

    signal_type = Column(String(50), nullable=False, comment="loop|retry|token_volume|budget|frequency")
    threshold_value = Column(Numeric(10, 2), nullable=False)
    actual_value = Column(Numeric(10, 2), nullable=False)
    action = Column(Enum(ProtectionAction), nullable=False)
    reason = Column(Text, nullable=False)
    details = Column(JSON, default=dict, nullable=False)

    resolved = Column(Boolean, default=False, nullable=False)
    resolved_at = Column(DateTime(timezone=True), nullable=True)
    resolved_by = Column(String(100), nullable=True)
    resolution_action = Column(String(50), nullable=True)

    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False, index=True)

    __table_args__ = (Index("ix_protection_events_session_created", "session_tag", "created_at"),)


class CacheEntry(Base):
    """Cache metadata entries."""

    __tablename__ = "cache_entries"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    key_hash = Column(String(64), unique=True, nullable=False, index=True)
    scope = Column(String(100), nullable=False, default="global", index=True)
    model_id = Column(String(36), ForeignKey("models.id", ondelete="SET NULL"), nullable=True, index=True)
    policy_version = Column(String(50), nullable=True)

    # Request fingerprint components
    request_method = Column(String(10), nullable=False)
    request_path = Column(String(200), nullable=False)
    request_body_hash = Column(String(64), nullable=False)
    relevant_params_hash = Column(String(64), nullable=False)

    # Response reference
    response_status = Column(Integer, nullable=False)
    response_body_hash = Column(String(64), nullable=False)
    response_headers_hash = Column(String(64), nullable=True)

    # Metrics
    hit_count = Column(Integer, default=0, nullable=False)
    last_hit_at = Column(DateTime(timezone=True), nullable=True)
    token_count = Column(Integer, nullable=True)
    estimated_cost_saved_usd = Column(Numeric(10, 6), nullable=True)

    # Lifecycle
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=True, index=True)
    invalidated_at = Column(DateTime(timezone=True), nullable=True)
    invalidation_reason = Column(String(100), nullable=True)

    __table_args__ = (
        Index("ix_cache_entries_scope_expires", "scope", "expires_at"),
        Index("ix_cache_entries_model_created", "model_id", "created_at"),
    )


class Setting(Base):
    """Application settings."""

    __tablename__ = "settings"

    key = Column(String(100), primary_key=True)
    value = Column(Text, nullable=False)
    value_type = Column(String(20), default="string", nullable=False, comment="string|int|float|bool|json")
    description = Column(Text, nullable=True)
    is_secret = Column(Boolean, default=False, nullable=False)
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False)


class AgentSession(Base):
    """Agent session tracking."""

    __tablename__ = "agent_sessions"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    session_tag = Column(String(100), unique=True, nullable=False, index=True)
    source_adapter = Column(String(100), nullable=True)
    started_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    ended_at = Column(DateTime(timezone=True), nullable=True)

    # Aggregated metrics
    total_requests = Column(Integer, default=0, nullable=False)
    total_prompt_tokens = Column(Integer, default=0, nullable=False)
    total_completion_tokens = Column(Integer, default=0, nullable=False)
    total_estimated_cost_usd = Column(Numeric(10, 6), default=0, nullable=False)
    cache_hits = Column(Integer, default=0, nullable=False)
    protection_events = Column(Integer, default=0, nullable=False)

    # Policy state
    active_policy = Column(String(100), nullable=True)
    budget_limit_usd = Column(Numeric(10, 6), nullable=True)
    budget_warned = Column(Boolean, default=False, nullable=False)
    budget_exceeded = Column(Boolean, default=False, nullable=False)

    session_metadata = Column("metadata", JSON, default=dict, nullable=False)
