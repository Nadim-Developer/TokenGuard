"""TokenGuard core request context and correlation ID handling."""

from __future__ import annotations

import contextvars
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any


@dataclass
class RequestContext:
    """Request processing context passed through the pipeline."""

    correlation_id: str
    started_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    session_tag: str | None = None
    agent_tag: str | None = None
    client_ip: str | None = None
    user_agent: str | None = None

    # Request info
    method: str = ""
    path: str = ""
    requested_model: str | None = None
    request_headers: dict[str, str] = field(default_factory=dict)
    request_body: dict[str, Any] | None = None

    # Routing
    selected_provider_id: str | None = None
    selected_model: str | None = None
    routing_decision: str | None = None
    routing_reason: str | None = None

    # Optimization
    optimizations_applied: list[str] = field(default_factory=list)
    optimization_details: dict[str, Any] = field(default_factory=dict)
    original_token_estimate: int | None = None
    optimized_token_estimate: int | None = None

    # Cache
    cache_status: str | None = None
    cache_key_hash: str | None = None

    # Protection
    protection_triggered: bool = False
    protection_action: str | None = None
    protection_reason: str | None = None

    # Response
    status: str = "pending"
    response_status_code: int | None = None
    response_headers: dict[str, str] = field(default_factory=dict)
    response_body: dict[str, Any] | None = None
    prompt_tokens: int | None = None
    completion_tokens: int | None = None
    total_tokens: int | None = None
    cached_tokens: int | None = None
    latency_ms: int | None = None
    upstream_latency_ms: int | None = None

    # Error
    error_code: str | None = None
    error_message: str | None = None

    # Cost
    estimated_cost_usd: float | None = None
    pricing_version: str | None = None

    # Metadata
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary for logging/storage."""
        return {
            "correlation_id": self.correlation_id,
            "started_at": self.started_at.isoformat(),
            "session_tag": self.session_tag,
            "agent_tag": self.agent_tag,
            "client_ip": self.client_ip,
            "method": self.method,
            "path": self.path,
            "requested_model": self.requested_model,
            "selected_provider_id": self.selected_provider_id,
            "selected_model": self.selected_model,
            "routing_decision": self.routing_decision,
            "routing_reason": self.routing_reason,
            "optimizations_applied": self.optimizations_applied,
            "original_token_estimate": self.original_token_estimate,
            "optimized_token_estimate": self.optimized_token_estimate,
            "cache_status": self.cache_status,
            "protection_triggered": self.protection_triggered,
            "protection_action": self.protection_action,
            "protection_reason": self.protection_reason,
            "status": self.status,
            "response_status_code": self.response_status_code,
            "prompt_tokens": self.prompt_tokens,
            "completion_tokens": self.completion_tokens,
            "total_tokens": self.total_tokens,
            "cached_tokens": self.cached_tokens,
            "latency_ms": self.latency_ms,
            "upstream_latency_ms": self.upstream_latency_ms,
            "error_code": self.error_code,
            "error_message": self.error_message,
            "estimated_cost_usd": self.estimated_cost_usd,
            "pricing_version": self.pricing_version,
        }


# Context variable for request-scoped context
_request_context: contextvars.ContextVar[RequestContext | None] = contextvars.ContextVar(
    "request_context", default=None
)


def get_request_context() -> RequestContext | None:
    """Get current request context."""
    return _request_context.get()


def set_request_context(ctx: RequestContext) -> contextvars.Token:
    """Set request context and return token for reset."""
    return _request_context.set(ctx)


def reset_request_context(token: contextvars.Token) -> None:
    """Reset request context."""
    _request_context.reset(token)


def create_request_context(
    correlation_id: str | None = None,
    session_tag: str | None = None,
    agent_tag: str | None = None,
) -> RequestContext:
    """Create a new request context."""
    return RequestContext(
        correlation_id=correlation_id or str(uuid.uuid4())[:16],
        session_tag=session_tag,
        agent_tag=agent_tag,
    )