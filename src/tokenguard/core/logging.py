"""TokenGuard structured logging configuration."""

from __future__ import annotations

import logging
import sys
from typing import Any

import structlog
from structlog.types import EventDict, WrappedLogger

from tokenguard.config.settings import get_settings


def redact_secrets(logger: WrappedLogger, method_name: str, event_dict: EventDict) -> EventDict:
    """Redact sensitive fields from log events."""
    settings = get_settings()
    sensitive = set(settings.security.redact_sensitive_fields)

    def _redact(obj: Any, path: str = "") -> Any:
        if isinstance(obj, dict):
            result = {}
            for k, v in obj.items():
                key_lower = k.lower()
                if any(s in key_lower for s in sensitive):
                    result[k] = "***REDACTED***"
                else:
                    result[k] = _redact(v, f"{path}.{k}")
            return result
        elif isinstance(obj, list):
            return [_redact(item, f"{path}[]") for item in obj]
        return obj

    # Redact common fields
    for key in list(event_dict.keys()):
        if any(s in key.lower() for s in sensitive):
            event_dict[key] = "***REDACTED***"

    # Redact nested structures
    for key in ("request_headers", "request_body", "response_headers", "metadata"):
        if key in event_dict:
            event_dict[key] = _redact(event_dict[key], key)

    return event_dict


def add_correlation_id(logger: WrappedLogger, method_name: str, event_dict: EventDict) -> EventDict:
    """Add correlation ID from request context if available."""
    from tokenguard.core.context import get_request_context

    ctx = get_request_context()
    if ctx and ctx.correlation_id:
        event_dict["correlation_id"] = ctx.correlation_id
    return event_dict


def setup_logging() -> None:
    """Configure structured logging."""
    settings = get_settings()

    # Standard library logging
    logging.basicConfig(
        format="%(message)s",
        stream=sys.stdout,
        level=getattr(logging, settings.logging.level),
    )

    # Structlog processors
    processors = [
        structlog.contextvars.merge_contextvars,
        structlog.processors.add_log_level,
        structlog.processors.TimeStamper(fmt="iso", utc=True),
        add_correlation_id,
        redact_secrets,
        structlog.processors.StackInfoRenderer(),
        structlog.processors.format_exc_info,
    ]

    if settings.logging.format == "json":
        processors.append(structlog.processors.JSONRenderer())
    else:
        processors.append(structlog.dev.ConsoleRenderer(colors=True))

    structlog.configure(
        processors=processors,
        wrapper_class=structlog.make_filtering_bound_logger(getattr(logging, settings.logging.level)),
        context_class=dict,
        logger_factory=structlog.PrintLoggerFactory(file=sys.stdout),
        cache_logger_on_first_use=True,
    )


def get_logger(name: str) -> structlog.BoundLogger:
    """Get a structured logger."""
    return structlog.get_logger(name)