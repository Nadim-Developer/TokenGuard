"""TokenGuard structured logging configuration."""

from __future__ import annotations

import logging
import logging.handlers
import sys
from typing import Any

import structlog
from structlog.types import EventDict, Processor, WrappedLogger

from tokenguard.config.settings import get_settings
from tokenguard.core.security import redact_secret_text, sanitize_log_text


def redact_secrets(logger: WrappedLogger, method_name: str, event_dict: EventDict) -> EventDict:
    """Redact sensitive fields from log events and guard against log injection."""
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
        if isinstance(obj, list):
            return [_redact(item, f"{path}[]") for item in obj]
        if isinstance(obj, str):
            redacted = redact_secret_text(obj)
            return sanitize_log_text(redacted, max_len=settings.security.max_request_body_log_chars) or ""
        return obj

    # Redact common fields
    for key in list(event_dict.keys()):
        if any(s in key.lower() for s in sensitive):
            event_dict[key] = "***REDACTED***"
        elif isinstance(event_dict[key], str):
            event_dict[key] = (
                sanitize_log_text(
                    redact_secret_text(event_dict[key]),
                    max_len=settings.security.max_request_body_log_chars,
                )
                or ""
            )

    # Redact nested structures
    for key in ("request_headers", "request_body", "response_headers", "metadata", "query_params"):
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

    handlers: list[logging.Handler] = [logging.StreamHandler(sys.stdout)]
    if settings.logging.file_enabled:
        settings.storage.logs_dir.mkdir(parents=True, exist_ok=True)
        log_file = settings.storage.logs_dir / "tokenguard.log"
        handlers.append(
            logging.handlers.RotatingFileHandler(
                log_file,
                maxBytes=settings.logging.file_max_size_mb * 1024 * 1024,
                backupCount=settings.logging.file_backup_count,
                encoding="utf-8",
            )
        )

    # Standard library logging
    logging.basicConfig(
        format="%(message)s",
        handlers=handlers,
        level=getattr(logging, settings.logging.level),
        force=True,
    )

    # Structlog processors
    processors: list[Processor] = [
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
        processors.append(structlog.dev.ConsoleRenderer(colors=not settings.logging.file_enabled))

    structlog.configure(
        processors=processors,
        wrapper_class=structlog.make_filtering_bound_logger(getattr(logging, settings.logging.level)),
        context_class=dict,
        logger_factory=structlog.stdlib.LoggerFactory(),
        cache_logger_on_first_use=False,
    )


def get_logger(name: str) -> structlog.BoundLogger:
    """Get a structured logger."""
    return structlog.get_logger(name)
