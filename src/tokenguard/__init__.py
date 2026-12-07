"""TokenGuard - AI Agent Optimization & Protection Platform."""

from ._version import __version__

__author__ = "TokenGuard Contributors"
__email__ = "maintainers@tokenguard.dev"

from .config.settings import Settings, get_settings
from .core.context import RequestContext, create_request_context, get_request_context
from .core.logging import get_logger, setup_logging
from .storage.database import close_database, get_session, init_database
from .storage.models import (
    AgentSession,
    CacheEntry,
    Model,
    ProtectionEvent,
    Provider,
    RequestRecord,
    RoutingPolicy,
    Setting,
)

__all__ = [
    "__version__",
    "get_settings",
    "Settings",
    "RequestContext",
    "get_request_context",
    "create_request_context",
    "get_logger",
    "setup_logging",
    "get_session",
    "init_database",
    "close_database",
    "Provider",
    "Model",
    "RoutingPolicy",
    "RequestRecord",
    "ProtectionEvent",
    "CacheEntry",
    "Setting",
    "AgentSession",
]
