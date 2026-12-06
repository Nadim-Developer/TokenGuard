"""TokenGuard - AI Agent Optimization & Protection Platform."""

__version__ = "0.1.0"
__author__ = "TokenGuard Contributors"
__email__ = "tokenguard@example.com"

from .config.settings import get_settings, Settings
from .core.context import RequestContext, get_request_context, create_request_context
from .core.logging import get_logger, setup_logging
from .storage.database import get_session, init_database, close_database
from .storage.models import (
    Provider,
    Model,
    RoutingPolicy,
    RequestRecord,
    ProtectionEvent,
    CacheEntry,
    Setting,
    AgentSession,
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