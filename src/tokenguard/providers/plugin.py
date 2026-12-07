"""Extensible custom provider plugin protocol, validation, and failure isolation."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable

from tokenguard.core.logging import get_logger
from tokenguard.providers.base import ProviderAdapter, ProviderRequest, ProviderResponse, adapter_registry
from tokenguard.providers.openai_compatible import OpenAICompatibleAdapter

logger = get_logger(__name__)


@dataclass(frozen=True)
class PluginMetadata:
    """Validated metadata contract required for custom provider plugins."""

    name: str
    provider_type: str
    version: str
    description: str = ""


@runtime_checkable
class ProviderPluginProtocol(Protocol):
    """Protocol that third-party custom provider plugins must implement."""

    metadata: PluginMetadata

    def build_adapter_class(self) -> type[ProviderAdapter]:
        """Return the ProviderAdapter subclass to register."""


class PluginLoadError(ValueError):
    """Raised when a custom provider plugin fails metadata validation or safe loading."""


def validate_plugin_metadata(plugin: Any) -> PluginMetadata:
    """Validate plugin protocol compliance and metadata fields before registration."""
    if not isinstance(plugin, ProviderPluginProtocol):
        raise PluginLoadError("Plugin must implement ProviderPluginProtocol (metadata + build_adapter_class)")
    meta = plugin.metadata
    if not isinstance(meta, PluginMetadata):
        raise PluginLoadError("Plugin metadata must be a PluginMetadata instance")
    if not meta.name.strip() or not meta.provider_type.strip() or not meta.version.strip():
        raise PluginLoadError("Plugin metadata requires non-empty name, provider_type, and version")
    adapter_cls = plugin.build_adapter_class()
    if not isinstance(adapter_cls, type) or not issubclass(adapter_cls, ProviderAdapter):
        raise PluginLoadError("build_adapter_class() must return a ProviderAdapter subclass")
    return meta


class PluginRegistryManager:
    """Safely registers and isolates custom provider plugins without crashing core traffic."""

    def __init__(self) -> None:
        self._plugins: dict[str, PluginMetadata] = {}

    def register_plugin(self, plugin: Any) -> PluginMetadata:
        """Validate and register a plugin, isolating unexpected runtime errors."""
        try:
            meta = validate_plugin_metadata(plugin)
            adapter_cls = plugin.build_adapter_class()
            adapter_registry.register(meta.provider_type, adapter_cls)
            self._plugins[meta.provider_type] = meta
        except Exception as exc:
            logger.warning("Isolated failing provider plugin", error=str(exc))
            raise PluginLoadError(f"Failed loading provider plugin safely: {exc}") from exc
        else:
            return meta

    def list_plugins(self) -> list[dict[str, str]]:
        return [
            {
                "name": m.name,
                "provider_type": m.provider_type,
                "version": m.version,
                "description": m.description,
            }
            for m in self._plugins.values()
        ]


class SampleEchoProviderPlugin:
    """Reference custom provider plugin implementation for developer extensions."""

    metadata = PluginMetadata(
        name="sample-echo",
        provider_type="custom",
        version="0.2.0",
        description="Reference plugin wrapping OpenAICompatibleAdapter safely",
    )

    class _Adapter(OpenAICompatibleAdapter):
        def parse_response(self, response: Any) -> ProviderResponse:
            return super().parse_response(response)

        def prepare_request(self, request: ProviderRequest) -> Any:
            return super().prepare_request(request)

    def build_adapter_class(self) -> type[ProviderAdapter]:
        return self._Adapter


plugin_manager = PluginRegistryManager()
