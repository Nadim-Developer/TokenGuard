# Custom Provider Plugin Guide

TokenGuard supports custom upstream adapters implementing `ProviderPluginProtocol` (`src/tokenguard/providers/plugin.py`):

```python
from tokenguard.providers.plugin import PluginMetadata, ProviderPluginProtocol, plugin_manager
from tokenguard.providers.openai_compatible import OpenAICompatibleAdapter


class MyCompanyPlugin:
    metadata = PluginMetadata(
        name="my-company-llm",
        provider_type="custom",
        version="1.0.0",
        description="Custom OpenAI-compatible gateway adapter",
    )

    class _Adapter(OpenAICompatibleAdapter):
        pass

    def build_adapter_class(self):
        return self._Adapter


plugin_manager.register_plugin(MyCompanyPlugin())
```

## Guarantees & Failure Isolation
- `validate_plugin_metadata()` verifies `ProviderPluginProtocol` conformance, non-empty metadata, and `issubclass(..., ProviderAdapter)`.
- `plugin_manager.register_plugin()` isolates invalid/crashing plugins by raising `PluginLoadError` without disrupting core proxy traffic.
- Registered plugins can be inspected via `GET /api/v1/plugins`.
