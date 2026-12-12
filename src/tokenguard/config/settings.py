"""TokenGuard core configuration management."""

from __future__ import annotations

import ipaddress
from pathlib import Path
from typing import Any, Literal

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from tokenguard._version import __version__


class ProxySettings(BaseSettings):
    """Proxy server configuration."""

    model_config = SettingsConfigDict(env_prefix="TG_PROXY_", extra="ignore")

    host: str = "127.0.0.1"
    port: int = 8080
    workers: int = 1
    request_timeout_seconds: int = 120
    max_request_size_mb: int = 50
    enable_cors: bool = False
    cors_origins: list[str] = Field(default_factory=lambda: ["*"])
    correlation_header: str = "x-request-id"
    pass_through_mode: bool = True
    max_concurrent_requests: int = 64
    rate_limit_per_minute: int = 120


class DashboardSettings(BaseSettings):
    """Dashboard configuration."""

    model_config = SettingsConfigDict(env_prefix="TG_DASHBOARD_", extra="ignore")

    host: str = "127.0.0.1"
    port: int = 8081
    enabled: bool = True
    api_prefix: str = "/api/v1"
    static_files_path: str | None = None
    session_secret: str = Field(default="", description="Generated on first run if empty")


class DatabaseSettings(BaseSettings):
    """Database configuration."""

    model_config = SettingsConfigDict(env_prefix="TG_DB_", extra="ignore")

    url: str = "sqlite+aiosqlite:///./data/tokenguard.db"
    pool_size: int = 5
    max_overflow: int = 10
    echo: bool = False
    wal_mode: bool = True
    migration_dir: str = "alembic"


class StorageSettings(BaseSettings):
    """Storage paths configuration."""

    model_config = SettingsConfigDict(env_prefix="TG_STORAGE_", extra="ignore")

    data_dir: Path = Path("./data")
    cache_dir: Path = Path("./data/cache")
    logs_dir: Path = Path("./data/logs")
    exports_dir: Path = Path("./data/exports")
    max_cache_size_mb: int = 500
    default_cache_ttl_seconds: int = 3600

    @field_validator("data_dir", "cache_dir", "logs_dir", "exports_dir", mode="before")
    @classmethod
    def resolve_paths(cls, v: Any) -> Path:
        if isinstance(v, str):
            return Path(v).expanduser().resolve()
        return v


class SecuritySettings(BaseSettings):
    """Security configuration."""

    model_config = SettingsConfigDict(env_prefix="TG_SECURITY_", extra="ignore")

    bind_localhost_only: bool = True
    allow_public_bind_override: bool = False
    require_admin_auth: bool = True
    admin_token: str = ""
    master_key: str = ""
    allow_private_network_providers: bool = False
    allow_loopback_providers: bool = True
    trusted_proxies: list[str] = Field(default_factory=list)
    cookie_secure_mode: Literal["auto", "always", "never"] = "auto"
    session_ttl_seconds: int = 86400
    auth_max_failures_per_minute: int = 10
    auth_max_failures_global_per_minute: int = 60
    api_key_header: str = "authorization"
    mask_keys_in_logs: bool = True
    redact_sensitive_fields: list[str] = Field(
        default_factory=lambda: ["authorization", "api_key", "api-key", "x-api-key", "password", "secret", "token"]
    )
    request_id_header: str = "x-request-id"
    max_request_body_log_chars: int = 2000
    enable_debug_logging: bool = False


class LoggingSettings(BaseSettings):
    """Logging configuration."""

    model_config = SettingsConfigDict(env_prefix="TG_LOG_", extra="ignore")

    level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"
    format: Literal["json", "console"] = "console"
    file_enabled: bool = True
    file_max_size_mb: int = 10
    file_backup_count: int = 5
    structured: bool = True


class ProviderSettings(BaseSettings):
    """Provider defaults."""

    model_config = SettingsConfigDict(env_prefix="TG_PROVIDER_", extra="ignore")

    default_timeout_seconds: int = 60
    max_retries: int = 2
    retry_backoff_factor: float = 1.5
    retry_on_status: list[int] = Field(default_factory=lambda: [429, 500, 502, 503, 504])
    max_response_bytes: int = 25 * 1024 * 1024


class ProtectionSettings(BaseSettings):
    """Agent protection and HITL defaults."""

    model_config = SettingsConfigDict(env_prefix="TG_PROTECTION_", extra="ignore")

    hitl_wait_timeout_seconds: int = 0
    hitl_default_ttl_seconds: int = 3600


class CacheSettings(BaseSettings):
    """Exact and optional local-first semantic cache configuration."""

    model_config = SettingsConfigDict(env_prefix="TG_CACHE_", extra="ignore")

    semantic_enabled: bool = False
    semantic_similarity_threshold: float = 0.92
    semantic_max_entries_per_scope: int = 250


class OIDCSettings(BaseSettings):
    """Optional external OIDC/OAuth configuration for dashboard SSO."""

    model_config = SettingsConfigDict(env_prefix="TG_OIDC_", extra="ignore")

    enabled: bool = False
    issuer_url: str = ""
    client_id: str = ""
    client_secret: str = ""
    redirect_uri: str = "http://127.0.0.1:8080/api/v1/auth/oidc/callback"
    role_claim: str = "roles"
    tenant_claim: str = "tenant_id"
    default_role: Literal["viewer", "operator", "admin"] = "viewer"
    scopes: str = "openid profile email"


class ObservabilitySettings(BaseSettings):
    """Prometheus and OpenTelemetry configuration."""

    model_config = SettingsConfigDict(env_prefix="TG_OBS_", extra="ignore")

    metrics_enabled: bool = True
    metrics_auth_required: bool = False
    tracing_enabled: bool = True
    capture_prompts: bool = False
    telemetry_export_enabled: bool = False
    otlp_endpoint: str = ""


class AlertSettings(BaseSettings):
    """Alerting defaults."""

    model_config = SettingsConfigDict(env_prefix="TG_ALERT_", extra="ignore")

    webhook_timeout_seconds: float = 5.0
    dedup_window_seconds: float = 60.0


class RedisSettings(BaseSettings):
    """Optional Redis coordination configuration for multi-worker deployments."""

    model_config = SettingsConfigDict(env_prefix="TG_REDIS_", extra="ignore")

    enabled: bool = False
    url: str = "redis://127.0.0.1:6379/0"
    key_prefix: str = "tokenguard:"


class Settings(BaseSettings):
    """Main application settings."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
        env_nested_delimiter="__",
    )

    app_name: str = "TokenGuard"
    app_version: str = __version__
    environment: Literal["development", "staging", "production"] = "development"

    proxy: ProxySettings = Field(default_factory=ProxySettings)
    dashboard: DashboardSettings = Field(default_factory=DashboardSettings)
    database: DatabaseSettings = Field(default_factory=DatabaseSettings)
    storage: StorageSettings = Field(default_factory=StorageSettings)
    security: SecuritySettings = Field(default_factory=SecuritySettings)
    logging: LoggingSettings = Field(default_factory=LoggingSettings)
    provider: ProviderSettings = Field(default_factory=ProviderSettings)
    protection: ProtectionSettings = Field(default_factory=ProtectionSettings)
    cache: CacheSettings = Field(default_factory=CacheSettings)
    oidc: OIDCSettings = Field(default_factory=OIDCSettings)
    observability: ObservabilitySettings = Field(default_factory=ObservabilitySettings)
    alerts: AlertSettings = Field(default_factory=AlertSettings)
    redis: RedisSettings = Field(default_factory=RedisSettings)

    @model_validator(mode="after")
    def enforce_localhost_binding(self) -> Settings:
        """Prevent accidental exposure on non-loopback interfaces and disallow unsafe multi-worker SQLite."""
        if self.proxy.workers != 1:
            raise ValueError(
                "proxy.workers > 1 is unsupported (fail-closed) until distributed coordination across "
                "rate limiters, circuit breakers, and HITL waiters is wired to TG_REDIS_ENABLED=true + PostgreSQL"
            )
        if self.security.bind_localhost_only:
            for host_name, host_val in (("proxy.host", self.proxy.host), ("dashboard.host", self.dashboard.host)):
                if not _is_loopback_host(host_val):
                    raise ValueError(
                        f"{host_name}='{host_val}' is not a loopback address while security.bind_localhost_only=True"
                    )
        return self

    def ensure_directories(self) -> None:
        """Create all required directories."""
        for path in [
            self.storage.data_dir,
            self.storage.cache_dir,
            self.storage.logs_dir,
            self.storage.exports_dir,
        ]:
            path.mkdir(parents=True, exist_ok=True)


def _is_loopback_host(host: str) -> bool:
    """Return True if host refers to a local loopback interface."""
    normalized = host.strip().lower()
    if normalized == "localhost":
        return True
    try:
        return ipaddress.ip_address(normalized).is_loopback
    except ValueError:
        return False


_settings: Settings | None = None


def get_settings() -> Settings:
    """Get global settings instance (singleton)."""
    global _settings
    if _settings is None:
        _settings = Settings()
        _settings.ensure_directories()
    return _settings


def reset_settings() -> None:
    """Reset settings (mainly for testing)."""
    global _settings
    _settings = None
