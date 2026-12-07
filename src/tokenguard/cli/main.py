"""TokenGuard CLI entry point."""

from __future__ import annotations

import click
import uvicorn

from tokenguard._version import __version__
from tokenguard.config.settings import _is_loopback_host, get_settings
from tokenguard.core.security import get_admin_token, get_vault, validate_provider_url

_HTTP_OK = 200


@click.group()
@click.version_option(version=__version__, prog_name="tokenguard")
def cli() -> None:
    """TokenGuard - AI Agent Optimization & Protection Platform."""


@cli.command()
@click.option("--host", default=None, help="Proxy host (default: 127.0.0.1)")
@click.option("--port", default=None, type=int, help="Proxy port (default: 8080)")
@click.option("--dashboard-port", default=None, type=int, help="Dashboard port (default: 8081)")
@click.option("--reload", is_flag=True, help="Enable auto-reload for development")
@click.option("--log-level", default="info", help="Log level")
def serve(host: str | None, port: int | None, dashboard_port: int | None, reload: bool, log_level: str) -> None:
    """Start TokenGuard proxy and dashboard servers."""
    settings = get_settings()

    # Override settings from CLI with localhost safety enforcement
    if host:
        if settings.security.bind_localhost_only and not _is_loopback_host(host):
            raise click.ClickException(
                f"Refusing to bind to non-loopback host '{host}' while security.bind_localhost_only=True"
            )
        settings.proxy.host = host
    if port:
        settings.proxy.port = port
    if dashboard_port:
        settings.dashboard.port = dashboard_port

    if settings.security.require_admin_auth:
        get_admin_token(settings)

    click.echo(f"Starting TokenGuard v{settings.app_version}")
    click.echo(f"Proxy: http://{settings.proxy.host}:{settings.proxy.port}")
    click.echo(f"Dashboard: http://{settings.proxy.host}:{settings.proxy.port}/dashboard/")
    if settings.security.require_admin_auth:
        click.echo("Admin auth enabled for /api/v1/* (run 'python run.py admin-token' to view token)")

    # Run with uvicorn - this will start the main app which includes both proxy and dashboard
    uvicorn.run(
        "tokenguard.main:app",
        host=settings.proxy.host,
        port=settings.proxy.port,
        reload=reload,
        log_level=log_level.lower(),
    )


@cli.command()
@click.option("--host", default="127.0.0.1", help="Dashboard host")
@click.option("--port", default=8081, type=int, help="Dashboard port")
@click.option("--reload", is_flag=True, help="Enable auto-reload")
def dashboard(host: str, port: int, reload: bool) -> None:
    """Start TokenGuard server focused on dashboard access."""
    settings = get_settings()
    if settings.security.bind_localhost_only and not _is_loopback_host(host):
        raise click.ClickException(
            f"Refusing to bind dashboard to non-loopback host '{host}' while security.bind_localhost_only=True"
        )
    uvicorn.run(
        "tokenguard.main:app",
        host=host,
        port=port,
        reload=reload,
    )


@cli.command()
def init_db() -> None:
    """Initialize database tables."""
    import asyncio

    from tokenguard.storage.database import init_database

    click.echo("Initializing database...")
    asyncio.run(init_database())
    click.echo("Database initialized successfully!")


@cli.command()
@click.argument("provider_name")
@click.argument("provider_type", type=click.Choice(["openai", "anthropic", "azure_openai", "openrouter", "custom"]))
@click.argument("base_url")
@click.option("--api-key", prompt=True, hide_input=True, help="API key (stored encrypted in SecretVault)")
def add_provider(provider_name: str, provider_type: str, base_url: str, api_key: str) -> None:
    """Add a new provider configuration."""
    import asyncio
    import uuid

    from tokenguard.storage.database import get_session
    from tokenguard.storage.models import Provider, ProviderStatus, ProviderType

    clean_url = validate_provider_url(base_url)

    async def _add() -> None:
        async with get_session() as session:
            provider_id = str(uuid.uuid4())
            auth_ref = None
            if api_key and api_key.strip():
                auth_ref = f"prov:{provider_id}"
                get_vault().store_secret(auth_ref, api_key.strip())
            provider = Provider(
                id=provider_id,
                name=provider_name,
                type=ProviderType(provider_type),
                base_url=clean_url,
                auth_ref=auth_ref,
                enabled=True,
                status=ProviderStatus.INACTIVE,
            )
            session.add(provider)
            await session.commit()
            click.echo(f"Provider '{provider_name}' added with ID: {provider.id}")

    asyncio.run(_add())


@cli.command()
def admin_token() -> None:
    """Print the local admin token required for /api/v1/* and dashboard login."""
    settings = get_settings()
    click.echo(get_admin_token(settings))


@cli.command()
def backup_db() -> None:
    """Create a consistent SQLite backup in the backups directory."""
    import asyncio

    from tokenguard.storage.database import backup_database, verify_database_integrity

    dest = asyncio.run(backup_database())
    ok, status = asyncio.run(verify_database_integrity(dest))
    click.echo(f"Database backed up to: {dest} (integrity={status}, valid={ok})")


@cli.command()
@click.argument("backup_path", type=click.Path(exists=True, dir_okay=False))
def restore_db(backup_path: str) -> None:
    """Verify and restore SQLite database from a verified backup file."""
    import asyncio
    from pathlib import Path

    from tokenguard.storage.database import restore_database

    dest = asyncio.run(restore_database(Path(backup_path)))
    click.echo(f"Database restored successfully to: {dest}")


@cli.command()
def migrate() -> None:
    """Run database migrations."""
    import asyncio

    from tokenguard.storage.database import run_migrations

    click.echo("Running migrations...")
    asyncio.run(run_migrations())
    click.echo("Migrations completed!")


@cli.command()
def config() -> None:
    """Show current configuration."""
    settings = get_settings()
    click.echo(f"App: {settings.app_name} v{settings.app_version}")
    click.echo(f"Environment: {settings.environment}")
    click.echo(f"Proxy: {settings.proxy.host}:{settings.proxy.port}")
    click.echo(f"Dashboard: {settings.dashboard.host}:{settings.dashboard.port}")
    click.echo(f"Database: {settings.database.url}")
    click.echo(f"Data Dir: {settings.storage.data_dir}")


@cli.command()
def doctor() -> None:
    """Run health checks."""
    import asyncio

    import httpx

    async def _check() -> None:
        settings = get_settings()
        base_url = f"http://{settings.proxy.host}:{settings.proxy.port}"

        click.echo("Running health checks...")

        # Check proxy health
        try:
            async with httpx.AsyncClient(timeout=5.0) as client:
                resp = await client.get(f"{base_url}/health")
                if resp.status_code == _HTTP_OK:
                    click.echo(click.style("✓ Proxy health: OK", fg="green"))
                else:
                    click.echo(click.style(f"✗ Proxy health: HTTP {resp.status_code}", fg="red"))
        except Exception as e:
            click.echo(click.style(f"✗ Proxy health: {e}", fg="red"))

        # Check dashboard
        try:
            async with httpx.AsyncClient(timeout=5.0) as client:
                resp = await client.get(f"http://{settings.dashboard.host}:{settings.dashboard.port}/")
                if resp.status_code == _HTTP_OK:
                    click.echo(click.style("✓ Dashboard: OK", fg="green"))
                else:
                    click.echo(click.style(f"✗ Dashboard: HTTP {resp.status_code}", fg="red"))
        except Exception as e:
            click.echo(click.style(f"✗ Dashboard: {e}", fg="red"))

    asyncio.run(_check())


if __name__ == "__main__":
    cli()
