"""TokenGuard CLI entry point."""

from __future__ import annotations

import sys
from pathlib import Path

import click
import uvicorn

from tokenguard.config.settings import get_settings, reset_settings


@click.group()
@click.version_option(version="0.1.0", prog_name="tokenguard")
def cli() -> None:
    """TokenGuard - AI Agent Optimization & Protection Platform."""
    pass


@cli.command()
@click.option("--host", default=None, help="Proxy host (default: 127.0.0.1)")
@click.option("--port", default=None, type=int, help="Proxy port (default: 8080)")
@click.option("--dashboard-port", default=None, type=int, help="Dashboard port (default: 8081)")
@click.option("--reload", is_flag=True, help="Enable auto-reload for development")
@click.option("--log-level", default="info", help="Log level")
def serve(host: str | None, port: int | None, dashboard_port: int | None, reload: bool, log_level: str) -> None:
    """Start TokenGuard proxy and dashboard servers."""
    settings = get_settings()

    # Override settings from CLI
    if host:
        settings.proxy.host = host
    if port:
        settings.proxy.port = port
    if dashboard_port:
        settings.dashboard.port = dashboard_port

    click.echo(f"Starting TokenGuard v{settings.app_version}")
    click.echo(f"Proxy: http://{settings.proxy.host}:{settings.proxy.port}")
    click.echo(f"Dashboard: http://{settings.dashboard.host}:{settings.dashboard.port}")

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
    """Start only the dashboard server."""
    uvicorn.run(
        "tokenguard.dashboard.router:app",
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
@click.option("--api-key", prompt=True, hide_input=True, help="API key (will be stored securely)")
def add_provider(provider_name: str, provider_type: str, base_url: str, api_key: str) -> None:
    """Add a new provider configuration."""
    import asyncio
    from tokenguard.storage.database import get_session
    from tokenguard.storage.models import Provider, ProviderType, ProviderStatus

    async def _add() -> None:
        async with get_session() as session:
            provider = Provider(
                name=provider_name,
                type=ProviderType(provider_type),
                base_url=base_url,
                enabled=True,
                status=ProviderStatus.INACTIVE,
            )
            session.add(provider)
            await session.commit()
            click.echo(f"Provider '{provider_name}' added with ID: {provider.id}")
            click.echo("Note: API key storage not yet implemented - configure via dashboard")

    asyncio.run(_add())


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
                if resp.status_code == 200:
                    click.echo(click.style("✓ Proxy health: OK", fg="green"))
                else:
                    click.echo(click.style(f"✗ Proxy health: HTTP {resp.status_code}", fg="red"))
        except Exception as e:
            click.echo(click.style(f"✗ Proxy health: {e}", fg="red"))

        # Check dashboard
        try:
            async with httpx.AsyncClient(timeout=5.0) as client:
                resp = await client.get(f"http://{settings.dashboard.host}:{settings.dashboard.port}/")
                if resp.status_code == 200:
                    click.echo(click.style("✓ Dashboard: OK", fg="green"))
                else:
                    click.echo(click.style(f"✗ Dashboard: HTTP {resp.status_code}", fg="red"))
        except Exception as e:
            click.echo(click.style(f"✗ Dashboard: {e}", fg="red"))

    asyncio.run(_check())


if __name__ == "__main__":
    cli()