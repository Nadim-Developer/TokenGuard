"""TokenGuard CLI entry point."""

from __future__ import annotations

from pathlib import Path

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
@click.option("--docker", is_flag=True, help="Also generate docker-compose.dev.yml in target directory")
@click.option("--dir", "target_dir", default=".", type=click.Path(file_okay=False), help="Target project directory")
@click.option("--force", is_flag=True, help="Overwrite existing manifest/compose files")
def init(docker: bool, target_dir: str, force: bool) -> None:
    """One-command TokenGuard project initialization with local DB, mock provider, and manifest."""
    import asyncio

    from tokenguard.core.onboarding import (
        ensure_mock_provider_seeded,
        write_docker_dev_files,
        write_workspace_manifest,
    )

    dest = Path(target_dir).resolve()
    dest.mkdir(parents=True, exist_ok=True)
    seed_info = asyncio.run(ensure_mock_provider_seeded())
    manifest = write_workspace_manifest(dest, force=force)
    docker_files = write_docker_dev_files(dest, force=force) if docker else []
    settings = get_settings()
    if settings.security.require_admin_auth:
        get_admin_token(settings)

    click.echo(f"Initialized TokenGuard workspace in {dest}")
    click.echo(
        f"  Database: {settings.database.url} (provider={seed_info['provider_name']}, "
        f"models_seeded={seed_info['models_seeded']})"
    )
    if manifest:
        click.echo(f"  Created manifest: {manifest}")
    for df in docker_files:
        click.echo(f"  Created Docker dev config: {df}")
    click.echo("\nNext steps:")
    click.echo("  1. python -m tokenguard dev")
    if docker:
        click.echo("  (or: docker compose -f docker-compose.dev.yml up --build)")


@cli.command()
@click.option("--host", default=None, help="Bind host (default: 127.0.0.1)")
@click.option("--port", default=None, type=int, help="Bind port (default: 8080)")
@click.option("--reload", is_flag=True, help="Enable auto-reload for local development")
@click.option("--no-seed", is_flag=True, help="Skip automatic local-mock provider seeding")
def dev(host: str | None, port: int | None, reload: bool, no_seed: bool) -> None:
    """Start TokenGuard local development control plane (DB + Mock Provider + Gateway + Dashboard)."""
    import asyncio

    from tokenguard.core.onboarding import ensure_mock_provider_seeded
    from tokenguard.storage.database import init_database

    settings = get_settings()
    if host:
        if settings.security.bind_localhost_only and not _is_loopback_host(host):
            raise click.ClickException(
                f"Refusing to bind to non-loopback host '{host}' while security.bind_localhost_only=True"
            )
        settings.proxy.host = host
    if port:
        settings.proxy.port = port

    if no_seed:
        asyncio.run(init_database())
    else:
        asyncio.run(ensure_mock_provider_seeded())

    if settings.security.require_admin_auth:
        get_admin_token(settings)

    base = f"http://{settings.proxy.host}:{settings.proxy.port}"
    click.echo("")
    click.echo(f"TokenGuard Control Plane v{__version__} (local dev mode)")
    click.echo(f"  Dashboard URL : {base}/dashboard/")
    click.echo(f"  OpenAI API URL: {base}/v1")
    click.echo(f"  Health / Ready: {base}/health/ready")
    if not no_seed:
        click.echo("  Mock Provider : local-mock (model='tg-mock', no API key required)")
    click.echo("  Admin Token   : run 'python -m tokenguard admin-token'")
    click.echo("")
    click.echo("Try a first traced request (no API key needed):")
    click.echo(
        f'  curl -X POST {base}/v1/chat/completions -H "Content-Type: application/json" '
        '-d \'{"model":"tg-mock","messages":[{"role":"user","content":"Hello TokenGuard!"}]}\''
    )
    click.echo("")

    uvicorn.run(
        "tokenguard.main:app",
        host=settings.proxy.host,
        port=settings.proxy.port,
        reload=reload,
        workers=1,
    )


@cli.command()
@click.option("--host", default="127.0.0.1", help="Mock server bind host (default: 127.0.0.1)")
@click.option("--port", default=8099, type=int, help="Mock server bind port (default: 8099)")
def mock_server(host: str, port: int) -> None:
    """Run standalone deterministic OpenAI-compatible mock LLM HTTP server."""
    settings = get_settings()
    if settings.security.bind_localhost_only and not _is_loopback_host(host):
        raise click.ClickException(
            f"Refusing to bind mock server to non-loopback host '{host}' while security.bind_localhost_only=True"
        )
    click.echo(f"Starting standalone TokenGuard Mock Server on http://{host}:{port}/v1 (models: tg-mock)")
    uvicorn.run("tokenguard.providers.mock:create_mock_server_app", factory=True, host=host, port=port)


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
@click.argument(
    "provider_type",
    type=click.Choice(["openai", "anthropic", "azure_openai", "openrouter", "ollama", "mock", "custom"]),
)
@click.argument("base_url")
@click.option("--api-key", prompt=False, default="", hide_input=True, help="API key (stored encrypted in SecretVault)")
def add_provider(provider_name: str, provider_type: str, base_url: str, api_key: str) -> None:
    """Add a new provider configuration."""
    import asyncio
    import uuid

    from tokenguard.storage.database import get_session
    from tokenguard.storage.models import Provider, ProviderStatus, ProviderType

    clean_url = (
        "mock://local" if provider_type == "mock" and base_url == "mock://local" else validate_provider_url(base_url)
    )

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
            async with httpx.AsyncClient(timeout=5.0, trust_env=False) as client:
                resp = await client.get(f"{base_url}/health")
                if resp.status_code == _HTTP_OK:
                    click.echo(click.style("✓ Proxy health: OK", fg="green"))
                else:
                    click.echo(click.style(f"✗ Proxy health: HTTP {resp.status_code}", fg="red"))
        except Exception as e:
            click.echo(click.style(f"✗ Proxy health: {e}", fg="red"))

        # Check dashboard
        try:
            async with httpx.AsyncClient(timeout=5.0, trust_env=False) as client:
                resp = await client.get(f"http://{settings.dashboard.host}:{settings.dashboard.port}/")
                if resp.status_code == _HTTP_OK:
                    click.echo(click.style("✓ Dashboard: OK", fg="green"))
                else:
                    click.echo(click.style(f"✗ Dashboard: HTTP {resp.status_code}", fg="red"))
        except Exception as e:
            click.echo(click.style(f"✗ Dashboard: {e}", fg="red"))

    asyncio.run(_check())


@cli.group()
def trace() -> None:
    """Inspect and deterministically replay recorded agent traces."""


@trace.command("list")
@click.option("--limit", default=20, type=int, help="Maximum traces to show")
def trace_list(limit: int) -> None:
    """List recent recorded traces from local storage."""
    import asyncio
    import json

    from sqlalchemy import desc, select

    from tokenguard.storage.database import get_session, init_database
    from tokenguard.storage.models import TraceRecord
    from tokenguard.traces.engine import serialize_trace

    async def _list() -> list[dict[str, object]]:
        await init_database()
        async with get_session() as session:
            rows = (
                (await session.execute(select(TraceRecord).order_by(desc(TraceRecord.created_at)).limit(limit)))
                .scalars()
                .all()
            )
            return [serialize_trace(t) for t in rows]

    click.echo(json.dumps(asyncio.run(_list()), indent=2))


@trace.command("replay")
@click.argument("trace_id")
@click.option("--model", default="tg-mock", help="Target model for deterministic replay")
@click.option("--mock-response", default=None, help="Optional mock response text override")
def trace_replay(trace_id: str, model: str, mock_response: str | None) -> None:
    """Deterministically replay a recorded trace against MockEngine."""
    import asyncio
    import json

    from tokenguard.providers.mock import mock_engine
    from tokenguard.storage.database import get_session, init_database
    from tokenguard.traces.engine import replay_trace_deterministic

    async def _replay() -> dict[str, object]:
        await init_database()
        if mock_response is not None:
            mock_engine.configure(default_response=mock_response)
        async with get_session() as session:
            return await replay_trace_deterministic(session, trace_id, target_model=model)

    try:
        res = asyncio.run(_replay())
    except ValueError as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo(json.dumps(res, indent=2))


@cli.command("eval")
@click.argument("manifest_path", type=click.Path(exists=True, dir_okay=False))
@click.option("--base-url", default=None, help="Optional TokenGuard /v1 URL (uses local MockEngine if omitted)")
@click.option("--format", "output_format", type=click.Choice(["table", "json"]), default="table")
@click.option("--no-save", is_flag=True, help="Do not persist EvalRun into local database")
def eval_cmd(manifest_path: str, base_url: str | None, output_format: str, no_save: bool) -> None:
    """Run an evaluation manifest locally or in CI and exit non-zero on assertion failure."""
    import asyncio
    import json

    from tokenguard.evals.runner import load_eval_manifest, run_eval_manifest
    from tokenguard.storage.database import get_session, init_database

    manifest = load_eval_manifest(Path(manifest_path))

    async def _run() -> dict[str, object]:
        if no_save:
            return await run_eval_manifest(manifest, manifest_path=manifest_path, base_url=base_url)
        await init_database()
        async with get_session() as session:
            res = await run_eval_manifest(manifest, manifest_path=manifest_path, base_url=base_url, session=session)
            await session.commit()
            return res

    res = asyncio.run(_run())
    if output_format == "json":
        click.echo(json.dumps(res, indent=2))
    else:
        click.echo(
            f"Eval Suite: {res['suite_name']} | Status: {str(res['status']).upper()} | "
            f"Passed: {res['passed_cases']}/{res['total_cases']} | Tokens: {res['total_tokens']} | "
            f"Duration: {res['duration_ms']}ms"
        )
        for item in res["results"]:  # type: ignore[attr-defined]
            mark = "PASS" if item["passed"] else "FAIL"
            click.echo(f"  [{mark}] {item['id']} ({item['latency_ms']}ms, {item['total_tokens']} tok)")
            for fmsg in item["failures"]:
                click.echo(f"      - {fmsg}")
    if res["status"] != "passed":
        raise SystemExit(1)


@cli.command("add-mcp")
@click.argument("name")
@click.argument("transport", type=click.Choice(["http", "stdio"]))
@click.argument("endpoint")
@click.option("--discover", is_flag=True, help="Immediately discover MCP tools and verify protocol version")
def add_mcp(name: str, transport: str, endpoint: str, discover: bool) -> None:
    """Register an MCP server with fail-closed endpoint validation."""
    import asyncio
    import json

    from tokenguard.mcp.manager import mcp_manager
    from tokenguard.storage.database import get_session, init_database

    async def _run() -> dict[str, object]:
        await init_database()
        async with get_session() as session:
            srv = await mcp_manager.register_server(session, name=name, transport=transport, endpoint=endpoint)
            if discover:
                out = await mcp_manager.discover_server(session, srv.id)
            else:
                out = mcp_manager.serialize_server(srv)
            await session.commit()
            return out

    try:
        res = asyncio.run(_run())
    except ValueError as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo(json.dumps(res, indent=2))


@cli.group()
def project() -> None:
    """Import or export portable TokenGuard project bundles."""


@project.command("export")
@click.option("--name", default="tokenguard-project", help="Project name metadata")
@click.option("--out", "out_path", default="tokenguard.project.yaml", help="Output YAML/JSON file path")
def project_export(name: str, out_path: str) -> None:
    """Export project configuration bundle without plaintext secrets."""
    import asyncio
    import json

    import yaml

    from tokenguard.core.projects import export_project_bundle
    from tokenguard.storage.database import get_session, init_database

    async def _exp() -> dict[str, object]:
        await init_database()
        async with get_session() as session:
            return await export_project_bundle(session, project_name=name)

    bundle = asyncio.run(_exp())
    dest = Path(out_path)
    text = json.dumps(bundle, indent=2) if dest.suffix.lower() == ".json" else yaml.safe_dump(bundle, sort_keys=False)
    dest.write_text(text, encoding="utf-8")
    click.echo(f"Exported portable project bundle to {dest}")


@project.command("import")
@click.argument("manifest_path", type=click.Path(exists=True, dir_okay=False))
def project_import(manifest_path: str) -> None:
    """Import a portable project bundle without overwriting existing secrets."""
    import asyncio
    import json
    from typing import Literal

    from tokenguard.core.projects import import_project_bundle, parse_project_bundle
    from tokenguard.storage.database import get_session, init_database

    src_path = Path(manifest_path)
    fmt: Literal["yaml", "json"] = "json" if src_path.suffix.lower() == ".json" else "yaml"
    try:
        bundle = parse_project_bundle(src_path.read_text(encoding="utf-8"), fmt=fmt)
    except (TypeError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc

    async def _imp() -> dict[str, object]:
        await init_database()
        async with get_session() as session:
            res = await import_project_bundle(session, bundle, actor_subject="cli")
            await session.commit()
            return res

    click.echo(json.dumps(asyncio.run(_imp()), indent=2))


@cli.group()
def keys() -> None:
    """Manage scoped Virtual Proxy API Keys (tg-vk-...)."""


@keys.command("create")
@click.argument("name")
@click.option("--tenant", default="default", show_default=True)
@click.option("--model", "allowed_models", multiple=True, help="Allowed model name (repeatable)")
@click.option("--budget", type=float, default=None, help="Hard USD budget cap")
@click.option("--fallback-model", default=None, help="Downgrade model when budget cap is reached")
@click.option("--rpm", type=int, default=None, help="Requests per minute limit")
@click.option("--tpm", type=int, default=None, help="Tokens per minute limit")
def keys_create(
    name: str,
    tenant: str,
    allowed_models: tuple[str, ...],
    budget: float | None,
    fallback_model: str | None,
    rpm: int | None,
    tpm: int | None,
) -> None:
    """Create a virtual proxy key and display it once."""
    import asyncio
    import json

    from tokenguard.core.virtual_keys import virtual_key_manager
    from tokenguard.storage.database import get_session, init_database

    async def _run() -> dict[str, object]:
        await init_database()
        async with get_session() as session:
            res = await virtual_key_manager.create_key(
                session,
                name=name,
                tenant_id=tenant,
                allowed_models=list(allowed_models),
                max_budget_usd=budget,
                budget_fallback_model=fallback_model,
                rpm_limit=rpm,
                tpm_limit=tpm,
            )
            await session.commit()
            return res

    click.echo(json.dumps(asyncio.run(_run()), indent=2))


@keys.command("list")
def keys_list() -> None:
    """List virtual proxy keys (hashes are never shown)."""
    import asyncio
    import json

    from tokenguard.core.virtual_keys import virtual_key_manager
    from tokenguard.storage.database import get_session, init_database

    async def _run() -> list[dict[str, object]]:
        await init_database()
        async with get_session() as session:
            return await virtual_key_manager.list_keys(session)

    click.echo(json.dumps(asyncio.run(_run()), indent=2))


@keys.command("revoke")
@click.argument("key_id")
def keys_revoke(key_id: str) -> None:
    """Revoke a virtual proxy key by ID."""
    import asyncio

    from tokenguard.core.virtual_keys import virtual_key_manager
    from tokenguard.storage.database import get_session, init_database

    async def _run() -> bool:
        await init_database()
        async with get_session() as session:
            ok = await virtual_key_manager.revoke_key(session, key_id)
            if ok:
                await session.commit()
            return ok

    if not asyncio.run(_run()):
        raise click.ClickException(f"Virtual key '{key_id}' not found")
    click.echo(f"Revoked virtual key {key_id}")


@cli.group()
def prompts() -> None:
    """Manage versioned prompt templates and release labels."""


@prompts.command("create")
@click.argument("name")
@click.option("--template", "template_text", required=True, help="User prompt template with {{vars}}")
@click.option("--system", "system_text", default=None, help="Optional system prompt template")
@click.option("--label", default=None, help="Release label (e.g. production)")
@click.option("--message", "commit_message", default=None, help="Version note")
def prompts_create(
    name: str,
    template_text: str,
    system_text: str | None,
    label: str | None,
    commit_message: str | None,
) -> None:
    """Publish a new version of a named prompt."""
    import asyncio
    import json

    from tokenguard.core.prompts import prompt_manager
    from tokenguard.storage.database import get_session, init_database

    async def _run() -> dict[str, object]:
        await init_database()
        async with get_session() as session:
            res = await prompt_manager.create_version(
                session,
                name=name,
                template_text=template_text,
                system_text=system_text,
                label=label,
                commit_message=commit_message,
            )
            await session.commit()
            return res

    click.echo(json.dumps(asyncio.run(_run()), indent=2))


@prompts.command("list")
@click.option("--name", default=None, help="Filter by prompt name")
def prompts_list(name: str | None) -> None:
    """List saved prompt versions."""
    import asyncio
    import json

    from tokenguard.core.prompts import prompt_manager
    from tokenguard.storage.database import get_session, init_database

    async def _run() -> list[dict[str, object]]:
        await init_database()
        async with get_session() as session:
            return await prompt_manager.list_prompts(session, name=name)

    click.echo(json.dumps(asyncio.run(_run()), indent=2))


@prompts.command("render")
@click.argument("name")
@click.option("--label", default=None)
@click.option("--version", type=int, default=None)
@click.option("--vars", "vars_json", default="{}", show_default=True, help="JSON object of template variables")
def prompts_render(name: str, label: str | None, version: int | None, vars_json: str) -> None:
    """Render a prompt version or label into OpenAI messages."""
    import asyncio
    import json

    from tokenguard.core.prompts import prompt_manager
    from tokenguard.storage.database import get_session, init_database

    try:
        variables = json.loads(vars_json)
    except json.JSONDecodeError as exc:
        raise click.ClickException(f"Invalid --vars JSON: {exc}") from exc

    async def _run() -> dict[str, object]:
        await init_database()
        async with get_session() as session:
            msgs, pt = await prompt_manager.render_messages(
                session,
                name=name,
                variables=variables,
                label=label,
                version=version,
            )
            return {"name": pt.name, "version": pt.version, "label": pt.label, "messages": msgs}

    try:
        out = asyncio.run(_run())
    except ValueError as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo(json.dumps(out, indent=2))


if __name__ == "__main__":
    cli()
