"""TokenGuard dashboard router (serves static HTML/JS)."""

from __future__ import annotations

from pathlib import Path

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates

from tokenguard.config.settings import get_settings

router = APIRouter()

# Setup templates
templates_dir = Path(__file__).parent / "templates"
templates = Jinja2Templates(directory=str(templates_dir))


@router.get("/", response_class=HTMLResponse)
async def dashboard_index(request: Request) -> HTMLResponse:
    """Main dashboard page."""
    settings = get_settings()
    return templates.TemplateResponse(
        request,
        "index.html",
        {
            "app_name": settings.app_name,
            "app_version": settings.app_version,
            "proxy_url": f"http://{settings.proxy.host}:{settings.proxy.port}",
        },
    )


@router.get("/providers", response_class=HTMLResponse)
async def dashboard_providers(request: Request) -> HTMLResponse:
    """Providers management page."""
    settings = get_settings()
    return templates.TemplateResponse(
        request,
        "providers.html",
        {
            "app_name": settings.app_name,
            "app_version": settings.app_version,
        },
    )


@router.get("/models", response_class=HTMLResponse)
async def dashboard_models(request: Request) -> HTMLResponse:
    """Models page."""
    settings = get_settings()
    return templates.TemplateResponse(
        request,
        "models.html",
        {
            "app_name": settings.app_name,
            "app_version": settings.app_version,
        },
    )


@router.get("/routing", response_class=HTMLResponse)
async def dashboard_routing(request: Request) -> HTMLResponse:
    """Routing policies page."""
    settings = get_settings()
    return templates.TemplateResponse(
        request,
        "routing.html",
        {
            "app_name": settings.app_name,
            "app_version": settings.app_version,
        },
    )


@router.get("/requests", response_class=HTMLResponse)
async def dashboard_requests(request: Request) -> HTMLResponse:
    """Request explorer page."""
    settings = get_settings()
    return templates.TemplateResponse(
        request,
        "requests.html",
        {
            "app_name": settings.app_name,
            "app_version": settings.app_version,
        },
    )


@router.get("/analytics", response_class=HTMLResponse)
async def dashboard_analytics(request: Request) -> HTMLResponse:
    """Analytics page."""
    settings = get_settings()
    return templates.TemplateResponse(
        request,
        "analytics.html",
        {
            "app_name": settings.app_name,
            "app_version": settings.app_version,
        },
    )


@router.get("/protection", response_class=HTMLResponse)
async def dashboard_protection(request: Request) -> HTMLResponse:
    """Agent protection page."""
    settings = get_settings()
    return templates.TemplateResponse(
        request,
        "protection.html",
        {
            "app_name": settings.app_name,
            "app_version": settings.app_version,
        },
    )


@router.get("/cache", response_class=HTMLResponse)
async def dashboard_cache(request: Request) -> HTMLResponse:
    """Cache management page."""
    settings = get_settings()
    return templates.TemplateResponse(
        request,
        "cache.html",
        {
            "app_name": settings.app_name,
            "app_version": settings.app_version,
        },
    )


@router.get("/settings", response_class=HTMLResponse)
async def dashboard_settings(request: Request) -> HTMLResponse:
    """Settings page."""
    settings = get_settings()
    return templates.TemplateResponse(
        request,
        "settings.html",
        {
            "app_name": settings.app_name,
            "app_version": settings.app_version,
        },
    )


@router.get("/logs", response_class=HTMLResponse)
async def dashboard_logs(request: Request) -> HTMLResponse:
    """Logs and diagnostics page."""
    settings = get_settings()
    return templates.TemplateResponse(
        request,
        "logs.html",
        {
            "app_name": settings.app_name,
            "app_version": settings.app_version,
        },
    )


@router.get("/traces", response_class=HTMLResponse)
async def dashboard_traces(request: Request) -> HTMLResponse:
    """Trace timeline and deterministic replay page."""
    settings = get_settings()
    return templates.TemplateResponse(
        request,
        "traces.html",
        {
            "app_name": settings.app_name,
            "app_version": settings.app_version,
        },
    )


@router.get("/evals", response_class=HTMLResponse)
async def dashboard_evals(request: Request) -> HTMLResponse:
    """Evaluations runner and assertion results page."""
    settings = get_settings()
    return templates.TemplateResponse(
        request,
        "evals.html",
        {
            "app_name": settings.app_name,
            "app_version": settings.app_version,
        },
    )


@router.get("/policies", response_class=HTMLResponse)
async def dashboard_policies(request: Request) -> HTMLResponse:
    """Unified governance, budgets, tool permissions, and audit events page."""
    settings = get_settings()
    return templates.TemplateResponse(
        request,
        "policies.html",
        {
            "app_name": settings.app_name,
            "app_version": settings.app_version,
        },
    )


@router.get("/mcp", response_class=HTMLResponse)
async def dashboard_mcp(request: Request) -> HTMLResponse:
    """MCP servers, tool discovery, and governed tool execution page."""
    settings = get_settings()
    return templates.TemplateResponse(
        request,
        "mcp.html",
        {
            "app_name": settings.app_name,
            "app_version": settings.app_version,
        },
    )


@router.get("/projects", response_class=HTMLResponse)
async def dashboard_projects(request: Request) -> HTMLResponse:
    """Agent project bundles import/export page."""
    settings = get_settings()
    return templates.TemplateResponse(
        request,
        "projects.html",
        {
            "app_name": settings.app_name,
            "app_version": settings.app_version,
        },
    )


@router.get("/keys", response_class=HTMLResponse)
async def dashboard_keys(request: Request) -> HTMLResponse:
    """Virtual proxy keys management page."""
    settings = get_settings()
    return templates.TemplateResponse(
        request,
        "keys.html",
        {
            "app_name": settings.app_name,
            "app_version": settings.app_version,
        },
    )


@router.get("/prompts", response_class=HTMLResponse)
async def dashboard_prompts(request: Request) -> HTMLResponse:
    """Versioned prompt registry page."""
    settings = get_settings()
    return templates.TemplateResponse(
        request,
        "prompts.html",
        {
            "app_name": settings.app_name,
            "app_version": settings.app_version,
        },
    )
