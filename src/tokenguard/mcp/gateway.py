"""Unified MCP JSON-RPC 2.0 Aggregator Gateway endpoint (single URL for Cursor / Claude Code)."""

from __future__ import annotations

from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from tokenguard.config.settings import get_settings
from tokenguard.mcp.manager import mcp_manager
from tokenguard.protection.engine import protection_engine
from tokenguard.storage.models import MCPServer


def build_mcp_client_config(base_url: str | None = None) -> dict[str, Any]:
    """Generate ready-to-paste .mcp.json configuration for Cursor / Claude Code."""
    settings = get_settings()
    root = (base_url or f"http://{settings.proxy.host}:{settings.proxy.port}").rstrip("/")
    return {
        "mcpServers": {
            "tokenguard": {
                "type": "http",
                "url": f"{root}/mcp",
                "headers": {"Authorization": "Bearer ${TOKENGUARD_ADMIN_TOKEN}"},
            }
        }
    }


async def handle_unified_mcp_jsonrpc(
    session: AsyncSession,
    payload: dict[str, Any],
    *,
    actor_subject: str = "mcp-client",
    session_tag: str | None = None,
    tenant_id: str = "default",
) -> dict[str, Any]:
    """Route JSON-RPC 2.0 MCP calls across registered active MCP servers through TokenGuard governance."""
    req_id = payload.get("id")
    method = str(payload.get("method") or "")
    params = payload.get("params") or {}

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {"listChanged": True}},
                "serverInfo": {"name": "tokenguard-mcp-gateway", "version": get_settings().app_version},
            },
        }

    if method == "tools/list":
        policy = await protection_engine.get_tool_policy(session)
        allowlist = set(policy.get("allowlist") or [])
        denylist = set(policy.get("denylist") or [])
        servers = (
            (
                await session.execute(select(MCPServer).where(MCPServer.enabled == True).order_by(MCPServer.name))  # noqa: E712
            )
            .scalars()
            .all()
        )

        aggregated: list[dict[str, Any]] = []
        for srv in servers:
            for tool in srv.discovered_tools or []:
                if not isinstance(tool, dict):
                    continue
                tname = str(tool.get("name") or "").strip()
                qualified = f"{srv.name}__{tname}"
                candidates = {tname, qualified}
                if not tname or (candidates & denylist) or (allowlist and not (candidates & allowlist)):
                    continue
                aggregated.append(
                    {
                        "name": qualified,
                        "description": f"[{srv.name}] {tool.get('description', '')}".strip(),
                        "inputSchema": tool.get("inputSchema") or {"type": "object"},
                    }
                )
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": aggregated}}

    if method == "tools/call":
        full_name = str(params.get("name") or "")
        arguments = params.get("arguments") or {}
        if "__" in full_name:
            srv_name, tool_name = full_name.split("__", 1)
        else:
            srv_name = str(params.get("server") or "")
            tool_name = full_name

        target_srv = (await session.execute(select(MCPServer).where(MCPServer.name == srv_name))).scalar_one_or_none()
        if not target_srv:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": f"Unknown MCP server '{srv_name}' for tool '{full_name}'"},
            }
        try:
            call_res = await mcp_manager.call_tool(
                session,
                server_id=target_srv.id,
                tool_name=tool_name,
                arguments=arguments if isinstance(arguments, dict) else {},
                actor_subject=actor_subject,
                session_tag=session_tag,
                tenant_id=tenant_id,
            )
            return {"jsonrpc": "2.0", "id": req_id, "result": call_res["result"]}
        except PermissionError as exc:
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32003, "message": str(exc)}}
        except Exception as exc:
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32000, "message": str(exc)}}

    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Unsupported MCP method '{method}'"}}
