"""MCP server registration, discovery, version checking, and audited/governed tool execution."""

from __future__ import annotations

import asyncio
import json
import shlex
import time
import uuid
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from tokenguard.config.settings import get_settings
from tokenguard.core.audit import record_audit_event
from tokenguard.core.security import redact_secret_text, validate_provider_url
from tokenguard.hitl.manager import hitl_manager
from tokenguard.protection.dlp import sanitize_mcp_payload
from tokenguard.protection.engine import protection_engine
from tokenguard.providers.base import SafeHTTPTransport
from tokenguard.storage.models import MCPServer
from tokenguard.traces.engine import record_trace

SUPPORTED_MCP_PROTOCOLS = {"2024-11-05", "2025-03-26", "2025-06-18"}
_UNSAFE_STDIO_TOKENS = ("&&", "||", ";", "|", "`", "$(", ">", "<")
_HTTP_OK = 200


_MIN_QUOTED_LEN = 2


def _split_stdio_command(command: str) -> list[str]:
    raw_parts = shlex.split(command, posix=False)
    cleaned: list[str] = []
    for p in raw_parts:
        if len(p) >= _MIN_QUOTED_LEN and p[0] == p[-1] and p[0] in ('"', "'"):
            cleaned.append(p[1:-1])
        else:
            cleaned.append(p)
    return cleaned


def validate_mcp_endpoint(transport: str, endpoint: str) -> str:
    """Validate MCP endpoint fail-closed for HTTP SSRF or unsafe stdio shell constructs."""
    clean_ep = endpoint.strip()
    if not clean_ep:
        raise ValueError("MCP endpoint cannot be empty")
    if transport == "http":
        return validate_provider_url(clean_ep)
    if transport == "stdio":
        for tok in _UNSAFE_STDIO_TOKENS:
            if tok in clean_ep:
                raise ValueError(f"Unsupported shell operator '{tok}' in stdio MCP command")
        parts = _split_stdio_command(clean_ep)
        if not parts:
            raise ValueError("Stdio MCP command cannot be empty")
        return clean_ep
    raise ValueError(f"Unsupported MCP transport '{transport}' (expected 'http' or 'stdio')")


async def _rpc_http(endpoint: str, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
    settings = get_settings()
    clean_url = validate_provider_url(endpoint)
    limits = httpx.Limits(max_connections=5, max_keepalive_connections=2)
    transport = SafeHTTPTransport(
        allow_private=settings.security.allow_private_network_providers,
        allow_loopback=settings.security.allow_loopback_providers,
        limits=limits,
    )
    payload = {"jsonrpc": "2.0", "id": uuid.uuid4().hex[:8], "method": method, "params": params or {}}
    async with httpx.AsyncClient(transport=transport, timeout=15.0, trust_env=False, follow_redirects=False) as client:
        resp = await client.post(clean_url, json=payload, headers={"Content-Type": "application/json"})
        if resp.status_code != _HTTP_OK:
            raise RuntimeError(f"MCP HTTP {resp.status_code}")
        data = resp.json()
        if "error" in data and data["error"] is not None:
            raise RuntimeError(f"MCP error: {data['error']}")
        res = data.get("result")
        return res if isinstance(res, dict) else {"value": res}


async def _rpc_stdio(command: str, requests: list[dict[str, Any]]) -> list[dict[str, Any]]:
    parts = _split_stdio_command(command)
    proc = await asyncio.create_subprocess_exec(
        *parts,
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    stdin_bytes = ("\n".join(json.dumps(r) for r in requests) + "\n").encode("utf-8")
    try:
        stdout_data, _ = await asyncio.wait_for(proc.communicate(stdin_bytes), timeout=15.0)
    finally:
        if proc.returncode is None:
            proc.kill()
    responses: list[dict[str, Any]] = []
    for line in stdout_data.decode("utf-8", errors="replace").splitlines():
        line_s = line.strip()
        if line_s.startswith("{"):
            responses.append(json.loads(line_s))
    return responses


class MCPManager:
    """Manage MCP server registration, discovery, version checks, and governed calls."""

    async def list_servers(self, session: AsyncSession) -> list[dict[str, Any]]:
        rows = (await session.execute(select(MCPServer).order_by(MCPServer.name))).scalars().all()
        return [self.serialize_server(s) for s in rows]

    @staticmethod
    def serialize_server(server: MCPServer) -> dict[str, Any]:
        return {
            "id": server.id,
            "name": server.name,
            "transport": server.transport,
            "endpoint": server.endpoint,
            "enabled": server.enabled,
            "status": server.status,
            "protocol_version": server.protocol_version,
            "protocol_compatible": (
                server.protocol_version in SUPPORTED_MCP_PROTOCOLS if server.protocol_version else None
            ),
            "discovered_tools": server.discovered_tools or [],
            "last_checked_at": server.last_checked_at.isoformat() if server.last_checked_at else None,
            "last_error": server.last_error,
            "created_at": server.created_at.isoformat() if server.created_at else None,
        }

    async def register_server(
        self, session: AsyncSession, *, name: str, transport: str, endpoint: str, enabled: bool = True
    ) -> MCPServer:
        clean_ep = validate_mcp_endpoint(transport, endpoint)
        existing = (await session.execute(select(MCPServer).where(MCPServer.name == name))).scalar_one_or_none()
        if existing:
            raise ValueError(f"MCP server '{name}' already exists")
        srv = MCPServer(
            id=str(uuid.uuid4()),
            name=name,
            transport=transport,
            endpoint=clean_ep,
            enabled=enabled,
            status="inactive",
            discovered_tools=[],
        )
        session.add(srv)
        await session.flush()
        return srv

    async def discover_server(self, session: AsyncSession, server_id: str) -> dict[str, Any]:
        srv = await session.get(MCPServer, server_id)
        if not srv:
            raise ValueError("MCP server not found")
        try:
            if srv.transport == "http":
                init_res = await _rpc_http(
                    srv.endpoint, "initialize", {"protocolVersion": "2024-11-05", "clientInfo": {"name": "tokenguard"}}
                )
                tools_res = await _rpc_http(srv.endpoint, "tools/list", {})
            else:
                resps = await _rpc_stdio(
                    srv.endpoint,
                    [
                        {
                            "jsonrpc": "2.0",
                            "id": "1",
                            "method": "initialize",
                            "params": {"protocolVersion": "2024-11-05", "clientInfo": {"name": "tokenguard"}},
                        },
                        {"jsonrpc": "2.0", "id": "2", "method": "tools/list", "params": {}},
                    ],
                )
                init_res = resps[0].get("result", {}) if len(resps) > 0 else {}
                tools_res = resps[1].get("result", {}) if len(resps) > 1 else {}

            proto = str(init_res.get("protocolVersion") or "2024-11-05")
            tools = list(tools_res.get("tools") or [])
            srv.protocol_version = proto
            srv.discovered_tools = tools
            srv.last_checked_at = datetime.now(UTC)
            if proto not in SUPPORTED_MCP_PROTOCOLS:
                srv.status = "error"
                srv.last_error = f"Unsupported MCP protocolVersion '{proto}'"
            else:
                srv.status = "active"
                srv.last_error = None
        except Exception as exc:
            srv.status = "error"
            srv.last_checked_at = datetime.now(UTC)
            srv.last_error = redact_secret_text(str(exc))

        await session.flush()
        return self.serialize_server(srv)

    async def call_tool(
        self,
        session: AsyncSession,
        *,
        server_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        actor_subject: str = "agent",
        session_tag: str | None = None,
        tenant_id: str = "default",
        hitl_wait_seconds: float = 0.0,
    ) -> dict[str, Any]:
        srv = await session.get(MCPServer, server_id)
        if not srv:
            raise ValueError("MCP server not found")
        if not srv.enabled:
            raise PermissionError(f"MCP server '{srv.name}' is disabled")

        # Enforce unified tool permission & dangerous-tool HITL policy (server-qualified & legacy unqualified)
        decision = await protection_engine.evaluate_tool_names(
            session,
            [tool_name],
            declared_only=False,
            session_tag=session_tag,
            agent_tag=actor_subject,
            tenant_id=tenant_id,
            server_name=srv.name,
        )
        if decision.triggered and not decision.allowed:
            is_pause = bool(decision.action and decision.action.value in ("pause", "require_approval"))
            if is_pause and hitl_wait_seconds > 0 and decision.event_id:
                hitl_manager.register_waiter(decision.event_id)
                await session.commit()
                outcome = await hitl_manager.wait_for_decision(decision.event_id, hitl_wait_seconds)
                if outcome != "approved":
                    await record_audit_event(
                        session,
                        event_type="mcp_call",
                        resource_type="mcp_tool",
                        resource_id=f"{srv.name}:{tool_name}",
                        action="tools/call",
                        outcome=outcome,
                        actor_subject=actor_subject,
                        tenant_id=tenant_id,
                        details={"event_id": decision.event_id, "reason": decision.reason},
                    )
                    await session.flush()
                    raise PermissionError(f"MCP tool '{tool_name}' {outcome}: {decision.reason}")
            else:
                await record_audit_event(
                    session,
                    event_type="mcp_call",
                    resource_type="mcp_tool",
                    resource_id=f"{srv.name}:{tool_name}",
                    action="tools/call",
                    outcome="paused" if is_pause else "denied",
                    actor_subject=actor_subject,
                    tenant_id=tenant_id,
                    details={"event_id": decision.event_id, "reason": decision.reason},
                )
                await session.flush()
                raise PermissionError(f"{decision.reason} (event_id={decision.event_id})")

        tool_policy = await protection_engine.get_tool_policy(session)
        dlp_mode = str(tool_policy.get("pii_guard_mode") or "off").lower()
        effective_args = arguments
        if dlp_mode != "off":
            cleaned_args, arg_findings = sanitize_mcp_payload(arguments)
            if dlp_mode == "block" and arg_findings:
                await record_audit_event(
                    session,
                    event_type="mcp_dlp",
                    resource_type="mcp_tool",
                    resource_id=f"{srv.name}:{tool_name}",
                    action="tools/call",
                    outcome="denied",
                    actor_subject=actor_subject,
                    tenant_id=tenant_id,
                    details={"findings": arg_findings, "mode": "block", "direction": "request"},
                )
                await session.flush()
                raise PermissionError(f"MCP tool '{tool_name}' request blocked by DLP: {arg_findings}")
            effective_args = cleaned_args if isinstance(cleaned_args, dict) else arguments

        t0 = time.perf_counter()
        if srv.transport == "http":
            res = await _rpc_http(srv.endpoint, "tools/call", {"name": tool_name, "arguments": effective_args})
        else:
            resps = await _rpc_stdio(
                srv.endpoint,
                [
                    {
                        "jsonrpc": "2.0",
                        "id": "1",
                        "method": "tools/call",
                        "params": {"name": tool_name, "arguments": effective_args},
                    }
                ],
            )
            if not resps:
                raise RuntimeError("No JSON-RPC response from stdio MCP server")
            if resps[0].get("error"):
                raise RuntimeError(str(resps[0]["error"]))
            res = resps[0].get("result", {})

        # Post-tool DLP sanitization before feeding MCP output back into agent context
        dlp_findings: list[str] = []
        if dlp_mode != "off":
            cleaned_res, dlp_findings = sanitize_mcp_payload(res)
            if dlp_mode == "block" and dlp_findings:
                await record_audit_event(
                    session,
                    event_type="mcp_dlp",
                    resource_type="mcp_tool",
                    resource_id=f"{srv.name}:{tool_name}",
                    action="tools/call",
                    outcome="denied",
                    actor_subject=actor_subject,
                    tenant_id=tenant_id,
                    details={"findings": dlp_findings, "mode": "block", "direction": "response"},
                )
                await session.flush()
                raise PermissionError(f"MCP tool '{tool_name}' response blocked by DLP: {dlp_findings}")
            res = cleaned_res

        latency_ms = int((time.perf_counter() - t0) * 1000)
        corr_id = f"mcp-{uuid.uuid4().hex[:12]}"
        await record_trace(
            session,
            correlation_id=corr_id,
            session_tag=session_tag,
            agent_tag=actor_subject,
            tenant_id=tenant_id,
            request_method="MCP",
            request_path=f"mcp://{srv.name}/tools/{tool_name}",
            requested_model=None,
            selected_model=None,
            provider_name=f"mcp:{srv.name}",
            routing_decision="mcp_call",
            status="completed",
            status_code=200,
            latency_ms=latency_ms,
            prompt_tokens=0,
            completion_tokens=0,
            total_tokens=0,
            estimated_cost_usd=Decimal("0"),
            request_body={"tool": tool_name, "arguments": arguments},
            response_body=res,
            spans_data=[
                {
                    "span_type": "mcp",
                    "name": f"mcp:{srv.name}:{tool_name}",
                    "status": "ok",
                    "duration_ms": latency_ms,
                    "attributes": {"server": srv.name, "tool": tool_name, "transport": srv.transport},
                }
            ],
        )
        await record_audit_event(
            session,
            event_type="mcp_call",
            resource_type="mcp_tool",
            resource_id=f"{srv.name}:{tool_name}",
            action="tools/call",
            outcome="allowed",
            actor_subject=actor_subject,
            tenant_id=tenant_id,
            details={"latency_ms": latency_ms, "transport": srv.transport},
        )
        await session.flush()
        return {
            "server": srv.name,
            "tool": tool_name,
            "correlation_id": corr_id,
            "latency_ms": latency_ms,
            "result": res,
        }


mcp_manager = MCPManager()
