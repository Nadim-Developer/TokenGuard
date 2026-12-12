"""OpenAI-compatible proxy router wired to security, protection, routing, optimization, cache, and analytics."""

from __future__ import annotations

import asyncio
import contextlib
import json
import time
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any

from fastapi import APIRouter, Depends, Header, HTTPException, Request, Response
from fastapi.responses import StreamingResponse
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from tokenguard.analytics.engine import analytics_engine
from tokenguard.cache.engine import cache_engine
from tokenguard.cache.semantic import semantic_cache
from tokenguard.config.settings import get_settings
from tokenguard.core.alerts import alert_manager
from tokenguard.core.audit import record_audit_event
from tokenguard.core.context import get_request_context
from tokenguard.core.logging import get_logger
from tokenguard.core.observability import metrics_registry, start_trace_span
from tokenguard.core.prompts import prompt_manager
from tokenguard.core.security import SecretVaultError, hash_auth_scope, redact_secret_text, sanitize_log_text
from tokenguard.core.virtual_keys import virtual_key_manager
from tokenguard.hitl.manager import hitl_manager
from tokenguard.optimization.engine import estimate_tokens, optimization_engine
from tokenguard.protection.dlp import apply_dlp_to_request
from tokenguard.protection.engine import protection_engine
from tokenguard.providers.base import (
    ProviderRequest,
    UnsupportedProviderTransformError,
    UpstreamInvalidResponseError,
    adapter_registry,
)
from tokenguard.providers.openai_compatible import CustomOpenAIAdapter  # noqa: F401 - ensures registry init
from tokenguard.routing.engine import routing_engine
from tokenguard.storage.database import get_db, get_session
from tokenguard.storage.models import (
    CacheStatus,
    Model,
    ProtectionAction,
    RequestRecord,
    RequestStatus,
    RoutingDecision,
)
from tokenguard.traces.engine import record_trace


def _build_trace_spans(
    *,
    latency_ms: int,
    provider_name: str | None = None,
    upstream_latency_ms: int | None = None,
    routing_decision: str | None = None,
    cache_status: str | None = None,
    protection_signal: str | None = None,
    response_body: dict[str, Any] | None = None,
    status: str = "completed",
) -> list[dict[str, Any]]:
    spans: list[dict[str, Any]] = [
        {
            "span_type": "ingress",
            "name": "gateway_ingress",
            "status": "ok",
            "duration_ms": min(latency_ms, 5),
            "attributes": {},
        }
    ]
    if protection_signal:
        spans.append(
            {
                "span_type": "protection",
                "name": f"guard:{protection_signal}",
                "status": "blocked" if status == "blocked" else "ok",
                "duration_ms": 1,
                "attributes": {"signal": protection_signal},
            }
        )
    if cache_status:
        spans.append(
            {
                "span_type": "cache",
                "name": f"cache:{cache_status}",
                "status": "ok",
                "duration_ms": 1,
                "attributes": {"cache_status": cache_status},
            }
        )
    if routing_decision:
        spans.append(
            {
                "span_type": "routing",
                "name": f"route:{routing_decision}",
                "status": "ok",
                "duration_ms": 1,
                "attributes": {"provider": provider_name, "decision": routing_decision},
            }
        )
    if provider_name:
        spans.append(
            {
                "span_type": "provider",
                "name": f"provider:{provider_name}",
                "status": "ok" if status == "completed" else "error",
                "duration_ms": upstream_latency_ms if upstream_latency_ms is not None else latency_ms,
                "attributes": {"provider": provider_name},
            }
        )
    if isinstance(response_body, dict):
        for ch in response_body.get("choices") or []:
            if not isinstance(ch, dict):
                continue
            msg = ch.get("message") or {}
            for tc in msg.get("tool_calls") or []:
                if isinstance(tc, dict):
                    fn_name = str((tc.get("function") or {}).get("name", "unknown"))
                    spans.append(
                        {
                            "span_type": "tool",
                            "name": f"tool_call:{fn_name}",
                            "status": "ok",
                            "duration_ms": 0,
                            "attributes": {"tool_name": fn_name, "tool_call_id": tc.get("id")},
                        }
                    )
    return spans


logger = get_logger(__name__)

router = APIRouter()
_HTTP_OK = 200
_HTTP_BAD_REQUEST = 400
_HTTP_SERVER_ERROR = 500


class ChatCompletionRequest(BaseModel):
    model: str
    messages: list[dict[str, Any]]
    temperature: float | None = None
    top_p: float | None = None
    n: int | None = None
    stream: bool | None = None
    stop: list[str] | str | None = None
    max_tokens: int | None = None
    max_completion_tokens: int | None = None
    presence_penalty: float | None = None
    frequency_penalty: float | None = None
    logit_bias: dict[str, float] | None = None
    user: str | None = None
    tools: list[dict[str, Any]] | None = None
    tool_choice: str | dict[str, Any] | None = None
    parallel_tool_calls: bool | None = None
    response_format: dict[str, Any] | None = None
    seed: int | None = None
    metadata: dict[str, Any] | None = None


class CompletionRequest(BaseModel):
    model: str
    prompt: str | list[str]
    temperature: float | None = None
    top_p: float | None = None
    max_tokens: int | None = None
    stream: bool | None = None
    stop: list[str] | str | None = None
    n: int | None = None
    presence_penalty: float | None = None
    frequency_penalty: float | None = None
    logit_bias: dict[str, float] | None = None
    user: str | None = None
    echo: bool | None = None
    seed: int | None = None


class EmbeddingsRequest(BaseModel):
    model: str
    input: str | list[str]
    encoding_format: str | None = None
    dimensions: int | None = None
    user: str | None = None


class _SSEUsageAccumulator:
    """Incrementally parses SSE chunks to extract usage, streamed text, and tool call names."""

    def __init__(self) -> None:
        self._buf = ""
        self.text_parts: list[str] = []
        self.prompt_tokens: int | None = None
        self.completion_tokens: int | None = None
        self.total_tokens: int | None = None
        self.cached_tokens: int | None = None
        self.chunks_streamed: int = 0
        self.bytes_streamed: int = 0
        self._tool_names_by_index: dict[int, str] = {}
        self.anthropic_tool_names: list[str] = []
        self._evaluated_tool_names: set[str] = set()

    def pop_unseen_tool_names(self) -> list[str]:
        """Return newly completed or observed streamed tool names not yet evaluated."""
        discovered = list(self._tool_names_by_index.values()) + self.anthropic_tool_names
        unseen = [n.strip() for n in discovered if n.strip() and n.strip() not in self._evaluated_tool_names]
        self._evaluated_tool_names.update(unseen)
        return unseen

    def feed(self, chunk: bytes) -> None:
        self.chunks_streamed += 1
        self.bytes_streamed += len(chunk)
        self._buf += chunk.decode("utf-8", errors="replace")
        while "\n" in self._buf:
            line, self._buf = self._buf.split("\n", 1)
            line = line.strip()
            if not line.startswith("data:"):
                continue
            data_str = line[5:].strip()
            if not data_str or data_str == "[DONE]":
                continue
            try:
                payload = json.loads(data_str)
            except (ValueError, json.JSONDecodeError):
                continue
            if not isinstance(payload, dict):
                continue

            # OpenAI streaming usage chunk
            usage = payload.get("usage")
            if isinstance(usage, dict):
                if usage.get("prompt_tokens") is not None:
                    self.prompt_tokens = int(usage["prompt_tokens"])
                if usage.get("completion_tokens") is not None:
                    self.completion_tokens = int(usage["completion_tokens"])
                if usage.get("total_tokens") is not None:
                    self.total_tokens = int(usage["total_tokens"])
                details = usage.get("prompt_tokens_details")
                if isinstance(details, dict) and details.get("cached_tokens") is not None:
                    self.cached_tokens = int(details["cached_tokens"])

            # Anthropic streaming usage & tool_use events
            if payload.get("type") == "message_start":
                msg = payload.get("message")
                if isinstance(msg, dict) and isinstance(msg.get("usage"), dict):
                    in_tok = msg["usage"].get("input_tokens")
                    if in_tok is not None:
                        self.prompt_tokens = int(in_tok)
            elif (
                payload.get("type") == "content_block_start"
                and isinstance(payload.get("content_block"), dict)
                and payload["content_block"].get("type") == "tool_use"
            ):
                t_name = str(payload["content_block"].get("name") or "").strip()
                if t_name:
                    self.anthropic_tool_names.append(t_name)
            elif (
                payload.get("type") == "message_delta"
                and isinstance(usage, dict)
                and usage.get("output_tokens") is not None
            ):
                self.completion_tokens = int(usage["output_tokens"])

            # Accumulate streamed delta text & tool_calls for fallback estimation and governance
            choices = payload.get("choices")
            if isinstance(choices, list):
                for ch in choices:
                    if not isinstance(ch, dict):
                        continue
                    delta = ch.get("delta")
                    if isinstance(delta, dict):
                        if isinstance(delta.get("content"), str):
                            self.text_parts.append(delta["content"])
                        if isinstance(delta.get("tool_calls"), list):
                            for tc in delta["tool_calls"]:
                                if not isinstance(tc, dict):
                                    continue
                                fn = tc.get("function")
                                if isinstance(fn, dict):
                                    if isinstance(fn.get("name"), str) and fn["name"]:
                                        tc_idx = int(tc.get("index", 0))
                                        self._tool_names_by_index[tc_idx] = (
                                            self._tool_names_by_index.get(tc_idx, "") + fn["name"]
                                        )
                                    if isinstance(fn.get("arguments"), str):
                                        self.text_parts.append(fn["arguments"])
            delta_obj = payload.get("delta")
            if isinstance(delta_obj, dict) and isinstance(delta_obj.get("text"), str):
                self.text_parts.append(delta_obj["text"])


@router.api_route("/{path:path}", methods=["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD"])
async def proxy_request(
    request: Request,
    path: str,
    authorization: str | None = Header(None),
    session: AsyncSession = Depends(get_db),
) -> Response:
    """Main proxy endpoint handling all OpenAI-compatible requests through the TokenGuard pipeline."""
    ctx = get_request_context()
    if not ctx:
        raise HTTPException(status_code=500, detail="Request context not initialized")

    start_time = time.perf_counter()
    full_path = f"/{path}"
    headers = dict(request.headers)
    if authorization:
        headers["authorization"] = authorization
    headers_lower = {k.lower(): v for k, v in headers.items()}

    # Parse request body safely + basic structural validation
    body: dict[str, Any] | None = None
    prompt_meta: dict[str, Any] | None = None
    if request.method in ("POST", "PUT", "PATCH"):
        raw_body = await request.body()
        if raw_body:
            try:
                parsed = json.loads(raw_body.decode("utf-8"))
                body = parsed if isinstance(parsed, dict) else {"data": parsed}
            except (UnicodeDecodeError, json.JSONDecodeError):
                return Response(
                    content=json.dumps({"error": {"message": "Invalid JSON request body"}}),
                    status_code=400,
                    media_type="application/json",
                )
        if body is not None:
            if "messages" in body and not isinstance(body["messages"], list):
                return Response(
                    content=json.dumps({"error": {"message": "'messages' must be a JSON array"}}),
                    status_code=400,
                    media_type="application/json",
                )
            if "tools" in body and body["tools"] is not None and not isinstance(body["tools"], list):
                return Response(
                    content=json.dumps({"error": {"message": "'tools' must be a JSON array"}}),
                    status_code=400,
                    media_type="application/json",
                )
            if isinstance(body.get("tokenguard_prompt"), dict):
                pref = body.pop("tokenguard_prompt")
                try:
                    rendered_msgs, pt_obj = await prompt_manager.render_messages(
                        session,
                        name=str(pref.get("name", "")),
                        variables=pref.get("variables") if isinstance(pref.get("variables"), dict) else {},
                        label=pref.get("label"),
                        version=pref.get("version"),
                    )
                    existing_msgs = list(body.get("messages") or [])
                    body["messages"] = rendered_msgs + existing_msgs
                    prompt_meta = {"name": pt_obj.name, "version": pt_obj.version, "label": pt_obj.label}
                except ValueError as exc:
                    return Response(
                        content=json.dumps({"error": {"message": str(exc), "type": "prompt_error"}}),
                        status_code=400,
                        media_type="application/json",
                    )

    requested_model = body.get("model") if body else None
    ctx.requested_model = requested_model
    ctx.request_headers = headers
    ctx.request_body = body
    tenant_id = sanitize_log_text(headers_lower.get("x-tenant-id"), max_len=64) or "default"

    request_record = RequestRecord(
        correlation_id=ctx.correlation_id,
        session_tag=ctx.session_tag,
        agent_tag=ctx.agent_tag,
        tenant_id=tenant_id,
        requested_model=requested_model,
        selected_model=requested_model,
        request_path=full_path,
        request_method=request.method,
        status=RequestStatus.VALIDATING,
        request_metadata={"query": dict(request.query_params)},
        response_metadata={},
    )
    session.add(request_record)
    await session.flush()

    # Deterministic local model catalog handler (zero-LLM)
    if (
        request.method == "GET"
        and full_path.rstrip("/") == "/v1/models"
        and headers_lower.get("x-tokenguard-local-catalog") == "true"
    ):
        models_res = await session.execute(select(Model).where(Model.enabled == True))  # noqa: E712
        catalog = [
            {
                "id": m.model_name,
                "object": "model",
                "owned_by": "tokenguard-local",
                "provider_id": m.provider_id,
            }
            for m in models_res.scalars().all()
        ]
        request_record.status = RequestStatus.DETERMINISTIC
        request_record.completed_at = datetime.now(UTC)
        request_record.latency_ms = int((time.perf_counter() - start_time) * 1000)
        await session.commit()
        return Response(
            content=json.dumps({"object": "list", "data": catalog}),
            status_code=200,
            media_type="application/json",
        )

    auth_scope = hash_auth_scope(
        authorization,
        ctx.session_tag,
        ctx.agent_tag,
        tenant_id=tenant_id,
    )
    est_tokens = estimate_tokens(body, requested_model)

    # 0. Virtual Proxy API Key authentication, RPM/TPM limits, allowlists & budget fallback
    vk_check = await virtual_key_manager.authenticate_proxy_request(session, authorization, requested_model, est_tokens)
    if vk_check.is_virtual_key:
        for hdr_key in list(headers.keys()):
            if hdr_key.lower() == "authorization":
                headers.pop(hdr_key, None)
        if vk_check.tenant_id:
            tenant_id = vk_check.tenant_id
            request_record.tenant_id = tenant_id
        if not vk_check.allowed:
            request_record.status = RequestStatus.BLOCKED
            request_record.error_code = vk_check.error_code or "VIRTUAL_KEY_BLOCKED"
            request_record.error_message = vk_check.reason
            request_record.completed_at = datetime.now(UTC)
            request_record.latency_ms = int((time.perf_counter() - start_time) * 1000)
            await record_trace(
                session=session,
                correlation_id=ctx.correlation_id,
                session_tag=ctx.session_tag,
                agent_tag=ctx.agent_tag,
                tenant_id=vk_check.tenant_id or tenant_id,
                request_method=request.method,
                request_path=full_path,
                requested_model=requested_model,
                selected_model=requested_model,
                provider_name=None,
                routing_decision="blocked",
                status="blocked",
                status_code=vk_check.status_code,
                latency_ms=request_record.latency_ms or 0,
                prompt_tokens=est_tokens,
                completion_tokens=0,
                total_tokens=est_tokens,
                estimated_cost_usd=Decimal("0"),
                request_body=body,
                response_body={"error": vk_check.reason},
                spans_data=_build_trace_spans(
                    latency_ms=request_record.latency_ms or 0,
                    protection_signal=vk_check.error_code or "virtual_key",
                    status="blocked",
                ),
                capture_content_header=(headers_lower.get("x-tokenguard-capture-content") == "true"),
            )
            await session.commit()
            return Response(
                content=json.dumps(
                    {"error": {"message": vk_check.reason, "type": "auth_error", "code": vk_check.error_code}}
                ),
                status_code=vk_check.status_code,
                media_type="application/json",
            )
        if vk_check.tenant_id:
            tenant_id = vk_check.tenant_id
        if vk_check.budget_fallback_applied and vk_check.effective_model:
            requested_model = vk_check.effective_model
            request_record.requested_model = requested_model
            request_record.selected_model = requested_model
            if body is not None:
                body["model"] = requested_model

    req_meta = dict(request_record.request_metadata or {})
    req_meta["tenant_id"] = tenant_id
    if vk_check.key_id:
        req_meta["virtual_key_id"] = vk_check.key_id
    if prompt_meta:
        req_meta["prompt"] = prompt_meta
    request_record.request_metadata = req_meta

    # 1. Agent Protection Engine + Scoped Budget Quotas
    quota_eval = await alert_manager.evaluate_quotas(
        session=session,
        agent_tag=ctx.agent_tag,
        session_tag=ctx.session_tag,
        tenant_id=tenant_id,
    )
    if quota_eval["blocked"]:
        request_record.protection_triggered = True
        request_record.protection_action = ProtectionAction.BLOCK
        request_record.status = RequestStatus.BLOCKED
        request_record.error_code = "BUDGET_QUOTA_EXCEEDED"
        request_record.error_message = str(quota_eval["reason"] or "Budget quota exceeded")
        request_record.completed_at = datetime.now(UTC)
        request_record.latency_ms = int((time.perf_counter() - start_time) * 1000)
        await record_audit_event(
            session,
            event_type="budget_quota",
            resource_type="proxy_request",
            resource_id=request_record.id,
            action="block",
            outcome="denied",
            actor_subject=ctx.agent_tag or "agent",
            tenant_id=tenant_id,
            details={"reason": request_record.error_message},
        )
        await record_trace(
            session=session,
            correlation_id=ctx.correlation_id,
            session_tag=ctx.session_tag,
            agent_tag=ctx.agent_tag,
            tenant_id=tenant_id,
            request_method=request.method,
            request_path=full_path,
            requested_model=requested_model,
            selected_model=requested_model,
            provider_name=None,
            routing_decision="blocked",
            status="blocked",
            status_code=403,
            latency_ms=request_record.latency_ms or 0,
            prompt_tokens=est_tokens,
            completion_tokens=0,
            total_tokens=est_tokens,
            estimated_cost_usd=Decimal("0"),
            request_body=body,
            response_body={"error": request_record.error_message},
            spans_data=_build_trace_spans(
                latency_ms=request_record.latency_ms or 0,
                protection_signal="budget_quota",
                status="blocked",
            ),
            capture_content_header=(headers_lower.get("x-tokenguard-capture-content") == "true"),
        )
        metrics_registry.record_protection("block")
        metrics_registry.record_request(
            request.method, 403, None, requested_model, (request_record.latency_ms or 0) / 1000.0
        )
        await session.commit()
        return Response(
            content=json.dumps({"error": {"message": request_record.error_message, "type": "budget_error"}}),
            status_code=403,
            media_type="application/json",
        )

    protection = await protection_engine.evaluate_request(
        session=session,
        scope=auth_scope,
        method=request.method,
        path=full_path,
        body=body,
        estimated_tokens=est_tokens,
        session_tag=ctx.session_tag,
        agent_tag=ctx.agent_tag,
        request_id=request_record.id,
        tenant_id=tenant_id,
    )
    if protection.triggered:
        request_record.protection_triggered = True
        request_record.protection_action = protection.action
        request_record.protection_details = {
            "signal_type": protection.signal_type,
            "threshold": protection.threshold_value,
            "actual": protection.actual_value,
            "event_id": protection.event_id,
        }
        if not protection.allowed:
            is_pause = bool(protection.action and protection.action.value in ("pause", "require_approval"))
            wait_hdr = headers_lower.get("x-tokenguard-hitl-wait", "").strip().lower()
            timeout_hdr = headers_lower.get("x-tokenguard-hitl-timeout", "").strip()
            default_wait = get_settings().protection.hitl_wait_timeout_seconds
            wait_seconds = 0.0
            if wait_hdr in ("1", "true", "yes"):
                try:
                    wait_seconds = float(timeout_hdr) if timeout_hdr else float(default_wait or 30)
                except ValueError:
                    wait_seconds = float(default_wait or 30)
            elif default_wait > 0 and wait_hdr not in ("0", "false", "no"):
                wait_seconds = float(default_wait)

            if is_pause and wait_seconds > 0 and protection.event_id:
                request_record.status = RequestStatus.PAUSED
                request_record.error_code = "HITL_PENDING"
                request_record.error_message = protection.reason
                hitl_manager.register_waiter(protection.event_id)
                await session.commit()

                outcome = await hitl_manager.wait_for_decision(protection.event_id, wait_seconds)
                if outcome != "approved":
                    request_record.status = RequestStatus.TIMEOUT if outcome == "timeout" else RequestStatus.BLOCKED
                    request_record.error_code = "HITL_TIMEOUT" if outcome == "timeout" else "HITL_REJECTED"
                    request_record.completed_at = datetime.now(UTC)
                    request_record.latency_ms = int((time.perf_counter() - start_time) * 1000)
                    await session.commit()
                    return Response(
                        content=json.dumps(
                            {
                                "error": {
                                    "message": f"HITL gate {outcome}: {protection.reason}",
                                    "type": "protection_error",
                                    "code": protection.signal_type,
                                    "action": outcome,
                                    "event_id": protection.event_id,
                                }
                            }
                        ),
                        status_code=408 if outcome == "timeout" else 403,
                        media_type="application/json",
                    )
                request_record.status = RequestStatus.OPTIMIZING
                request_record.error_code = None
                request_record.error_message = None
            else:
                request_record.status = RequestStatus.PAUSED if is_pause else RequestStatus.BLOCKED
                request_record.error_code = "PROTECTION_TRIGGERED"
                request_record.error_message = protection.reason
                request_record.completed_at = datetime.now(UTC)
                request_record.latency_ms = int((time.perf_counter() - start_time) * 1000)
                await record_trace(
                    session=session,
                    correlation_id=ctx.correlation_id,
                    session_tag=ctx.session_tag,
                    agent_tag=ctx.agent_tag,
                    tenant_id=tenant_id,
                    request_method=request.method,
                    request_path=full_path,
                    requested_model=requested_model,
                    selected_model=requested_model,
                    provider_name=None,
                    routing_decision="blocked",
                    status=request_record.status.value,
                    status_code=429 if protection.signal_type in ("loop", "frequency") else 403,
                    latency_ms=request_record.latency_ms or 0,
                    prompt_tokens=est_tokens,
                    completion_tokens=0,
                    total_tokens=est_tokens,
                    estimated_cost_usd=Decimal("0"),
                    request_body=body,
                    response_body={"error": protection.reason},
                    spans_data=_build_trace_spans(
                        latency_ms=request_record.latency_ms or 0,
                        protection_signal=str(protection.signal_type),
                        status="blocked",
                    ),
                    capture_content_header=(headers_lower.get("x-tokenguard-capture-content") == "true"),
                )
                await session.commit()
                return Response(
                    content=json.dumps(
                        {
                            "error": {
                                "message": protection.reason,
                                "type": "protection_error",
                                "code": protection.signal_type,
                                "action": protection.action.value if protection.action else "block",
                                "event_id": protection.event_id,
                            }
                        }
                    ),
                    status_code=429 if protection.signal_type in ("loop", "frequency") else 403,
                    media_type="application/json",
                )

    # 2. Opt-in Optimization Engine + Pre-Upstream PII/Secret DLP Guardrails
    request_record.status = RequestStatus.OPTIMIZING
    opt_body, opt_applied, opt_details = optimization_engine.optimize(body, headers, requested_model)
    request_record.optimization_applied = opt_applied
    request_record.optimization_details = opt_details

    tp_cfg = await protection_engine.get_tool_policy(session)
    server_dlp_mode = str(tp_cfg.get("pii_guard_mode") or "off").lower()
    dlp_rank = {"off": 0, "redact": 1, "block": 2}
    if server_dlp_mode not in dlp_rank:
        server_dlp_mode = "off"
    dlp_hdr = headers_lower.get("x-tokenguard-dlp", "").strip().lower()
    dlp_mode = dlp_hdr if dlp_hdr in dlp_rank and dlp_rank[dlp_hdr] > dlp_rank[server_dlp_mode] else server_dlp_mode
    dlp_res = apply_dlp_to_request(opt_body, dlp_mode)
    if dlp_res.blocked:
        request_record.protection_triggered = True
        request_record.protection_action = ProtectionAction.BLOCK
        request_record.status = RequestStatus.BLOCKED
        request_record.error_code = "DLP_BLOCKED"
        request_record.error_message = f"Request blocked by PII/Secret DLP guardrail: {dlp_res.findings}"
        request_record.completed_at = datetime.now(UTC)
        request_record.latency_ms = int((time.perf_counter() - start_time) * 1000)
        await record_audit_event(
            session,
            event_type="dlp_guardrail",
            resource_type="proxy_request",
            resource_id=request_record.id,
            action="block",
            outcome="denied",
            actor_subject=ctx.agent_tag or "agent",
            tenant_id=tenant_id,
            details={"findings": dlp_res.findings},
        )
        redacted_for_trace = apply_dlp_to_request(opt_body, "redact").sanitized_body
        await record_trace(
            session=session,
            correlation_id=ctx.correlation_id,
            session_tag=ctx.session_tag,
            agent_tag=ctx.agent_tag,
            tenant_id=tenant_id,
            request_method=request.method,
            request_path=full_path,
            requested_model=requested_model,
            selected_model=requested_model,
            provider_name=None,
            routing_decision="blocked",
            status="blocked",
            status_code=403,
            latency_ms=request_record.latency_ms or 0,
            prompt_tokens=est_tokens,
            completion_tokens=0,
            total_tokens=est_tokens,
            estimated_cost_usd=Decimal("0"),
            request_body=redacted_for_trace,
            response_body={"error": request_record.error_message},
            spans_data=_build_trace_spans(
                latency_ms=request_record.latency_ms or 0,
                protection_signal="dlp_blocked",
                status="blocked",
            ),
            capture_content_header=(headers_lower.get("x-tokenguard-capture-content") == "true"),
        )
        await session.commit()
        return Response(
            content=json.dumps(
                {
                    "error": {
                        "message": request_record.error_message,
                        "type": "protection_error",
                        "code": "dlp_blocked",
                        "findings": dlp_res.findings,
                    }
                }
            ),
            status_code=403,
            media_type="application/json",
        )
    if dlp_res.redacted and dlp_res.sanitized_body is not None:
        opt_body = dlp_res.sanitized_body

    # 3. Exact-First Isolated Cache Engine
    cacheable = cache_engine.is_cacheable(request.method, opt_body, headers)
    if cacheable:
        request_record.status = RequestStatus.CACHE_CHECK
        cached_payload, key_hash = await cache_engine.lookup(
            session=session,
            scope=auth_scope,
            method=request.method,
            path=full_path,
            model=requested_model,
            body=opt_body,
            optimization_applied=opt_applied,
        )
        request_record.cache_key_hash = key_hash
        if cached_payload is not None:
            request_record.status = RequestStatus.CACHED
            request_record.cache_status = CacheStatus.HIT
            request_record.completed_at = datetime.now(UTC)
            request_record.latency_ms = int((time.perf_counter() - start_time) * 1000)
            cached_tokens = cached_payload.get("token_count") or est_tokens
            request_record.cached_tokens = cached_tokens
            request_record.total_tokens = cached_tokens
            await analytics_engine.record_usage(
                session=session,
                request_id=request_record.id,
                provider_id=None,
                model_name=requested_model,
                prompt_tokens=cached_tokens,
                completion_tokens=0,
                session_tag=ctx.session_tag,
                cache_hit=True,
                quality="cached",
            )
            await record_trace(
                session=session,
                correlation_id=ctx.correlation_id,
                session_tag=ctx.session_tag,
                agent_tag=ctx.agent_tag,
                tenant_id=tenant_id,
                request_method=request.method,
                request_path=full_path,
                requested_model=requested_model,
                selected_model=requested_model,
                provider_name="cache",
                routing_decision="cache",
                status="cached",
                status_code=cached_payload.get("status_code", 200),
                latency_ms=request_record.latency_ms or 0,
                prompt_tokens=cached_tokens,
                completion_tokens=0,
                total_tokens=cached_tokens,
                estimated_cost_usd=Decimal("0"),
                request_body=opt_body,
                response_body=cached_payload.get("body"),
                spans_data=_build_trace_spans(latency_ms=request_record.latency_ms or 0, cache_status="hit"),
                capture_content_header=(headers_lower.get("x-tokenguard-capture-content") == "true"),
            )
            metrics_registry.record_cache_hit("exact")
            metrics_registry.record_tokens(requested_model, 0, 0, cached_tokens)
            metrics_registry.record_request(
                request.method,
                cached_payload.get("status_code", 200),
                "cache",
                requested_model,
                (request_record.latency_ms or 0) / 1000.0,
            )
            await session.commit()
            return Response(
                content=json.dumps(cached_payload["body"]),
                status_code=cached_payload.get("status_code", 200),
                headers={"X-TokenGuard-Cache": "HIT"},
                media_type="application/json",
            )
        if semantic_cache.is_eligible(request.method, opt_body, headers):
            sem_payload, sim_score = semantic_cache.lookup(
                scope=auth_scope,
                method=request.method,
                path=full_path,
                model=requested_model,
                body=opt_body,
            )
            if sem_payload is not None:
                request_record.status = RequestStatus.CACHED
                request_record.cache_status = CacheStatus.HIT
                request_record.completed_at = datetime.now(UTC)
                request_record.latency_ms = int((time.perf_counter() - start_time) * 1000)
                sem_tokens = sem_payload.get("token_count") or est_tokens
                request_record.cached_tokens = sem_tokens
                request_record.total_tokens = sem_tokens
                await analytics_engine.record_usage(
                    session=session,
                    request_id=request_record.id,
                    provider_id=None,
                    model_name=requested_model,
                    prompt_tokens=sem_tokens,
                    completion_tokens=0,
                    session_tag=ctx.session_tag,
                    cache_hit=True,
                    quality="semantic_cached",
                )
                metrics_registry.record_cache_hit("semantic")
                metrics_registry.record_tokens(requested_model, 0, 0, sem_tokens)
                metrics_registry.record_request(
                    request.method,
                    sem_payload.get("status_code", 200),
                    "semantic_cache",
                    requested_model,
                    (request_record.latency_ms or 0) / 1000.0,
                )
                await session.commit()
                return Response(
                    content=json.dumps(sem_payload["body"]),
                    status_code=sem_payload.get("status_code", 200),
                    headers={
                        "X-TokenGuard-Cache": "SEMANTIC-HIT",
                        "X-TokenGuard-Semantic-Similarity": str(sim_score),
                    },
                    media_type="application/json",
                )
        request_record.cache_status = CacheStatus.MISS
    else:
        request_record.cache_status = (
            CacheStatus.BYPASS if opt_body and opt_body.get("stream") else CacheStatus.INELIGIBLE
        )

    # 4. Intelligent Routing & Candidate Selection
    request_record.status = RequestStatus.ROUTING
    candidates, decision = await routing_engine.select_candidates(
        session=session,
        requested_model=requested_model,
        request_body=opt_body,
        headers=headers,
        estimated_tokens=est_tokens,
    )
    if not candidates:
        request_record.status = RequestStatus.FAILED
        request_record.routing_decision = RoutingDecision.ERROR
        request_record.error_code = "NO_PROVIDER"
        request_record.error_message = "No available provider configured"
        request_record.completed_at = datetime.now(UTC)
        request_record.latency_ms = int((time.perf_counter() - start_time) * 1000)
        await session.commit()
        return Response(
            content=json.dumps({"error": "No available provider configured"}),
            status_code=503,
            media_type="application/json",
        )

    # 5. Forward across candidates with fallback on upstream failure
    last_error: str | None = None
    last_error_code: str = "UPSTREAM_ERROR"
    for idx, (provider, selected_model) in enumerate(candidates):
        try:
            adapter = adapter_registry.create_adapter(provider)
        except SecretVaultError as exc:
            last_error_code = "SECRET_VAULT_ERROR"
            last_error = str(exc)
            continue
        if not adapter:
            last_error_code = "ADAPTER_NOT_FOUND"
            last_error = f"No adapter for provider type: {provider.type}"
            continue

        effective_decision = RoutingDecision.FALLBACK if idx > 0 else decision
        request_record.selected_provider_id = provider.id
        request_record.selected_model = selected_model or requested_model
        request_record.routing_decision = effective_decision
        request_record.status = RequestStatus.FORWARDING
        req_meta = dict(request_record.request_metadata or {})
        req_meta["routing"] = {
            "decision": effective_decision.value,
            "selected_provider": provider.name,
            "selected_model": request_record.selected_model,
            "attempt_index": idx,
            "candidates_count": len(candidates),
        }
        request_record.request_metadata = req_meta

        req_body_for_provider = dict(opt_body) if opt_body is not None else None
        if req_body_for_provider is not None and selected_model:
            req_body_for_provider["model"] = selected_model

        provider_request = ProviderRequest(
            method=request.method,
            path=full_path,
            headers=headers,
            body=req_body_for_provider,
            model=selected_model or requested_model,
            stream=bool(req_body_for_provider.get("stream", False)) if req_body_for_provider else False,
        )

        try:
            with start_trace_span(
                "tokenguard.proxy.forward",
                correlation_id=ctx.correlation_id,
                provider=provider.name,
                model=request_record.selected_model,
            ):
                provider_response = await adapter.forward_request(provider_request)

            # Streaming path: fall back on 5xx if another candidate exists, otherwise stream cleanly
            if provider_response.stream is not None:
                if provider_response.status_code >= _HTTP_SERVER_ERROR and idx + 1 < len(candidates):
                    if hasattr(provider_response.stream, "aclose"):
                        await provider_response.stream.aclose()
                    await adapter.close()
                    last_error_code = f"HTTP_{provider_response.status_code}"
                    last_error = f"Upstream HTTP {provider_response.status_code}"
                    continue

                request_record.status = RequestStatus.STREAMING
                request_record.upstream_latency_ms = provider_response.upstream_latency_ms
                record_id = request_record.id
                stream_model = request_record.selected_model
                stream_provider_id = provider.id
                stream_session_tag = ctx.session_tag
                stream_agent_tag = ctx.agent_tag
                stream_tenant_id = tenant_id
                stream_vk_id = vk_check.key_id
                stream_est_in = est_tokens
                stream_opt_body = opt_body
                await session.commit()

                async def stream_generator(
                    resp_stream: AsyncIterator[bytes] = provider_response.stream,
                    bound_adapter: Any = adapter,
                    rec_id: str = record_id,
                    req_start: float = start_time,
                    req_obj: Request = request,
                    prov_id: str = stream_provider_id,
                    sel_model: str | None = stream_model,
                    sess_tag: str | None = stream_session_tag,
                    ag_tag: str | None = stream_agent_tag,
                    ten_id: str = stream_tenant_id,
                    vk_id: str | None = stream_vk_id,
                    est_in: int = stream_est_in,
                    req_trace_body: dict[str, Any] | None = stream_opt_body,
                ) -> AsyncIterator[bytes]:
                    acc = _SSEUsageAccumulator()
                    stream_failed = False
                    disconnected = False
                    stream_blocked: Any = None
                    stream_error: str | None = None
                    try:
                        async for chunk in resp_stream:
                            if await req_obj.is_disconnected():
                                disconnected = True
                                break
                            acc.feed(chunk)
                            new_tools = acc.pop_unseen_tool_names()
                            if new_tools:
                                async with get_session() as gov_sess:
                                    t_dec = await protection_engine.evaluate_tool_names(
                                        gov_sess,
                                        new_tools,
                                        declared_only=False,
                                        request_id=rec_id,
                                        session_tag=sess_tag,
                                        agent_tag=ag_tag,
                                        tenant_id=ten_id,
                                    )
                                if t_dec.triggered and not t_dec.allowed:
                                    stream_blocked = t_dec
                                    err_payload = json.dumps(
                                        {
                                            "error": {
                                                "message": t_dec.reason,
                                                "type": "protection_error",
                                                "code": t_dec.signal_type,
                                                "action": t_dec.action.value if t_dec.action else "block",
                                                "event_id": t_dec.event_id,
                                            }
                                        }
                                    )
                                    yield f"data: {err_payload}\n\n".encode()
                                    yield b"data: [DONE]\n\n"
                                    break
                            yield chunk
                    except (asyncio.CancelledError, GeneratorExit):
                        disconnected = True
                        raise
                    except Exception as exc:
                        stream_failed = True
                        stream_error = redact_secret_text(str(exc))
                        err_event = json.dumps({"error": {"message": stream_error, "type": "stream_error"}})
                        yield f"data: {err_event}\n\n".encode()
                    finally:
                        if hasattr(resp_stream, "aclose"):
                            with contextlib.suppress(Exception):
                                await resp_stream.aclose()
                        await bound_adapter.close()

                        observed = acc.prompt_tokens is not None or acc.completion_tokens is not None
                        p_tok = acc.prompt_tokens if acc.prompt_tokens is not None else est_in
                        if acc.completion_tokens is not None:
                            c_tok = acc.completion_tokens
                        else:
                            c_tok = estimate_tokens({"prompt": "".join(acc.text_parts)}, sel_model)
                        t_tok = acc.total_tokens if acc.total_tokens is not None else (p_tok + c_tok)

                        if stream_failed or disconnected or stream_blocked is not None:
                            quality = "partial"
                        elif observed:
                            quality = "observed"
                        else:
                            quality = "estimated"

                        async with get_session() as finish_sess:
                            rec = await finish_sess.get(RequestRecord, rec_id)
                            if rec is not None:
                                rec.completed_at = datetime.now(UTC)
                                rec.latency_ms = int((time.perf_counter() - req_start) * 1000)
                                rec.prompt_tokens = p_tok
                                rec.completion_tokens = c_tok
                                rec.total_tokens = t_tok
                                rec.cached_tokens = acc.cached_tokens
                                rec.response_metadata = {
                                    "usage_quality": quality,
                                    "chunks_streamed": acc.chunks_streamed,
                                    "bytes_streamed": acc.bytes_streamed,
                                }
                                if stream_blocked is not None:
                                    is_pause_stream = bool(
                                        stream_blocked.action
                                        and stream_blocked.action.value in ("pause", "require_approval")
                                    )
                                    rec.protection_triggered = True
                                    rec.protection_action = stream_blocked.action
                                    rec.status = RequestStatus.PAUSED if is_pause_stream else RequestStatus.BLOCKED
                                    rec.error_code = "TOOL_GOVERNANCE_BLOCKED"
                                    rec.error_message = stream_blocked.reason
                                    await record_audit_event(
                                        finish_sess,
                                        event_type="tool_policy",
                                        resource_type="tool_call",
                                        resource_id=stream_blocked.event_id,
                                        action="execute_stream",
                                        outcome="paused" if is_pause_stream else "denied",
                                        actor_subject=ag_tag or "agent",
                                        tenant_id=ten_id,
                                        details={"reason": stream_blocked.reason},
                                    )
                                elif stream_failed:
                                    rec.status = RequestStatus.FAILED
                                    rec.error_code = "STREAM_ERROR"
                                    rec.error_message = stream_error
                                elif disconnected:
                                    rec.status = RequestStatus.FAILED
                                    rec.error_code = "CLIENT_DISCONNECTED"
                                    rec.error_message = "Client disconnected before stream completed"
                                else:
                                    rec.status = RequestStatus.COMPLETED

                                cost = await analytics_engine.record_usage(
                                    session=finish_sess,
                                    request_id=rec_id,
                                    provider_id=prov_id,
                                    model_name=sel_model,
                                    prompt_tokens=p_tok,
                                    completion_tokens=c_tok,
                                    session_tag=sess_tag,
                                    cache_hit=False,
                                    quality=quality,
                                )
                                rec.estimated_cost_usd = cost
                                if vk_id:
                                    await virtual_key_manager.record_spend(finish_sess, vk_id, cost)
                                final_code = (
                                    403
                                    if stream_blocked is not None
                                    else (500 if (stream_failed or disconnected) else 200)
                                )
                                await record_trace(
                                    session=finish_sess,
                                    correlation_id=rec.correlation_id,
                                    session_tag=sess_tag,
                                    agent_tag=rec.agent_tag,
                                    tenant_id=ten_id,
                                    request_method=req_obj.method,
                                    request_path=rec.request_path,
                                    requested_model=rec.requested_model,
                                    selected_model=sel_model,
                                    provider_name=prov_id,
                                    routing_decision=rec.routing_decision.value if rec.routing_decision else "primary",
                                    status=rec.status.value,
                                    status_code=final_code,
                                    latency_ms=rec.latency_ms or 0,
                                    prompt_tokens=p_tok,
                                    completion_tokens=c_tok,
                                    total_tokens=t_tok,
                                    estimated_cost_usd=cost,
                                    request_body=req_trace_body,
                                    response_body={"streamed": True, "chunks": acc.chunks_streamed},
                                    spans_data=_build_trace_spans(
                                        latency_ms=rec.latency_ms or 0,
                                        provider_name=prov_id,
                                        routing_decision=(
                                            rec.routing_decision.value if rec.routing_decision else "primary"
                                        ),
                                        protection_signal=(
                                            str(stream_blocked.signal_type) if stream_blocked is not None else None
                                        ),
                                        status=rec.status.value,
                                    ),
                                    capture_content_header=(
                                        headers_lower.get("x-tokenguard-capture-content") == "true"
                                    ),
                                )
                                metrics_registry.record_tokens(sel_model, p_tok, c_tok, acc.cached_tokens or 0)
                                metrics_registry.record_cost(prov_id, float(cost))
                                metrics_registry.record_request(
                                    req_obj.method,
                                    final_code,
                                    prov_id,
                                    sel_model,
                                    (rec.latency_ms or 0) / 1000.0,
                                )

                stream_headers = dict(provider_response.headers)
                if vk_check.budget_fallback_applied and requested_model:
                    stream_headers["X-TokenGuard-Budget-Fallback"] = str(requested_model)
                if prompt_meta:
                    stream_headers["X-TokenGuard-Prompt-Version"] = f"{prompt_meta['name']}@v{prompt_meta['version']}"
                if dlp_res.redacted:
                    stream_headers["X-TokenGuard-DLP-Redacted"] = "true"
                return StreamingResponse(
                    stream_generator(),
                    status_code=provider_response.status_code,
                    headers=stream_headers,
                    media_type="text/event-stream",
                )

            # Non-streaming path
            await adapter.close()

            # Fallback to next candidate on 5xx if multiple candidates exist
            if provider_response.status_code >= _HTTP_SERVER_ERROR and idx + 1 < len(candidates):
                last_error_code = f"HTTP_{provider_response.status_code}"
                last_error = f"Upstream HTTP {provider_response.status_code}"
                continue

            request_record.upstream_latency_ms = provider_response.upstream_latency_ms
            request_record.latency_ms = int((time.perf_counter() - start_time) * 1000)
            request_record.completed_at = datetime.now(UTC)

            p_tokens = provider_response.prompt_tokens
            c_tokens = provider_response.completion_tokens
            t_tokens = provider_response.total_tokens
            if p_tokens is None and c_tokens is None and provider_response.status_code < _HTTP_BAD_REQUEST:
                p_tokens = est_tokens
                c_tokens = 0
                t_tokens = est_tokens

            request_record.prompt_tokens = p_tokens
            request_record.completion_tokens = c_tokens
            request_record.total_tokens = t_tokens
            request_record.cached_tokens = provider_response.cached_tokens

            if provider_response.status_code < _HTTP_BAD_REQUEST:
                resp_tool_dec = await protection_engine.evaluate_response_tools(
                    session,
                    provider_response.body,
                    request_id=request_record.id,
                    session_tag=ctx.session_tag,
                    agent_tag=ctx.agent_tag,
                    tenant_id=tenant_id,
                )
                if resp_tool_dec.triggered and not resp_tool_dec.allowed:
                    request_record.protection_triggered = True
                    request_record.protection_action = resp_tool_dec.action
                    is_pause_tool = bool(
                        resp_tool_dec.action and resp_tool_dec.action.value in ("pause", "require_approval")
                    )
                    wait_hdr = headers_lower.get("x-tokenguard-hitl-wait", "").strip().lower()
                    timeout_hdr = headers_lower.get("x-tokenguard-hitl-timeout", "").strip()
                    default_wait = get_settings().protection.hitl_wait_timeout_seconds
                    wait_seconds = 0.0
                    if wait_hdr in ("1", "true", "yes"):
                        try:
                            wait_seconds = float(timeout_hdr) if timeout_hdr else float(default_wait or 30)
                        except ValueError:
                            wait_seconds = float(default_wait or 30)
                    elif default_wait > 0 and wait_hdr not in ("0", "false", "no"):
                        wait_seconds = float(default_wait)

                    if is_pause_tool and wait_seconds > 0 and resp_tool_dec.event_id:
                        request_record.status = RequestStatus.PAUSED
                        hitl_manager.register_waiter(resp_tool_dec.event_id)
                        await session.commit()
                        outcome = await hitl_manager.wait_for_decision(resp_tool_dec.event_id, wait_seconds)
                        if outcome != "approved":
                            request_record.status = (
                                RequestStatus.TIMEOUT if outcome == "timeout" else RequestStatus.BLOCKED
                            )
                            request_record.error_code = (
                                "HITL_TOOL_TIMEOUT" if outcome == "timeout" else "HITL_TOOL_REJECTED"
                            )
                            await record_audit_event(
                                session,
                                event_type="tool_policy",
                                resource_type="tool_call",
                                resource_id=resp_tool_dec.event_id,
                                action="execute",
                                outcome=outcome,
                                actor_subject=ctx.agent_tag or "agent",
                                tenant_id=tenant_id,
                                details={"reason": resp_tool_dec.reason},
                            )
                            await session.commit()
                            return Response(
                                content=json.dumps(
                                    {
                                        "error": {
                                            "message": f"Dangerous tool gate {outcome}: {resp_tool_dec.reason}",
                                            "type": "protection_error",
                                            "code": resp_tool_dec.signal_type,
                                            "event_id": resp_tool_dec.event_id,
                                        }
                                    }
                                ),
                                status_code=408 if outcome == "timeout" else 403,
                                media_type="application/json",
                            )
                    else:
                        request_record.status = RequestStatus.PAUSED if is_pause_tool else RequestStatus.BLOCKED
                        request_record.error_code = "TOOL_GOVERNANCE_BLOCKED"
                        request_record.error_message = resp_tool_dec.reason
                        await record_audit_event(
                            session,
                            event_type="tool_policy",
                            resource_type="tool_call",
                            resource_id=resp_tool_dec.event_id,
                            action="execute",
                            outcome="paused" if is_pause_tool else "denied",
                            actor_subject=ctx.agent_tag or "agent",
                            tenant_id=tenant_id,
                            details={"reason": resp_tool_dec.reason},
                        )
                        await session.commit()
                        return Response(
                            content=json.dumps(
                                {
                                    "error": {
                                        "message": resp_tool_dec.reason,
                                        "type": "protection_error",
                                        "code": resp_tool_dec.signal_type,
                                        "action": (resp_tool_dec.action.value if resp_tool_dec.action else "block"),
                                        "event_id": resp_tool_dec.event_id,
                                    }
                                }
                            ),
                            status_code=403,
                            media_type="application/json",
                        )

                request_record.status = RequestStatus.COMPLETED
                observed_cost = None
                if isinstance(provider_response.body, dict) and isinstance(provider_response.body.get("usage"), dict):
                    observed_cost = provider_response.body["usage"].get("cost")
                usage_quality = "observed" if provider_response.prompt_tokens is not None else "estimated"
                cost = await analytics_engine.record_usage(
                    session=session,
                    request_id=request_record.id,
                    provider_id=provider.id,
                    model_name=request_record.selected_model,
                    prompt_tokens=p_tokens or 0,
                    completion_tokens=c_tokens or 0,
                    session_tag=ctx.session_tag,
                    cache_hit=False,
                    quality=usage_quality,
                    observed_cost_usd=observed_cost,
                )
                request_record.estimated_cost_usd = cost
                if vk_check.key_id:
                    await virtual_key_manager.record_spend(session, vk_check.key_id, cost)
                request_record.response_metadata = {
                    "usage_quality": usage_quality,
                    "provider_reported_cost": observed_cost is not None,
                }
                if cacheable and provider_response.status_code == _HTTP_OK and provider_response.body is not None:
                    stored_key_hash = await cache_engine.store(
                        session=session,
                        scope=auth_scope,
                        method=request.method,
                        path=full_path,
                        model=requested_model,
                        model_id=None,
                        body=opt_body,
                        status_code=provider_response.status_code,
                        response_body=provider_response.body,
                        token_count=t_tokens,
                        estimated_cost_usd=cost,
                        response_headers=provider_response.headers,
                        optimization_applied=opt_applied,
                    )
                    if stored_key_hash is not None:
                        request_record.cache_key_hash = stored_key_hash
                    if semantic_cache.is_eligible(request.method, opt_body, headers):
                        semantic_cache.store(
                            scope=auth_scope,
                            method=request.method,
                            path=full_path,
                            model=requested_model,
                            body=opt_body,
                            status_code=provider_response.status_code,
                            response_body=provider_response.body,
                            token_count=t_tokens,
                            estimated_cost_usd=cost,
                            response_headers=provider_response.headers,
                        )
            else:
                request_record.status = RequestStatus.FAILED
                request_record.error_code = f"HTTP_{provider_response.status_code}"
                request_record.error_message = redact_secret_text(json.dumps(provider_response.body or {}))

            await record_trace(
                session=session,
                correlation_id=ctx.correlation_id,
                session_tag=ctx.session_tag,
                agent_tag=ctx.agent_tag,
                tenant_id=tenant_id,
                request_method=request.method,
                request_path=full_path,
                requested_model=requested_model,
                selected_model=request_record.selected_model,
                provider_name=provider.name,
                routing_decision=effective_decision.value,
                status=request_record.status.value,
                status_code=provider_response.status_code,
                latency_ms=request_record.latency_ms or 0,
                prompt_tokens=p_tokens,
                completion_tokens=c_tokens,
                total_tokens=t_tokens,
                estimated_cost_usd=Decimal(str(request_record.estimated_cost_usd or 0)),
                request_body=opt_body,
                response_body=provider_response.body,
                spans_data=_build_trace_spans(
                    latency_ms=request_record.latency_ms or 0,
                    provider_name=provider.name,
                    upstream_latency_ms=provider_response.upstream_latency_ms,
                    routing_decision=effective_decision.value,
                    cache_status="miss" if cacheable else None,
                    response_body=provider_response.body,
                    status=request_record.status.value,
                ),
                capture_content_header=(headers_lower.get("x-tokenguard-capture-content") == "true"),
            )
            await session.commit()
            metrics_registry.record_request(
                request.method,
                provider_response.status_code,
                provider.name,
                request_record.selected_model,
                (request_record.latency_ms or 0) / 1000.0,
            )
            if provider_response.status_code < _HTTP_BAD_REQUEST:
                metrics_registry.record_tokens(
                    request_record.selected_model,
                    p_tokens or 0,
                    c_tokens or 0,
                    provider_response.cached_tokens or 0,
                )
                metrics_registry.record_cost(provider.name, float(request_record.estimated_cost_usd or 0))
            metrics_registry.set_provider_health(provider.name, provider_response.status_code < _HTTP_SERVER_ERROR)
            resp_headers = dict(provider_response.headers)
            if cacheable:
                resp_headers["X-TokenGuard-Cache"] = "MISS"
            if vk_check.budget_fallback_applied and requested_model:
                resp_headers["X-TokenGuard-Budget-Fallback"] = str(requested_model)
            if prompt_meta:
                resp_headers["X-TokenGuard-Prompt-Version"] = f"{prompt_meta['name']}@v{prompt_meta['version']}"
            if dlp_res.redacted:
                resp_headers["X-TokenGuard-DLP-Redacted"] = "true"
            return Response(
                content=json.dumps(provider_response.body) if provider_response.body is not None else "",
                status_code=provider_response.status_code,
                headers=resp_headers,
                media_type="application/json",
            )
        except UnsupportedProviderTransformError as exc:
            await adapter.close()
            request_record.status = RequestStatus.FAILED
            request_record.error_code = "UNSUPPORTED_TRANSFORM"
            request_record.error_message = str(exc)
            request_record.completed_at = datetime.now(UTC)
            request_record.latency_ms = int((time.perf_counter() - start_time) * 1000)
            await session.commit()
            return Response(
                content=json.dumps(
                    {"error": {"message": str(exc), "type": "invalid_request_error", "code": "unsupported_transform"}}
                ),
                status_code=400,
                media_type="application/json",
            )
        except UpstreamInvalidResponseError as exc:
            await adapter.close()
            last_error_code = "INVALID_UPSTREAM_RESPONSE"
            last_error = redact_secret_text(str(exc))
            logger.warning(
                "Candidate provider returned malformed response",
                provider=provider.name,
                error=last_error,
                attempt_index=idx,
            )
            continue
        except Exception as exc:
            await adapter.close()
            metrics_registry.record_retry(provider.name)
            last_error_code = type(exc).__name__
            last_error = redact_secret_text(str(exc))
            await protection_engine.record_retry(
                session=session,
                scope=auth_scope,
                session_tag=ctx.session_tag,
                agent_tag=ctx.agent_tag,
                request_id=request_record.id,
                tenant_id=tenant_id,
            )
            logger.warning(
                "Candidate provider failed",
                provider=provider.name,
                error=last_error,
                attempt_index=idx,
            )
            continue

    request_record.status = RequestStatus.FAILED
    request_record.error_code = last_error_code
    request_record.error_message = last_error or "All upstream provider candidates failed"
    request_record.completed_at = datetime.now(UTC)
    request_record.latency_ms = int((time.perf_counter() - start_time) * 1000)
    await session.commit()
    return Response(
        content=json.dumps({"error": "Proxy error", "message": request_record.error_message}),
        status_code=502,
        media_type="application/json",
    )


@router.post("/v1/chat/completions")
async def chat_completions(
    request: Request,
    body: ChatCompletionRequest,
    authorization: str | None = Header(None),
    session: AsyncSession = Depends(get_db),
) -> Response:
    """OpenAI-compatible chat completions endpoint."""
    return await proxy_request(request, "v1/chat/completions", authorization, session)


@router.post("/v1/completions")
async def completions(
    request: Request,
    body: CompletionRequest,
    authorization: str | None = Header(None),
    session: AsyncSession = Depends(get_db),
) -> Response:
    """OpenAI-compatible completions endpoint."""
    return await proxy_request(request, "v1/completions", authorization, session)


@router.post("/v1/embeddings")
async def embeddings(
    request: Request,
    body: EmbeddingsRequest,
    authorization: str | None = Header(None),
    session: AsyncSession = Depends(get_db),
) -> Response:
    """OpenAI-compatible embeddings endpoint."""
    return await proxy_request(request, "v1/embeddings", authorization, session)


@router.get("/v1/models")
async def list_models(
    request: Request,
    authorization: str | None = Header(None),
    session: AsyncSession = Depends(get_db),
) -> Response:
    """List available models from configured providers or local catalog."""
    return await proxy_request(request, "v1/models", authorization, session)
