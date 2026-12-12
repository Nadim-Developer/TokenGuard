"""Agent trace recording, redacted inspection, and deterministic replay engine."""

from __future__ import annotations

import re
import time
import uuid
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from tokenguard.config.settings import get_settings
from tokenguard.core.security import redact_secret_text
from tokenguard.providers.mock import mock_engine
from tokenguard.storage.models import Provider, ProviderType, TraceRecord, TraceSpan

_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_SENSITIVE_KEYS = {"authorization", "api_key", "api-key", "x-api-key", "password", "secret", "token"}


def redact_value(value: Any) -> Any:
    """Recursively mask credentials, API keys, emails, and sensitive identifiers."""
    if isinstance(value, str):
        masked = redact_secret_text(value)
        masked = _EMAIL_RE.sub("[REDACTED_EMAIL]", masked)
        return _SSN_RE.sub("[REDACTED_ID]", masked)
    if isinstance(value, list):
        return [redact_value(v) for v in value]
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for k, v in value.items():
            kl = str(k).lower()
            if kl in _SENSITIVE_KEYS:
                out[k] = "[REDACTED]"
            else:
                out[k] = redact_value(v)
        return out
    return value


def summarize_request_metadata(body: dict[str, Any] | None) -> dict[str, Any]:
    """Produce privacy-safe structural summary when prompt capture is disabled."""
    if not body:
        return {}
    messages = body.get("messages")
    tools = body.get("tools")
    return {
        "model": body.get("model"),
        "stream": bool(body.get("stream", False)),
        "message_count": len(messages) if isinstance(messages, list) else 0,
        "roles": [str(m.get("role", "")) for m in messages if isinstance(m, dict)]
        if isinstance(messages, list)
        else [],
        "tool_names": [
            str((t.get("function") or {}).get("name", ""))
            for t in (tools if isinstance(tools, list) else [])
            if isinstance(t, dict)
        ],
        "capture_note": (
            "Prompt capture is opt-in (enable TG_OBS_CAPTURE_PROMPTS=true or x-tokenguard-capture-content: true)."
        ),
    }


def summarize_response_metadata(body: dict[str, Any] | None) -> dict[str, Any]:
    """Produce privacy-safe structural summary of response without raw assistant text."""
    if not body:
        return {}
    choices = body.get("choices")
    tool_calls: list[str] = []
    if isinstance(choices, list):
        for ch in choices:
            if not isinstance(ch, dict):
                continue
            msg = ch.get("message") or {}
            for tc in msg.get("tool_calls") or []:
                if isinstance(tc, dict):
                    fn = tc.get("function") or {}
                    tool_calls.append(str(fn.get("name", "")))
    return {
        "id": body.get("id"),
        "model": body.get("model"),
        "choice_count": len(choices) if isinstance(choices, list) else 0,
        "tool_calls": tool_calls,
        "usage": body.get("usage"),
    }


async def record_trace(
    session: AsyncSession,
    *,
    correlation_id: str,
    session_tag: str | None,
    agent_tag: str | None,
    tenant_id: str,
    request_method: str,
    request_path: str,
    requested_model: str | None,
    selected_model: str | None,
    provider_name: str | None,
    routing_decision: str | None,
    status: str,
    status_code: int,
    latency_ms: int,
    prompt_tokens: int | None,
    completion_tokens: int | None,
    total_tokens: int | None,
    estimated_cost_usd: Decimal,
    request_body: dict[str, Any] | None,
    response_body: dict[str, Any] | None,
    spans_data: list[dict[str, Any]],
    capture_content_header: bool = False,
    replay_source_trace_id: str | None = None,
) -> TraceRecord:
    """Persist a correlated TraceRecord + TraceSpans cleanly."""
    settings = get_settings()
    capture_content = bool(settings.observability.capture_prompts or capture_content_header)
    if capture_content:
        capture_mode = "redacted_content"
        req_payload = redact_value(request_body) if request_body is not None else {}
        resp_payload = redact_value(response_body) if response_body is not None else {}
    else:
        capture_mode = "redacted_metadata"
        req_payload = summarize_request_metadata(request_body)
        resp_payload = summarize_response_metadata(response_body)

    trace = TraceRecord(
        id=str(uuid.uuid4()),
        correlation_id=correlation_id,
        session_tag=session_tag,
        agent_tag=agent_tag,
        tenant_id=tenant_id or "default",
        replay_source_trace_id=replay_source_trace_id,
        request_method=request_method,
        request_path=request_path,
        requested_model=requested_model,
        selected_model=selected_model,
        provider_name=provider_name,
        routing_decision=routing_decision,
        status=status,
        status_code=status_code,
        latency_ms=latency_ms,
        prompt_tokens=prompt_tokens,
        completion_tokens=completion_tokens,
        total_tokens=total_tokens,
        estimated_cost_usd=estimated_cost_usd,
        capture_mode=capture_mode,
        redacted_request=req_payload if isinstance(req_payload, dict) else {"data": req_payload},
        redacted_response=resp_payload if isinstance(resp_payload, dict) else {"data": resp_payload},
    )
    session.add(trace)
    await session.flush()

    now = datetime.now(UTC)
    for sp in spans_data:
        span = TraceSpan(
            id=str(uuid.uuid4()),
            trace_id=trace.id,
            parent_span_id=sp.get("parent_span_id"),
            span_type=str(sp.get("span_type", "custom")),
            name=str(sp.get("name", "span")),
            status=str(sp.get("status", "ok")),
            started_at=sp.get("started_at") or now,
            ended_at=sp.get("ended_at") or now,
            duration_ms=int(sp.get("duration_ms", 0)),
            attributes=redact_value(sp.get("attributes") or {}),
        )
        session.add(span)
    await session.flush()
    return trace


def serialize_trace(trace: TraceRecord, include_spans: bool = False) -> dict[str, Any]:
    """Serialize TraceRecord to JSON-friendly dictionary."""
    data: dict[str, Any] = {
        "id": trace.id,
        "correlation_id": trace.correlation_id,
        "session_tag": trace.session_tag,
        "agent_tag": trace.agent_tag,
        "tenant_id": trace.tenant_id,
        "replay_source_trace_id": trace.replay_source_trace_id,
        "request_method": trace.request_method,
        "request_path": trace.request_path,
        "requested_model": trace.requested_model,
        "selected_model": trace.selected_model,
        "provider_name": trace.provider_name,
        "routing_decision": trace.routing_decision,
        "status": trace.status,
        "status_code": trace.status_code,
        "latency_ms": trace.latency_ms,
        "prompt_tokens": trace.prompt_tokens,
        "completion_tokens": trace.completion_tokens,
        "total_tokens": trace.total_tokens,
        "estimated_cost_usd": float(trace.estimated_cost_usd),
        "capture_mode": trace.capture_mode,
        "redacted_request": trace.redacted_request,
        "redacted_response": trace.redacted_response,
        "created_at": trace.created_at.isoformat() if trace.created_at else None,
    }
    if include_spans:
        data["spans"] = [
            {
                "id": s.id,
                "span_type": s.span_type,
                "name": s.name,
                "status": s.status,
                "duration_ms": s.duration_ms,
                "started_at": s.started_at.isoformat() if s.started_at else None,
                "ended_at": s.ended_at.isoformat() if s.ended_at else None,
                "attributes": s.attributes,
            }
            for s in trace.spans
        ]
    return data


async def replay_trace_deterministic(
    session: AsyncSession,
    trace_id: str,
    *,
    override_body: dict[str, Any] | None = None,
    target_model: str | None = None,
    tenant_id: str | None = None,
) -> dict[str, Any]:
    """Replay a recorded trace deterministically against MockEngine without paid credentials."""
    original = await session.get(TraceRecord, trace_id)
    if not original or (tenant_id and tenant_id not in ("default", original.tenant_id)):
        raise ValueError(f"Trace '{trace_id}' not found")

    if override_body is not None:
        replay_body = dict(override_body)
    elif isinstance(original.redacted_request, dict) and original.redacted_request.get("messages"):
        replay_body = dict(original.redacted_request)
    else:
        replay_body = {
            "model": target_model or original.selected_model or original.requested_model or "tg-mock",
            "messages": [
                {
                    "role": "user",
                    "content": f"Replay request for correlation_id={original.correlation_id}",
                }
            ],
        }

    if target_model:
        replay_body["model"] = target_model
    elif "model" not in replay_body or not replay_body["model"]:
        replay_body["model"] = original.selected_model or "tg-mock"

    mock_prov = (await session.execute(select(Provider).where(Provider.type == ProviderType.MOCK))).scalar_one_or_none()
    prov_cfg = mock_prov.config if mock_prov and isinstance(mock_prov.config, dict) else None

    t0 = time.perf_counter()
    payload, p_tok, c_tok, t_tok = await mock_engine.generate_chat_completion(replay_body, provider_config=prov_cfg)
    latency_ms = int((time.perf_counter() - t0) * 1000)

    replay_rec = await record_trace(
        session=session,
        correlation_id=f"replay-{uuid.uuid4().hex[:12]}",
        session_tag=original.session_tag,
        agent_tag=original.agent_tag,
        tenant_id=original.tenant_id,
        request_method="POST",
        request_path=original.request_path,
        requested_model=str(replay_body.get("model")),
        selected_model=str(replay_body.get("model")),
        provider_name="local-mock",
        routing_decision="replay",
        status="completed",
        status_code=200,
        latency_ms=latency_ms,
        prompt_tokens=p_tok,
        completion_tokens=c_tok,
        total_tokens=t_tok,
        estimated_cost_usd=Decimal("0"),
        request_body=replay_body,
        response_body=payload,
        spans_data=[
            {
                "span_type": "replay",
                "name": "mock_provider_replay",
                "status": "ok",
                "duration_ms": latency_ms,
                "attributes": {"source_trace_id": original.id, "model": replay_body.get("model")},
            }
        ],
        capture_content_header=True,
        replay_source_trace_id=original.id,
    )
    await session.commit()

    orig_text = _extract_assistant_text(original.redacted_response)
    new_text = _extract_assistant_text(payload)
    return {
        "original_trace_id": original.id,
        "replay_trace_id": replay_rec.id,
        "status_code": 200,
        "model": replay_body["model"],
        "original_text": orig_text,
        "replayed_text": new_text,
        "differs": orig_text != new_text,
        "replayed_response": payload,
        "tokens": {"prompt_tokens": p_tok, "completion_tokens": c_tok, "total_tokens": t_tok},
        "latency_ms": latency_ms,
    }


def _extract_assistant_text(resp: Any) -> str | None:
    if not isinstance(resp, dict):
        return None
    choices = resp.get("choices")
    if isinstance(choices, list) and choices:
        msg = (choices[0] or {}).get("message") or {}
        if isinstance(msg.get("content"), str):
            return str(msg["content"])
        if msg.get("tool_calls"):
            return str(msg["tool_calls"])
    return None
