"""TokenGuard OpenAI-compatible proxy router wired to security, protection, routing, optimization, cache, and analytics."""

from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, Header, HTTPException, Request, Response
from fastapi.responses import StreamingResponse
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from tokenguard.analytics.engine import analytics_engine
from tokenguard.cache.engine import cache_engine
from tokenguard.core.context import get_request_context
from tokenguard.core.logging import get_logger
from tokenguard.core.security import hash_auth_scope, redact_secret_text
from tokenguard.optimization.engine import estimate_tokens, optimization_engine
from tokenguard.protection.engine import protection_engine
from tokenguard.providers.base import ProviderRequest, adapter_registry
from tokenguard.providers.openai_compatible import CustomOpenAIAdapter  # noqa: F401 - ensures registry init
from tokenguard.routing.engine import routing_engine
from tokenguard.storage.database import get_db, get_session
from tokenguard.storage.models import (
    CacheStatus,
    Model,
    RequestRecord,
    RequestStatus,
    RoutingDecision,
)

logger = get_logger(__name__)

router = APIRouter()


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

    # Parse request body safely
    body: dict[str, Any] | None = None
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

    requested_model = body.get("model") if body else None
    ctx.requested_model = requested_model
    ctx.request_headers = headers
    ctx.request_body = body

    request_record = RequestRecord(
        correlation_id=ctx.correlation_id,
        session_tag=ctx.session_tag,
        agent_tag=ctx.agent_tag,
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
    if request.method == "GET" and full_path.rstrip("/") == "/v1/models" and headers_lower.get("x-tokenguard-local-catalog") == "true":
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
        request_record.completed_at = datetime.now(timezone.utc)
        request_record.latency_ms = int((time.perf_counter() - start_time) * 1000)
        await session.commit()
        return Response(
            content=json.dumps({"object": "list", "data": catalog}),
            status_code=200,
            media_type="application/json",
        )

    auth_scope = hash_auth_scope(authorization, ctx.session_tag, ctx.agent_tag)
    est_tokens = estimate_tokens(body, requested_model)

    # 1. Agent Protection Engine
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
            is_pause = protection.action and protection.action.value in ("pause", "require_approval")
            request_record.status = RequestStatus.PAUSED if is_pause else RequestStatus.BLOCKED
            request_record.error_code = "PROTECTION_TRIGGERED"
            request_record.error_message = protection.reason
            request_record.completed_at = datetime.now(timezone.utc)
            request_record.latency_ms = int((time.perf_counter() - start_time) * 1000)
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

    # 2. Opt-in Optimization Engine
    request_record.status = RequestStatus.OPTIMIZING
    opt_body, opt_applied, opt_details = optimization_engine.optimize(body, headers, requested_model)
    request_record.optimization_applied = opt_applied
    request_record.optimization_details = opt_details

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
        )
        request_record.cache_key_hash = key_hash
        if cached_payload is not None:
            request_record.status = RequestStatus.CACHED
            request_record.cache_status = CacheStatus.HIT
            request_record.completed_at = datetime.now(timezone.utc)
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
            await session.commit()
            return Response(
                content=json.dumps(cached_payload["body"]),
                status_code=cached_payload.get("status_code", 200),
                headers={"X-TokenGuard-Cache": "HIT"},
                media_type="application/json",
            )
        request_record.cache_status = CacheStatus.MISS
    else:
        request_record.cache_status = CacheStatus.BYPASS if opt_body and opt_body.get("stream") else CacheStatus.INELIGIBLE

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
        request_record.completed_at = datetime.now(timezone.utc)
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
        adapter = adapter_registry.create_adapter(provider)
        if not adapter:
            last_error_code = "ADAPTER_NOT_FOUND"
            last_error = f"No adapter for provider type: {provider.type}"
            continue

        effective_decision = RoutingDecision.FALLBACK if idx > 0 else decision
        request_record.selected_provider_id = provider.id
        request_record.selected_model = selected_model or requested_model
        request_record.routing_decision = effective_decision
        request_record.status = RequestStatus.FORWARDING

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
            provider_response = await adapter.forward_request(provider_request)

            # Streaming path: fall back on 5xx if another candidate exists, otherwise stream cleanly
            if provider_response.stream is not None:
                if provider_response.status_code >= 500 and idx + 1 < len(candidates):
                    if hasattr(provider_response.stream, "aclose"):
                        await provider_response.stream.aclose()
                    await adapter.close()
                    last_error_code = f"HTTP_{provider_response.status_code}"
                    last_error = f"Upstream HTTP {provider_response.status_code}"
                    continue

                request_record.status = RequestStatus.STREAMING
                request_record.upstream_latency_ms = provider_response.upstream_latency_ms
                record_id = request_record.id
                await session.commit()

                async def stream_generator(
                    resp_stream=provider_response.stream,
                    bound_adapter=adapter,
                    rec_id=record_id,
                    req_start=start_time,
                ):
                    stream_failed = False
                    try:
                        async for chunk in resp_stream:
                            yield chunk
                    except Exception:
                        stream_failed = True
                        raise
                    finally:
                        await bound_adapter.close()
                        async with get_session() as finish_sess:
                            rec = await finish_sess.get(RequestRecord, rec_id)
                            if rec is not None:
                                rec.status = RequestStatus.FAILED if stream_failed else RequestStatus.COMPLETED
                                rec.completed_at = datetime.now(timezone.utc)
                                rec.latency_ms = int((time.perf_counter() - req_start) * 1000)

                return StreamingResponse(
                    stream_generator(),
                    status_code=provider_response.status_code,
                    headers=provider_response.headers,
                    media_type="text/event-stream",
                )

            # Non-streaming path
            await adapter.close()

            # Fallback to next candidate on 5xx if multiple candidates exist
            if provider_response.status_code >= 500 and idx + 1 < len(candidates):
                last_error_code = f"HTTP_{provider_response.status_code}"
                last_error = f"Upstream HTTP {provider_response.status_code}"
                continue

            request_record.upstream_latency_ms = provider_response.upstream_latency_ms
            request_record.latency_ms = int((time.perf_counter() - start_time) * 1000)
            request_record.completed_at = datetime.now(timezone.utc)

            p_tokens = provider_response.prompt_tokens
            c_tokens = provider_response.completion_tokens
            t_tokens = provider_response.total_tokens
            if p_tokens is None and c_tokens is None and provider_response.status_code < 400:
                p_tokens = est_tokens
                c_tokens = 0
                t_tokens = est_tokens

            request_record.prompt_tokens = p_tokens
            request_record.completion_tokens = c_tokens
            request_record.total_tokens = t_tokens
            request_record.cached_tokens = provider_response.cached_tokens

            if provider_response.status_code < 400:
                request_record.status = RequestStatus.COMPLETED
                cost = await analytics_engine.record_usage(
                    session=session,
                    request_id=request_record.id,
                    provider_id=provider.id,
                    model_name=request_record.selected_model,
                    prompt_tokens=p_tokens or 0,
                    completion_tokens=c_tokens or 0,
                    session_tag=ctx.session_tag,
                    cache_hit=False,
                    quality="observed" if provider_response.prompt_tokens is not None else "estimated",
                )
                request_record.estimated_cost_usd = cost
                if cacheable and provider_response.status_code == 200 and provider_response.body is not None:
                    key_hash = await cache_engine.store(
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
                    )
                    request_record.cache_key_hash = key_hash
            else:
                request_record.status = RequestStatus.FAILED
                request_record.error_code = f"HTTP_{provider_response.status_code}"
                request_record.error_message = redact_secret_text(json.dumps(provider_response.body or {}))

            await session.commit()
            resp_headers = dict(provider_response.headers)
            if cacheable:
                resp_headers["X-TokenGuard-Cache"] = "MISS"
            return Response(
                content=json.dumps(provider_response.body) if provider_response.body is not None else "",
                status_code=provider_response.status_code,
                headers=resp_headers,
                media_type="application/json",
            )
        except Exception as exc:
            await adapter.close()
            last_error_code = type(exc).__name__
            last_error = redact_secret_text(str(exc))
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
    request_record.completed_at = datetime.now(timezone.utc)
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
