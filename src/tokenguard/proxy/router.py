"""TokenGuard OpenAI-compatible proxy router."""

from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, Header, HTTPException, Request, Response
from fastapi.responses import StreamingResponse
from pydantic import BaseModel

from tokenguard.config.settings import get_settings
from tokenguard.core.context import get_request_context
from tokenguard.core.logging import get_logger
from tokenguard.providers.base import ProviderRequest, adapter_registry
from tokenguard.storage.database import get_db
from tokenguard.storage.models import Provider, ProviderStatus, RequestRecord, RequestStatus
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

logger = get_logger(__name__)

router = APIRouter()

# OpenAI-compatible request/response models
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
    """Main proxy endpoint - handles all OpenAI-compatible requests."""
    ctx = get_request_context()
    if not ctx:
        raise HTTPException(status_code=500, detail="Request context not initialized")

    start_time = time.perf_counter()
    full_path = f"/{path}"

    # Record request
    request_record = RequestRecord(
        correlation_id=ctx.correlation_id,
        session_tag=ctx.session_tag,
        agent_tag=ctx.agent_tag,
        requested_model=None,  # Will be set after parsing body
        selected_model=None,
        request_path=full_path,
        request_method=request.method,
        status=RequestStatus.VALIDATING,
        request_metadata={},
        response_metadata={},
    )

    # Parse request body
    body = None
    if request.method in ("POST", "PUT", "PATCH"):
        try:
            body = await request.json()
        except json.JSONDecodeError:
            body = {}

    # Extract model from body
    requested_model = body.get("model") if body else None
    ctx.requested_model = requested_model
    request_record.requested_model = requested_model
    request_record.request_body = body

    # Extract headers
    headers = dict(request.headers)
    if authorization:
        headers["authorization"] = authorization

    ctx.request_headers = headers
    ctx.request_body = body

    session.add(request_record)
    await session.commit()

    # Find enabled provider
    provider = await _get_available_provider(session, requested_model)
    if not provider:
        request_record.status = RequestStatus.FAILED
        request_record.error_code = "NO_PROVIDER"
        request_record.error_message = "No available provider configured"
        request_record.completed_at = datetime.now(timezone.utc)
        await session.commit()

        return Response(
            content=json.dumps({"error": "No available provider configured"}),
            status_code=503,
            media_type="application/json",
        )

    ctx.selected_provider_id = provider.id
    request_record.selected_provider_id = provider.id
    request_record.status = RequestStatus.ROUTING

    # Create provider adapter
    adapter = adapter_registry.create_adapter(provider)
    if not adapter:
        request_record.status = RequestStatus.FAILED
        request_record.error_code = "ADAPTER_NOT_FOUND"
        request_record.error_message = f"No adapter for provider type: {provider.type}"
        await session.commit()

        return Response(
            content=json.dumps({"error": f"Unsupported provider type: {provider.type}"}),
            status_code=500,
            media_type="application/json",
        )

    # Prepare provider request
    provider_request = ProviderRequest(
        method=request.method,
        path=full_path,
        headers=headers,
        body=body,
        model=requested_model,
        stream=body.get("stream", False) if body else False,
    )

    request_record.status = RequestStatus.FORWARDING

    try:
        # Forward to provider
        provider_response = await adapter.forward_request(provider_request)

        request_record.response_status_code = provider_response.status_code
        request_record.latency_ms = int((time.perf_counter() - start_time) * 1000)
        request_record.upstream_latency_ms = provider_response.latency_ms

        # Extract token usage
        if provider_response.prompt_tokens is not None:
            request_record.prompt_tokens = provider_response.prompt_tokens
            ctx.prompt_tokens = provider_response.prompt_tokens
        if provider_response.completion_tokens is not None:
            request_record.completion_tokens = provider_response.completion_tokens
            ctx.completion_tokens = provider_response.completion_tokens
        if provider_response.total_tokens is not None:
            request_record.total_tokens = provider_response.total_tokens
            ctx.total_tokens = provider_response.total_tokens
        if provider_response.cached_tokens is not None:
            request_record.cached_tokens = provider_response.cached_tokens
            ctx.cached_tokens = provider_response.cached_tokens

        # Handle streaming response
        if provider_response.stream:
            request_record.status = RequestStatus.STREAMING

            async def stream_generator():
                async for chunk in provider_response.stream:
                    yield chunk

            request_record.status = RequestStatus.COMPLETED
            await session.commit()

            return StreamingResponse(
                stream_generator(),
                status_code=provider_response.status_code,
                headers=provider_response.headers,
                media_type="text/event-stream",
            )

        # Handle non-streaming response
        request_record.response_body = provider_response.body
        request_record.response_headers = provider_response.headers
        request_record.status = RequestStatus.COMPLETED if provider_response.status_code < 400 else RequestStatus.FAILED

        if provider_response.status_code >= 400:
            request_record.error_code = f"HTTP_{provider_response.status_code}"
            request_record.error_message = str(provider_response.body)

        await session.commit()

        return Response(
            content=json.dumps(provider_response.body) if provider_response.body else "",
            status_code=provider_response.status_code,
            headers=provider_response.headers,
            media_type="application/json",
        )

    except Exception as e:
        logger.exception("Proxy request failed", correlation_id=ctx.correlation_id, error=str(e))
        request_record.status = RequestStatus.FAILED
        request_record.error_code = type(e).__name__
        request_record.error_message = str(e)
        request_record.latency_ms = int((time.perf_counter() - start_time) * 1000)
        await session.commit()

        return Response(
            content=json.dumps({"error": "Proxy error", "message": str(e)}),
            status_code=502,
            media_type="application/json",
        )


async def _get_available_provider(session: AsyncSession, model: str | None) -> Provider | None:
    """Get an available provider, optionally filtered by model support."""
    query = select(Provider).where(
        Provider.enabled == True,
        Provider.status == ProviderStatus.ACTIVE,
    ).order_by(Provider.priority.desc())

    result = await session.execute(query)
    providers = result.scalars().all()

    if not providers:
        return None

    # If model specified, try to find provider that supports it
    if model:
        for provider in providers:
            model_query = select(Provider).join(Model).where(
                Provider.id == provider.id,
                Model.model_name == model,
                Model.enabled == True,
            )
            model_result = await session.execute(model_query)
            if model_result.scalar_one_or_none():
                return provider

    # Return highest priority provider
    return providers[0]


# OpenAI-compatible specific endpoints
@router.post("/v1/chat/completions")
async def chat_completions(
    request: Request,
    body: ChatCompletionRequest,
    authorization: str | None = Header(None),
    session: AsyncSession = Depends(get_db),
) -> Response:
    """OpenAI-compatible chat completions endpoint."""
    # This will be handled by the generic proxy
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
    """List available models from configured providers."""
    return await proxy_request(request, "v1/models", authorization, session)