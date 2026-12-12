"""OpenAI-compatible, Anthropic, Azure OpenAI, and OpenRouter provider adapters."""

from __future__ import annotations

import json
from collections.abc import AsyncIterator
from typing import Any
from urllib.parse import urlparse

import httpx

from tokenguard.providers.base import (
    ProviderAdapter,
    ProviderRequest,
    ProviderResponse,
    UnsupportedProviderTransformError,
    UpstreamInvalidResponseError,
    adapter_registry,
)

_HTTP_BAD_REQUEST = 400


def _sanitize_outgoing_headers(headers: dict[str, str]) -> dict[str, str]:
    """Remove hop-by-hop and conflicting headers before forwarding upstream."""
    blocked = {
        "host",
        "content-length",
        "connection",
        "keep-alive",
        "transfer-encoding",
        "accept-encoding",
        "x-admin-token",
    }
    return {k: v for k, v in headers.items() if k.lower() not in blocked}


def _resolve_upstream_path(base_url: str, request_path: str) -> str:
    """Resolve request path relative to base_url without duplicating /v1."""
    clean_path = "/" + request_path.lstrip("/")
    base_path = urlparse(base_url).path.rstrip("/")
    if base_path.endswith("/v1") and clean_path.startswith("/v1/"):
        clean_path = clean_path[3:]
    elif base_path.endswith("/v1") and clean_path == "/v1":
        clean_path = ""
    return clean_path.lstrip("/") or "."


class OpenAICompatibleAdapter(ProviderAdapter):
    """Adapter for OpenAI-compatible APIs."""

    @property
    def provider_type(self) -> str:
        return "openai"

    @property
    def default_base_url(self) -> str:
        return "https://api.openai.com/v1"

    def _get_default_headers(self) -> dict[str, str]:
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        return headers

    def prepare_request(self, request: ProviderRequest) -> httpx.Request:
        headers = _sanitize_outgoing_headers(request.headers)
        incoming_auth = None
        for k in list(headers.keys()):
            if k.lower() == "authorization":
                incoming_auth = headers.pop(k)

        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        elif incoming_auth:
            headers["Authorization"] = incoming_auth

        model = request.model or (self.model.model_name if self.model else None)
        body = dict(request.body) if request.body is not None else None
        if body is not None:
            if model and "model" not in body:
                body["model"] = model
            if request.stream:
                body["stream"] = True
                headers["Accept"] = "text/event-stream"

        base_url = (self.provider.base_url or self.default_base_url).rstrip("/") + "/"
        rel_path = _resolve_upstream_path(base_url, request.path)
        full_url = base_url if rel_path == "." else f"{base_url}{rel_path}"
        return httpx.Request(
            method=request.method,
            url=full_url,
            headers=headers,
            json=body if body is not None and request.method.upper() in ("POST", "PUT", "PATCH") else None,
        )

    def parse_response(self, response: httpx.Response) -> ProviderResponse:
        data: dict[str, Any] | None = None
        if response.content:
            try:
                parsed = response.json()
                data = parsed if isinstance(parsed, dict) else {"data": parsed}
            except (ValueError, json.JSONDecodeError) as exc:
                if response.status_code < _HTTP_BAD_REQUEST:
                    raise UpstreamInvalidResponseError(f"Malformed JSON from upstream provider: {exc}") from exc
                data = {"error": {"message": response.text[:1000]}}

        prompt_tokens = None
        completion_tokens = None
        total_tokens = None
        cached_tokens = None

        if data and isinstance(data.get("usage"), dict):
            usage = data["usage"]
            prompt_tokens = usage.get("prompt_tokens")
            completion_tokens = usage.get("completion_tokens")
            total_tokens = usage.get("total_tokens")
            details = usage.get("prompt_tokens_details")
            if isinstance(details, dict):
                cached_tokens = details.get("cached_tokens")

        return ProviderResponse(
            status_code=response.status_code,
            headers=dict(response.headers),
            body=data,
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            total_tokens=total_tokens,
            cached_tokens=cached_tokens,
        )

    async def parse_streaming_response(self, response: httpx.Response) -> AsyncIterator[bytes]:
        async for chunk in response.aiter_bytes():
            yield chunk

    def get_models_endpoint(self) -> str:
        return "models"

    def parse_models_response(self, response: httpx.Response) -> list[dict[str, Any]]:
        try:
            data = response.json()
        except (ValueError, json.JSONDecodeError):
            return []
        return data.get("data", []) if isinstance(data, dict) and isinstance(data.get("data"), list) else []


class AnthropicAdapter(ProviderAdapter):
    """Adapter for Anthropic Messages API."""

    @property
    def provider_type(self) -> str:
        return "anthropic"

    @property
    def default_base_url(self) -> str:
        return "https://api.anthropic.com/v1"

    def _get_default_headers(self) -> dict[str, str]:
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "anthropic-version": "2023-06-01",
        }
        if self.api_key:
            headers["x-api-key"] = self.api_key
        return headers

    def prepare_request(self, request: ProviderRequest) -> httpx.Request:
        headers = _sanitize_outgoing_headers(request.headers)
        incoming_auth = None
        for k in list(headers.keys()):
            if k.lower() in ("authorization", "x-api-key"):
                val = headers.pop(k)
                incoming_auth = incoming_auth or val

        if self.api_key:
            headers["x-api-key"] = self.api_key
        elif incoming_auth:
            headers["x-api-key"] = incoming_auth.replace("Bearer ", "").strip()

        model = request.model or (self.model.model_name if self.model else None)
        body = dict(request.body) if request.body is not None else None

        if body is not None:
            if model and "model" not in body:
                body["model"] = model
            if "messages" in body:
                system_text, converted = self._convert_messages(body["messages"])
                body["messages"] = converted
                if system_text and "system" not in body:
                    body["system"] = system_text
            if "n" in body:
                n_val = body.pop("n")
                if isinstance(n_val, int) and n_val > 1:
                    raise UnsupportedProviderTransformError("Anthropic adapter does not support n > 1 completions")
            if "response_format" in body:
                rf = body.pop("response_format")
                if rf is not None:
                    rf_type = rf.get("type") if isinstance(rf, dict) else str(rf)
                    if rf_type != "text":
                        raise UnsupportedProviderTransformError(
                            f"Anthropic adapter does not support response_format '{rf_type}'"
                        )
            if "tools" in body and body["tools"] is not None:
                body["tools"] = self._convert_tools(body["tools"])
            if "tool_choice" in body:
                tc_val = body.pop("tool_choice")
                if tc_val is not None:
                    converted_tc, drop_tools = self._convert_tool_choice(tc_val)
                    if drop_tools:
                        body.pop("tools", None)
                    elif converted_tc is not None:
                        body["tool_choice"] = converted_tc
            for unsupported_key in (
                "stream_options",
                "presence_penalty",
                "frequency_penalty",
                "logit_bias",
                "seed",
                "user",
                "parallel_tool_calls",
            ):
                body.pop(unsupported_key, None)
            if "max_tokens" not in body:
                body["max_tokens"] = 1024
            if request.stream:
                body["stream"] = True
                headers["Accept"] = "text/event-stream"

        target_path = request.path
        if target_path.rstrip("/") == "/v1/chat/completions":
            target_path = "/v1/messages"

        base_url = (self.provider.base_url or self.default_base_url).rstrip("/") + "/"
        rel_path = _resolve_upstream_path(base_url, target_path)
        full_url = base_url if rel_path == "." else f"{base_url}{rel_path}"
        return httpx.Request(
            method=request.method,
            url=full_url,
            headers=headers,
            json=body if body is not None and request.method.upper() in ("POST", "PUT", "PATCH") else None,
        )

    def _convert_tools(self, tools: Any) -> list[dict[str, Any]]:
        if not isinstance(tools, list):
            raise UnsupportedProviderTransformError("tools must be a list")
        converted: list[dict[str, Any]] = []
        for tool in tools:
            if not isinstance(tool, dict):
                raise UnsupportedProviderTransformError("Each tool definition must be an object")
            if tool.get("type") == "function" and isinstance(tool.get("function"), dict):
                fn = tool["function"]
                name = fn.get("name")
                if not name:
                    raise UnsupportedProviderTransformError("Tool function definition missing 'name'")
                item: dict[str, Any] = {
                    "name": name,
                    "input_schema": fn.get("parameters") or {"type": "object", "properties": {}},
                }
                if fn.get("description"):
                    item["description"] = fn["description"]
                converted.append(item)
            elif "name" in tool and "input_schema" in tool:
                converted.append(tool)
            else:
                raise UnsupportedProviderTransformError(
                    f"Anthropic adapter only supports OpenAI 'function' tools (got {tool.get('type')!r})"
                )
        return converted

    @staticmethod
    def _convert_tool_choice(tool_choice: Any) -> tuple[dict[str, Any] | None, bool]:
        if isinstance(tool_choice, str):
            tc = tool_choice.strip().lower()
            if tc == "auto":
                return {"type": "auto"}, False
            if tc == "required":
                return {"type": "any"}, False
            if tc == "none":
                return None, True
            raise UnsupportedProviderTransformError(f"Unsupported string tool_choice for Anthropic: {tool_choice!r}")
        if isinstance(tool_choice, dict):
            if tool_choice.get("type") == "function" and isinstance(tool_choice.get("function"), dict):
                name = tool_choice["function"].get("name")
                if not name:
                    raise UnsupportedProviderTransformError("tool_choice function missing 'name'")
                return {"type": "tool", "name": name}, False
            if tool_choice.get("type") in ("auto", "any", "tool"):
                return tool_choice, False
        raise UnsupportedProviderTransformError(f"Unsupported tool_choice for Anthropic: {tool_choice!r}")

    def _convert_messages(self, messages: list[dict[str, Any]]) -> tuple[str | None, list[dict[str, Any]]]:
        """Convert OpenAI messages to Anthropic format, preserving system prompt, tool_calls, and tool results."""
        converted: list[dict[str, Any]] = []
        system_parts: list[str] = []

        for msg in messages:
            role = msg.get("role")
            content = msg.get("content")
            if role == "system":
                if isinstance(content, str) and content:
                    system_parts.append(content)
            elif role == "user":
                converted.append({"role": "user", "content": content or ""})
            elif role == "assistant":
                tool_calls = msg.get("tool_calls")
                if isinstance(tool_calls, list) and tool_calls:
                    blocks: list[dict[str, Any]] = []
                    if isinstance(content, str) and content:
                        blocks.append({"type": "text", "text": content})
                    for tc in tool_calls:
                        fn = tc.get("function") or {}
                        raw_args = fn.get("arguments", "{}")
                        try:
                            parsed_args = json.loads(raw_args) if isinstance(raw_args, str) else (raw_args or {})
                        except (ValueError, json.JSONDecodeError):
                            parsed_args = {"raw": raw_args}
                        blocks.append(
                            {
                                "type": "tool_use",
                                "id": tc.get("id", "tool_1"),
                                "name": fn.get("name", ""),
                                "input": parsed_args,
                            }
                        )
                    converted.append({"role": "assistant", "content": blocks})
                else:
                    converted.append({"role": "assistant", "content": content or ""})
            elif role == "tool":
                converted.append(
                    {
                        "role": "user",
                        "content": [
                            {
                                "type": "tool_result",
                                "tool_use_id": msg.get("tool_call_id", "unknown"),
                                "content": content if isinstance(content, str) else json.dumps(content),
                            }
                        ],
                    }
                )

        system_prompt = "\n\n".join(system_parts) if system_parts else None
        return system_prompt, converted

    def parse_response(self, response: httpx.Response) -> ProviderResponse:
        data: dict[str, Any] | None = None
        if response.content:
            try:
                parsed = response.json()
                data = parsed if isinstance(parsed, dict) else {"data": parsed}
            except (ValueError, json.JSONDecodeError) as exc:
                if response.status_code < _HTTP_BAD_REQUEST:
                    raise UpstreamInvalidResponseError(f"Malformed JSON from upstream provider: {exc}") from exc
                data = {"error": {"message": response.text[:1000]}}

        prompt_tokens = None
        completion_tokens = None
        total_tokens = None

        if data and isinstance(data.get("usage"), dict):
            usage = data["usage"]
            prompt_tokens = usage.get("input_tokens")
            if prompt_tokens is None:
                prompt_tokens = usage.get("prompt_tokens")
            completion_tokens = usage.get("output_tokens")
            if completion_tokens is None:
                completion_tokens = usage.get("completion_tokens")
            if prompt_tokens is not None or completion_tokens is not None:
                total_tokens = (prompt_tokens or 0) + (completion_tokens or 0)

        if (
            data is not None
            and response.status_code < _HTTP_BAD_REQUEST
            and "choices" not in data
            and isinstance(data.get("content"), list)
        ):
            data = self._normalize_anthropic_message(data, prompt_tokens, completion_tokens, total_tokens)

        return ProviderResponse(
            status_code=response.status_code,
            headers=dict(response.headers),
            body=data,
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            total_tokens=total_tokens,
        )

    @staticmethod
    def _normalize_anthropic_message(
        data: dict[str, Any],
        prompt_tokens: int | None,
        completion_tokens: int | None,
        total_tokens: int | None,
    ) -> dict[str, Any]:
        """Convert Anthropic /v1/messages JSON payload into OpenAI ChatCompletion shape."""
        text_parts: list[str] = []
        tool_calls: list[dict[str, Any]] = []
        for block in data.get("content", []):
            if not isinstance(block, dict):
                continue
            btype = block.get("type")
            if btype == "text" and isinstance(block.get("text"), str):
                text_parts.append(block["text"])
            elif btype == "tool_use":
                raw_input = block.get("input", {})
                tool_calls.append(
                    {
                        "id": block.get("id", "call_1"),
                        "type": "function",
                        "function": {
                            "name": block.get("name", ""),
                            "arguments": json.dumps(raw_input) if not isinstance(raw_input, str) else raw_input,
                        },
                    }
                )

        stop_map = {
            "end_turn": "stop",
            "stop_sequence": "stop",
            "max_tokens": "length",
            "tool_use": "tool_calls",
        }
        finish_reason = stop_map.get(str(data.get("stop_reason") or "end_turn"), "stop")
        msg: dict[str, Any] = {
            "role": "assistant",
            "content": "\n".join(text_parts) if text_parts else None,
        }
        if tool_calls:
            msg["tool_calls"] = tool_calls

        return {
            "id": data.get("id", "msg_anthropic"),
            "object": "chat.completion",
            "model": data.get("model", ""),
            "choices": [{"index": 0, "message": msg, "finish_reason": finish_reason}],
            "usage": {
                "prompt_tokens": prompt_tokens or 0,
                "completion_tokens": completion_tokens or 0,
                "total_tokens": total_tokens or 0,
            },
        }

    async def parse_streaming_response(self, response: httpx.Response) -> AsyncIterator[bytes]:
        """Translate Anthropic SSE events into OpenAI Chat Completions SSE chunks."""
        msg_id = "chatcmpl-anthropic"
        model_name = self.model.model_name if self.model else ""
        prompt_tokens = 0
        completion_tokens = 0
        block_tool_index: dict[int, int] = {}
        next_tool_idx = 0
        sent_role = False
        sent_done = False
        current_event = ""

        def _sse_chunk(
            delta: dict[str, Any],
            finish_reason: str | None = None,
            usage: dict[str, int] | None = None,
        ) -> bytes:
            payload: dict[str, Any] = {
                "id": msg_id,
                "object": "chat.completion.chunk",
                "model": model_name,
                "choices": [{"index": 0, "delta": delta, "finish_reason": finish_reason}],
            }
            if usage is not None:
                payload["usage"] = usage
            return f"data: {json.dumps(payload)}\n\n".encode()

        async for raw_line in response.aiter_lines():
            line = raw_line.strip()
            if not line:
                current_event = ""
                continue
            if line.startswith("event:"):
                current_event = line[6:].strip()
                continue
            if not line.startswith("data:"):
                continue
            data_str = line[5:].strip()
            if data_str == "[DONE]":
                if not sent_done:
                    sent_done = True
                    yield b"data: [DONE]\n\n"
                continue
            try:
                evt = json.loads(data_str)
            except (ValueError, json.JSONDecodeError):
                continue
            if not isinstance(evt, dict):
                continue

            # Pass through if already OpenAI-shaped SSE
            if "choices" in evt:
                yield f"data: {data_str}\n\n".encode()
                continue

            evt_type = str(evt.get("type") or current_event)
            if evt_type == "message_start":
                msg_obj = evt.get("message") or {}
                msg_id = str(msg_obj.get("id") or msg_id)
                model_name = str(msg_obj.get("model") or model_name)
                prompt_tokens = int((msg_obj.get("usage") or {}).get("input_tokens") or 0)
                if not sent_role:
                    sent_role = True
                    yield _sse_chunk({"role": "assistant", "content": ""})
            elif evt_type == "content_block_start":
                idx = int(evt.get("index", 0))
                cb = evt.get("content_block") or {}
                if cb.get("type") == "tool_use":
                    if not sent_role:
                        sent_role = True
                        yield _sse_chunk({"role": "assistant", "content": ""})
                    tc_idx = next_tool_idx
                    next_tool_idx += 1
                    block_tool_index[idx] = tc_idx
                    yield _sse_chunk(
                        {
                            "tool_calls": [
                                {
                                    "index": tc_idx,
                                    "id": cb.get("id", f"call_{tc_idx}"),
                                    "type": "function",
                                    "function": {"name": cb.get("name", ""), "arguments": ""},
                                }
                            ]
                        }
                    )
            elif evt_type == "content_block_delta":
                idx = int(evt.get("index", 0))
                delta_obj = evt.get("delta") or {}
                d_type = delta_obj.get("type")
                if d_type == "text_delta":
                    chunk_delta: dict[str, Any] = {"content": delta_obj.get("text", "")}
                    if not sent_role:
                        sent_role = True
                        chunk_delta["role"] = "assistant"
                    yield _sse_chunk(chunk_delta)
                elif d_type == "input_json_delta" and idx in block_tool_index:
                    tc_idx = block_tool_index[idx]
                    yield _sse_chunk(
                        {
                            "tool_calls": [
                                {
                                    "index": tc_idx,
                                    "function": {"arguments": delta_obj.get("partial_json", "")},
                                }
                            ]
                        }
                    )
            elif evt_type == "message_delta":
                delta_obj = evt.get("delta") or {}
                usage_obj = evt.get("usage") or {}
                if usage_obj.get("output_tokens") is not None:
                    completion_tokens = int(usage_obj.get("output_tokens") or 0)
                stop_reason = delta_obj.get("stop_reason")
                finish_map = {
                    "tool_use": "tool_calls",
                    "max_tokens": "length",
                    "end_turn": "stop",
                    "stop_sequence": "stop",
                }
                finish_reason = finish_map.get(str(stop_reason), "stop" if stop_reason else None)
                yield _sse_chunk(
                    {},
                    finish_reason=finish_reason,
                    usage={
                        "prompt_tokens": prompt_tokens,
                        "completion_tokens": completion_tokens,
                        "total_tokens": prompt_tokens + completion_tokens,
                    },
                )
            elif evt_type == "message_stop":
                if not sent_done:
                    sent_done = True
                    yield b"data: [DONE]\n\n"
            elif evt_type == "error":
                err_payload = json.dumps({"error": evt.get("error") or evt})
                yield f"data: {err_payload}\n\n".encode()

        if not sent_done:
            yield b"data: [DONE]\n\n"

    def get_models_endpoint(self) -> str:
        return "models"

    def parse_models_response(self, response: httpx.Response) -> list[dict[str, Any]]:
        try:
            data = response.json()
        except (ValueError, json.JSONDecodeError):
            return []
        return data.get("data", []) if isinstance(data, dict) and isinstance(data.get("data"), list) else []


class AzureOpenAIAdapter(OpenAICompatibleAdapter):
    """Adapter for Azure OpenAI."""

    @property
    def provider_type(self) -> str:
        return "azure_openai"

    @property
    def default_base_url(self) -> str:
        return "https://{resource}.openai.azure.com"

    def _get_default_headers(self) -> dict[str, str]:
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        if self.api_key:
            headers["api-key"] = self.api_key
        return headers

    def prepare_request(self, request: ProviderRequest) -> httpx.Request:
        http_request = super().prepare_request(request)
        headers = dict(http_request.headers)
        auth = headers.pop("authorization", None) or headers.pop("Authorization", None)
        if self.api_key:
            headers["api-key"] = self.api_key
        elif auth and "api-key" not in headers:
            headers["api-key"] = auth.replace("Bearer ", "").strip()

        url = str(http_request.url)
        if "api-version" not in url:
            separator = "&" if "?" in url else "?"
            url = f"{url}{separator}api-version=2024-02-15-preview"

        return httpx.Request(
            method=http_request.method,
            url=url,
            headers=headers,
            content=http_request.content,
        )


class OpenRouterAdapter(OpenAICompatibleAdapter):
    """Adapter for OpenRouter."""

    @property
    def provider_type(self) -> str:
        return "openrouter"

    @property
    def default_base_url(self) -> str:
        return "https://openrouter.ai/api/v1"

    def _get_default_headers(self) -> dict[str, str]:
        headers = super()._get_default_headers()
        headers["HTTP-Referer"] = "https://tokenguard.dev"
        headers["X-Title"] = "TokenGuard"
        return headers


class CustomOpenAIAdapter(OpenAICompatibleAdapter):
    """Adapter for custom OpenAI-compatible endpoints (e.g., vLLM, LM Studio)."""

    @property
    def provider_type(self) -> str:
        return "custom"


class OllamaAdapter(OpenAICompatibleAdapter):
    """Adapter for local Ollama OpenAI-compatible server."""

    @property
    def provider_type(self) -> str:
        return "ollama"

    @property
    def default_base_url(self) -> str:
        return "http://127.0.0.1:11434/v1"


import tokenguard.providers.mock  # noqa: E402, F401

adapter_registry.register("openai", OpenAICompatibleAdapter)
adapter_registry.register("anthropic", AnthropicAdapter)
adapter_registry.register("azure_openai", AzureOpenAIAdapter)
adapter_registry.register("openrouter", OpenRouterAdapter)
adapter_registry.register("ollama", OllamaAdapter)
adapter_registry.register("custom", CustomOpenAIAdapter)
