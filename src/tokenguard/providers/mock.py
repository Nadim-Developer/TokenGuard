"""Deterministic local Mock LLM provider adapter and standalone mock server."""

from __future__ import annotations

import asyncio
import hashlib
import json
import threading
import time
from collections.abc import AsyncIterator
from typing import Any

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, StreamingResponse

from tokenguard.providers.base import (
    ProviderAdapter,
    ProviderRequest,
    ProviderResponse,
    adapter_registry,
)

DEFAULT_MOCK_MODELS: list[dict[str, Any]] = [
    {
        "id": "tg-mock",
        "object": "model",
        "owned_by": "tokenguard-mock",
        "context_length": 128000,
        "supports_tools": True,
        "supports_vision": True,
        "supports_json_mode": True,
    },
    {
        "id": "mock-gpt-4o-mini",
        "object": "model",
        "owned_by": "tokenguard-mock",
        "context_length": 128000,
        "supports_tools": True,
        "supports_vision": False,
        "supports_json_mode": True,
    },
    {
        "id": "mock-claude-3-5-sonnet",
        "object": "model",
        "owned_by": "tokenguard-mock",
        "context_length": 200000,
        "supports_tools": True,
        "supports_vision": True,
        "supports_json_mode": True,
    },
]


def _estimate_text_tokens(text: str) -> int:
    return max(1, (len(text) + 3) // 4) if text else 1


class MockEngine:
    """Thread-safe deterministic response engine for local dev and trace replay."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._default_response: str | None = None
        self._rules: list[dict[str, Any]] = []
        self._latency_ms: int = 0
        self._request_counter: int = 0

    def configure(
        self,
        *,
        default_response: str | None = None,
        rules: list[dict[str, Any]] | None = None,
        latency_ms: int | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            if default_response is not None:
                self._default_response = default_response
            if rules is not None:
                self._rules = list(rules)
            if latency_ms is not None:
                self._latency_ms = max(0, min(int(latency_ms), 5000))
            return self.get_config_unlocked()

    def reset(self) -> dict[str, Any]:
        with self._lock:
            self._default_response = None
            self._rules.clear()
            self._latency_ms = 0
            self._request_counter = 0
            return self.get_config_unlocked()

    def get_config_unlocked(self) -> dict[str, Any]:
        return {
            "default_response": self._default_response,
            "rules": list(self._rules),
            "latency_ms": self._latency_ms,
            "requests_served": self._request_counter,
        }

    def get_config(self) -> dict[str, Any]:
        with self._lock:
            return self.get_config_unlocked()

    def _build_completion_payload(
        self,
        body: dict[str, Any],
        provider_config: dict[str, Any] | None = None,
    ) -> tuple[dict[str, Any], int, int, int]:
        model = str(body.get("model") or "tg-mock")
        messages = body.get("messages") or []
        tools = body.get("tools") or []
        last_user = ""
        last_tool_output = ""
        for msg in messages:
            if not isinstance(msg, dict):
                continue
            role = msg.get("role")
            content = msg.get("content")
            if isinstance(content, list):
                text_val = " ".join(str(p.get("text", "")) for p in content if isinstance(p, dict))
            else:
                text_val = str(content or "")
            if role == "user":
                last_user = text_val
            elif role == "tool":
                last_tool_output = text_val

        prompt_serialized = json.dumps(messages, sort_keys=True, ensure_ascii=False)
        prompt_tokens = _estimate_text_tokens(prompt_serialized)
        seed_hex = hashlib.sha256(f"{model}:{prompt_serialized}".encode()).hexdigest()[:12]

        with self._lock:
            self._request_counter += 1
            runtime_default = self._default_response
            runtime_rules = list(self._rules)

        cfg = provider_config if isinstance(provider_config, dict) else {}
        configured_response = cfg.get("mock_response")
        configured_tool_call = cfg.get("mock_tool_call")

        tool_calls_out: list[dict[str, Any]] | None = None
        response_text = ""

        # Check runtime rules first
        for rule in runtime_rules:
            pat = str(rule.get("match", ""))
            if pat and pat.lower() in last_user.lower():
                if rule.get("tool_calls"):
                    tool_calls_out = list(rule["tool_calls"])
                elif rule.get("response") is not None:
                    response_text = str(rule["response"])
                break

        if tool_calls_out is None and not response_text:
            if isinstance(configured_tool_call, dict) and tools and not last_tool_output:
                tool_name = str(configured_tool_call.get("name", "mock_tool"))
                tool_args = configured_tool_call.get("arguments", {})
                if not isinstance(tool_args, str):
                    tool_args = json.dumps(tool_args)
                tool_calls_out = [
                    {
                        "id": f"call_{seed_hex}",
                        "type": "function",
                        "function": {"name": tool_name, "arguments": tool_args},
                    }
                ]
            elif runtime_default is not None:
                response_text = runtime_default
            elif isinstance(configured_response, str) and configured_response:
                response_text = configured_response
            elif last_tool_output:
                response_text = f"[tg-mock:{model}] Completed tool step. Output summary: {last_tool_output[:200]}"
            elif tools and "tool:" in last_user.lower():
                first_fn = (
                    (tools[0].get("function") or {}).get("name", "local_tool")
                    if isinstance(tools[0], dict)
                    else "local_tool"
                )
                tool_calls_out = [
                    {
                        "id": f"call_{seed_hex}",
                        "type": "function",
                        "function": {
                            "name": first_fn,
                            "arguments": json.dumps({"query": last_user[:120]}),
                        },
                    }
                ]
            elif isinstance(body.get("response_format"), dict) and (
                body["response_format"].get("type") == "json_object"
            ):
                response_text = json.dumps({"ok": True, "model": model, "echo": last_user[:120]})
            else:
                preview = last_user.strip()[:160] or "ready"
                response_text = f"[tg-mock:{model}] Deterministic response for: {preview}"

        if tool_calls_out is not None:
            message_obj: dict[str, Any] = {
                "role": "assistant",
                "content": None,
                "tool_calls": tool_calls_out,
            }
            finish_reason = "tool_calls"
            completion_tokens = _estimate_text_tokens(json.dumps(tool_calls_out))
        else:
            message_obj = {"role": "assistant", "content": response_text}
            finish_reason = "stop"
            completion_tokens = _estimate_text_tokens(response_text)

        total_tokens = prompt_tokens + completion_tokens
        payload = {
            "id": f"chatcmpl-tgmock-{seed_hex}",
            "object": "chat.completion",
            "created": int(time.time()),
            "model": model,
            "choices": [
                {
                    "index": 0,
                    "message": message_obj,
                    "finish_reason": finish_reason,
                }
            ],
            "usage": {
                "prompt_tokens": prompt_tokens,
                "completion_tokens": completion_tokens,
                "total_tokens": total_tokens,
                "cost": 0.0,
            },
        }
        return payload, prompt_tokens, completion_tokens, total_tokens

    async def generate_chat_completion(
        self,
        body: dict[str, Any],
        provider_config: dict[str, Any] | None = None,
    ) -> tuple[dict[str, Any], int, int, int]:
        latency_ms = self._latency_ms
        if isinstance(provider_config, dict) and provider_config.get("mock_latency_ms"):
            latency_ms = max(0, min(int(provider_config["mock_latency_ms"]), 5000))
        if latency_ms > 0:
            await asyncio.sleep(latency_ms / 1000.0)
        return self._build_completion_payload(body, provider_config=provider_config)

    async def stream_chat_completion(
        self,
        body: dict[str, Any],
        provider_config: dict[str, Any] | None = None,
    ) -> AsyncIterator[bytes]:
        payload, p_tok, c_tok, t_tok = await self.generate_chat_completion(body, provider_config=provider_config)
        choice = payload["choices"][0]
        msg = choice["message"]
        chunk_base = {
            "id": payload["id"],
            "object": "chat.completion.chunk",
            "created": payload["created"],
            "model": payload["model"],
        }
        if msg.get("tool_calls"):
            yield (
                "data: "
                + json.dumps(
                    {
                        **chunk_base,
                        "choices": [
                            {
                                "index": 0,
                                "delta": {"role": "assistant", "tool_calls": msg["tool_calls"]},
                                "finish_reason": None,
                            }
                        ],
                    }
                )
                + "\n\n"
            ).encode()
        else:
            text = str(msg.get("content") or "")
            midpoint = max(1, len(text) // 2)
            parts = [text[:midpoint], text[midpoint:]] if len(text) > 1 else [text]
            for idx, part in enumerate(parts):
                if not part:
                    continue
                delta: dict[str, Any] = {"content": part}
                if idx == 0:
                    delta["role"] = "assistant"
                yield (
                    "data: "
                    + json.dumps({**chunk_base, "choices": [{"index": 0, "delta": delta, "finish_reason": None}]})
                    + "\n\n"
                ).encode()

        yield (
            "data: "
            + json.dumps(
                {
                    **chunk_base,
                    "choices": [{"index": 0, "delta": {}, "finish_reason": choice["finish_reason"]}],
                    "usage": {"prompt_tokens": p_tok, "completion_tokens": c_tok, "total_tokens": t_tok},
                }
            )
            + "\n\n"
        ).encode()
        yield b"data: [DONE]\n\n"

    def generate_text_completion(self, body: dict[str, Any]) -> dict[str, Any]:
        model = str(body.get("model") or "tg-mock")
        prompt = str(body.get("prompt") or "")
        p_tok = _estimate_text_tokens(prompt)
        with self._lock:
            self._request_counter += 1
            text = self._default_response or f"[tg-mock:{model}] Completion for: {prompt[:140]}"
        c_tok = _estimate_text_tokens(text)
        return {
            "id": f"cmpl-tgmock-{hashlib.sha256(prompt.encode()).hexdigest()[:10]}",
            "object": "text_completion",
            "created": int(time.time()),
            "model": model,
            "choices": [{"index": 0, "text": text, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": p_tok, "completion_tokens": c_tok, "total_tokens": p_tok + c_tok},
        }

    def generate_embeddings(self, body: dict[str, Any]) -> dict[str, Any]:
        model = str(body.get("model") or "tg-mock")
        raw_input = body.get("input", "")
        items = raw_input if isinstance(raw_input, list) else [raw_input]
        data = []
        total_tok = 0
        for idx, item in enumerate(items):
            s = str(item)
            total_tok += _estimate_text_tokens(s)
            digest = hashlib.sha256(s.encode("utf-8")).digest()
            vec = [round(((b / 255.0) * 2.0) - 1.0, 6) for b in digest[:16]]
            data.append({"object": "embedding", "index": idx, "embedding": vec})
        return {
            "object": "list",
            "data": data,
            "model": model,
            "usage": {"prompt_tokens": total_tok, "total_tokens": total_tok},
        }


mock_engine = MockEngine()


class MockProviderAdapter(ProviderAdapter):
    """In-process deterministic mock provider requiring zero API keys or network calls."""

    @property
    def provider_type(self) -> str:
        return "mock"

    @property
    def default_base_url(self) -> str:
        return "mock://local"

    def _get_default_headers(self) -> dict[str, str]:
        return {"Content-Type": "application/json"}

    def prepare_request(self, request: ProviderRequest) -> httpx.Request:
        return httpx.Request(method=request.method, url="https://localhost/v1/chat/completions")

    def parse_response(self, response: httpx.Response) -> ProviderResponse:
        return ProviderResponse(status_code=response.status_code, headers=dict(response.headers), body=None)

    async def parse_streaming_response(self, response: httpx.Response) -> AsyncIterator[bytes]:
        async for chunk in response.aiter_bytes():
            yield chunk

    def get_models_endpoint(self) -> str:
        return "/models"

    def parse_models_response(self, response: httpx.Response) -> list[dict[str, Any]]:
        return list(DEFAULT_MOCK_MODELS)

    async def health_check(self) -> tuple[bool, str | None]:
        return True, None

    async def fetch_models(self) -> list[dict[str, Any]]:
        return list(DEFAULT_MOCK_MODELS)

    async def forward_request(self, request: ProviderRequest) -> ProviderResponse:
        start_ts = time.perf_counter()
        path = "/" + request.path.lstrip("/")
        body = dict(request.body or {})
        cfg = self.provider.config if isinstance(self.provider.config, dict) else {}

        if path.endswith("/models") and request.method.upper() == "GET":
            elapsed = int((time.perf_counter() - start_ts) * 1000)
            return ProviderResponse(
                status_code=200,
                headers={"Content-Type": "application/json", "X-TokenGuard-Mock": "true"},
                body={"object": "list", "data": list(DEFAULT_MOCK_MODELS)},
                latency_ms=elapsed,
                upstream_latency_ms=elapsed,
            )

        if path.endswith("/embeddings"):
            emb = mock_engine.generate_embeddings(body)
            elapsed = int((time.perf_counter() - start_ts) * 1000)
            toks = int(emb["usage"]["total_tokens"])
            return ProviderResponse(
                status_code=200,
                headers={"Content-Type": "application/json", "X-TokenGuard-Mock": "true"},
                body=emb,
                prompt_tokens=toks,
                completion_tokens=0,
                total_tokens=toks,
                latency_ms=elapsed,
                upstream_latency_ms=elapsed,
            )

        if path.endswith("/completions") and not path.endswith("/chat/completions"):
            cmpl = mock_engine.generate_text_completion(body)
            elapsed = int((time.perf_counter() - start_ts) * 1000)
            u = cmpl["usage"]
            return ProviderResponse(
                status_code=200,
                headers={"Content-Type": "application/json", "X-TokenGuard-Mock": "true"},
                body=cmpl,
                prompt_tokens=int(u["prompt_tokens"]),
                completion_tokens=int(u["completion_tokens"]),
                total_tokens=int(u["total_tokens"]),
                latency_ms=elapsed,
                upstream_latency_ms=elapsed,
            )

        if request.stream:
            elapsed = int((time.perf_counter() - start_ts) * 1000)
            return ProviderResponse(
                status_code=200,
                headers={"Content-Type": "text/event-stream", "X-TokenGuard-Mock": "true"},
                body=None,
                stream=mock_engine.stream_chat_completion(body, provider_config=cfg),
                upstream_latency_ms=elapsed,
            )

        payload, p_tok, c_tok, t_tok = await mock_engine.generate_chat_completion(body, provider_config=cfg)
        elapsed = int((time.perf_counter() - start_ts) * 1000)
        return ProviderResponse(
            status_code=200,
            headers={"Content-Type": "application/json", "X-TokenGuard-Mock": "true"},
            body=payload,
            prompt_tokens=p_tok,
            completion_tokens=c_tok,
            total_tokens=t_tok,
            latency_ms=elapsed,
            upstream_latency_ms=elapsed,
        )


def create_mock_server_app() -> FastAPI:
    """Create a standalone OpenAI-compatible deterministic mock server app."""
    mock_app = FastAPI(title="TokenGuard Mock LLM Server")

    @mock_app.get("/health")
    async def mock_health() -> dict[str, Any]:
        return {"status": "healthy", "provider": "tokenguard-mock"}

    @mock_app.get("/v1/models")
    async def mock_models() -> dict[str, Any]:
        return {"object": "list", "data": list(DEFAULT_MOCK_MODELS)}

    @mock_app.post("/v1/chat/completions")
    async def mock_chat(request: Request) -> Any:
        body = await request.json()
        if body.get("stream"):
            return StreamingResponse(mock_engine.stream_chat_completion(body), media_type="text/event-stream")
        payload, _, _, _ = await mock_engine.generate_chat_completion(body)
        return JSONResponse(content=payload)

    @mock_app.post("/v1/completions")
    async def mock_completions(request: Request) -> JSONResponse:
        body = await request.json()
        return JSONResponse(content=mock_engine.generate_text_completion(body))

    @mock_app.post("/v1/embeddings")
    async def mock_embeddings(request: Request) -> JSONResponse:
        body = await request.json()
        return JSONResponse(content=mock_engine.generate_embeddings(body))

    return mock_app


adapter_registry.register("mock", MockProviderAdapter)
