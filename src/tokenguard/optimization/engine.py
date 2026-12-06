"""Opt-in prompt optimization and offline-safe token estimation."""

from __future__ import annotations

import copy
import re
from typing import Any

from tokenguard.config.settings import get_settings


def estimate_tokens(body: dict[str, Any] | None, model: str | None = None) -> int:
    """Estimate token count for a request body offline without external network calls."""
    if not body:
        return 0
    text_parts: list[str] = []
    if isinstance(body.get("messages"), list):
        for msg in body["messages"]:
            if isinstance(msg, dict):
                content = msg.get("content")
                if isinstance(content, str):
                    text_parts.append(content)
                elif isinstance(content, list):
                    for item in content:
                        if isinstance(item, dict) and isinstance(item.get("text"), str):
                            text_parts.append(item["text"])
    elif isinstance(body.get("prompt"), str):
        text_parts.append(body["prompt"])
    elif isinstance(body.get("input"), str):
        text_parts.append(body["input"])
    elif isinstance(body.get("input"), list):
        text_parts.extend(str(x) for x in body["input"])

    combined = "\n".join(text_parts)
    if not combined:
        return 0

    # Fast deterministic offline BPE-like approximation (~4 chars/token bounded by word/punctuation count)
    word_pieces = len(re.findall(r"\w+|[^\w\s]", combined))
    return max(1, max(word_pieces, len(combined) // 4))


def _normalize_whitespace(text: str) -> str:
    """Collapse redundant blank lines and trailing whitespace without modifying fenced code."""
    if "```" in text:
        segments = text.split("```")
        for idx in range(0, len(segments), 2):
            segments[idx] = re.sub(r"[ \t]+\n", "\n", segments[idx])
            segments[idx] = re.sub(r"\n{3,}", "\n\n", segments[idx])
        return "```".join(segments).strip()
    cleaned = re.sub(r"[ \t]+\n", "\n", text)
    cleaned = re.sub(r"\n{3,}", "\n\n", cleaned)
    return cleaned.strip()


class OptimizationEngine:
    """Opt-in prompt/token optimization engine."""

    def optimize(
        self,
        body: dict[str, Any] | None,
        headers: dict[str, str] | None = None,
        model: str | None = None,
    ) -> tuple[dict[str, Any] | None, bool, dict[str, Any]]:
        """Optimize request body only when pass_through_mode is False or caller opts in."""
        if not body:
            return body, False, {}

        settings = get_settings()
        headers_lower = {k.lower(): v for k, v in (headers or {}).items()}
        opt_header = headers_lower.get("x-tokenguard-optimize", "").lower()

        if opt_header in ("false", "0", "no"):
            return body, False, {}
        if settings.proxy.pass_through_mode and opt_header not in ("true", "1", "yes"):
            return body, False, {}

        before_tokens = estimate_tokens(body, model)
        optimized = copy.deepcopy(body)
        changed = False

        if isinstance(optimized.get("messages"), list):
            for msg in optimized["messages"]:
                if isinstance(msg, dict) and isinstance(msg.get("content"), str):
                    new_text = _normalize_whitespace(msg["content"])
                    if new_text != msg["content"]:
                        msg["content"] = new_text
                        changed = True
        elif isinstance(optimized.get("prompt"), str):
            new_prompt = _normalize_whitespace(optimized["prompt"])
            if new_prompt != optimized["prompt"]:
                optimized["prompt"] = new_prompt
                changed = True

        after_tokens = estimate_tokens(optimized, model)
        details = {
            "strategy": "whitespace_normalization",
            "tokens_before": before_tokens,
            "tokens_after": after_tokens,
            "tokens_saved": max(0, before_tokens - after_tokens),
        }
        return (optimized if changed else body), changed, (details if changed else {})


optimization_engine = OptimizationEngine()
