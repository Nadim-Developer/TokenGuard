"""Configurable, safe prompt optimization and offline model-aware token estimation."""

from __future__ import annotations

import copy
import json
import re
from typing import Any

from tokenguard.config.settings import get_settings


def estimate_tokens(body: dict[str, Any] | None, model: str | None = None) -> int:
    """Estimate token count offline without external network calls (model-aware char ratios)."""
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
                if isinstance(msg.get("tool_calls"), list):
                    text_parts.append(json.dumps(msg["tool_calls"], separators=(",", ":")))
    elif isinstance(body.get("prompt"), str):
        text_parts.append(body["prompt"])
    elif isinstance(body.get("input"), str):
        text_parts.append(body["input"])
    elif isinstance(body.get("input"), list):
        text_parts.extend(str(x) for x in body["input"])

    if isinstance(body.get("tools"), list):
        text_parts.append(json.dumps(body["tools"], separators=(",", ":")))

    combined = "\n".join(text_parts)
    if not combined:
        return 0

    chars_per_token = 3.7 if (model or "").lower().startswith("claude") else 4.0
    word_pieces = len(re.findall(r"\w+|[^\w\s]", combined))
    return max(1, word_pieces, int(len(combined) / chars_per_token))


def _is_valid_json_string(text: str) -> bool:
    stripped = text.strip()
    if not (
        (stripped.startswith("{") and stripped.endswith("}")) or (stripped.startswith("[") and stripped.endswith("]"))
    ):
        return False
    try:
        json.loads(stripped)
    except (ValueError, json.JSONDecodeError):
        return False
    else:
        return True


def _normalize_whitespace(text: str) -> str:
    """Collapse redundant blank lines/trailing spaces while preserving JSON and fenced code."""
    if _is_valid_json_string(text):
        return text
    if "```" in text:
        segments = text.split("```")
        for idx in range(0, len(segments), 2):
            segments[idx] = re.sub(r"[ \t]+\n", "\n", segments[idx])
            segments[idx] = re.sub(r"\n{3,}", "\n\n", segments[idx])
        return "```".join(segments).strip()
    cleaned = re.sub(r"[ \t]+\n", "\n", text)
    cleaned = re.sub(r"\n{3,}", "\n\n", cleaned)
    return cleaned.strip()


def _deduplicate_system_messages(messages: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], bool]:
    """Remove exact duplicate system/instruction messages while preserving first occurrence."""
    seen_systems: set[str] = set()
    result: list[dict[str, Any]] = []
    changed = False
    for msg in messages:
        if isinstance(msg, dict) and msg.get("role") == "system" and isinstance(msg.get("content"), str):
            norm = msg["content"].strip()
            if norm in seen_systems:
                changed = True
                continue
            seen_systems.add(norm)
        result.append(msg)
    return result, changed


def _deduplicate_tools(tools: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], bool]:
    """Remove exact duplicate tool definitions by function name while preserving tool semantics."""
    seen_names: set[str] = set()
    result: list[dict[str, Any]] = []
    changed = False
    for tool in tools:
        if isinstance(tool, dict) and tool.get("type") == "function" and isinstance(tool.get("function"), dict):
            name = tool["function"].get("name")
            if name and name in seen_names:
                changed = True
                continue
            if name:
                seen_names.add(name)
        result.append(tool)
    return result, changed


class OptimizationEngine:
    """Opt-in prompt/token optimization engine supporting off, safe, and aggressive modes."""

    def optimize(
        self,
        body: dict[str, Any] | None,
        headers: dict[str, str] | None = None,
        model: str | None = None,
    ) -> tuple[dict[str, Any] | None, bool, dict[str, Any]]:
        if not body:
            return body, False, {}

        settings = get_settings()
        headers_lower = {k.lower(): v for k, v in (headers or {}).items()}
        opt_header = headers_lower.get("x-tokenguard-optimize", "").lower().strip()

        if opt_header in ("false", "0", "no", "off"):
            return body, False, {}
        if settings.proxy.pass_through_mode and opt_header not in ("true", "1", "yes", "safe", "aggressive"):
            return body, False, {}

        mode = "aggressive" if opt_header == "aggressive" else "safe"
        before_tokens = estimate_tokens(body, model)
        optimized = copy.deepcopy(body)
        strategies: list[str] = []

        if isinstance(optimized.get("messages"), list):
            for msg in optimized["messages"]:
                if isinstance(msg, dict) and isinstance(msg.get("content"), str):
                    new_text = _normalize_whitespace(msg["content"])
                    if new_text != msg["content"]:
                        msg["content"] = new_text
                        if "whitespace_normalization" not in strategies:
                            strategies.append("whitespace_normalization")

            if mode == "aggressive":
                deduped_msgs, dedup_changed = _deduplicate_system_messages(optimized["messages"])
                if dedup_changed:
                    optimized["messages"] = deduped_msgs
                    strategies.append("duplicate_system_context_removal")

        elif isinstance(optimized.get("prompt"), str):
            new_prompt = _normalize_whitespace(optimized["prompt"])
            if new_prompt != optimized["prompt"]:
                optimized["prompt"] = new_prompt
                strategies.append("whitespace_normalization")

        if mode == "aggressive" and isinstance(optimized.get("tools"), list):
            deduped_tools, tools_changed = _deduplicate_tools(optimized["tools"])
            if tools_changed:
                optimized["tools"] = deduped_tools
                strategies.append("duplicate_tool_removal")

        if not strategies:
            return body, False, {}

        after_tokens = estimate_tokens(optimized, model)
        details = {
            "mode": mode,
            "strategy": strategies[0],
            "strategies": strategies,
            "estimate_type": "estimated",
            "tokens_before": before_tokens,
            "tokens_after": after_tokens,
            "tokens_saved": max(0, before_tokens - after_tokens),
        }
        return optimized, True, details


optimization_engine = OptimizationEngine()
