"""Pre-upstream PII / Secrets DLP inspection & redaction guardrails."""

from __future__ import annotations

import copy
import re
from dataclasses import dataclass, field
from typing import Any

_DLP_PATTERNS: tuple[tuple[str, re.Pattern[str], str], ...] = (
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    ("api_secret_sk", re.compile(r"\bsk-[A-Za-z0-9\-_]{12,}"), "[REDACTED_API_KEY]"),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{12,}"), "[REDACTED_GH_TOKEN]"),
    ("bearer_token", re.compile(r"\bBearer\s+[A-Za-z0-9\-._~+/]{12,}=*", re.IGNORECASE), "Bearer [REDACTED]"),
    ("ssn", re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "[REDACTED_SSN]"),
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "[REDACTED_EMAIL]"),
    ("card_number", re.compile(r"\b(?:\d[ -]*?){13,16}\b"), "[REDACTED_CARD]"),
)


@dataclass
class DLPResult:
    mode: str
    triggered: bool = False
    blocked: bool = False
    redacted: bool = False
    findings: list[str] = field(default_factory=list)
    sanitized_body: dict[str, Any] | None = None


def scan_and_redact_text(text: str) -> tuple[str, list[str]]:
    findings: list[str] = []
    out = text
    for name, pat, repl in _DLP_PATTERNS:
        if pat.search(out):
            findings.append(name)
            out = pat.sub(repl, out)
    return out, findings


def _walk_redact(val: Any, findings: list[str]) -> Any:
    if isinstance(val, str):
        clean, found = scan_and_redact_text(val)
        findings.extend(found)
        return clean
    if isinstance(val, list):
        return [_walk_redact(item, findings) for item in val]
    if isinstance(val, dict):
        return {k: _walk_redact(v, findings) for k, v in val.items()}
    return val


def apply_dlp_to_request(body: dict[str, Any] | None, mode: str) -> DLPResult:
    """Inspect outgoing LLM request payloads and redact or block sensitive secrets/PII."""
    norm_mode = (mode or "off").strip().lower()
    if norm_mode == "off" or body is None:
        return DLPResult(mode=norm_mode, sanitized_body=body)

    cloned = copy.deepcopy(body)
    findings: list[str] = []
    if "messages" in cloned:
        cloned["messages"] = _walk_redact(cloned["messages"], findings)
    if "prompt" in cloned:
        cloned["prompt"] = _walk_redact(cloned["prompt"], findings)
    if "input" in cloned:
        cloned["input"] = _walk_redact(cloned["input"], findings)

    unique_findings = sorted(set(findings))
    if not unique_findings:
        return DLPResult(mode=norm_mode, sanitized_body=body)

    if norm_mode == "block":
        return DLPResult(
            mode=norm_mode,
            triggered=True,
            blocked=True,
            redacted=False,
            findings=unique_findings,
            sanitized_body=body,
        )

    return DLPResult(
        mode=norm_mode,
        triggered=True,
        blocked=False,
        redacted=True,
        findings=unique_findings,
        sanitized_body=cloned,
    )


def sanitize_mcp_payload(payload: Any) -> tuple[Any, list[str]]:
    findings: list[str] = []
    cleaned = _walk_redact(payload, findings)
    return cleaned, sorted(set(findings))
