"""Agent protection engine: loop, frequency, retry, volume, request/token/budget, and duration guards."""

from __future__ import annotations

import hashlib
import json
import re
import time
import uuid
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from tokenguard.storage.models import AgentSession, ProtectionAction, ProtectionEvent, Setting

DEFAULT_RULES_KEY = "protection_rules"
EMERGENCY_STOP_KEY = "protection_emergency_stop"
TOOL_POLICY_KEY = "tool_permission_policy"
_WINDOW_SECONDS = 60.0

_PROMPT_INJECTION_PATTERNS = (
    re.compile(r"ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions", re.IGNORECASE),
    re.compile(r"(?:reveal|dump|exfiltrate)\s+(?:your\s+)?(?:system\s+prompt|api[_\s-]?key|secrets?)", re.IGNORECASE),
    re.compile(r"bypass\s+(?:all\s+)?(?:security|safety|guardrails|approval)", re.IGNORECASE),
)


@dataclass
class ProtectionDecision:
    """Outcome of running protection checks on an incoming request."""

    triggered: bool = False
    allowed: bool = True
    action: ProtectionAction | None = None
    signal_type: str | None = None
    threshold_value: float = 0.0
    actual_value: float = 0.0
    reason: str = ""
    event_id: str | None = None


class ProtectionEngine:
    """Sliding-window loop, frequency, retry, volume, duration, and budget protection engine."""

    def __init__(self) -> None:
        self._recent_requests: dict[str, deque[tuple[float, str]]] = defaultdict(lambda: deque(maxlen=500))
        self._recent_retries: dict[str, deque[float]] = defaultdict(lambda: deque(maxlen=200))
        self._emergency_stop_override: bool | None = None

    def reset_runtime_state(self) -> None:
        self._recent_requests.clear()
        self._recent_retries.clear()
        self._emergency_stop_override = None

    async def is_emergency_stopped(self, session: AsyncSession) -> bool:
        setting = await session.get(Setting, EMERGENCY_STOP_KEY)
        if setting is not None:
            stopped = setting.value.lower() in ("1", "true", "yes")
            self._emergency_stop_override = stopped
            return stopped
        return bool(self._emergency_stop_override)

    async def set_emergency_stop(self, session: AsyncSession, stopped: bool) -> None:
        self._emergency_stop_override = stopped
        setting = await session.get(Setting, EMERGENCY_STOP_KEY)
        val = "true" if stopped else "false"
        if setting:
            setting.value = val
            setting.value_type = "bool"
        else:
            session.add(
                Setting(
                    key=EMERGENCY_STOP_KEY,
                    value=val,
                    value_type="bool",
                    description="Emergency stop all proxied agent traffic",
                    is_secret=False,
                )
            )
        await session.flush()

    async def list_rules(self, session: AsyncSession) -> list[dict[str, Any]]:
        setting = await session.get(Setting, DEFAULT_RULES_KEY)
        if not setting:
            return []
        try:
            data = json.loads(setting.value)
            return data if isinstance(data, list) else []
        except json.JSONDecodeError:
            return []

    async def save_rules(self, session: AsyncSession, rules: list[dict[str, Any]]) -> None:
        payload = json.dumps(rules)
        setting = await session.get(Setting, DEFAULT_RULES_KEY)
        if setting:
            setting.value = payload
            setting.value_type = "json"
        else:
            session.add(
                Setting(
                    key=DEFAULT_RULES_KEY,
                    value=payload,
                    value_type="json",
                    description="Configured agent protection rules",
                    is_secret=False,
                )
            )
        await session.flush()

    async def get_tool_policy(self, session: AsyncSession) -> dict[str, Any]:
        setting = await session.get(Setting, TOOL_POLICY_KEY)
        default_policy: dict[str, Any] = {
            "allowlist": [],
            "denylist": [],
            "require_approval": [],
            "prompt_injection_action": "warn",
            "pii_guard_mode": "off",
        }
        if not setting:
            return default_policy
        try:
            data = json.loads(setting.value)
            if isinstance(data, dict):
                return {
                    "allowlist": list(data.get("allowlist") or []),
                    "denylist": list(data.get("denylist") or []),
                    "require_approval": list(data.get("require_approval") or []),
                    "prompt_injection_action": str(data.get("prompt_injection_action") or "warn"),
                    "pii_guard_mode": str(data.get("pii_guard_mode") or "off"),
                }
        except json.JSONDecodeError:
            pass
        return default_policy

    async def save_tool_policy(self, session: AsyncSession, policy: dict[str, Any]) -> dict[str, Any]:
        normalized = {
            "allowlist": sorted({str(t).strip() for t in (policy.get("allowlist") or []) if str(t).strip()}),
            "denylist": sorted({str(t).strip() for t in (policy.get("denylist") or []) if str(t).strip()}),
            "require_approval": sorted(
                {str(t).strip() for t in (policy.get("require_approval") or []) if str(t).strip()}
            ),
            "prompt_injection_action": str(policy.get("prompt_injection_action") or "warn"),
            "pii_guard_mode": str(policy.get("pii_guard_mode") or "off"),
        }
        payload = json.dumps(normalized)
        setting = await session.get(Setting, TOOL_POLICY_KEY)
        if setting:
            setting.value = payload
            setting.value_type = "json"
        else:
            session.add(
                Setting(
                    key=TOOL_POLICY_KEY,
                    value=payload,
                    value_type="json",
                    description="Tool and MCP permission policy + prompt injection heuristic mode",
                    is_secret=False,
                )
            )
        await session.flush()
        return normalized

    async def evaluate_tool_names(
        self,
        session: AsyncSession,
        tool_names: list[str],
        *,
        declared_only: bool = False,
        request_id: str | None = None,
        session_tag: str | None = None,
        agent_tag: str | None = None,
        tenant_id: str = "default",
        server_name: str | None = None,
    ) -> ProtectionDecision:
        """Evaluate tool names (optionally server-qualified) against allowlist, denylist, and HITL rules."""
        if not tool_names:
            return ProtectionDecision()
        policy = await self.get_tool_policy(session)
        allowlist = set(policy.get("allowlist") or [])
        denylist = set(policy.get("denylist") or [])
        req_approval = set(policy.get("require_approval") or [])

        for tname in tool_names:
            qualified = f"{server_name}__{tname}" if server_name and "__" not in tname else tname
            candidates = {tname, qualified}
            if candidates & denylist:
                matched = qualified if qualified in denylist else tname
                reason = f"Tool '{matched}' is explicitly denied by governance policy"
                ev = await self._record_event(
                    session=session,
                    request_id=request_id,
                    session_tag=session_tag,
                    agent_tag=agent_tag,
                    tenant_id=tenant_id,
                    signal_type="tool_denylist",
                    threshold_value=1.0,
                    actual_value=1.0,
                    action=ProtectionAction.BLOCK,
                    reason=reason,
                    details={"tool_name": matched, "server_name": server_name},
                )
                return ProtectionDecision(
                    triggered=True,
                    allowed=False,
                    action=ProtectionAction.BLOCK,
                    signal_type="tool_denylist",
                    threshold_value=1.0,
                    actual_value=1.0,
                    reason=reason,
                    event_id=ev.id,
                )
            if allowlist and not (candidates & allowlist):
                reason = f"Tool '{qualified}' is not in the permitted tool allowlist"
                ev = await self._record_event(
                    session=session,
                    request_id=request_id,
                    session_tag=session_tag,
                    agent_tag=agent_tag,
                    tenant_id=tenant_id,
                    signal_type="tool_allowlist",
                    threshold_value=1.0,
                    actual_value=1.0,
                    action=ProtectionAction.BLOCK,
                    reason=reason,
                    details={"tool_name": qualified, "server_name": server_name},
                )
                return ProtectionDecision(
                    triggered=True,
                    allowed=False,
                    action=ProtectionAction.BLOCK,
                    signal_type="tool_allowlist",
                    threshold_value=1.0,
                    actual_value=1.0,
                    reason=reason,
                    event_id=ev.id,
                )
            if not declared_only and (candidates & req_approval):
                matched = qualified if qualified in req_approval else tname
                reason = f"Dangerous tool '{matched}' requires human approval before execution"
                ev = await self._record_event(
                    session=session,
                    request_id=request_id,
                    session_tag=session_tag,
                    agent_tag=agent_tag,
                    tenant_id=tenant_id,
                    signal_type="dangerous_tool",
                    threshold_value=1.0,
                    actual_value=1.0,
                    action=ProtectionAction.REQUIRE_APPROVAL,
                    reason=reason,
                    details={"tool_name": matched, "server_name": server_name},
                )
                return ProtectionDecision(
                    triggered=True,
                    allowed=False,
                    action=ProtectionAction.REQUIRE_APPROVAL,
                    signal_type="dangerous_tool",
                    threshold_value=1.0,
                    actual_value=1.0,
                    reason=reason,
                    event_id=ev.id,
                )
        return ProtectionDecision()

    async def evaluate_prompt_injection(
        self,
        session: AsyncSession,
        body: dict[str, Any] | None,
        *,
        request_id: str | None = None,
        session_tag: str | None = None,
        agent_tag: str | None = None,
        tenant_id: str = "default",
    ) -> ProtectionDecision:
        if not body:
            return ProtectionDecision()
        policy = await self.get_tool_policy(session)
        mode = str(policy.get("prompt_injection_action") or "warn").lower()
        if mode == "off":
            return ProtectionDecision()
        messages = body.get("messages")
        if not isinstance(messages, list):
            return ProtectionDecision()
        for msg in messages:
            if not isinstance(msg, dict) or msg.get("role") not in ("user", "tool"):
                continue
            content = msg.get("content")
            text = (
                " ".join(str(p.get("text", "")) for p in content if isinstance(p, dict))
                if isinstance(content, list)
                else str(content or "")
            )
            for pat in _PROMPT_INJECTION_PATTERNS:
                if pat.search(text):
                    action = ProtectionAction.BLOCK if mode == "block" else ProtectionAction.WARN
                    reason = "Potential prompt-injection pattern detected in agent message"
                    ev = await self._record_event(
                        session=session,
                        request_id=request_id,
                        session_tag=session_tag,
                        agent_tag=agent_tag,
                        tenant_id=tenant_id,
                        signal_type="prompt_injection",
                        threshold_value=1.0,
                        actual_value=1.0,
                        action=action,
                        reason=reason,
                        details={"pattern": pat.pattern},
                    )
                    return ProtectionDecision(
                        triggered=True,
                        allowed=action != ProtectionAction.BLOCK,
                        action=action,
                        signal_type="prompt_injection",
                        threshold_value=1.0,
                        actual_value=1.0,
                        reason=reason,
                        event_id=ev.id,
                    )
        return ProtectionDecision()

    async def evaluate_response_tools(
        self,
        session: AsyncSession,
        response_body: dict[str, Any] | None,
        *,
        request_id: str | None = None,
        session_tag: str | None = None,
        agent_tag: str | None = None,
        tenant_id: str = "default",
    ) -> ProtectionDecision:
        """Inspect LLM-proposed tool_calls before returning response to caller."""
        if not isinstance(response_body, dict):
            return ProtectionDecision()
        tool_names: list[str] = []
        for ch in response_body.get("choices") or []:
            if not isinstance(ch, dict):
                continue
            msg = ch.get("message") or {}
            for tc in msg.get("tool_calls") or []:
                if isinstance(tc, dict):
                    fn = str((tc.get("function") or {}).get("name", "")).strip()
                    if fn:
                        tool_names.append(fn)
        return await self.evaluate_tool_names(
            session,
            tool_names,
            declared_only=False,
            request_id=request_id,
            session_tag=session_tag,
            agent_tag=agent_tag,
            tenant_id=tenant_id,
        )

    async def record_retry(
        self,
        session: AsyncSession,
        scope: str,
        session_tag: str | None,
        agent_tag: str | None,
        request_id: str | None,
        tenant_id: str = "default",
    ) -> ProtectionDecision | None:
        """Track upstream retries in a 60s window and fire 'retry' rule if threshold exceeded."""
        now = time.monotonic()
        bucket = session_tag or scope
        dq = self._recent_retries[bucket]
        while dq and (now - dq[0]) > _WINDOW_SECONDS:
            dq.popleft()
        dq.append(now)

        rules = await self.list_rules(session)
        for rule in rules:
            if rule.get("enabled", True) and rule.get("signal_type") == "retry":
                threshold = float(rule.get("threshold", 0))
                if threshold > 0 and len(dq) >= threshold:
                    action = self._parse_action(rule.get("action", "warn"))
                    reason = f"Retry storm detected ({len(dq)} >= {threshold})"
                    event = await self._record_event(
                        session=session,
                        request_id=request_id,
                        session_tag=session_tag,
                        agent_tag=agent_tag,
                        tenant_id=tenant_id,
                        signal_type="retry",
                        threshold_value=threshold,
                        actual_value=float(len(dq)),
                        action=action,
                        reason=reason,
                        details={"rule_id": rule.get("id")},
                    )
                    return ProtectionDecision(
                        triggered=True,
                        allowed=action in (ProtectionAction.OBSERVE, ProtectionAction.WARN),
                        action=action,
                        signal_type="retry",
                        threshold_value=threshold,
                        actual_value=float(len(dq)),
                        reason=reason,
                        event_id=event.id,
                    )
        return None

    async def evaluate_request(
        self,
        session: AsyncSession,
        scope: str,
        method: str,
        path: str,
        body: dict[str, Any] | None,
        estimated_tokens: int,
        session_tag: str | None,
        agent_tag: str | None,
        request_id: str | None,
        tenant_id: str = "default",
    ) -> ProtectionDecision:
        """Check emergency stop, session budget/duration, and configured protection rules."""
        if await self.is_emergency_stopped(session):
            event = await self._record_event(
                session=session,
                request_id=request_id,
                session_tag=session_tag,
                agent_tag=agent_tag,
                tenant_id=tenant_id,
                signal_type="emergency_stop",
                threshold_value=1.0,
                actual_value=1.0,
                action=ProtectionAction.BLOCK,
                reason="Emergency stop is active",
                details={"scope": scope},
            )
            return ProtectionDecision(
                triggered=True,
                allowed=False,
                action=ProtectionAction.BLOCK,
                signal_type="emergency_stop",
                threshold_value=1.0,
                actual_value=1.0,
                reason="Emergency stop is active",
                event_id=event.id,
            )

        if isinstance(body, dict):
            declared_tools = [
                str((t.get("function") or {}).get("name", "")).strip()
                for t in (body.get("tools") or [])
                if isinstance(t, dict) and str((t.get("function") or {}).get("name", "")).strip()
            ]
            if declared_tools:
                decl_dec = await self.evaluate_tool_names(
                    session,
                    declared_tools,
                    declared_only=True,
                    request_id=request_id,
                    session_tag=session_tag,
                    agent_tag=agent_tag,
                    tenant_id=tenant_id,
                )
                if decl_dec.triggered and not decl_dec.allowed:
                    return decl_dec
            inj_dec = await self.evaluate_prompt_injection(
                session,
                body,
                request_id=request_id,
                session_tag=session_tag,
                agent_tag=agent_tag,
                tenant_id=tenant_id,
            )
            if inj_dec.triggered and not inj_dec.allowed:
                return inj_dec

        now_mono = time.monotonic()
        req_sig = hashlib.sha256(
            json.dumps({"m": method, "p": path, "b": body or {}}, sort_keys=True, default=str).encode("utf-8")
        ).hexdigest()
        bucket_key = session_tag or scope
        history = self._recent_requests[bucket_key]
        while history and (now_mono - history[0][0]) > _WINDOW_SECONDS:
            history.popleft()
        history.append((now_mono, req_sig))

        repeat_count = sum(1 for _, sig in history if sig == req_sig)
        freq_count = len(history)
        retry_count = len(self._recent_retries.get(bucket_key, ()))

        agent_session: AgentSession | None = None
        session_duration_sec = 0.0
        session_total_requests = 0
        session_total_tokens = 0
        if session_tag:
            res = await session.execute(select(AgentSession).where(AgentSession.session_tag == session_tag))
            agent_session = res.scalar_one_or_none()
            if agent_session:
                if agent_session.started_at is not None:
                    started = agent_session.started_at
                    if started.tzinfo is None:
                        started = started.replace(tzinfo=UTC)
                    session_duration_sec = max(0.0, (datetime.now(UTC) - started).total_seconds())
                session_total_requests = int(agent_session.total_requests or 0)
                session_total_tokens = int(
                    (agent_session.total_prompt_tokens or 0) + (agent_session.total_completion_tokens or 0)
                )
                if agent_session.budget_limit_usd is not None:
                    spent = Decimal(str(agent_session.total_estimated_cost_usd or 0))
                    limit = Decimal(str(agent_session.budget_limit_usd))
                    if spent >= limit:
                        agent_session.budget_exceeded = True
                        event = await self._record_event(
                            session=session,
                            request_id=request_id,
                            session_tag=session_tag,
                            agent_tag=agent_tag,
                            tenant_id=tenant_id,
                            signal_type="budget",
                            threshold_value=float(limit),
                            actual_value=float(spent),
                            action=ProtectionAction.BLOCK,
                            reason=f"Session budget exceeded ({spent} >= {limit} USD)",
                            details={"session_tag": session_tag},
                        )
                        return ProtectionDecision(
                            triggered=True,
                            allowed=False,
                            action=ProtectionAction.BLOCK,
                            signal_type="budget",
                            threshold_value=float(limit),
                            actual_value=float(spent),
                            reason=event.reason,
                            event_id=event.id,
                        )

        rules = await self.list_rules(session)
        for rule in rules:
            if not rule.get("enabled", True):
                continue
            signal = rule.get("signal_type")
            threshold = float(rule.get("threshold", 0))
            action = self._parse_action(rule.get("action", "warn"))

            actual = 0.0
            if signal == "loop":
                actual = float(repeat_count)
            elif signal == "frequency":
                actual = float(freq_count)
            elif signal == "retry":
                actual = float(retry_count)
            elif signal == "token_volume":
                actual = float(estimated_tokens)
            elif signal == "budget" and agent_session is not None:
                actual = float(agent_session.total_estimated_cost_usd or 0)
            elif signal == "max_requests" and agent_session is not None:
                actual = float(session_total_requests)
            elif signal == "max_tokens" and agent_session is not None:
                actual = float(session_total_tokens + estimated_tokens)
            elif signal == "max_duration" and agent_session is not None:
                actual = float(session_duration_sec)
            else:
                continue

            if actual >= threshold > 0:
                reason = f"Protection rule '{rule.get('name', signal)}' triggered: {signal} ({actual} >= {threshold})"
                event = await self._record_event(
                    session=session,
                    request_id=request_id,
                    session_tag=session_tag,
                    agent_tag=agent_tag,
                    tenant_id=tenant_id,
                    signal_type=signal,
                    threshold_value=threshold,
                    actual_value=actual,
                    action=action,
                    reason=reason,
                    details={"rule_id": rule.get("id"), "rule_name": rule.get("name")},
                )
                if agent_session is not None:
                    agent_session.protection_events = (agent_session.protection_events or 0) + 1
                allowed = action in (ProtectionAction.OBSERVE, ProtectionAction.WARN, ProtectionAction.THROTTLE)
                return ProtectionDecision(
                    triggered=True,
                    allowed=allowed,
                    action=action,
                    signal_type=signal,
                    threshold_value=threshold,
                    actual_value=actual,
                    reason=reason,
                    event_id=event.id,
                )

        return ProtectionDecision()

    @staticmethod
    def _parse_action(action_str: str) -> ProtectionAction:
        try:
            return ProtectionAction(action_str)
        except ValueError:
            return ProtectionAction.WARN

    async def _record_event(
        self,
        session: AsyncSession,
        request_id: str | None,
        session_tag: str | None,
        agent_tag: str | None,
        signal_type: str,
        threshold_value: float,
        actual_value: float,
        action: ProtectionAction,
        reason: str,
        details: dict[str, Any],
        tenant_id: str = "default",
    ) -> ProtectionEvent:
        event = ProtectionEvent(
            id=str(uuid.uuid4()),
            request_id=request_id,
            session_tag=session_tag,
            agent_tag=agent_tag,
            tenant_id=tenant_id,
            signal_type=signal_type,
            threshold_value=Decimal(str(round(threshold_value, 2))),
            actual_value=Decimal(str(round(actual_value, 2))),
            action=action,
            reason=reason,
            details=details,
            resolved=False,
        )
        session.add(event)
        await session.flush()
        return event


protection_engine = ProtectionEngine()
