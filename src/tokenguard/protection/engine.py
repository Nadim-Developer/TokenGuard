"""Agent protection engine: loop, frequency, retry, volume, request/token/budget, and duration guards."""

from __future__ import annotations

import hashlib
import json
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
_WINDOW_SECONDS = 60.0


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

    async def record_retry(
        self,
        session: AsyncSession,
        scope: str,
        session_tag: str | None,
        agent_tag: str | None,
        request_id: str | None,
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
    ) -> ProtectionDecision:
        """Check emergency stop, session budget/duration, and configured protection rules."""
        if await self.is_emergency_stopped(session):
            event = await self._record_event(
                session=session,
                request_id=request_id,
                session_tag=session_tag,
                agent_tag=agent_tag,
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
    ) -> ProtectionEvent:
        event = ProtectionEvent(
            id=str(uuid.uuid4()),
            request_id=request_id,
            session_tag=session_tag,
            agent_tag=agent_tag,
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
