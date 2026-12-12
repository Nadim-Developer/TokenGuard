"""Human-in-the-Loop (HITL) approval, pause, expiry, ownership, and recovery manager."""

from __future__ import annotations

import asyncio
import contextlib
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from tokenguard.core.logging import get_logger
from tokenguard.protection.engine import protection_engine
from tokenguard.providers.base import circuit_breaker
from tokenguard.storage.models import AgentSession, ProtectionAction, ProtectionEvent

logger = get_logger(__name__)


class HITLConflictError(ValueError):
    """Raised when attempting to resolve an already-resolved HITL event."""


class HITLExpiredError(ValueError):
    """Raised when attempting to approve/resolve an expired HITL event."""


class HITLOwnershipError(PermissionError):
    """Raised when resolver ownership/session scope does not match event ownership."""


class HITLManager:
    """Manages pending protection approvals, async pause/resume waiters, expiry, idempotency, and audit logs."""

    DEFAULT_TTL_SECONDS = 3600

    def __init__(self) -> None:
        self._waiters: dict[str, tuple[asyncio.Event, str | None]] = {}

    def register_waiter(self, event_id: str) -> None:
        """Register an in-flight asyncio.Event waiter for a paused request."""
        if event_id not in self._waiters:
            self._waiters[event_id] = (asyncio.Event(), None)

    async def wait_for_decision(self, event_id: str, timeout_seconds: float) -> str:
        """Hold an in-flight request until approved/rejected/dismissed or timeout."""
        self.register_waiter(event_id)
        ev, _ = self._waiters[event_id]
        try:
            await asyncio.wait_for(ev.wait(), timeout=max(0.05, timeout_seconds))
        except TimeoutError:
            return "timeout"
        else:
            _, outcome = self._waiters.get(event_id, (ev, None))
            return outcome or "timeout"
        finally:
            self._waiters.pop(event_id, None)

    def _notify_waiter(self, event_id: str, decision: str) -> None:
        entry = self._waiters.get(event_id)
        if entry is not None:
            ev, current = entry
            if current is None:
                self._waiters[event_id] = (ev, decision)
                ev.set()

    def reset_waiters(self) -> None:
        """Release and clear all pending waiters (used between tests/lifecycles)."""
        for ev, _ in self._waiters.values():
            ev.set()
        self._waiters.clear()

    async def expire_stale_events(
        self,
        session: AsyncSession,
        ttl_seconds: int = DEFAULT_TTL_SECONDS,
    ) -> int:
        """Transition expired pending HITL events to resolved='expired'."""
        res = await session.execute(
            select(ProtectionEvent).where(ProtectionEvent.resolved == False)  # noqa: E712
        )
        now = datetime.now(UTC)
        expired_count = 0
        for event in res.scalars().all():
            if self._is_expired(event, now, ttl_seconds):
                self._mark_expired(event, now)
                expired_count += 1
        if expired_count:
            await session.flush()
        return expired_count

    async def list_pending(
        self,
        session: AsyncSession,
        limit: int = 50,
        ttl_seconds: int = DEFAULT_TTL_SECONDS,
        tenant_id: str | None = None,
    ) -> list[ProtectionEvent]:
        await self.expire_stale_events(session, ttl_seconds=ttl_seconds)
        query = select(ProtectionEvent).where(
            ProtectionEvent.resolved == False,  # noqa: E712
            ProtectionEvent.action.in_(
                [ProtectionAction.PAUSE, ProtectionAction.REQUIRE_APPROVAL, ProtectionAction.BLOCK]
            ),
        )
        if tenant_id and tenant_id != "default":
            query = query.where(ProtectionEvent.tenant_id == tenant_id)
        res = await session.execute(query.order_by(ProtectionEvent.created_at.desc()).limit(limit))
        return list(res.scalars().all())

    async def resolve_event(
        self,
        session: AsyncSession,
        event_id: str,
        decision: str,
        resolved_by: str = "admin",
        expected_session_tag: str | None = None,
        ttl_seconds: int = DEFAULT_TTL_SECONDS,
    ) -> dict[str, Any] | None:
        """Approve or reject a pending protection event with duplicate & expiry guards."""
        event = await session.get(ProtectionEvent, event_id)
        if not event:
            return None

        if event.resolved:
            raise HITLConflictError(
                f"Protection event '{event_id}' already resolved ({event.resolution_action}) by '{event.resolved_by}'"
            )

        if expected_session_tag and event.session_tag and event.session_tag != expected_session_tag:
            raise HITLOwnershipError(
                f"Event '{event_id}' belongs to session '{event.session_tag}', not '{expected_session_tag}'"
            )

        now = datetime.now(UTC)
        if self._is_expired(event, now, ttl_seconds):
            self._mark_expired(event, now)
            await session.flush()
            raise HITLExpiredError(f"Protection event '{event_id}' expired before resolution")

        normalized = decision.strip().lower()
        if normalized not in ("approved", "rejected", "dismissed"):
            raise ValueError("Decision must be 'approved', 'rejected', or 'dismissed'")

        event.resolved = True
        event.resolved_at = now
        event.resolved_by = resolved_by
        event.resolution_action = normalized

        details = dict(event.details or {})
        audit_log = list(details.get("audit_log", []))
        audit_log.append(
            {
                "timestamp": now.isoformat(),
                "action": normalized,
                "actor": resolved_by,
                "session_tag": event.session_tag,
            }
        )
        details["audit_log"] = audit_log
        event.details = details

        if normalized == "approved":
            if event.signal_type == "emergency_stop":
                await protection_engine.set_emergency_stop(session, False)
                circuit_breaker.reset()
            elif isinstance(details.get("provider_id"), str) and details.get("provider_id"):
                circuit_breaker.reset(str(details["provider_id"]))
            if event.session_tag:
                res = await session.execute(select(AgentSession).where(AgentSession.session_tag == event.session_tag))
                agent_sess = res.scalar_one_or_none()
                if agent_sess:
                    agent_sess.budget_exceeded = False

        logger.info(
            "HITL protection event resolved",
            event_id=event.id,
            decision=normalized,
            resolved_by=resolved_by,
            session_tag=event.session_tag,
        )
        await session.flush()
        self._notify_waiter(event.id, normalized)
        return {
            "id": event.id,
            "resolved": event.resolved,
            "resolution_action": event.resolution_action,
            "resolved_by": event.resolved_by,
            "resolved_at": event.resolved_at.isoformat() if event.resolved_at else None,
            "audit_log": audit_log,
        }

    @staticmethod
    def _is_expired(event: ProtectionEvent, now: datetime, ttl_seconds: int) -> bool:
        details = event.details or {}
        explicit_exp = details.get("expires_at")
        if isinstance(explicit_exp, str):
            with contextlib.suppress(ValueError):
                exp_dt = datetime.fromisoformat(explicit_exp)
                if exp_dt.tzinfo is None:
                    exp_dt = exp_dt.replace(tzinfo=UTC)
                return now > exp_dt
        if ttl_seconds <= 0 or event.created_at is None:
            return False
        created = event.created_at
        if created.tzinfo is None:
            created = created.replace(tzinfo=UTC)
        return (now - created).total_seconds() > ttl_seconds

    @staticmethod
    def _mark_expired(event: ProtectionEvent, now: datetime) -> None:
        event.resolved = True
        event.resolved_at = now
        event.resolved_by = "system"
        event.resolution_action = "expired"
        details = dict(event.details or {})
        audit_log = list(details.get("audit_log", []))
        audit_log.append({"timestamp": now.isoformat(), "action": "expired", "actor": "system"})
        details["audit_log"] = audit_log
        event.details = details


hitl_manager = HITLManager()
