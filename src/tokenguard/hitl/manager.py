"""Human-in-the-Loop (HITL) approval, pause, and recovery manager."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from tokenguard.providers.base import circuit_breaker
from tokenguard.protection.engine import protection_engine
from tokenguard.storage.models import AgentSession, ProtectionAction, ProtectionEvent


class HITLManager:
    """Manages pending protection approvals and session recovery."""

    async def list_pending(self, session: AsyncSession, limit: int = 50) -> list[ProtectionEvent]:
        res = await session.execute(
            select(ProtectionEvent)
            .where(
                ProtectionEvent.resolved == False,  # noqa: E712
                ProtectionEvent.action.in_(
                    [ProtectionAction.PAUSE, ProtectionAction.REQUIRE_APPROVAL, ProtectionAction.BLOCK]
                ),
            )
            .order_by(ProtectionEvent.created_at.desc())
            .limit(limit)
        )
        return list(res.scalars().all())

    async def resolve_event(
        self,
        session: AsyncSession,
        event_id: str,
        decision: str,
        resolved_by: str = "admin",
    ) -> dict[str, Any] | None:
        """Approve or reject a protection event and recover paused session state."""
        event = await session.get(ProtectionEvent, event_id)
        if not event:
            return None

        normalized = decision.strip().lower()
        if normalized not in ("approved", "rejected", "dismissed"):
            raise ValueError("Decision must be 'approved', 'rejected', or 'dismissed'")

        event.resolved = True
        event.resolved_at = datetime.now(timezone.utc)
        event.resolved_by = resolved_by
        event.resolution_action = normalized

        if normalized == "approved":
            if event.signal_type == "emergency_stop":
                await protection_engine.set_emergency_stop(session, False)
            if event.session_tag:
                res = await session.execute(
                    select(AgentSession).where(AgentSession.session_tag == event.session_tag)
                )
                agent_sess = res.scalar_one_or_none()
                if agent_sess:
                    agent_sess.budget_exceeded = False
            circuit_breaker.reset()

        await session.flush()
        return {
            "id": event.id,
            "resolved": event.resolved,
            "resolution_action": event.resolution_action,
            "resolved_by": event.resolved_by,
            "resolved_at": event.resolved_at.isoformat() if event.resolved_at else None,
        }


hitl_manager = HITLManager()
