"""Sanitized governance and security audit event recording."""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy import desc, select
from sqlalchemy.ext.asyncio import AsyncSession

from tokenguard.storage.models import AuditEvent
from tokenguard.traces.engine import redact_value


async def record_audit_event(
    session: AsyncSession,
    *,
    event_type: str,
    resource_type: str,
    action: str,
    outcome: str = "allowed",
    actor_subject: str = "system",
    actor_role: str = "admin",
    tenant_id: str = "default",
    resource_id: str | None = None,
    details: dict[str, Any] | None = None,
) -> AuditEvent:
    """Persist a sanitized audit trail record without secret exposure."""
    safe_details = redact_value(details or {})
    ev = AuditEvent(
        id=str(uuid.uuid4()),
        event_type=event_type[:50],
        actor_subject=actor_subject[:120],
        actor_role=actor_role[:32],
        tenant_id=tenant_id[:64],
        resource_type=resource_type[:64],
        resource_id=resource_id[:128] if resource_id else None,
        action=action[:64],
        outcome=outcome[:32],
        details=safe_details if isinstance(safe_details, dict) else {"value": safe_details},
    )
    session.add(ev)
    await session.flush()
    return ev


async def list_audit_events(
    session: AsyncSession,
    *,
    event_type: str | None = None,
    tenant_id: str | None = None,
    limit: int = 100,
) -> list[dict[str, Any]]:
    query = select(AuditEvent).order_by(desc(AuditEvent.created_at)).limit(max(1, min(limit, 500)))
    if event_type:
        query = query.where(AuditEvent.event_type == event_type)
    if tenant_id:
        query = query.where(AuditEvent.tenant_id == tenant_id)
    rows = (await session.execute(query)).scalars().all()
    return [
        {
            "id": e.id,
            "event_type": e.event_type,
            "actor_subject": e.actor_subject,
            "actor_role": e.actor_role,
            "tenant_id": e.tenant_id,
            "resource_type": e.resource_type,
            "resource_id": e.resource_id,
            "action": e.action,
            "outcome": e.outcome,
            "details": e.details,
            "created_at": e.created_at.isoformat() if e.created_at else None,
        }
        for e in rows
    ]
