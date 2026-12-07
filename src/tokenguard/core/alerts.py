"""Scoped budget quotas (provider, agent, session, tenant) with soft/hard thresholds and webhook alerts."""

from __future__ import annotations

import json
import secrets
import threading
import time
from typing import Any, Literal

import httpx
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from tokenguard.config.settings import get_settings
from tokenguard.core.logging import get_logger
from tokenguard.core.security import SecretVaultError, get_vault, redact_secret_text, validate_provider_url
from tokenguard.providers.base import SafeHTTPTransport
from tokenguard.storage.models import RequestRecord, Setting

logger = get_logger(__name__)

_BUDGETS_KEY = "budget_quotas"
_WEBHOOKS_KEY = "alert_webhooks_meta"
_WEBHOOK_SECRET_PREFIX = "alert_webhook:"
_HTTP_BAD_REQUEST = 400
ScopeType = Literal["provider", "agent", "session", "tenant"]


class AlertAndBudgetManager:
    """Evaluates scoped budgets (soft warning + hard block) and dispatches SSRF-validated alerts."""

    def __init__(self) -> None:
        self._last_sent: dict[str, float] = {}
        self._lock = threading.Lock()

    async def list_quotas(self, session: AsyncSession) -> list[dict[str, Any]]:
        setting = await session.get(Setting, _BUDGETS_KEY)
        if not setting:
            return []
        try:
            data = json.loads(setting.value)
            return data if isinstance(data, list) else []
        except json.JSONDecodeError:
            return []

    async def upsert_quota(
        self,
        session: AsyncSession,
        scope_type: ScopeType,
        scope_id: str,
        soft_limit_usd: float | None,
        hard_limit_usd: float | None,
    ) -> dict[str, Any]:
        quotas = await self.list_quotas(session)
        clean_id = scope_id.strip()[:128]
        entry = {
            "scope_type": scope_type,
            "scope_id": clean_id,
            "soft_limit_usd": soft_limit_usd,
            "hard_limit_usd": hard_limit_usd,
        }
        updated = [q for q in quotas if not (q.get("scope_type") == scope_type and q.get("scope_id") == clean_id)]
        updated.append(entry)
        await self._save_setting(session, _BUDGETS_KEY, json.dumps(updated), "Scoped budget quotas")
        return entry

    async def current_spend(self, session: AsyncSession, scope_type: ScopeType, scope_id: str) -> float:
        query = select(func.sum(RequestRecord.estimated_cost_usd))
        if scope_type == "provider":
            query = query.where(RequestRecord.selected_provider_id == scope_id)
        elif scope_type == "agent":
            query = query.where(RequestRecord.agent_tag == scope_id)
        elif scope_type == "session":
            query = query.where(RequestRecord.session_tag == scope_id)
        elif scope_type == "tenant":
            # Count tenant-tagged records in JSON metadata cleanly in Python for cross-dialect SQLite safety
            res = await session.execute(
                select(RequestRecord.estimated_cost_usd, RequestRecord.request_metadata).where(
                    RequestRecord.estimated_cost_usd.isnot(None)
                )
            )
            total = 0.0
            for cost, meta in res.all():
                t_id = meta.get("tenant_id", "default") if isinstance(meta, dict) else "default"
                if t_id == scope_id:
                    total += float(cost or 0)
            return total
        val = (await session.execute(query)).scalar()
        return float(val or 0.0)

    async def evaluate_quotas(
        self,
        session: AsyncSession,
        provider_id: str | None = None,
        agent_tag: str | None = None,
        session_tag: str | None = None,
        tenant_id: str = "default",
    ) -> dict[str, Any]:
        """Return quota decision: {'blocked': bool, 'warnings': [...], 'reason': str | None}."""
        quotas = await self.list_quotas(session)
        warnings: list[dict[str, Any]] = []
        scope_map: dict[str, str | None] = {
            "provider": provider_id,
            "agent": agent_tag,
            "session": session_tag,
            "tenant": tenant_id,
        }
        for q in quotas:
            st = str(q.get("scope_type", ""))
            sid = str(q.get("scope_id", ""))
            if not sid or scope_map.get(st) != sid:
                continue
            spend = await self.current_spend(session, st, sid)  # type: ignore[arg-type]
            hard = q.get("hard_limit_usd")
            soft = q.get("soft_limit_usd")
            if hard is not None and spend >= float(hard):
                reason = f"Hard {st} budget exceeded for '{sid}' (${spend:.4f} >= ${float(hard):.4f})"
                await self.dispatch_alert(
                    session,
                    event_type="budget_hard_exceeded",
                    severity="critical",
                    message=reason,
                    metadata={"scope_type": st, "scope_id": sid, "spend_usd": spend, "limit_usd": float(hard)},
                )
                return {"blocked": True, "warnings": warnings, "reason": reason, "scope_type": st, "scope_id": sid}
            if soft is not None and spend >= float(soft):
                warn_msg = f"Soft {st} budget threshold reached for '{sid}' (${spend:.4f} >= ${float(soft):.4f})"
                warnings.append({"scope_type": st, "scope_id": sid, "message": warn_msg})
                await self.dispatch_alert(
                    session,
                    event_type="budget_soft_warning",
                    severity="warning",
                    message=warn_msg,
                    metadata={"scope_type": st, "scope_id": sid, "spend_usd": spend, "limit_usd": float(soft)},
                )
        return {"blocked": False, "warnings": warnings, "reason": None}

    async def register_webhook(self, session: AsyncSession, name: str, url: str) -> dict[str, Any]:
        clean_url = validate_provider_url(url)
        hook_id = secrets.token_hex(8)
        ref = f"{_WEBHOOK_SECRET_PREFIX}{hook_id}"
        get_vault().store_secret(ref, clean_url)
        meta = await self.list_webhooks(session)
        meta.append({"id": hook_id, "name": name.strip()[:100], "vault_ref": ref, "enabled": True})
        await self._save_setting(session, _WEBHOOKS_KEY, json.dumps(meta), "Configured alert webhooks")
        return {"id": hook_id, "name": name.strip()[:100], "enabled": True}

    async def list_webhooks(self, session: AsyncSession) -> list[dict[str, Any]]:
        setting = await session.get(Setting, _WEBHOOKS_KEY)
        if not setting:
            return []
        try:
            data = json.loads(setting.value)
            return data if isinstance(data, list) else []
        except json.JSONDecodeError:
            return []

    async def dispatch_alert(
        self,
        session: AsyncSession,
        event_type: str,
        severity: str,
        message: str,
        metadata: dict[str, Any] | None = None,
    ) -> int:
        """Send deduplicated, redacted alert notifications to configured SSRF-validated webhooks."""
        settings = get_settings()
        dedup_key = f"{event_type}:{severity}:{message[:80]}"
        now = time.monotonic()
        with self._lock:
            prev = self._last_sent.get(dedup_key)
            if prev is not None and (now - prev) < settings.alerts.dedup_window_seconds:
                return 0
            self._last_sent[dedup_key] = now

        safe_msg = redact_secret_text(message)
        logger.warning("TokenGuard alert", event_type=event_type, severity=severity, message=safe_msg)

        hooks = await self.list_webhooks(session)
        if not hooks:
            return 0
        payload = {"event_type": event_type, "severity": severity, "message": safe_msg, "metadata": metadata or {}}

        sent = 0
        transport = SafeHTTPTransport(
            allow_private=settings.security.allow_private_network_providers,
            allow_loopback=settings.security.allow_loopback_providers,
            limits=httpx.Limits(max_connections=5),
        )
        async with httpx.AsyncClient(
            transport=transport,
            timeout=settings.alerts.webhook_timeout_seconds,
            follow_redirects=False,
        ) as client:
            for hook in hooks:
                if not hook.get("enabled", True):
                    continue
                try:
                    target_url = get_vault().get_secret(hook.get("vault_ref"))
                    if not target_url:
                        continue
                    validated = validate_provider_url(target_url)
                    resp = await client.post(validated, json=payload)
                    if resp.status_code < _HTTP_BAD_REQUEST:
                        sent += 1
                except (SecretVaultError, ValueError, httpx.HTTPError) as exc:
                    logger.warning("Alert webhook delivery failed", hook_id=hook.get("id"), error=str(exc))
        return sent

    @staticmethod
    async def _save_setting(session: AsyncSession, key: str, value: str, description: str) -> None:
        setting = await session.get(Setting, key)
        if setting:
            setting.value = value
            setting.value_type = "json"
        else:
            session.add(Setting(key=key, value=value, value_type="json", description=description, is_secret=False))
        await session.flush()


alert_manager = AlertAndBudgetManager()
