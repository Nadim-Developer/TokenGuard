"""Virtual Proxy API Keys with per-key spend caps, RPM/TPM rate limits, model allowlists & budget fallback."""

from __future__ import annotations

import hashlib
import secrets
import threading
import time
import uuid
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from typing import Any

from sqlalchemy import desc, func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from tokenguard.storage.models import VirtualKey

VIRTUAL_KEY_PREFIX = "tg-vk-"
_WINDOW_SECONDS = 60.0


def hash_virtual_key(raw_key: str) -> str:
    return hashlib.sha256(raw_key.strip().encode("utf-8")).hexdigest()


@dataclass
class VirtualKeyCheckResult:
    is_virtual_key: bool = False
    allowed: bool = True
    status_code: int = 200
    error_code: str | None = None
    reason: str | None = None
    key_id: str | None = None
    key_name: str | None = None
    tenant_id: str | None = None
    effective_model: str | None = None
    budget_fallback_applied: bool = False


class VirtualKeyManager:
    """Thread-safe RPM/TPM enforcement and persistent virtual key spend tracking."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._rpm_windows: dict[str, deque[float]] = defaultdict(lambda: deque(maxlen=2000))
        self._tpm_windows: dict[str, deque[tuple[float, int]]] = defaultdict(lambda: deque(maxlen=2000))

    def reset_runtime_state(self) -> None:
        with self._lock:
            self._rpm_windows.clear()
            self._tpm_windows.clear()

    async def create_key(
        self,
        session: AsyncSession,
        *,
        name: str,
        tenant_id: str = "default",
        allowed_models: list[str] | None = None,
        max_budget_usd: float | None = None,
        budget_fallback_model: str | None = None,
        rpm_limit: int | None = None,
        tpm_limit: int | None = None,
        expires_in_days: int | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        raw_secret = VIRTUAL_KEY_PREFIX + secrets.token_urlsafe(24)
        expires_at = (datetime.now(UTC) + timedelta(days=expires_in_days)) if expires_in_days else None
        vk = VirtualKey(
            id=str(uuid.uuid4()),
            name=name.strip(),
            key_prefix=raw_secret[:12],
            key_hash=hash_virtual_key(raw_secret),
            tenant_id=tenant_id.strip() or "default",
            allowed_models=list(allowed_models or []),
            max_budget_usd=Decimal(str(round(max_budget_usd, 6))) if max_budget_usd is not None else None,
            spend_usd=Decimal("0"),
            budget_fallback_model=budget_fallback_model.strip() if budget_fallback_model else None,
            rpm_limit=rpm_limit,
            tpm_limit=tpm_limit,
            enabled=True,
            expires_at=expires_at,
            key_metadata=dict(metadata or {}),
        )
        session.add(vk)
        await session.flush()
        out = self.serialize_key(vk)
        out["key"] = raw_secret  # Shown once upon creation only
        return out

    @staticmethod
    def serialize_key(vk: VirtualKey) -> dict[str, Any]:
        return {
            "id": vk.id,
            "name": vk.name,
            "key_prefix": vk.key_prefix + "...",
            "tenant_id": vk.tenant_id,
            "allowed_models": vk.allowed_models or [],
            "max_budget_usd": float(vk.max_budget_usd) if vk.max_budget_usd is not None else None,
            "spend_usd": float(vk.spend_usd or 0),
            "budget_fallback_model": vk.budget_fallback_model,
            "rpm_limit": vk.rpm_limit,
            "tpm_limit": vk.tpm_limit,
            "enabled": vk.enabled,
            "expires_at": vk.expires_at.isoformat() if vk.expires_at else None,
            "created_at": vk.created_at.isoformat() if vk.created_at else None,
        }

    async def list_keys(self, session: AsyncSession, tenant_id: str | None = None) -> list[dict[str, Any]]:
        query = select(VirtualKey).order_by(desc(VirtualKey.created_at))
        if tenant_id and tenant_id != "default":
            query = query.where(VirtualKey.tenant_id == tenant_id)
        rows = (await session.execute(query)).scalars().all()
        return [self.serialize_key(k) for k in rows]

    async def revoke_key(self, session: AsyncSession, key_id: str, tenant_id: str | None = None) -> bool:
        vk = await session.get(VirtualKey, key_id)
        if not vk:
            return False
        if tenant_id and tenant_id not in ("default", vk.tenant_id):
            raise PermissionError("Virtual key belongs to a different tenant")
        vk.enabled = False
        await session.flush()
        return True

    async def delete_key(self, session: AsyncSession, key_id: str, tenant_id: str | None = None) -> bool:
        vk = await session.get(VirtualKey, key_id)
        if not vk:
            return False
        if tenant_id and tenant_id not in ("default", vk.tenant_id):
            raise PermissionError("Virtual key belongs to a different tenant")
        await session.delete(vk)
        await session.flush()
        return True

    async def authenticate_proxy_request(
        self,
        session: AsyncSession,
        auth_header: str | None,
        requested_model: str | None,
        estimated_tokens: int,
    ) -> VirtualKeyCheckResult:
        if not auth_header:
            return VirtualKeyCheckResult(is_virtual_key=False, effective_model=requested_model)
        parts = auth_header.strip().split(None, 1)
        token = parts[1].strip() if len(parts) == 2 and parts[0].lower() == "bearer" else auth_header.strip()  # noqa: PLR2004
        if not token.startswith(VIRTUAL_KEY_PREFIX):
            return VirtualKeyCheckResult(is_virtual_key=False, effective_model=requested_model)

        digest = hash_virtual_key(token)
        vk = (await session.execute(select(VirtualKey).where(VirtualKey.key_hash == digest))).scalar_one_or_none()
        if vk is None:
            return VirtualKeyCheckResult(
                is_virtual_key=True,
                allowed=False,
                status_code=401,
                error_code="INVALID_VIRTUAL_KEY",
                reason="Invalid virtual proxy API key",
            )
        if not vk.enabled:
            return VirtualKeyCheckResult(
                is_virtual_key=True,
                allowed=False,
                status_code=403,
                error_code="VIRTUAL_KEY_REVOKED",
                reason=f"Virtual key '{vk.name}' is disabled",
                key_id=vk.id,
                key_name=vk.name,
            )
        if vk.expires_at is not None:
            exp = vk.expires_at if vk.expires_at.tzinfo else vk.expires_at.replace(tzinfo=UTC)
            if datetime.now(UTC) >= exp:
                return VirtualKeyCheckResult(
                    is_virtual_key=True,
                    allowed=False,
                    status_code=401,
                    error_code="VIRTUAL_KEY_EXPIRED",
                    reason=f"Virtual key '{vk.name}' has expired",
                    key_id=vk.id,
                    key_name=vk.name,
                )

        if vk.allowed_models and requested_model and requested_model not in vk.allowed_models:
            return VirtualKeyCheckResult(
                is_virtual_key=True,
                allowed=False,
                status_code=403,
                error_code="VIRTUAL_KEY_MODEL_FORBIDDEN",
                reason=f"Model '{requested_model}' is not permitted for virtual key '{vk.name}'",
                key_id=vk.id,
                key_name=vk.name,
                tenant_id=vk.tenant_id,
            )

        effective_model = requested_model
        fallback_applied = False
        if vk.max_budget_usd is not None and float(vk.spend_usd or 0) >= float(vk.max_budget_usd):
            if vk.budget_fallback_model and vk.budget_fallback_model != requested_model:
                effective_model = vk.budget_fallback_model
                fallback_applied = True
            else:
                return VirtualKeyCheckResult(
                    is_virtual_key=True,
                    allowed=False,
                    status_code=403,
                    error_code="VIRTUAL_KEY_BUDGET_EXCEEDED",
                    reason=(
                        f"Virtual key '{vk.name}' spend (${float(vk.spend_usd):.4f}) reached "
                        f"limit (${float(vk.max_budget_usd):.4f})"
                    ),
                    key_id=vk.id,
                    key_name=vk.name,
                    tenant_id=vk.tenant_id,
                )

        now = time.monotonic()
        with self._lock:
            if vk.rpm_limit and vk.rpm_limit > 0:
                rq = self._rpm_windows[vk.id]
                while rq and (now - rq[0]) > _WINDOW_SECONDS:
                    rq.popleft()
                if len(rq) >= vk.rpm_limit:
                    return VirtualKeyCheckResult(
                        is_virtual_key=True,
                        allowed=False,
                        status_code=429,
                        error_code="VIRTUAL_KEY_RPM_EXCEEDED",
                        reason=f"Virtual key RPM limit exceeded ({vk.rpm_limit}/min)",
                        key_id=vk.id,
                        key_name=vk.name,
                        tenant_id=vk.tenant_id,
                    )

            if vk.tpm_limit and vk.tpm_limit > 0:
                tq = self._tpm_windows[vk.id]
                while tq and (now - tq[0][0]) > _WINDOW_SECONDS:
                    tq.popleft()
                current_tok = sum(t for _, t in tq)
                if current_tok + max(1, estimated_tokens) > vk.tpm_limit:
                    return VirtualKeyCheckResult(
                        is_virtual_key=True,
                        allowed=False,
                        status_code=429,
                        error_code="VIRTUAL_KEY_TPM_EXCEEDED",
                        reason=f"Virtual key TPM limit exceeded ({vk.tpm_limit}/min)",
                        key_id=vk.id,
                        key_name=vk.name,
                        tenant_id=vk.tenant_id,
                    )

            if vk.rpm_limit and vk.rpm_limit > 0:
                self._rpm_windows[vk.id].append(now)
            if vk.tpm_limit and vk.tpm_limit > 0:
                self._tpm_windows[vk.id].append((now, max(1, estimated_tokens)))

        return VirtualKeyCheckResult(
            is_virtual_key=True,
            allowed=True,
            status_code=200,
            key_id=vk.id,
            key_name=vk.name,
            tenant_id=vk.tenant_id,
            effective_model=effective_model,
            budget_fallback_applied=fallback_applied,
        )

    async def record_spend(self, session: AsyncSession, key_id: str | None, cost_usd: Decimal) -> None:
        if not key_id or cost_usd <= 0:
            return
        delta = Decimal(str(round(float(cost_usd), 6)))
        if delta <= 0:
            return
        await session.execute(
            update(VirtualKey)
            .where(VirtualKey.id == key_id)
            .values(spend_usd=func.coalesce(VirtualKey.spend_usd, Decimal("0")) + delta)
        )
        await session.flush()


virtual_key_manager = VirtualKeyManager()
