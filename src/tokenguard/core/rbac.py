"""Role-Based Access Control (RBAC) and multi-tenant token management backed by SecretVault."""

from __future__ import annotations

import hashlib
import json
import secrets
from typing import Any, Literal

from tokenguard.config.settings import Settings, get_settings
from tokenguard.core.security import SecretVaultError, get_vault

RoleType = Literal["viewer", "operator", "admin"]
ROLE_LEVEL: dict[str, int] = {"viewer": 1, "operator": 2, "admin": 3}
_RBAC_VAULT_REF = "rbac:tokens"


def _hash_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.strip().encode("utf-8")).hexdigest()


def _load_records(settings: Settings | None = None) -> list[dict[str, Any]]:
    raw = get_vault(settings).get_secret(_RBAC_VAULT_REF)
    if not raw:
        return []
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise SecretVaultError("Corrupted RBAC token record JSON inside SecretVault") from exc
    if not isinstance(parsed, list):
        raise SecretVaultError("Unexpected RBAC token structure inside SecretVault")
    return parsed


def _save_records(records: list[dict[str, Any]], settings: Settings | None = None) -> None:
    get_vault(settings).store_secret(_RBAC_VAULT_REF, json.dumps(records, sort_keys=True))


def create_rbac_token(
    subject: str,
    role: RoleType,
    tenant_id: str = "default",
    settings: Settings | None = None,
) -> dict[str, Any]:
    """Create a hashed API token bound to a subject, role, and tenant."""
    if role not in ROLE_LEVEL:
        raise ValueError(f"Unsupported role: {role}")
    raw_token = f"tg_{role[:3]}_{secrets.token_urlsafe(24)}"
    token_id = secrets.token_hex(8)
    records = _load_records(settings)
    records.append(
        {
            "id": token_id,
            "subject": subject.strip()[:100],
            "role": role,
            "tenant_id": tenant_id.strip()[:64] or "default",
            "token_hash": _hash_token(raw_token),
        }
    )
    _save_records(records, settings)
    return {
        "id": token_id,
        "subject": subject.strip()[:100],
        "role": role,
        "tenant_id": tenant_id.strip()[:64] or "default",
        "token": raw_token,
    }


def list_rbac_tokens(settings: Settings | None = None) -> list[dict[str, Any]]:
    """Return non-secret metadata for registered RBAC tokens."""
    return [
        {
            "id": str(r.get("id", "")),
            "subject": str(r.get("subject", "")),
            "role": str(r.get("role", "viewer")),
            "tenant_id": str(r.get("tenant_id", "default")),
        }
        for r in _load_records(settings)
    ]


def delete_rbac_token(token_id: str, settings: Settings | None = None) -> bool:
    """Revoke/delete a registered RBAC token by ID."""
    records = _load_records(settings)
    kept = [r for r in records if r.get("id") != token_id]
    if len(kept) == len(records):
        return False
    _save_records(kept, settings)
    return True


def verify_rbac_token(
    candidate: str | None,
    settings: Settings | None = None,
) -> tuple[str, RoleType, str] | None:
    """Constant-time verification of a caller's RBAC token, returning (subject, role, tenant_id)."""
    if not candidate:
        return None
    cand_hash = _hash_token(candidate)
    cfg = settings or get_settings()
    for rec in _load_records(cfg):
        stored_hash = str(rec.get("token_hash", ""))
        if stored_hash and secrets.compare_digest(cand_hash, stored_hash):
            role = rec.get("role", "viewer")
            typed_role: RoleType = role if role in ROLE_LEVEL else "viewer"
            return (
                str(rec.get("subject", "user")),
                typed_role,
                str(rec.get("tenant_id", "default")),
            )
    return None
