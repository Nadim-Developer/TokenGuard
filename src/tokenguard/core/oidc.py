"""Optional OIDC/OAuth SSO helper with PKCE, SSRF-safe HTTP calls, and claim-to-role mapping."""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import threading
import time
from typing import Any
from urllib.parse import urlencode

import httpx

from tokenguard.config.settings import Settings, get_settings
from tokenguard.core.rbac import ROLE_LEVEL, RoleType
from tokenguard.core.security import validate_provider_url
from tokenguard.providers.base import SafeHTTPTransport

_STATE_TTL_SECONDS = 600.0
_HTTP_BAD_REQUEST = 400
_JWT_DOTS = 2


class OIDCError(RuntimeError):
    """Raised when OIDC configuration or token exchange fails."""


class OIDCClient:
    """Handles authorization URL construction and code exchange without storing provider secrets."""

    def __init__(self) -> None:
        self._pending_states: dict[str, tuple[str, float]] = {}
        self._lock = threading.Lock()

    def build_authorization_redirect(self, settings: Settings | None = None) -> tuple[str, str]:
        cfg = settings or get_settings()
        if not cfg.oidc.enabled or not cfg.oidc.issuer_url or not cfg.oidc.client_id:
            raise OIDCError("OIDC integration is not enabled or configured")

        issuer = validate_provider_url(cfg.oidc.issuer_url)
        state = secrets.token_urlsafe(24)
        verifier = secrets.token_urlsafe(48)
        challenge = (
            base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode("ascii")
        )

        now = time.monotonic()
        with self._lock:
            expired = [k for k, (_, ts) in self._pending_states.items() if (now - ts) > _STATE_TTL_SECONDS]
            for k in expired:
                self._pending_states.pop(k, None)
            self._pending_states[state] = (verifier, now)

        params = urlencode(
            {
                "response_type": "code",
                "client_id": cfg.oidc.client_id,
                "redirect_uri": cfg.oidc.redirect_uri,
                "scope": cfg.oidc.scopes,
                "state": state,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
            }
        )
        auth_url = f"{issuer}/authorize?{params}"
        return auth_url, state

    def consume_state(self, state: str) -> str:
        now = time.monotonic()
        with self._lock:
            entry = self._pending_states.pop(state, None)
        if not entry or (now - entry[1]) > _STATE_TTL_SECONDS:
            raise OIDCError("Invalid or expired OIDC state")
        return entry[0]

    async def exchange_code(
        self,
        code: str,
        state: str,
        settings: Settings | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> dict[str, str]:
        """Exchange authorization code for identity metadata (never persisting IdP tokens)."""
        cfg = settings or get_settings()
        if not cfg.oidc.enabled or not cfg.oidc.issuer_url or not cfg.oidc.client_id:
            raise OIDCError("OIDC integration is disabled")
        verifier = self.consume_state(state)
        issuer = validate_provider_url(cfg.oidc.issuer_url)
        token_url = validate_provider_url(f"{issuer}/token")
        userinfo_url = validate_provider_url(f"{issuer}/userinfo")

        eff_transport = transport or SafeHTTPTransport(
            allow_private=cfg.security.allow_private_network_providers,
            allow_loopback=cfg.security.allow_loopback_providers,
            limits=httpx.Limits(max_connections=5),
        )
        async with httpx.AsyncClient(transport=eff_transport, timeout=10.0, follow_redirects=False) as client:
            token_resp = await client.post(
                token_url,
                data={
                    "grant_type": "authorization_code",
                    "code": code,
                    "redirect_uri": cfg.oidc.redirect_uri,
                    "client_id": cfg.oidc.client_id,
                    "client_secret": cfg.oidc.client_secret,
                    "code_verifier": verifier,
                },
            )
            if token_resp.status_code >= _HTTP_BAD_REQUEST:
                raise OIDCError(f"OIDC token endpoint returned HTTP {token_resp.status_code}")
            token_data = token_resp.json()

            claims: dict[str, Any] = {}
            id_tok = token_data.get("id_token")
            if isinstance(id_tok, str) and id_tok.count(".") == _JWT_DOTS:
                payload_b64 = id_tok.split(".")[1]
                padded = payload_b64 + "=" * (-len(payload_b64) % 4)
                with_err = base64.urlsafe_b64decode(padded.encode("ascii"))
                decoded = json.loads(with_err.decode("utf-8"))
                if isinstance(decoded, dict):
                    claims.update(decoded)

            access_tok = token_data.get("access_token")
            if isinstance(access_tok, str) and not claims.get("sub"):
                ui_resp = await client.get(userinfo_url, headers={"Authorization": f"Bearer {access_tok}"})
                if ui_resp.status_code < _HTTP_BAD_REQUEST and isinstance(ui_resp.json(), dict):
                    claims.update(ui_resp.json())

        subject = str(claims.get("email") or claims.get("sub") or "oidc-user")[:100]
        tenant_id = str(claims.get(cfg.oidc.tenant_claim) or "default")[:64]
        raw_roles = claims.get(cfg.oidc.role_claim)
        role = _map_role(raw_roles, cfg.oidc.default_role)
        return {"subject": subject, "role": role, "tenant_id": tenant_id}


def _map_role(raw_roles: Any, default_role: RoleType) -> RoleType:
    if isinstance(raw_roles, str):
        candidates = [raw_roles.strip().lower()]
    elif isinstance(raw_roles, list):
        candidates = [str(x).strip().lower() for x in raw_roles]
    else:
        candidates = []

    best: RoleType = default_role
    best_lvl = ROLE_LEVEL[best]
    for cand in candidates:
        if cand in ROLE_LEVEL and ROLE_LEVEL[cand] > best_lvl:
            best = cand  # type: ignore[assignment]
            best_lvl = ROLE_LEVEL[cand]
    return best


oidc_client = OIDCClient()
