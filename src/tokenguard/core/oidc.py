"""Optional OIDC/OAuth SSO helper with PKCE, SSRF-safe HTTP calls, and claim-to-role mapping."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import threading
import time
from typing import Any
from urllib.parse import urlencode

import httpx
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from tokenguard.config.settings import Settings, get_settings
from tokenguard.core.rbac import ROLE_LEVEL, RoleType
from tokenguard.core.security import validate_provider_url
from tokenguard.providers.base import SafeHTTPTransport

_STATE_TTL_SECONDS = 600.0
_JWKS_TTL_SECONDS = 300.0
_CLOCK_SKEW_LEEWAY_SECONDS = 60.0
_HTTP_BAD_REQUEST = 400
_JWT_DOTS = 2
_ALLOWED_JWT_ALGS: dict[str, hashes.HashAlgorithm] = {
    "RS256": hashes.SHA256(),
    "RS384": hashes.SHA384(),
    "RS512": hashes.SHA512(),
    "ES256": hashes.SHA256(),
    "ES384": hashes.SHA384(),
    "ES512": hashes.SHA512(),
}
_EC_CURVES: dict[str, tuple[ec.EllipticCurve, int]] = {
    "P-256": (ec.SECP256R1(), 32),
    "P-384": (ec.SECP384R1(), 48),
    "P-521": (ec.SECP521R1(), 66),
}


def _b64url_decode(segment: str) -> bytes:
    if not segment:
        raise OIDCError("Empty base64url segment in JWT")
    padded = segment + "=" * (-len(segment) % 4)
    try:
        return base64.urlsafe_b64decode(padded.encode("ascii"))
    except Exception as exc:
        raise OIDCError("Malformed base64url encoding in JWT") from exc


def _b64url_uint(segment: str) -> int:
    raw = _b64url_decode(segment)
    return int.from_bytes(raw, byteorder="big")


def _verify_jwk_signature(
    signing_input: bytes,
    signature: bytes,
    jwk: dict[str, Any],
    alg: str,
) -> bool:
    hash_alg = _ALLOWED_JWT_ALGS.get(alg)
    if hash_alg is None:
        return False
    kty = str(jwk.get("kty", "")).upper()
    try:
        if alg.startswith("RS") and kty == "RSA":
            n_val = _b64url_uint(str(jwk["n"]))
            e_val = _b64url_uint(str(jwk["e"]))
            pub_rsa = rsa.RSAPublicNumbers(e_val, n_val).public_key()
            pub_rsa.verify(signature, signing_input, padding.PKCS1v15(), hash_alg)
            return True
        if alg.startswith("ES") and kty == "EC":
            crv_name = str(jwk.get("crv", ""))
            if crv_name not in _EC_CURVES:
                return False
            curve, coord_size = _EC_CURVES[crv_name]
            if len(signature) != coord_size * 2:
                return False
            r_val = int.from_bytes(signature[:coord_size], byteorder="big")
            s_val = int.from_bytes(signature[coord_size:], byteorder="big")
            x_val = _b64url_uint(str(jwk["x"]))
            y_val = _b64url_uint(str(jwk["y"]))
            pub_ec = ec.EllipticCurvePublicNumbers(x_val, y_val, curve).public_key()
            pub_ec.verify(encode_dss_signature(r_val, s_val), signing_input, ec.ECDSA(hash_alg))
            return True
    except Exception:
        return False
    return False


class OIDCError(RuntimeError):
    """Raised when OIDC configuration or token exchange fails."""


class OIDCClient:
    """Handles authorization URL construction, JWKS-verified token exchange, and claim mapping."""

    def __init__(self) -> None:
        self._pending_states: dict[str, tuple[str, float]] = {}
        self._jwks_cache: dict[str, tuple[float, list[dict[str, Any]]]] = {}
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

    async def _discover_endpoints(
        self,
        client: httpx.AsyncClient,
        issuer: str,
    ) -> tuple[str, str, str]:
        """Resolve token, userinfo, and jwks_uri via OIDC discovery or standard fallbacks."""
        token_url = validate_provider_url(f"{issuer}/token")
        userinfo_url = validate_provider_url(f"{issuer}/userinfo")
        jwks_url = validate_provider_url(f"{issuer}/.well-known/jwks.json")
        try:
            disc_url = validate_provider_url(f"{issuer}/.well-known/openid-configuration")
            resp = await client.get(disc_url)
            if resp.status_code < _HTTP_BAD_REQUEST:
                doc = resp.json()
                if isinstance(doc, dict):
                    if isinstance(doc.get("token_endpoint"), str):
                        token_url = validate_provider_url(doc["token_endpoint"])
                    if isinstance(doc.get("userinfo_endpoint"), str):
                        userinfo_url = validate_provider_url(doc["userinfo_endpoint"])
                    if isinstance(doc.get("jwks_uri"), str):
                        jwks_url = validate_provider_url(doc["jwks_uri"])
        except (httpx.HTTPError, ValueError):
            pass
        return token_url, userinfo_url, jwks_url

    async def _fetch_jwks(
        self,
        client: httpx.AsyncClient,
        jwks_uri: str,
        *,
        force_refresh: bool = False,
    ) -> list[dict[str, Any]]:
        now = time.monotonic()
        if not force_refresh:
            with self._lock:
                cached = self._jwks_cache.get(jwks_uri)
                if cached and (now - cached[0]) < _JWKS_TTL_SECONDS:
                    return list(cached[1])
        resp = await client.get(jwks_uri)
        if resp.status_code >= _HTTP_BAD_REQUEST:
            raise OIDCError(f"Failed to fetch OIDC JWKS (HTTP {resp.status_code})")
        try:
            doc = resp.json()
        except ValueError as exc:
            raise OIDCError("Invalid JSON in OIDC JWKS response") from exc
        keys = doc.get("keys") if isinstance(doc, dict) else None
        if not isinstance(keys, list) or not keys:
            raise OIDCError("OIDC JWKS response contains no signing keys")
        valid_keys = [k for k in keys if isinstance(k, dict)]
        with self._lock:
            self._jwks_cache[jwks_uri] = (now, valid_keys)
        return valid_keys

    async def _verify_id_token(
        self,
        id_token: str,
        *,
        issuer: str,
        client_id: str,
        client: httpx.AsyncClient,
        jwks_uri: str,
    ) -> dict[str, Any]:
        """Cryptographically verify an OIDC ID token using JWKS and validate standard claims."""
        parts = id_token.split(".")
        if len(parts) != _JWT_DOTS + 1:
            raise OIDCError("Invalid ID token format")
        header_b64, payload_b64, sig_b64 = parts
        try:
            header = json.loads(_b64url_decode(header_b64).decode("utf-8"))
            payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
        except Exception as exc:
            raise OIDCError("Malformed ID token JSON") from exc
        if not isinstance(header, dict) or not isinstance(payload, dict):
            raise OIDCError("Malformed ID token header or claims")

        alg = str(header.get("alg") or "")
        if alg not in _ALLOWED_JWT_ALGS:
            raise OIDCError(f"Unsupported or insecure ID token signing algorithm: {alg!r}")
        kid = header.get("kid")
        signature = _b64url_decode(sig_b64)
        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")

        keys = await self._fetch_jwks(client, jwks_uri, force_refresh=False)
        candidates = [k for k in keys if not kid or k.get("kid") == kid]
        if not candidates and kid:
            keys = await self._fetch_jwks(client, jwks_uri, force_refresh=True)
            candidates = [k for k in keys if k.get("kid") == kid]
        if not candidates:
            raise OIDCError("No matching JWK found for ID token")

        if not any(_verify_jwk_signature(signing_input, signature, k, alg) for k in candidates):
            raise OIDCError("Invalid OIDC ID token signature")

        now = time.time()
        exp = payload.get("exp")
        if not isinstance(exp, (int, float)) or isinstance(exp, bool):
            raise OIDCError("OIDC ID token missing valid 'exp' claim")
        if now - _CLOCK_SKEW_LEEWAY_SECONDS > float(exp):
            raise OIDCError("OIDC ID token has expired")

        nbf = payload.get("nbf")
        if nbf is not None:
            if not isinstance(nbf, (int, float)) or isinstance(nbf, bool):
                raise OIDCError("OIDC ID token has invalid 'nbf' claim")
            if now + _CLOCK_SKEW_LEEWAY_SECONDS < float(nbf):
                raise OIDCError("OIDC ID token is not yet valid")

        tok_iss = str(payload.get("iss") or "").rstrip("/")
        if not hmac.compare_digest(tok_iss, issuer.rstrip("/")):
            raise OIDCError("OIDC ID token issuer mismatch")

        aud = payload.get("aud")
        aud_list = [aud] if isinstance(aud, str) else (aud if isinstance(aud, list) else [])
        if not any(isinstance(a, str) and hmac.compare_digest(a, client_id) for a in aud_list):
            raise OIDCError("OIDC ID token audience mismatch")

        if not payload.get("sub"):
            raise OIDCError("OIDC ID token missing 'sub' claim")
        return payload

    async def exchange_code(
        self,
        code: str,
        state: str,
        settings: Settings | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> dict[str, str]:
        """Exchange authorization code, verify ID token against JWKS, and return mapped identity."""
        cfg = settings or get_settings()
        if not cfg.oidc.enabled or not cfg.oidc.issuer_url or not cfg.oidc.client_id:
            raise OIDCError("OIDC integration is disabled")
        verifier = self.consume_state(state)
        issuer = validate_provider_url(cfg.oidc.issuer_url)

        eff_transport = transport or SafeHTTPTransport(
            allow_private=cfg.security.allow_private_network_providers,
            allow_loopback=cfg.security.allow_loopback_providers,
            limits=httpx.Limits(max_connections=5),
        )
        async with httpx.AsyncClient(transport=eff_transport, timeout=10.0, follow_redirects=False) as client:
            token_url, userinfo_url, jwks_url = await self._discover_endpoints(client, issuer)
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
            if not isinstance(token_data, dict):
                raise OIDCError("Invalid OIDC token endpoint payload")

            id_tok = token_data.get("id_token")
            if not isinstance(id_tok, str) or not id_tok.strip():
                raise OIDCError("OIDC token response missing required id_token")

            claims = await self._verify_id_token(
                id_tok,
                issuer=issuer,
                client_id=cfg.oidc.client_id,
                client=client,
                jwks_uri=jwks_url,
            )

            access_tok = token_data.get("access_token")
            if isinstance(access_tok, str) and not claims.get("email"):
                try:
                    ui_resp = await client.get(userinfo_url, headers={"Authorization": f"Bearer {access_tok}"})
                    if ui_resp.status_code < _HTTP_BAD_REQUEST:
                        ui_data = ui_resp.json()
                        if isinstance(ui_data, dict) and ui_data.get("sub") == claims.get("sub"):
                            claims.setdefault("email", ui_data.get("email"))
                except (httpx.HTTPError, ValueError):
                    pass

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
