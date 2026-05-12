"""Token issuance and verification for RepoLens HTTP auth."""

from __future__ import annotations

from base64 import urlsafe_b64decode, urlsafe_b64encode
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from hmac import compare_digest, new as hmac_new
from secrets import token_bytes, token_urlsafe
from typing import Any
import json

from repolens.auth.models import AuthUser, RefreshTokenRecord
from repolens.auth.store import AuthStore, utcnow


def _b64url_encode(value: bytes) -> str:
    return urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _b64url_decode(value: str) -> bytes:
    padding = "=" * ((4 - len(value) % 4) % 4)
    return urlsafe_b64decode(value + padding)


def _json_dumps(value: dict[str, Any]) -> bytes:
    return json.dumps(value, separators=(",", ":"), sort_keys=True).encode("utf-8")


def hash_secret(value: str) -> str:
    """Hash a bearer secret or client secret for at-rest storage."""
    return sha256(value.encode("utf-8")).hexdigest()


def mask_phone(value: str | None) -> str | None:
    """Mask a phone number while retaining the final four digits when possible."""
    if not value:
        return None
    digits = "".join(char for char in value if char.isdigit())
    if len(digits) <= 4:
        return "*" * len(digits)
    return "*" * (len(digits) - 4) + digits[-4:]


@dataclass(frozen=True)
class AccessTokenClaims:
    """Verified RepoLens access token claims."""

    sub: str
    client_id: str
    aud: str
    scope: str
    exp: int
    iat: int
    iss: str
    jti: str
    email: str | None = None
    name: str | None = None
    tenant: str | None = None


class TokenManager:
    """Issue and verify HMAC-signed access tokens and opaque refresh tokens."""

    def __init__(
        self,
        *,
        issuer: str,
        audience: str,
        signing_key: str,
        access_ttl_seconds: int,
        refresh_ttl_seconds: int,
        store: AuthStore,
    ):
        self.issuer = issuer
        self.audience = audience
        self.signing_key = signing_key.encode("utf-8")
        self.access_ttl_seconds = access_ttl_seconds
        self.refresh_ttl_seconds = refresh_ttl_seconds
        self.store = store

    def issue_access_token(self, user: AuthUser, client_id: str, scope: str, resource: str | None = None) -> str:
        """Create a signed access token for the MCP resource server."""
        now = utcnow()
        aud = resource or self.audience
        payload = {
            "sub": user.user_id,
            "client_id": client_id,
            "aud": aud,
            "scope": scope,
            "exp": int((now + timedelta(seconds=self.access_ttl_seconds)).timestamp()),
            "iat": int(now.timestamp()),
            "iss": self.issuer,
            "jti": token_urlsafe(16),
            "email": user.email,
            "name": user.name,
            "tenant": user.tenant_key,
        }
        header = {"alg": "HS256", "typ": "JWT"}
        signing_input = b".".join((_b64url_encode(_json_dumps(header)).encode("ascii"), _b64url_encode(_json_dumps(payload)).encode("ascii")))
        signature = hmac_new(self.signing_key, signing_input, sha256).digest()
        return signing_input.decode("ascii") + "." + _b64url_encode(signature)

    def verify_access_token(self, token: str) -> AccessTokenClaims:
        """Validate an access token and return its claims."""
        try:
            header_b64, payload_b64, signature_b64 = token.split(".")
        except ValueError as exc:
            raise ValueError("Malformed access token.") from exc
        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
        expected_signature = _b64url_encode(hmac_new(self.signing_key, signing_input, sha256).digest())
        if not compare_digest(expected_signature, signature_b64):
            raise ValueError("Invalid access token signature.")

        payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
        now_ts = int(utcnow().timestamp())
        if payload.get("iss") != self.issuer:
            raise ValueError("Unexpected token issuer.")
        if payload.get("aud") != self.audience:
            raise ValueError("Unexpected token audience.")
        if int(payload.get("exp", 0)) <= now_ts:
            raise ValueError("Access token has expired.")
        return AccessTokenClaims(
            sub=str(payload["sub"]),
            client_id=str(payload["client_id"]),
            aud=str(payload["aud"]),
            scope=str(payload.get("scope", "")),
            exp=int(payload["exp"]),
            iat=int(payload["iat"]),
            iss=str(payload["iss"]),
            jti=str(payload["jti"]),
            email=_optional_str(payload.get("email")),
            name=_optional_str(payload.get("name")),
            tenant=_optional_str(payload.get("tenant")),
        )

    def issue_refresh_token(self, user: AuthUser, client_id: str, scope: str, resource: str | None = None) -> tuple[str, RefreshTokenRecord]:
        """Create a refresh token and persist only its hash."""
        token = _b64url_encode(token_bytes(32))
        now = utcnow()
        record = RefreshTokenRecord(
            token_id=token_urlsafe(16),
            token_hash=hash_secret(token),
            user_id=user.user_id,
            client_id=client_id,
            scope=scope,
            resource=resource or self.audience,
            expires_at=now + timedelta(seconds=self.refresh_ttl_seconds),
            created_at=now,
            revoked_at=None,
        )
        self.store.put_refresh_token(record)
        return token, record

    def rotate_refresh_token(self, refresh_token: str) -> RefreshTokenRecord:
        """Validate a refresh token and revoke it before re-issuing."""
        record = self.store.get_refresh_token(hash_secret(refresh_token))
        if record is None:
            raise ValueError("Unknown refresh token.")
        if record.revoked_at is not None:
            raise ValueError("Refresh token already revoked.")
        if record.expires_at <= utcnow():
            raise ValueError("Refresh token has expired.")
        self.store.revoke_refresh_token(record.token_id)
        return record


def _optional_str(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text or None
