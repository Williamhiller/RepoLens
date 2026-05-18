"""OAuth helpers for RepoLens embedded authorization server."""

from __future__ import annotations

from base64 import b64decode, b64encode, urlsafe_b64decode, urlsafe_b64encode
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from hmac import compare_digest, new as hmac_new
from typing import Any
import json
import urllib.parse

from repolens.audit import AuditLogger
from repolens.auth.models import OAuthClient
from repolens.auth.store import AuthStore, utcnow
from repolens.auth.tokens import TokenManager, hash_secret
from repolens.auth.verifier import bind_claims_user
from repolens.config import AuthConfig, OAuthClientConfig


def bootstrap_static_clients(store: AuthStore, auth_config: AuthConfig) -> None:
    """Persist configured static OAuth clients."""
    for client in auth_config.clients:
        store.put_client(
            OAuthClient(
                client_id=client.client_id,
                client_secret_hash=hash_secret(client.client_secret) if client.client_secret else "",
                name=client.name or client.client_id,
                redirect_uris=client.redirect_uris,
                scopes=client.scopes,
                created_at=utcnow(),
            )
        )


def resolve_issuer(auth_config: AuthConfig) -> str:
    """Return the effective issuer URL."""
    return auth_config.issuer or auth_config.base_url or ""


def resolve_audience(auth_config: AuthConfig) -> str:
    """Return the effective token audience URI."""
    audience = auth_config.token_audience.strip()
    if audience.startswith("http://") or audience.startswith("https://"):
        return audience
    base_url = (auth_config.base_url or "").rstrip("/")
    if not base_url:
        return audience
    if audience.startswith("/"):
        return base_url + audience
    return base_url + "/" + audience


class StateSigner:
    """Sign and verify short-lived OAuth state payloads."""

    def __init__(self, secret: str, ttl_seconds: int = 600):
        self.secret = secret.encode("utf-8")
        self.ttl_seconds = ttl_seconds

    def sign(self, payload: dict[str, Any]) -> str:
        body = dict(payload)
        body["exp"] = int((utcnow() + timedelta(seconds=self.ttl_seconds)).timestamp())
        encoded = _b64url_encode(json.dumps(body, separators=(",", ":"), sort_keys=True).encode("utf-8"))
        signature = _b64url_encode(hmac_new(self.secret, encoded.encode("ascii"), sha256).digest())
        return f"{encoded}.{signature}"

    def verify(self, value: str) -> dict[str, Any]:
        try:
            encoded, signature = value.split(".", 1)
        except ValueError as exc:
            raise ValueError("Malformed OAuth state.") from exc
        expected = _b64url_encode(hmac_new(self.secret, encoded.encode("ascii"), sha256).digest())
        if not compare_digest(expected, signature):
            raise ValueError("Invalid OAuth state signature.")
        payload = json.loads(_b64url_decode(encoded).decode("utf-8"))
        if int(payload.get("exp", 0)) < int(utcnow().timestamp()):
            raise ValueError("OAuth state has expired.")
        return payload


class RepoLensTokenVerifier:
    """Bridge RepoLens access tokens into the MCP Python SDK verifier protocol."""

    def __init__(self, token_manager: TokenManager):
        self.token_manager = token_manager

    async def verify_token(self, token: str):
        try:
            claims = self.token_manager.verify_access_token(token)
        except ValueError:
            return None
        from mcp.server.auth.provider import AccessToken

        expires_at = datetime.fromtimestamp(claims.exp, timezone.utc)
        return AccessToken(
            token=token,
            client_id=claims.client_id,
            scopes=[scope for scope in claims.scope.split() if scope],
            expires_at=int(expires_at.timestamp()),
            resource=claims.aud,
        )


class AuditIdentityMiddleware:
    """Bind the verified bearer token subject into audit context for MCP requests."""

    def __init__(self, app, audit: AuditLogger, token_manager: TokenManager):
        self.app = app
        self.audit = audit
        self.token_manager = token_manager

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        claims = None
        headers = {key.decode("latin1").lower(): value.decode("latin1") for key, value in scope.get("headers", [])}
        authorization = headers.get("authorization", "")
        if authorization.startswith("Bearer "):
            try:
                claims = self.token_manager.verify_access_token(authorization[7:].strip())
            except ValueError:
                claims = None

        if claims is None:
            await self.app(scope, receive, send)
            return

        with bind_claims_user(self.audit, claims):
            await self.app(scope, receive, send)


def validate_client_secret(client: OAuthClient, presented_secret: str | None) -> bool:
    """Return whether the supplied client secret is valid."""
    expected_hash = client.client_secret_hash or ""
    if not expected_hash:
        return presented_secret in (None, "")
    if presented_secret in (None, ""):
        return False
    return compare_digest(expected_hash, hash_secret(presented_secret))


def parse_basic_auth_header(value: str | None) -> tuple[str | None, str | None]:
    """Parse an HTTP Basic Authorization header."""
    if not value or not value.startswith("Basic "):
        return None, None
    try:
        decoded = b64decode(value[6:].encode("ascii")).decode("utf-8")
        username, password = decoded.split(":", 1)
    except Exception:
        return None, None
    return username, password


def build_redirect_uri(base_uri: str, **params: str | None) -> str:
    """Append query parameters to a redirect URI."""
    parsed = urllib.parse.urlparse(base_uri)
    query = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
    query.extend((key, value) for key, value in params.items() if value is not None)
    return urllib.parse.urlunparse(parsed._replace(query=urllib.parse.urlencode(query)))


def _b64url_encode(value: bytes) -> str:
    return urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _b64url_decode(value: str) -> bytes:
    padding = "=" * ((4 - len(value) % 4) % 4)
    return urlsafe_b64decode(value + padding)
