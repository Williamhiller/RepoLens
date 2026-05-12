"""Auth domain models."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime


@dataclass(frozen=True)
class AuthUser:
    """A locally persisted authenticated user."""

    user_id: str
    provider: str
    provider_user_id: str
    name: str | None
    email: str | None
    avatar_url: str | None
    phone: str | None
    tenant_key: str | None
    raw_profile_json: str | None
    created_at: datetime
    updated_at: datetime


@dataclass(frozen=True)
class OAuthClient:
    """A registered OAuth client."""

    client_id: str
    client_secret_hash: str
    name: str
    redirect_uris: tuple[str, ...]
    scopes: tuple[str, ...]
    created_at: datetime


@dataclass(frozen=True)
class AuthorizationCode:
    """A one-time authorization grant code."""

    code: str
    client_id: str
    user_id: str
    redirect_uri: str
    code_challenge: str | None
    code_challenge_method: str | None
    scope: str
    resource: str | None
    expires_at: datetime
    created_at: datetime


@dataclass(frozen=True)
class RefreshTokenRecord:
    """A persisted refresh token grant."""

    token_id: str
    token_hash: str
    user_id: str
    client_id: str
    scope: str
    resource: str | None
    expires_at: datetime
    created_at: datetime
    revoked_at: datetime | None

