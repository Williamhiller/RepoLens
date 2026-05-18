"""SQLite-backed auth storage for the embedded authorization server."""

from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from sqlite3 import Connection, Row
from typing import Iterator
import sqlite3

from repolens.auth.models import AuthorizationCode, AuthUser, OAuthClient, RefreshTokenRecord


def utcnow() -> datetime:
    """Return the current UTC time."""
    return datetime.now(timezone.utc)


class AuthStore:
    """Persist users, clients, authorization codes, and refresh tokens."""

    def __init__(self, path: Path):
        self.path = path

    def initialize(self) -> None:
        """Create required tables if they do not exist."""
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as connection:
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS users (
                    user_id TEXT PRIMARY KEY,
                    provider TEXT NOT NULL,
                    provider_user_id TEXT NOT NULL,
                    name TEXT,
                    email TEXT,
                    avatar_url TEXT,
                    phone TEXT,
                    tenant_key TEXT,
                    raw_profile_json TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    UNIQUE(provider, provider_user_id)
                );

                CREATE TABLE IF NOT EXISTS oauth_clients (
                    client_id TEXT PRIMARY KEY,
                    client_secret_hash TEXT NOT NULL,
                    name TEXT NOT NULL,
                    redirect_uris_json TEXT NOT NULL,
                    scopes_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS authorization_codes (
                    code TEXT PRIMARY KEY,
                    client_id TEXT NOT NULL,
                    user_id TEXT NOT NULL,
                    redirect_uri TEXT NOT NULL,
                    code_challenge TEXT,
                    code_challenge_method TEXT,
                    scope TEXT NOT NULL,
                    resource TEXT,
                    expires_at TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS refresh_tokens (
                    token_id TEXT PRIMARY KEY,
                    token_hash TEXT NOT NULL UNIQUE,
                    user_id TEXT NOT NULL,
                    client_id TEXT NOT NULL,
                    scope TEXT NOT NULL,
                    resource TEXT,
                    expires_at TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    revoked_at TEXT
                );

                CREATE TABLE IF NOT EXISTS auth_sessions (
                    session_id TEXT PRIMARY KEY,
                    state TEXT NOT NULL,
                    code_verifier TEXT,
                    redirect_uri TEXT,
                    client_id TEXT,
                    resource TEXT,
                    created_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL
                );
                """
            )
            connection.commit()

    def upsert_user(
        self,
        *,
        provider: str,
        provider_user_id: str,
        name: str | None,
        email: str | None,
        avatar_url: str | None,
        phone: str | None,
        tenant_key: str | None,
        raw_profile_json: str | None,
    ) -> AuthUser:
        """Insert or update a user identified by an upstream provider."""
        now = utcnow().isoformat()
        with self._connect() as connection:
            existing = connection.execute(
                "SELECT user_id, created_at FROM users WHERE provider = ? AND provider_user_id = ?",
                (provider, provider_user_id),
            ).fetchone()
            if existing:
                user_id = existing["user_id"]
                created_at = existing["created_at"]
                connection.execute(
                    """
                    UPDATE users
                    SET name = ?, email = ?, avatar_url = ?, phone = ?, tenant_key = ?, raw_profile_json = ?, updated_at = ?
                    WHERE user_id = ?
                    """,
                    (name, email, avatar_url, phone, tenant_key, raw_profile_json, now, user_id),
                )
            else:
                user_id = f"{provider}:{provider_user_id}"
                created_at = now
                connection.execute(
                    """
                    INSERT INTO users (
                        user_id, provider, provider_user_id, name, email, avatar_url, phone,
                        tenant_key, raw_profile_json, created_at, updated_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        user_id,
                        provider,
                        provider_user_id,
                        name,
                        email,
                        avatar_url,
                        phone,
                        tenant_key,
                        raw_profile_json,
                        created_at,
                        now,
                    ),
                )
            connection.commit()
            row = connection.execute("SELECT * FROM users WHERE user_id = ?", (user_id,)).fetchone()
        return _row_to_user(row)

    def get_user(self, user_id: str) -> AuthUser | None:
        """Return a user by local id."""
        with self._connect() as connection:
            row = connection.execute("SELECT * FROM users WHERE user_id = ?", (user_id,)).fetchone()
        return _row_to_user(row) if row else None

    def put_client(self, client: OAuthClient) -> None:
        """Create or replace an OAuth client."""
        import json

        with self._connect() as connection:
            connection.execute(
                """
                INSERT OR REPLACE INTO oauth_clients (
                    client_id, client_secret_hash, name, redirect_uris_json, scopes_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    client.client_id,
                    client.client_secret_hash,
                    client.name,
                    json.dumps(list(client.redirect_uris)),
                    json.dumps(list(client.scopes)),
                    client.created_at.isoformat(),
                ),
            )
            connection.commit()

    def get_client(self, client_id: str) -> OAuthClient | None:
        """Return a client by id."""
        import json

        with self._connect() as connection:
            row = connection.execute("SELECT * FROM oauth_clients WHERE client_id = ?", (client_id,)).fetchone()
        if not row:
            return None
        return OAuthClient(
            client_id=row["client_id"],
            client_secret_hash=row["client_secret_hash"],
            name=row["name"],
            redirect_uris=tuple(json.loads(row["redirect_uris_json"])),
            scopes=tuple(json.loads(row["scopes_json"])),
            created_at=datetime.fromisoformat(row["created_at"]),
        )

    def put_authorization_code(self, code: AuthorizationCode) -> None:
        """Persist an authorization code."""
        with self._connect() as connection:
            connection.execute(
                """
                INSERT INTO authorization_codes (
                    code, client_id, user_id, redirect_uri, code_challenge, code_challenge_method,
                    scope, resource, expires_at, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    code.code,
                    code.client_id,
                    code.user_id,
                    code.redirect_uri,
                    code.code_challenge,
                    code.code_challenge_method,
                    code.scope,
                    code.resource,
                    code.expires_at.isoformat(),
                    code.created_at.isoformat(),
                ),
            )
            connection.commit()

    def pop_authorization_code(self, code: str) -> AuthorizationCode | None:
        """Fetch and delete an authorization code."""
        with self._connect() as connection:
            row = connection.execute("SELECT * FROM authorization_codes WHERE code = ?", (code,)).fetchone()
            if not row:
                return None
            connection.execute("DELETE FROM authorization_codes WHERE code = ?", (code,))
            connection.commit()
        return _row_to_authorization_code(row)

    def put_refresh_token(self, record: RefreshTokenRecord) -> None:
        """Persist a refresh token."""
        with self._connect() as connection:
            connection.execute(
                """
                INSERT INTO refresh_tokens (
                    token_id, token_hash, user_id, client_id, scope, resource, expires_at, created_at, revoked_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record.token_id,
                    record.token_hash,
                    record.user_id,
                    record.client_id,
                    record.scope,
                    record.resource,
                    record.expires_at.isoformat(),
                    record.created_at.isoformat(),
                    record.revoked_at.isoformat() if record.revoked_at else None,
                ),
            )
            connection.commit()

    def get_refresh_token(self, token_hash: str) -> RefreshTokenRecord | None:
        """Look up a refresh token by hash."""
        with self._connect() as connection:
            row = connection.execute("SELECT * FROM refresh_tokens WHERE token_hash = ?", (token_hash,)).fetchone()
        return _row_to_refresh_token(row) if row else None

    def revoke_refresh_token(self, token_id: str) -> None:
        """Mark a refresh token revoked."""
        with self._connect() as connection:
            connection.execute(
                "UPDATE refresh_tokens SET revoked_at = ? WHERE token_id = ?",
                (utcnow().isoformat(), token_id),
            )
            connection.commit()

    @contextmanager
    def _connect(self) -> Iterator[Connection]:
        connection = sqlite3.connect(self.path)
        connection.row_factory = sqlite3.Row
        try:
            yield connection
        finally:
            connection.close()


def _row_to_user(row: Row) -> AuthUser:
    return AuthUser(
        user_id=row["user_id"],
        provider=row["provider"],
        provider_user_id=row["provider_user_id"],
        name=row["name"],
        email=row["email"],
        avatar_url=row["avatar_url"],
        phone=row["phone"],
        tenant_key=row["tenant_key"],
        raw_profile_json=row["raw_profile_json"],
        created_at=datetime.fromisoformat(row["created_at"]),
        updated_at=datetime.fromisoformat(row["updated_at"]),
    )


def _row_to_authorization_code(row: Row) -> AuthorizationCode:
    return AuthorizationCode(
        code=row["code"],
        client_id=row["client_id"],
        user_id=row["user_id"],
        redirect_uri=row["redirect_uri"],
        code_challenge=row["code_challenge"],
        code_challenge_method=row["code_challenge_method"],
        scope=row["scope"],
        resource=row["resource"],
        expires_at=datetime.fromisoformat(row["expires_at"]),
        created_at=datetime.fromisoformat(row["created_at"]),
    )


def _row_to_refresh_token(row: Row) -> RefreshTokenRecord:
    return RefreshTokenRecord(
        token_id=row["token_id"],
        token_hash=row["token_hash"],
        user_id=row["user_id"],
        client_id=row["client_id"],
        scope=row["scope"],
        resource=row["resource"],
        expires_at=datetime.fromisoformat(row["expires_at"]),
        created_at=datetime.fromisoformat(row["created_at"]),
        revoked_at=datetime.fromisoformat(row["revoked_at"]) if row["revoked_at"] else None,
    )
