"""Helpers for binding verified auth identity into RepoLens service calls."""

from __future__ import annotations

from contextlib import contextmanager
from typing import Iterator

from repolens.audit import AuditLogger
from repolens.auth.tokens import AccessTokenClaims


def user_id_from_claims(claims: AccessTokenClaims) -> str:
    """Map verified access token claims to the user id stored in audit records."""
    return claims.sub


@contextmanager
def bind_claims_user(audit: AuditLogger, claims: AccessTokenClaims) -> Iterator[str]:
    """Bind the verified user id into nested service calls."""
    user_id = user_id_from_claims(claims)
    with audit.bind_user(user_id):
        yield user_id
