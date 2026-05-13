"""JSONL audit logging for read-only code access."""

from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar, Token
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
import json

_CURRENT_AUDIT_USER: ContextVar[str | None] = ContextVar("repolens_current_audit_user", default=None)


@dataclass(frozen=True)
class AuditEvent:
    """A single tool access event."""

    tool: str
    repo: str | None = None
    path: str | None = None
    branch: str | None = None
    user: str | None = None
    allowed: bool = True
    reason: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)


class AuditLogger:
    """Append-only audit logger."""

    def __init__(self, path: Path, enabled: bool = True):
        self.path = path
        self.enabled = enabled

    @contextmanager
    def bind_user(self, user: str | None):
        """Temporarily bind a user id for nested audit events."""
        token: Token[str | None] = _CURRENT_AUDIT_USER.set(user)
        try:
            yield
        finally:
            _CURRENT_AUDIT_USER.reset(token)

    def record(self, event: AuditEvent) -> None:
        """Write an audit event if logging is enabled."""
        if not self.enabled:
            return

        now = datetime.now(timezone.utc)
        target_path = self._resolve_path(now)
        target_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "ts": now.isoformat(),
            "tool": event.tool,
            "repo": event.repo,
            "path": event.path,
            "branch": event.branch,
            "user": _CURRENT_AUDIT_USER.get() or event.user,
            "allowed": event.allowed,
            "reason": event.reason,
            "metadata": event.metadata,
        }
        with target_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(payload, ensure_ascii=False) + "\n")

    def _resolve_path(self, now: datetime) -> Path:
        """Resolve the current log file path, expanding strftime tokens when present."""
        return Path(now.strftime(str(self.path)))
