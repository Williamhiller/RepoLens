"""JSONL audit logging for read-only code access."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
import json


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

    def record(self, event: AuditEvent) -> None:
        """Write an audit event if logging is enabled."""
        if not self.enabled:
            return

        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "tool": event.tool,
            "repo": event.repo,
            "path": event.path,
            "branch": event.branch,
            "user": event.user,
            "allowed": event.allowed,
            "reason": event.reason,
            "metadata": event.metadata,
        }
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(payload, ensure_ascii=False) + "\n")
