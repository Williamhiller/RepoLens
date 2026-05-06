"""Lightweight secret redaction for returned snippets."""

from __future__ import annotations

import re

SECRET_VALUE_PATTERN = re.compile(
    r"(?i)\b([A-Z0-9_./-]*(?:api[_-]?key|secret|token|password|passwd|credential)[A-Z0-9_./-]*)"
    r"(\s*[:=]\s*)(['\"]?)[^'\"\s]{6,}(['\"]?)"
)


def redact_secrets(text: str) -> str:
    """Redact obvious secret-looking assignments in returned text."""
    return SECRET_VALUE_PATTERN.sub(r"\1\2\3<redacted>\4", text)
