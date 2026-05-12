"""Server-side Markdown memories for repo and business context."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Literal
import os
import re

from repolens.config import MemoryConfig
from repolens.redaction import redact_secrets


@dataclass(frozen=True)
class MemoryEntry:
    """A visible memory entry."""

    name: str
    read_only: bool


class MemoryStore:
    """Small Markdown-backed memory store scoped by repo or global context."""

    def __init__(self, config: MemoryConfig):
        self.config = config

    def list_memories(self, repo: str | None = None, topic: str = "") -> dict:
        """List visible memories in a scope, optionally filtered by topic."""
        self._check_enabled()
        scope, root = self._scope_root(repo)
        topic_name = _normalize_memory_name(topic, allow_empty=True)
        entries: list[MemoryEntry] = []
        if root.exists():
            for path in sorted(root.rglob("*.md")):
                name = path.relative_to(root).with_suffix("").as_posix()
                if topic_name and not (name == topic_name or name.startswith(topic_name + "/")):
                    continue
                scoped_name = _scoped_name(scope, name)
                if self._is_ignored(scoped_name):
                    continue
                entries.append(MemoryEntry(name=name, read_only=self._is_read_only(scoped_name)))
        return {
            "repo": repo,
            "scope": scope,
            "topic": topic_name,
            "memories": [entry.name for entry in entries if not entry.read_only],
            "read_only_memories": [entry.name for entry in entries if entry.read_only],
        }

    def read_memory(self, memory_name: str, repo: str | None = None) -> dict:
        """Read one visible memory."""
        self._check_enabled()
        scope, root = self._scope_root(repo)
        name = _normalize_memory_name(memory_name)
        scoped_name = _scoped_name(scope, name)
        self._check_not_ignored(scoped_name)
        path = self._memory_path(root, name)
        if not path.exists():
            return {
                "repo": repo,
                "scope": scope,
                "memory": name,
                "found": False,
                "content": f"Memory file {name} not found.",
            }
        content = path.read_text(encoding="utf-8")
        return {
            "repo": repo,
            "scope": scope,
            "memory": name,
            "found": True,
            "read_only": self._is_read_only(scoped_name),
            "content": self._limit(redact_secrets(content)),
        }

    def write_memory(self, memory_name: str, content: str, repo: str | None = None) -> dict:
        """Write one memory when writes are enabled."""
        self._check_enabled()
        self._check_writable()
        scope, root = self._scope_root(repo)
        name = _normalize_memory_name(memory_name)
        scoped_name = _scoped_name(scope, name)
        self._check_write_allowed(scoped_name)
        if len(content) > self.config.max_chars:
            raise ValueError(f"Memory content is too long: {len(content)} characters > {self.config.max_chars}.")
        path = self._memory_path(root, name)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        return {"repo": repo, "scope": scope, "memory": name, "written": True}

    def edit_memory(
        self,
        memory_name: str,
        needle: str,
        repl: str,
        mode: Literal["literal", "regex"],
        allow_multiple_occurrences: bool = False,
        repo: str | None = None,
    ) -> dict:
        """Edit one memory when writes are enabled."""
        self._check_enabled()
        self._check_writable()
        scope, root = self._scope_root(repo)
        name = _normalize_memory_name(memory_name)
        scoped_name = _scoped_name(scope, name)
        self._check_write_allowed(scoped_name)
        if needle == "":
            raise ValueError("needle must not be empty.")
        path = self._memory_path(root, name)
        if not path.exists():
            raise FileNotFoundError(f"Memory file {name} does not exist.")
        content = path.read_text(encoding="utf-8")
        if mode == "literal":
            count = content.count(needle)
            if count == 0:
                raise ValueError("Needle was not found in memory.")
            if count > 1 and not allow_multiple_occurrences:
                raise ValueError("Needle matches multiple occurrences; set allow_multiple_occurrences=true to replace all.")
            new_content = content.replace(needle, repl, -1 if allow_multiple_occurrences else 1)
            replaced = count if allow_multiple_occurrences else 1
        elif mode == "regex":
            regex = re.compile(needle, flags=re.DOTALL | re.MULTILINE)
            matches = list(regex.finditer(content))
            if not matches:
                raise ValueError("Pattern was not found in memory.")
            if len(matches) > 1 and not allow_multiple_occurrences:
                raise ValueError("Pattern matches multiple occurrences; set allow_multiple_occurrences=true to replace all.")
            new_content, replaced = regex.subn(repl, content, 0 if allow_multiple_occurrences else 1)
        else:
            raise ValueError("mode must be one of: literal, regex.")
        if len(new_content) > self.config.max_chars:
            raise ValueError(f"Edited memory content is too long: {len(new_content)} characters > {self.config.max_chars}.")
        path.write_text(new_content, encoding="utf-8")
        return {"repo": repo, "scope": scope, "memory": name, "edited": True, "replacements": replaced}

    def delete_memory(self, memory_name: str, repo: str | None = None) -> dict:
        """Delete one memory when writes are enabled."""
        self._check_enabled()
        self._check_writable()
        scope, root = self._scope_root(repo)
        name = _normalize_memory_name(memory_name)
        scoped_name = _scoped_name(scope, name)
        self._check_write_allowed(scoped_name)
        path = self._memory_path(root, name)
        if not path.exists():
            raise FileNotFoundError(f"Memory file {name} does not exist.")
        path.unlink()
        return {"repo": repo, "scope": scope, "memory": name, "deleted": True}

    def rename_memory(self, old_name: str, new_name: str, repo: str | None = None) -> dict:
        """Rename one memory when writes are enabled."""
        self._check_enabled()
        self._check_writable()
        scope, root = self._scope_root(repo)
        old = _normalize_memory_name(old_name)
        new = _normalize_memory_name(new_name)
        self._check_write_allowed(_scoped_name(scope, old))
        self._check_write_allowed(_scoped_name(scope, new))
        old_path = self._memory_path(root, old)
        new_path = self._memory_path(root, new)
        if not old_path.exists():
            raise FileNotFoundError(f"Memory file {old} does not exist.")
        if new_path.exists():
            raise FileExistsError(f"Memory file {new} already exists.")
        new_path.parent.mkdir(parents=True, exist_ok=True)
        old_path.rename(new_path)
        return {"repo": repo, "scope": scope, "old_memory": old, "new_memory": new, "renamed": True}

    def _scope_root(self, repo: str | None) -> tuple[str, Path]:
        if repo:
            return repo, self.config.path / "repos" / repo
        return "global", self.config.path / "global"

    def _memory_path(self, root: Path, name: str) -> Path:
        path = root / f"{name}.md"
        resolved_root = root.resolve(strict=False)
        resolved_path = path.resolve(strict=False)
        try:
            resolved_path.relative_to(resolved_root)
        except ValueError as exc:
            raise ValueError(f"Memory name escapes memory root: {name}") from exc
        return resolved_path

    def _check_enabled(self) -> None:
        if not self.config.enabled:
            raise PermissionError("Memory tools are disabled by configuration.")

    def _check_writable(self) -> None:
        if not self.config.writable:
            raise PermissionError("Memory writes are disabled by configuration.")

    def _check_not_ignored(self, scoped_name: str) -> None:
        if self._is_ignored(scoped_name):
            raise ValueError(f"Memory '{scoped_name}' is ignored by configuration.")

    def _check_write_allowed(self, scoped_name: str) -> None:
        self._check_not_ignored(scoped_name)
        if self._is_read_only(scoped_name):
            raise PermissionError(f"Memory '{scoped_name}' is read-only by configuration.")

    def _is_ignored(self, scoped_name: str) -> bool:
        return any(pattern.fullmatch(scoped_name) for pattern in self.config.ignored_patterns)

    def _is_read_only(self, scoped_name: str) -> bool:
        return any(pattern.fullmatch(scoped_name) for pattern in self.config.read_only_patterns)

    def _limit(self, content: str) -> str:
        if len(content) <= self.config.max_chars:
            return content
        return content[: self.config.max_chars] + "\n<truncated>"


def _normalize_memory_name(value: str | None, allow_empty: bool = False) -> str:
    raw = "" if value is None else str(value).replace(os.sep, "/")
    raw = raw.removesuffix(".md").strip("/")
    if raw == "":
        if allow_empty:
            return ""
        raise ValueError("Memory name must not be empty.")
    path = PurePosixPath(raw)
    if path.is_absolute():
        raise ValueError("Absolute memory names are not allowed.")
    if any(part in ("", ".", "..") for part in path.parts):
        raise ValueError(f"Invalid memory name: {value!r}")
    return path.as_posix()


def _scoped_name(scope: str, name: str) -> str:
    return f"{scope}/{name}"
