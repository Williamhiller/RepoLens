"""Path and branch policy enforcement."""

from __future__ import annotations

from dataclasses import dataclass
from fnmatch import fnmatchcase
from pathlib import Path, PurePosixPath

from repolens.config import RepoConfig
from repolens.errors import PolicyDenied


@dataclass(frozen=True)
class AuthorizedPath:
    """A path that has passed policy checks."""

    repo: RepoConfig
    relative_path: str
    absolute_path: Path


class PolicyEngine:
    """Authorize repository, branch, path, and read action access."""

    def authorize(
        self,
        repo: RepoConfig,
        relative_path: str = ".",
        branch: str | None = None,
        action: str = "read",
    ) -> AuthorizedPath:
        """Validate branch and path access for a configured repository."""
        if action != "read":
            raise PolicyDenied(f"Only read actions are allowed, got: {action}")

        branch_name = branch or repo.default_branch
        if not self._matches_any(branch_name, repo.allowed_branches):
            raise PolicyDenied(f"Branch '{branch_name}' is not allowed for repo '{repo.name}'.")

        normalized_path = normalize_relative_path(relative_path)
        if self.is_denied(repo, normalized_path):
            raise PolicyDenied(f"Path '{normalized_path}' is denied by repo policy.")
        if normalized_path != "." and not self.is_allowed(repo, normalized_path):
            raise PolicyDenied(f"Path '{normalized_path}' is not included by repo allow rules.")

        repo_root = repo.root.resolve(strict=True)
        absolute_path = (repo_root / normalized_path).resolve(strict=False)
        try:
            absolute_path.relative_to(repo_root)
        except ValueError as exc:
            raise PolicyDenied(f"Path '{normalized_path}' escapes repo root.") from exc

        return AuthorizedPath(repo=repo, relative_path=normalized_path, absolute_path=absolute_path)

    def is_authorized_path(self, repo: RepoConfig, relative_path: str, branch: str | None = None) -> bool:
        """Return whether a path would be readable."""
        try:
            self.authorize(repo, relative_path, branch=branch)
            return True
        except PolicyDenied:
            return False

    def is_allowed(self, repo: RepoConfig, relative_path: str) -> bool:
        """Return whether a path matches at least one allow pattern."""
        return self._matches_any(relative_path, repo.allow)

    def is_denied(self, repo: RepoConfig, relative_path: str) -> bool:
        """Return whether a path matches a deny pattern."""
        return self._matches_any(relative_path, repo.deny)

    @staticmethod
    def _matches_any(value: str, patterns: tuple[str, ...]) -> bool:
        return any(_matches_pattern(value, pattern) for pattern in patterns)


def normalize_relative_path(value: str | None) -> str:
    """Normalize a client path and reject absolute paths or traversal."""
    raw = "." if value is None or value == "" else str(value).replace("\\", "/")
    path = PurePosixPath(raw)
    if path.is_absolute():
        raise PolicyDenied("Absolute paths are not allowed.")

    parts: list[str] = []
    for part in path.parts:
        if part in ("", "."):
            continue
        if part == "..":
            raise PolicyDenied("Path traversal is not allowed.")
        parts.append(part)

    return "." if not parts else str(PurePosixPath(*parts))


def _matches_pattern(value: str, pattern: str) -> bool:
    if pattern in ("*", "**"):
        return True

    value = "." if value == "" else value
    pattern = pattern.strip("/")
    if pattern.endswith("/**"):
        prefix = pattern[:-3]
        return value == prefix or value.startswith(prefix + "/")

    return fnmatchcase(value, pattern)
