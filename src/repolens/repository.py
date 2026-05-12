"""Read-only repository access and lightweight code analysis."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from fnmatch import fnmatchcase
from pathlib import Path, PurePosixPath
from typing import Any, Iterable
import ast
import re
import subprocess

from repolens.audit import AuditEvent, AuditLogger
from repolens.config import AppConfig, RepoConfig
from repolens.errors import ConfigError, FileTooLarge, PolicyDenied
from repolens.memory import MemoryStore
from repolens.policy import PolicyEngine, normalize_relative_path
from repolens.redaction import redact_secrets


@dataclass(frozen=True)
class RepoSummary:
    """Public repository metadata."""

    name: str
    root: str
    description: str
    guidance: str
    tags: tuple[str, ...]
    default_branch: str
    allowed_branches: tuple[str, ...]
    commit: str | None


@dataclass(frozen=True)
class TreeEntry:
    """A file or directory entry visible under policy."""

    path: str
    name: str
    kind: str
    size: int | None = None


@dataclass(frozen=True)
class DirectoryListing:
    """Policy-visible directories and files under a path."""

    dirs: list[str]
    files: list[str]
    truncated: bool


@dataclass(frozen=True)
class FileMatch:
    """A policy-visible file discovered by glob matching."""

    path: str
    name: str
    size: int
    suffix: str


@dataclass(frozen=True)
class PatternMatchLine:
    """A regex search match with optional surrounding context."""

    line: int
    text: str


@dataclass(frozen=True)
class SnippetResult:
    """A line-bounded code snippet."""

    repo: str
    branch: str
    commit: str | None
    path: str
    start_line: int
    end_line: int
    content: str
    truncated: bool


@dataclass(frozen=True)
class SearchMatch:
    """A literal text search match."""

    repo: str
    branch: str
    commit: str | None
    path: str
    line: int
    preview: str


@dataclass(frozen=True)
class SymbolMatch:
    """A lightweight symbol definition match."""

    repo: str
    branch: str
    commit: str | None
    path: str
    line: int
    kind: str
    name: str
    preview: str


@dataclass(frozen=True)
class ReferenceMatch:
    """A lightweight reference match in a visible file."""

    repo: str
    branch: str
    commit: str | None
    path: str
    line: int
    preview: str


@dataclass(frozen=True)
class GitChangedFile:
    """A policy-visible file changed by Git."""

    path: str
    status: str
    old_path: str | None = None


@dataclass(frozen=True)
class GitCommitSummary:
    """A compact Git commit summary."""

    commit: str
    short_commit: str
    author_name: str
    author_email: str
    authored_at: str
    parents: tuple[str, ...]
    subject: str
    files: list[dict[str, str | None]]


class RepositoryService:
    """Read-only service used by MCP tools."""

    def __init__(self, config: AppConfig, policy: PolicyEngine, audit: AuditLogger):
        self.config = config
        self.policy = policy
        self.audit = audit
        self.memory = MemoryStore(config.memory)
        self._commit_cache: dict[Path, str | None] = {}

    def list_repos(self, user: str | None = None) -> list[dict]:
        """Return configured repositories."""
        result = [
            asdict(
                RepoSummary(
                    name=repo.name,
                    root=str(repo.root),
                    description=repo.description,
                    guidance=repo.guidance,
                    tags=repo.tags,
                    default_branch=repo.default_branch,
                    allowed_branches=repo.allowed_branches,
                    commit=self._git_commit(repo.root),
                )
            )
            for repo in self.config.repos.values()
        ]
        self.audit.record(AuditEvent(tool="list_repos", user=user, metadata={"count": len(result)}))
        return result

    def get_gateway_context(self, user: str | None = None) -> dict:
        """Return gateway-level guidance and configured repo discovery metadata."""
        repos = self.list_repos(user=user)
        payload = {
            "name": "RepoLens",
            "description": "Read-only MCP gateway for policy-controlled source code access.",
            "read_only": not self.config.memory.writable,
            "repo_count": len(repos),
            "repos": repos,
            "tools": [
                "list_repos",
                "get_gateway_context",
                "get_repo_context",
                "list_tree",
                "list_dir",
                "find_files",
                "search_code",
                "search_for_pattern",
                "read_snippet",
                "get_file_metadata",
                "get_symbols_overview",
                "find_symbol",
                "find_references",
                "git_inspect",
                "memory_inspect",
            ],
            "usage": [
                "Start here when the agent does not already know which repositories are configured.",
                "Use repo descriptions, tags, and guidance to choose the target repo.",
                "Call get_repo_context before detailed inspection to understand allow/deny policy and limits.",
                "Prefer list_dir, find_files, search_code with files_only/compact, or search_for_pattern before read_snippet.",
                "Use memory_inspect to read curated repo or business context before broad code searches.",
            ],
        }
        self.audit.record(AuditEvent(tool="get_gateway_context", user=user, metadata={"repo_count": len(repos)}))
        return payload

    def get_repo_context(self, repo_name: str, branch: str | None = None, user: str | None = None) -> dict:
        """Return repo boundaries and usage guidance for agents."""
        repo = self._repo(repo_name)
        branch_name = branch or repo.default_branch
        try:
            self.policy.authorize(repo, ".", branch=branch)
            payload = {
                "name": repo.name,
                "root": str(repo.root),
                "description": repo.description,
                "guidance": repo.guidance,
                "tags": repo.tags,
                "default_branch": repo.default_branch,
                "branch": branch_name,
                "allowed_branches": repo.allowed_branches,
                "allow": repo.allow,
                "deny": repo.deny,
                "limits": {
                    "max_response_chars": repo.max_response_chars or self.config.limits.max_response_chars,
                    "max_snippet_lines": repo.max_snippet_lines or self.config.limits.max_snippet_lines,
                    "max_search_results": repo.max_search_results or self.config.limits.max_search_results,
                    "max_tree_entries": repo.max_tree_entries or self.config.limits.max_tree_entries,
                    "max_file_bytes": repo.max_file_bytes or self.config.limits.max_file_bytes,
                },
                "commit": self._git_commit(repo.root),
                "tools": [
                    "list_tree",
                    "list_dir",
                    "find_files",
                    "search_code",
                    "search_for_pattern",
                    "read_snippet",
                    "get_file_metadata",
                    "get_symbols_overview",
                    "find_symbol",
                    "find_references",
                    "git_inspect",
                    "memory_inspect",
                ],
                "memory": {
                    "enabled": self.config.memory.enabled,
                    "writable": self.config.memory.writable,
                    "scope": repo.name,
                },
                "read_only": not self.config.memory.writable,
            }
            self.audit.record(AuditEvent(tool="get_repo_context", repo=repo.name, path=".", branch=branch, user=user))
            return payload
        except Exception as exc:
            self._audit_denied_or_error("get_repo_context", repo.name, ".", branch, user, exc)
            raise

    def list_tree(
        self,
        repo_name: str,
        path: str = ".",
        branch: str | None = None,
        max_entries: int | None = None,
        user: str | None = None,
    ) -> dict:
        """List policy-visible entries below a directory."""
        repo = self._repo(repo_name)
        try:
            authorized = self.policy.authorize(repo, path, branch=branch)
            if not authorized.absolute_path.exists():
                raise FileNotFoundError(f"Path does not exist: {authorized.relative_path}")
            if not authorized.absolute_path.is_dir():
                raise NotADirectoryError(f"Path is not a directory: {authorized.relative_path}")

            limit = max_entries or repo.max_tree_entries or self.config.limits.max_tree_entries
            collect_limit = limit + 1
            entries: list[TreeEntry] = []
            for child in sorted(authorized.absolute_path.iterdir(), key=lambda item: (not item.is_dir(), item.name.lower())):
                rel = self._relative_to_repo(repo, child)
                if not self.policy.is_authorized_path(repo, rel, branch=branch):
                    continue
                stat = child.stat()
                entries.append(
                    TreeEntry(path=rel, name=child.name, kind="dir" if child.is_dir() else "file", size=None if child.is_dir() else stat.st_size)
                )
                if len(entries) >= collect_limit:
                    break
            truncated = len(entries) > limit

            payload = {
                "repo": repo.name,
                "branch": branch or repo.default_branch,
                "commit": self._git_commit(repo.root),
                "path": authorized.relative_path,
                "entries": [asdict(entry) for entry in entries[:limit]],
                "truncated": truncated,
            }
            self.audit.record(AuditEvent(tool="list_tree", repo=repo.name, path=authorized.relative_path, branch=branch, user=user))
            return payload
        except Exception as exc:
            self._audit_denied_or_error("list_tree", repo.name, path, branch, user, exc)
            raise

    def list_dir(
        self,
        repo_name: str,
        path: str = ".",
        branch: str | None = None,
        recursive: bool = False,
        max_entries: int | None = None,
        user: str | None = None,
    ) -> dict:
        """List policy-visible directories and files, optionally recursive."""
        repo = self._repo(repo_name)
        try:
            authorized = self.policy.authorize(repo, path, branch=branch)
            if not authorized.absolute_path.exists():
                raise FileNotFoundError(f"Path does not exist: {authorized.relative_path}")
            if not authorized.absolute_path.is_dir():
                raise NotADirectoryError(f"Path is not a directory: {authorized.relative_path}")

            limit = max_entries or repo.max_tree_entries or self.config.limits.max_tree_entries
            collect_limit = limit + 1
            dirs: list[str] = []
            files: list[str] = []

            candidates = (
                authorized.absolute_path.rglob("*")
                if recursive
                else sorted(authorized.absolute_path.iterdir(), key=lambda item: (not item.is_dir(), item.name.lower()))
            )
            for child in candidates:
                if len(dirs) + len(files) >= collect_limit:
                    break
                rel = self._relative_to_repo(repo, child)
                if not self.policy.is_authorized_path(repo, rel, branch=branch):
                    continue
                if child.is_dir():
                    dirs.append(rel)
                elif child.is_file():
                    files.append(rel)

            truncated = len(dirs) + len(files) > limit
            if truncated:
                dirs, files = _limit_dirs_files(dirs, files, limit)

            payload = {
                "repo": repo.name,
                "branch": branch or repo.default_branch,
                "commit": self._git_commit(repo.root),
                "path": authorized.relative_path,
                **asdict(DirectoryListing(dirs=dirs, files=files, truncated=truncated)),
            }
            self.audit.record(
                AuditEvent(
                    tool="list_dir",
                    repo=repo.name,
                    path=authorized.relative_path,
                    branch=branch,
                    user=user,
                    metadata={"recursive": recursive, "dirs": len(dirs), "files": len(files), "truncated": truncated},
                )
            )
            return payload
        except Exception as exc:
            self._audit_denied_or_error("list_dir", repo.name, path, branch, user, exc)
            raise

    def find_files(
        self,
        repo_name: str,
        pattern: str = "*",
        path: str = ".",
        branch: str | None = None,
        max_results: int | None = None,
        include_glob: str | list[str] | tuple[str, ...] | None = None,
        exclude_glob: str | list[str] | tuple[str, ...] | None = None,
        file_extensions: list[str] | tuple[str, ...] | None = None,
        include_metadata: bool = False,
        user: str | None = None,
    ) -> dict:
        """Find policy-visible files by glob-like filename or path pattern."""
        repo = self._repo(repo_name)
        if not pattern:
            raise ValueError("pattern must not be empty")

        try:
            authorized = self.policy.authorize(repo, path, branch=branch)
            root = authorized.absolute_path
            files = [root] if root.is_file() else self._iter_visible_files(repo, root, branch)
            limit = max_results or repo.max_search_results or self.config.limits.max_search_results
            collect_limit = limit + 1
            include_patterns = _normalize_globs(include_glob)
            exclude_patterns = _normalize_globs(exclude_glob)
            extensions = _normalize_extensions(file_extensions)

            matches: list[FileMatch] = []
            for file_path in files:
                rel = self._relative_to_repo(repo, file_path)
                if not _matches_file_pattern(rel, pattern):
                    continue
                if not self._matches_file_filters(rel, file_path, include_patterns, exclude_patterns, extensions):
                    continue

                stat = file_path.stat()
                matches.append(FileMatch(path=rel, name=file_path.name, size=stat.st_size, suffix=file_path.suffix))
                if len(matches) >= collect_limit:
                    break

            truncated = len(matches) > limit
            visible_matches = matches[:limit]
            payload: dict[str, Any] = {
                "repo": repo.name,
                "branch": branch or repo.default_branch,
                "commit": self._git_commit(repo.root),
                "path": authorized.relative_path,
                "truncated": truncated,
            }
            if include_metadata:
                payload["files"] = [asdict(match) for match in visible_matches]
            else:
                payload["files"] = [match.path for match in visible_matches]

            self.audit.record(
                AuditEvent(
                    tool="find_files",
                    repo=repo.name,
                    path=authorized.relative_path,
                    branch=branch,
                    user=user,
                    metadata={"pattern": pattern, "matches": len(visible_matches), "truncated": truncated},
                )
            )
            return payload
        except Exception as exc:
            self._audit_denied_or_error("find_files", repo.name, path, branch, user, exc)
            raise

    def read_snippet(
        self,
        repo_name: str,
        path: str,
        start_line: int = 1,
        end_line: int | None = None,
        branch: str | None = None,
        user: str | None = None,
    ) -> dict:
        """Read a line-bounded snippet from a policy-visible file."""
        repo = self._repo(repo_name)
        try:
            authorized = self.policy.authorize(repo, path, branch=branch)
            if not authorized.absolute_path.exists():
                raise FileNotFoundError(f"File does not exist: {authorized.relative_path}")
            if not authorized.absolute_path.is_file():
                raise IsADirectoryError(f"Path is not a file: {authorized.relative_path}")

            self._check_file_size(repo, authorized.absolute_path)
            max_lines = repo.max_snippet_lines or self.config.limits.max_snippet_lines
            safe_start = max(1, int(start_line))
            requested_end = int(end_line) if end_line is not None else safe_start + max_lines - 1
            safe_end = max(safe_start, requested_end)
            truncated = safe_end - safe_start + 1 > max_lines
            if truncated:
                safe_end = safe_start + max_lines - 1

            lines = authorized.absolute_path.read_text(encoding="utf-8", errors="replace").splitlines()
            selected = lines[safe_start - 1 : safe_end]
            content = redact_secrets("\n".join(selected))
            result = SnippetResult(
                repo=repo.name,
                branch=branch or repo.default_branch,
                commit=self._git_commit(repo.root),
                path=authorized.relative_path,
                start_line=safe_start,
                end_line=safe_start + len(selected) - 1 if selected else safe_start,
                content=self._limit_response(repo, content),
                truncated=truncated,
            )
            self.audit.record(
                AuditEvent(
                    tool="read_snippet",
                    repo=repo.name,
                    path=authorized.relative_path,
                    branch=branch,
                    user=user,
                    metadata={"start_line": result.start_line, "end_line": result.end_line},
                )
            )
            return asdict(result)
        except Exception as exc:
            self._audit_denied_or_error("read_snippet", repo.name, path, branch, user, exc)
            raise

    def get_file_metadata(
        self,
        repo_name: str,
        path: str,
        branch: str | None = None,
        user: str | None = None,
    ) -> dict:
        """Return safe metadata for a visible file or directory."""
        repo = self._repo(repo_name)
        try:
            authorized = self.policy.authorize(repo, path, branch=branch)
            if not authorized.absolute_path.exists():
                raise FileNotFoundError(f"Path does not exist: {authorized.relative_path}")

            stat = authorized.absolute_path.stat()
            payload = {
                "repo": repo.name,
                "branch": branch or repo.default_branch,
                "commit": self._git_commit(repo.root),
                "path": authorized.relative_path,
                "kind": "dir" if authorized.absolute_path.is_dir() else "file",
                "size": None if authorized.absolute_path.is_dir() else stat.st_size,
                "suffix": authorized.absolute_path.suffix if authorized.absolute_path.is_file() else None,
                "readable": authorized.absolute_path.is_file() and not self._is_binary_or_too_large(repo, authorized.absolute_path),
            }
            self.audit.record(AuditEvent(tool="get_file_metadata", repo=repo.name, path=authorized.relative_path, branch=branch, user=user))
            return payload
        except Exception as exc:
            self._audit_denied_or_error("get_file_metadata", repo.name, path, branch, user, exc)
            raise

    def search_code(
        self,
        repo_name: str,
        query: str,
        path: str = ".",
        branch: str | None = None,
        case_sensitive: bool = False,
        max_results: int | None = None,
        include_glob: str | list[str] | tuple[str, ...] | None = None,
        exclude_glob: str | list[str] | tuple[str, ...] | None = None,
        file_extensions: list[str] | tuple[str, ...] | None = None,
        max_preview_chars: int | None = None,
        files_only: bool = False,
        compact: bool = False,
        user: str | None = None,
    ) -> dict:
        """Search visible text files for a literal string."""
        repo = self._repo(repo_name)
        if not query:
            raise ValueError("query must not be empty")

        try:
            authorized = self.policy.authorize(repo, path, branch=branch)
            root = authorized.absolute_path
            files = [root] if root.is_file() else self._iter_visible_files(repo, root, branch)
            limit = max_results or repo.max_search_results or self.config.limits.max_search_results
            collect_limit = limit + 1
            branch_name = branch or repo.default_branch
            commit = self._git_commit(repo.root)
            needle = query if case_sensitive else query.lower()
            include_patterns = _normalize_globs(include_glob)
            exclude_patterns = _normalize_globs(exclude_glob)
            extensions = _normalize_extensions(file_extensions)
            preview_limit = _positive_int(max_preview_chars, 500)

            matches: list[SearchMatch] = []
            matching_files: list[str] = []
            for file_path in files:
                if len(matches) >= collect_limit or len(matching_files) >= collect_limit:
                    break
                rel = self._relative_to_repo(repo, file_path)
                if not self._matches_file_filters(rel, file_path, include_patterns, exclude_patterns, extensions):
                    continue
                if self._is_binary_or_too_large(repo, file_path):
                    continue
                for line_number, line in enumerate(file_path.read_text(encoding="utf-8", errors="replace").splitlines(), start=1):
                    haystack = line if case_sensitive else line.lower()
                    if needle in haystack:
                        if files_only:
                            matching_files.append(rel)
                            break
                        matches.append(
                            SearchMatch(
                                repo=repo.name,
                                branch=branch_name,
                                commit=commit,
                                path=rel,
                                line=line_number,
                                preview=redact_secrets(line.strip())[:preview_limit],
                            )
                        )
                        if len(matches) >= collect_limit:
                            break

            if files_only:
                truncated = len(matching_files) > limit
                visible_files = matching_files[:limit]
                self.audit.record(
                    AuditEvent(
                        tool="search_code",
                        repo=repo.name,
                        path=authorized.relative_path,
                        branch=branch,
                        user=user,
                        metadata={"query": query, "files": len(visible_files), "truncated": truncated},
                    )
                )
                return {
                    "repo": repo.name,
                    "branch": branch_name,
                    "commit": commit,
                    "path": authorized.relative_path,
                    "files": visible_files,
                    "truncated": truncated,
                }

            truncated = len(matches) > limit
            visible_matches = matches[:limit]
            self.audit.record(
                AuditEvent(
                    tool="search_code",
                    repo=repo.name,
                    path=authorized.relative_path,
                    branch=branch,
                    user=user,
                    metadata={"query": query, "matches": len(visible_matches), "truncated": truncated},
                )
            )
            return _matches_payload(repo.name, branch_name, commit, visible_matches, truncated, compact=compact)
        except Exception as exc:
            self._audit_denied_or_error("search_code", repo.name, path, branch, user, exc)
            raise

    def search_for_pattern(
        self,
        repo_name: str,
        pattern: str,
        path: str = ".",
        branch: str | None = None,
        case_sensitive: bool = False,
        context_lines_before: int = 0,
        context_lines_after: int = 0,
        max_results: int | None = None,
        include_glob: str | list[str] | tuple[str, ...] | None = None,
        exclude_glob: str | list[str] | tuple[str, ...] | None = None,
        file_extensions: list[str] | tuple[str, ...] | None = None,
        max_preview_chars: int | None = None,
        compact: bool = True,
        user: str | None = None,
    ) -> dict:
        """Search visible text files with a regular expression and optional line context."""
        repo = self._repo(repo_name)
        if not pattern:
            raise ValueError("pattern must not be empty")

        try:
            authorized = self.policy.authorize(repo, path, branch=branch)
            root = authorized.absolute_path
            files = [root] if root.is_file() else self._iter_visible_files(repo, root, branch)
            limit = max_results or repo.max_search_results or self.config.limits.max_search_results
            collect_limit = limit + 1
            branch_name = branch or repo.default_branch
            commit = self._git_commit(repo.root)
            flags = 0 if case_sensitive else re.IGNORECASE
            regex = re.compile(pattern, flags)
            include_patterns = _normalize_globs(include_glob)
            exclude_patterns = _normalize_globs(exclude_glob)
            extensions = _normalize_extensions(file_extensions)
            preview_limit = _positive_int(max_preview_chars, 500)
            before = max(0, int(context_lines_before))
            after = max(0, int(context_lines_after))

            file_matches: dict[str, list[PatternMatchLine]] = {}
            total_matches = 0
            for file_path in files:
                if total_matches >= collect_limit:
                    break
                rel = self._relative_to_repo(repo, file_path)
                if not self._matches_file_filters(rel, file_path, include_patterns, exclude_patterns, extensions):
                    continue
                if self._is_binary_or_too_large(repo, file_path):
                    continue

                lines = file_path.read_text(encoding="utf-8", errors="replace").splitlines()
                matched_context_lines: dict[int, PatternMatchLine] = {}
                for index, line in enumerate(lines):
                    if regex.search(line):
                        total_matches += 1
                        for context_index in range(max(0, index - before), min(len(lines), index + after + 1)):
                            matched_context_lines[context_index] = PatternMatchLine(
                                line=context_index + 1,
                                text=redact_secrets(lines[context_index].strip())[:preview_limit],
                            )
                        if total_matches >= collect_limit:
                            break
                if matched_context_lines:
                    file_matches[rel] = [matched_context_lines[index] for index in sorted(matched_context_lines)]

            truncated = total_matches > limit
            payload_matches = {
                rel: [asdict(line) for line in lines]
                for rel, lines in file_matches.items()
            }
            if truncated:
                payload_matches = _limit_pattern_payload(payload_matches, limit)

            self.audit.record(
                AuditEvent(
                    tool="search_for_pattern",
                    repo=repo.name,
                    path=authorized.relative_path,
                    branch=branch,
                    user=user,
                    metadata={"pattern": pattern, "matches": min(total_matches, limit), "truncated": truncated},
                )
            )
            if compact:
                return {
                    "repo": repo.name,
                    "branch": branch_name,
                    "commit": commit,
                    "matches": payload_matches,
                    "truncated": truncated,
                }
            return {
                "repo": repo.name,
                "branch": branch_name,
                "commit": commit,
                "path": authorized.relative_path,
                "pattern": pattern,
                "matches": payload_matches,
                "truncated": truncated,
            }
        except re.error as exc:
            self._audit_denied_or_error("search_for_pattern", repo.name, path, branch, user, exc)
            raise ValueError(f"Invalid regex pattern: {exc}") from exc
        except Exception as exc:
            self._audit_denied_or_error("search_for_pattern", repo.name, path, branch, user, exc)
            raise

    def get_symbols_overview(
        self,
        repo_name: str,
        path: str,
        branch: str | None = None,
        compact: bool = False,
        user: str | None = None,
    ) -> dict:
        """Return a lightweight symbol overview for one file."""
        repo = self._repo(repo_name)
        try:
            authorized = self.policy.authorize(repo, path, branch=branch)
            if not authorized.absolute_path.is_file():
                raise IsADirectoryError(f"Path is not a file: {authorized.relative_path}")
            self._check_file_size(repo, authorized.absolute_path)
            text = authorized.absolute_path.read_text(encoding="utf-8", errors="replace")
            branch_name = branch or repo.default_branch
            commit = self._git_commit(repo.root)
            symbols = [
                asdict(match)
                for match in _extract_symbols(
                    repo=repo.name,
                    branch=branch_name,
                    commit=commit,
                    path=authorized.relative_path,
                    text=text,
                    suffix=authorized.absolute_path.suffix.lower(),
                )
            ]
            self.audit.record(
                AuditEvent(tool="get_symbols_overview", repo=repo.name, path=authorized.relative_path, branch=branch, user=user)
            )
            if compact:
                return {
                    "repo": repo.name,
                    "branch": branch_name,
                    "commit": commit,
                    "path": authorized.relative_path,
                    "symbols": [_without_keys(symbol, {"repo", "branch", "commit", "path"}) for symbol in symbols],
                }
            return {"repo": repo.name, "path": authorized.relative_path, "symbols": symbols}
        except Exception as exc:
            self._audit_denied_or_error("get_symbols_overview", repo.name, path, branch, user, exc)
            raise

    def find_symbol(
        self,
        repo_name: str,
        name: str,
        path: str = ".",
        branch: str | None = None,
        max_results: int | None = None,
        include_glob: str | list[str] | tuple[str, ...] | None = None,
        exclude_glob: str | list[str] | tuple[str, ...] | None = None,
        file_extensions: list[str] | tuple[str, ...] | None = None,
        compact: bool = False,
        user: str | None = None,
    ) -> dict:
        """Find lightweight symbol definitions by exact or substring name."""
        repo = self._repo(repo_name)
        try:
            authorized = self.policy.authorize(repo, path, branch=branch)
            root = authorized.absolute_path
            files = [root] if root.is_file() else self._iter_visible_files(repo, root, branch)
            limit = max_results or repo.max_search_results or self.config.limits.max_search_results
            collect_limit = limit + 1
            branch_name = branch or repo.default_branch
            commit = self._git_commit(repo.root)
            include_patterns = _normalize_globs(include_glob)
            exclude_patterns = _normalize_globs(exclude_glob)
            extensions = _normalize_extensions(file_extensions)

            matches: list[SymbolMatch] = []
            query = name.lower()
            for file_path in files:
                if len(matches) >= collect_limit:
                    break
                if self._is_binary_or_too_large(repo, file_path):
                    continue
                rel = self._relative_to_repo(repo, file_path)
                if not self._matches_file_filters(rel, file_path, include_patterns, exclude_patterns, extensions):
                    continue
                text = file_path.read_text(encoding="utf-8", errors="replace")
                for symbol in _extract_symbols(repo.name, branch_name, commit, rel, text, file_path.suffix.lower()):
                    if query in symbol.name.lower():
                        matches.append(symbol)
                        if len(matches) >= collect_limit:
                            break

            truncated = len(matches) > limit
            visible_matches = matches[:limit]
            self.audit.record(
                AuditEvent(
                    tool="find_symbol",
                    repo=repo.name,
                    path=authorized.relative_path,
                    branch=branch,
                    user=user,
                    metadata={"name": name, "matches": len(visible_matches), "truncated": truncated},
                )
            )
            return _matches_payload(repo.name, branch_name, commit, visible_matches, truncated, compact=compact)
        except Exception as exc:
            self._audit_denied_or_error("find_symbol", repo.name, path, branch, user, exc)
            raise

    def find_references(
        self,
        repo_name: str,
        name: str,
        path: str = ".",
        branch: str | None = None,
        case_sensitive: bool = True,
        max_results: int | None = None,
        include_glob: str | list[str] | tuple[str, ...] | None = None,
        exclude_glob: str | list[str] | tuple[str, ...] | None = None,
        file_extensions: list[str] | tuple[str, ...] | None = None,
        max_preview_chars: int | None = None,
        compact: bool = False,
        user: str | None = None,
    ) -> dict:
        """Find lightweight identifier references in visible source files."""
        repo = self._repo(repo_name)
        if not name:
            raise ValueError("name must not be empty")

        try:
            authorized = self.policy.authorize(repo, path, branch=branch)
            root = authorized.absolute_path
            files = [root] if root.is_file() else self._iter_visible_files(repo, root, branch)
            limit = max_results or repo.max_search_results or self.config.limits.max_search_results
            collect_limit = limit + 1
            branch_name = branch or repo.default_branch
            commit = self._git_commit(repo.root)
            include_patterns = _normalize_globs(include_glob)
            exclude_patterns = _normalize_globs(exclude_glob)
            extensions = _normalize_extensions(file_extensions)
            preview_limit = _positive_int(max_preview_chars, 500)
            flags = 0 if case_sensitive else re.IGNORECASE
            pattern = re.compile(rf"(?<![\w$]){re.escape(name)}(?![\w$])", flags)

            matches: list[ReferenceMatch] = []
            for file_path in files:
                if len(matches) >= collect_limit:
                    break
                if self._is_binary_or_too_large(repo, file_path):
                    continue
                rel = self._relative_to_repo(repo, file_path)
                if not self._matches_file_filters(rel, file_path, include_patterns, exclude_patterns, extensions):
                    continue
                for line_number, line in enumerate(file_path.read_text(encoding="utf-8", errors="replace").splitlines(), start=1):
                    if pattern.search(line):
                        matches.append(
                            ReferenceMatch(
                                repo=repo.name,
                                branch=branch_name,
                                commit=commit,
                                path=rel,
                                line=line_number,
                                preview=redact_secrets(line.strip())[:preview_limit],
                            )
                        )
                        if len(matches) >= collect_limit:
                            break

            truncated = len(matches) > limit
            visible_matches = matches[:limit]
            self.audit.record(
                AuditEvent(
                    tool="find_references",
                    repo=repo.name,
                    path=authorized.relative_path,
                    branch=branch,
                    user=user,
                    metadata={"name": name, "matches": len(visible_matches), "truncated": truncated},
                )
            )
            return _matches_payload(repo.name, branch_name, commit, visible_matches, truncated, compact=compact)
        except Exception as exc:
            self._audit_denied_or_error("find_references", repo.name, path, branch, user, exc)
            raise

    def get_git_history(
        self,
        repo_name: str,
        path: str = ".",
        branch: str | None = None,
        max_count: int | None = None,
        user: str | None = None,
    ) -> dict:
        """Return policy-filtered Git history for a visible path."""
        repo = self._repo(repo_name)
        try:
            authorized = self.policy.authorize(repo, path, branch=branch)
            branch_name = branch or repo.default_branch
            revision = _validate_git_token(branch or "HEAD", "branch")
            limit = max_count or repo.max_search_results or self.config.limits.max_search_results
            limit = max(1, min(int(limit), 100))
            collect_limit = min(max(limit * 5, limit + 1), 500)
            raw = self._git_run(
                repo.root,
                [
                    "log",
                    revision,
                    f"--max-count={collect_limit}",
                    "--date=iso-strict",
                    "--format=%H%x1f%h%x1f%an%x1f%ae%x1f%aI%x1f%P%x1f%s%x1e",
                    "--",
                    authorized.relative_path,
                ],
            )
            commits: list[GitCommitSummary] = []
            for record in (item for item in raw.split("\x1e") if item.strip()):
                parts = record.strip("\n").split("\x1f", 6)
                if len(parts) != 7:
                    continue
                changed_files = self._git_visible_changed_files(repo, parts[0], path=authorized.relative_path, branch=branch)
                if not changed_files:
                    continue
                commits.append(
                    GitCommitSummary(
                        commit=parts[0],
                        short_commit=parts[1],
                        author_name=parts[2],
                        author_email=parts[3],
                        authored_at=parts[4],
                        parents=tuple(parent for parent in parts[5].split() if parent),
                        subject=parts[6],
                        files=[asdict(file) for file in changed_files],
                    )
                )
                if len(commits) >= limit + 1:
                    break

            truncated = len(commits) > limit
            visible_commits = commits[:limit]
            self.audit.record(
                AuditEvent(
                    tool="get_git_history",
                    repo=repo.name,
                    path=authorized.relative_path,
                    branch=branch,
                    user=user,
                    metadata={"commits": len(visible_commits), "truncated": truncated},
                )
            )
            return {
                "repo": repo.name,
                "branch": branch_name,
                "path": authorized.relative_path,
                "commits": [asdict(commit) for commit in visible_commits],
                "truncated": truncated,
            }
        except Exception as exc:
            self._audit_denied_or_error("get_git_history", repo.name, path, branch, user, exc)
            raise

    def get_git_commit(
        self,
        repo_name: str,
        revision: str = "HEAD",
        branch: str | None = None,
        user: str | None = None,
    ) -> dict:
        """Return metadata and policy-visible changed files for a Git commit."""
        repo = self._repo(repo_name)
        try:
            self.policy.authorize(repo, ".", branch=branch)
            branch_name = branch or repo.default_branch
            reachable_from = branch or "HEAD"
            commit = self._git_resolve_commit(repo.root, revision)
            self._git_require_reachable(repo.root, commit, reachable_from)
            raw = self._git_run(
                repo.root,
                ["show", "-s", "--date=iso-strict", "--format=%H%x1f%h%x1f%an%x1f%ae%x1f%aI%x1f%P%x1f%B", commit],
            )
            parts = raw.rstrip("\n").split("\x1f", 6)
            if len(parts) != 7:
                raise ValueError(f"Unable to parse Git commit: {revision}")
            changed_files = self._git_visible_changed_files(repo, commit, branch=branch)
            payload = {
                "repo": repo.name,
                "branch": branch_name,
                "commit": parts[0],
                "short_commit": parts[1],
                "author_name": parts[2],
                "author_email": parts[3],
                "authored_at": parts[4],
                "parents": [parent for parent in parts[5].split() if parent],
                "message": parts[6].strip(),
                "files": [asdict(file) for file in changed_files],
            }
            self.audit.record(
                AuditEvent(
                    tool="get_git_commit",
                    repo=repo.name,
                    branch=branch,
                    user=user,
                    metadata={"revision": revision, "files": len(changed_files)},
                )
            )
            return payload
        except Exception as exc:
            self._audit_denied_or_error("get_git_commit", repo.name, ".", branch, user, exc)
            raise

    def get_git_status(
        self,
        repo_name: str,
        path: str = ".",
        branch: str | None = None,
        user: str | None = None,
    ) -> dict:
        """Return policy-filtered working tree status."""
        repo = self._repo(repo_name)
        try:
            authorized = self.policy.authorize(repo, path, branch=branch)
            branch_name = branch or repo.default_branch
            raw = self._git_run(repo.root, ["status", "--porcelain=v1", "--untracked-files=all", "--", authorized.relative_path])
            entries: list[GitChangedFile] = []
            for line in raw.splitlines():
                if len(line) < 4:
                    continue
                status = line[:2]
                path_text = line[3:]
                old_path = None
                if " -> " in path_text:
                    old_path, path_text = path_text.split(" -> ", 1)
                normalized = _normalize_git_path(path_text)
                if not normalized:
                    continue
                if not self.policy.is_authorized_path(repo, normalized, branch=branch):
                    continue
                if old_path is not None:
                    old_path = _normalize_git_path(old_path)
                    if old_path and not self.policy.is_authorized_path(repo, old_path, branch=branch):
                        old_path = None
                entries.append(GitChangedFile(path=normalized, status=status, old_path=old_path))

            self.audit.record(
                AuditEvent(
                    tool="get_git_status",
                    repo=repo.name,
                    path=authorized.relative_path,
                    branch=branch,
                    user=user,
                    metadata={"files": len(entries)},
                )
            )
            return {
                "repo": repo.name,
                "branch": branch_name,
                "path": authorized.relative_path,
                "files": [asdict(entry) for entry in entries],
            }
        except Exception as exc:
            self._audit_denied_or_error("get_git_status", repo.name, path, branch, user, exc)
            raise

    def get_git_diff(
        self,
        repo_name: str,
        base: str = "HEAD",
        target: str | None = None,
        path: str = ".",
        branch: str | None = None,
        max_files: int | None = None,
        user: str | None = None,
    ) -> dict:
        """Return a policy-filtered Git diff for visible files."""
        repo = self._repo(repo_name)
        try:
            authorized = self.policy.authorize(repo, path, branch=branch)
            branch_name = branch or repo.default_branch
            reachable_from = branch or "HEAD"
            base_commit = self._git_resolve_commit(repo.root, base)
            self._git_require_reachable(repo.root, base_commit, reachable_from)
            target_commit = None
            diff_spec = base_commit
            if target is not None:
                target_commit = self._git_resolve_commit(repo.root, target)
                self._git_require_reachable(repo.root, target_commit, reachable_from)
                diff_spec = f"{base_commit}..{target_commit}"

            changed_raw = self._git_run(repo.root, ["diff", "--name-only", diff_spec, "--", authorized.relative_path])
            limit = max_files or repo.max_search_results or self.config.limits.max_search_results
            limit = max(1, min(int(limit), 100))
            visible_paths = [
                normalized
                for path_text in changed_raw.splitlines()
                if (normalized := _normalize_git_path(path_text))
                and self.policy.is_authorized_path(repo, normalized, branch=branch)
            ]
            truncated = len(visible_paths) > limit
            visible_paths = visible_paths[:limit]
            patch = ""
            if visible_paths:
                patch = self._git_run(repo.root, ["diff", diff_spec, "--", *visible_paths])
                patch = self._limit_response(repo, redact_secrets(patch))

            self.audit.record(
                AuditEvent(
                    tool="get_git_diff",
                    repo=repo.name,
                    path=authorized.relative_path,
                    branch=branch,
                    user=user,
                    metadata={"base": base, "target": target, "files": len(visible_paths), "truncated": truncated},
                )
            )
            return {
                "repo": repo.name,
                "branch": branch_name,
                "base": base_commit,
                "target": target_commit,
                "path": authorized.relative_path,
                "files": visible_paths,
                "patch": patch,
                "truncated": truncated,
            }
        except Exception as exc:
            self._audit_denied_or_error("get_git_diff", repo.name, path, branch, user, exc)
            raise

    def _repo(self, repo_name: str) -> RepoConfig:
        repo = self.config.require_repo(repo_name)
        if not repo.root.exists() or not repo.root.is_dir():
            raise ConfigError(f"Repo root does not exist or is not a directory: {repo.root}")
        return repo

    def _iter_visible_files(self, repo: RepoConfig, root: Path, branch: str | None) -> Iterable[Path]:
        for file_path in root.rglob("*"):
            if not file_path.is_file():
                continue
            if not self._is_inside_repo(repo, file_path):
                continue
            rel = self._relative_to_repo(repo, file_path)
            if self.policy.is_authorized_path(repo, rel, branch=branch):
                yield file_path

    def _relative_to_repo(self, repo: RepoConfig, path: Path) -> str:
        rel = path.resolve(strict=False).relative_to(repo.root.resolve(strict=True))
        return normalize_relative_path(rel.as_posix())

    def _is_inside_repo(self, repo: RepoConfig, path: Path) -> bool:
        try:
            path.resolve(strict=False).relative_to(repo.root.resolve(strict=True))
            return True
        except ValueError:
            return False

    def _check_file_size(self, repo: RepoConfig, path: Path) -> None:
        limit = repo.max_file_bytes or self.config.limits.max_file_bytes
        size = path.stat().st_size
        if size > limit:
            raise FileTooLarge(f"File is too large: {size} bytes > {limit} bytes")

    def _is_binary_or_too_large(self, repo: RepoConfig, path: Path) -> bool:
        try:
            self._check_file_size(repo, path)
            sample = path.read_bytes()[:1024]
            return b"\x00" in sample
        except (OSError, FileTooLarge):
            return True

    def _matches_file_filters(
        self,
        relative_path: str,
        file_path: Path,
        include_glob: tuple[str, ...],
        exclude_glob: tuple[str, ...],
        file_extensions: tuple[str, ...],
    ) -> bool:
        if include_glob and not _matches_any_glob(relative_path, include_glob):
            return False
        if exclude_glob and _matches_any_glob(relative_path, exclude_glob):
            return False
        if file_extensions and file_path.suffix.lower() not in file_extensions:
            return False
        return True

    def _limit_response(self, repo: RepoConfig, text: str) -> str:
        limit = repo.max_response_chars or self.config.limits.max_response_chars
        if len(text) <= limit:
            return text
        return text[:limit] + "\n<truncated>"

    def _git_commit(self, root: Path) -> str | None:
        cache_key = root.resolve(strict=False)
        if cache_key in self._commit_cache:
            return self._commit_cache[cache_key]

        try:
            commit = self._git_run(cache_key, ["rev-parse", "HEAD"], timeout=2).strip()
        except Exception:
            commit = None
        self._commit_cache[cache_key] = commit
        return commit

    def _git_run(self, root: Path, args: list[str], timeout: int = 5) -> str:
        completed = subprocess.run(
            ["git", "-C", str(root.resolve(strict=False)), *args],
            check=True,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        return completed.stdout

    def _git_resolve_commit(self, root: Path, revision: str) -> str:
        token = _validate_git_token(revision, "revision")
        return self._git_run(root, ["rev-parse", "--verify", f"{token}^{{commit}}"]).strip()

    def _git_require_reachable(self, root: Path, commit: str, branch: str) -> None:
        branch_token = _validate_git_token(branch, "branch")
        try:
            self._git_run(root, ["merge-base", "--is-ancestor", commit, branch_token])
        except subprocess.CalledProcessError as exc:
            raise PolicyDenied(f"Revision '{commit}' is not reachable from allowed branch '{branch}'.") from exc

    def _git_visible_changed_files(
        self,
        repo: RepoConfig,
        revision: str,
        path: str = ".",
        branch: str | None = None,
    ) -> list[GitChangedFile]:
        raw = self._git_run(repo.root, ["show", "--name-status", "--format=", "--find-renames", revision, "--", path])
        files: list[GitChangedFile] = []
        for line in raw.splitlines():
            if not line.strip():
                continue
            parts = line.split("\t")
            status = parts[0]
            old_path = None
            changed_path = parts[-1] if len(parts) >= 2 else ""
            if status.startswith(("R", "C")) and len(parts) >= 3:
                old_path = _normalize_git_path(parts[1])
            normalized = _normalize_git_path(changed_path)
            if not normalized:
                continue
            if not self.policy.is_authorized_path(repo, normalized, branch=branch):
                continue
            if old_path and not self.policy.is_authorized_path(repo, old_path, branch=branch):
                old_path = None
            files.append(GitChangedFile(path=normalized, status=status, old_path=old_path))
        return files

    def _audit_denied_or_error(
        self,
        tool: str,
        repo: str,
        path: str,
        branch: str | None,
        user: str | None,
        exc: Exception,
    ) -> None:
        self.audit.record(
            AuditEvent(
                tool=tool,
                repo=repo,
                path=path,
                branch=branch,
                user=user,
                allowed=not isinstance(exc, PolicyDenied),
                reason=str(exc),
            )
        )


def _extract_symbols(repo: str, branch: str, commit: str | None, path: str, text: str, suffix: str) -> list[SymbolMatch]:
    if suffix == ".py":
        return _extract_python_symbols(repo, branch, commit, path, text)

    patterns = _symbol_patterns_for_suffix(suffix)
    symbols: list[SymbolMatch] = []
    lines = text.splitlines()
    for index, line in enumerate(lines, start=1):
        for kind, pattern in patterns:
            match = pattern.search(line)
            if match:
                symbols.append(
                    SymbolMatch(
                        repo=repo,
                        branch=branch,
                        commit=commit,
                        path=path,
                        line=index,
                        kind=kind,
                        name=match.group("name"),
                        preview=line.strip()[:500],
                    )
                )
                break
    return symbols


def _extract_python_symbols(repo: str, branch: str, commit: str | None, path: str, text: str) -> list[SymbolMatch]:
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return []

    lines = text.splitlines()
    symbols: list[SymbolMatch] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef):
            kind = "class"
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            kind = "function"
        else:
            continue
        line = lines[node.lineno - 1].strip() if 0 < node.lineno <= len(lines) else node.name
        symbols.append(SymbolMatch(repo=repo, branch=branch, commit=commit, path=path, line=node.lineno, kind=kind, name=node.name, preview=line[:500]))
    return sorted(symbols, key=lambda item: item.line)


def _symbol_patterns_for_suffix(suffix: str) -> list[tuple[str, re.Pattern[str]]]:
    js_ts = [
        ("class", re.compile(r"\bclass\s+(?P<name>[A-Za-z_$][\w$]*)")),
        ("function", re.compile(r"\bfunction\s+(?P<name>[A-Za-z_$][\w$]*)\s*\(")),
        ("function", re.compile(r"\b(?:const|let|var)\s+(?P<name>[A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?\(")),
        ("function", re.compile(r"\bexport\s+(?:async\s+)?function\s+(?P<name>[A-Za-z_$][\w$]*)\s*\(")),
    ]
    patterns_by_suffix = {
        ".go": [
            ("function", re.compile(r"\bfunc\s+(?:\([^)]*\)\s*)?(?P<name>[A-Za-z_]\w*)\s*\(")),
            ("type", re.compile(r"\btype\s+(?P<name>[A-Za-z_]\w*)\s+(?:struct|interface)\b")),
        ],
        ".php": [
            ("class", re.compile(r"\b(?:class|interface|trait)\s+(?P<name>[A-Za-z_]\w*)")),
            ("function", re.compile(r"\bfunction\s+(?P<name>[A-Za-z_]\w*)\s*\(")),
        ],
        ".js": js_ts,
        ".jsx": js_ts,
        ".ts": js_ts,
        ".tsx": js_ts,
    }
    return patterns_by_suffix.get(suffix, [])


def _matches_payload(
    repo: str,
    branch: str,
    commit: str | None,
    matches: list[SearchMatch] | list[SymbolMatch] | list[ReferenceMatch],
    truncated: bool,
    compact: bool,
) -> dict:
    if not compact:
        return {"matches": [asdict(match) for match in matches], "truncated": truncated}

    return {
        "repo": repo,
        "branch": branch,
        "commit": commit,
        "matches": [_without_keys(asdict(match), {"repo", "branch", "commit"}) for match in matches],
        "truncated": truncated,
    }


def _without_keys(value: dict[str, Any], keys: set[str]) -> dict[str, Any]:
    return {key: item for key, item in value.items() if key not in keys}


def _normalize_globs(value: str | list[str] | tuple[str, ...] | None) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        return (value,) if value else ()
    return tuple(item for item in value if item)


def _normalize_extensions(value: list[str] | tuple[str, ...] | None) -> tuple[str, ...]:
    if not value:
        return ()
    extensions: list[str] = []
    for item in value:
        extension = item.strip().lower()
        if not extension:
            continue
        extensions.append(extension if extension.startswith(".") else f".{extension}")
    return tuple(extensions)


def _positive_int(value: int | None, default: int) -> int:
    if value is None:
        return default
    return max(1, int(value))


def _matches_file_pattern(relative_path: str, pattern: str) -> bool:
    basename = PurePosixPath(relative_path).name
    return fnmatchcase(relative_path, pattern) or fnmatchcase(basename, pattern)


def _matches_any_glob(relative_path: str, patterns: tuple[str, ...]) -> bool:
    return any(_matches_file_pattern(relative_path, pattern) for pattern in patterns)


def _validate_git_token(value: str, label: str) -> str:
    token = str(value or "").strip()
    if not token:
        raise ValueError(f"Git {label} must not be empty.")
    if token.startswith("-"):
        raise ValueError(f"Git {label} must not start with '-'.")
    if any(char.isspace() for char in token):
        raise ValueError(f"Git {label} must not contain whitespace.")
    if any(marker in token for marker in ("..", "^", "~", ":", "\\")):
        raise ValueError(f"Git {label} must be a single branch, tag, or commit token.")
    return token


def _normalize_git_path(value: str) -> str | None:
    try:
        return normalize_relative_path(value.strip().strip('"'))
    except PolicyDenied:
        return None


def _limit_dirs_files(dirs: list[str], files: list[str], limit: int) -> tuple[list[str], list[str]]:
    combined = [("dir", path) for path in dirs] + [("file", path) for path in files]
    limited = combined[:limit]
    return (
        [path for kind, path in limited if kind == "dir"],
        [path for kind, path in limited if kind == "file"],
    )


def _limit_pattern_payload(matches: dict[str, list[dict[str, Any]]], limit: int) -> dict[str, list[dict[str, Any]]]:
    limited: dict[str, list[dict[str, Any]]] = {}
    remaining = limit
    for path, lines in matches.items():
        if remaining <= 0:
            break
        limited[path] = lines[:remaining]
        remaining -= len(limited[path])
    return limited
