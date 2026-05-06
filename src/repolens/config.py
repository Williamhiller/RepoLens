"""Configuration loading for the read-only code gateway."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
import tomllib

from repolens.errors import ConfigError

DEFAULT_DENY_PATTERNS = (
    "**/.env",
    "**/.env.*",
    "**/secrets/**",
    "**/secret/**",
    "**/*secret*",
    "**/*credential*",
    "**/*password*",
    "**/*token*",
    "**/node_modules/**",
    "**/vendor/**",
    "**/.git/**",
    "**/.serena/**",
)


@dataclass(frozen=True)
class LimitsConfig:
    """Default response and scanning limits."""

    max_response_chars: int = 20_000
    max_snippet_lines: int = 80
    max_search_results: int = 50
    max_tree_entries: int = 500
    max_file_bytes: int = 2_000_000


@dataclass(frozen=True)
class AuditConfig:
    """Audit log configuration."""

    enabled: bool = True
    path: Path = Path("logs/audit.jsonl")


@dataclass(frozen=True)
class AuthConfig:
    """Authentication placeholder configuration."""

    enabled: bool = False


@dataclass(frozen=True)
class RepoConfig:
    """Repository access policy and local checkout metadata."""

    name: str
    root: Path
    description: str = ""
    guidance: str = ""
    tags: tuple[str, ...] = ()
    default_branch: str = "main"
    allowed_branches: tuple[str, ...] = ("*",)
    allow: tuple[str, ...] = ("**",)
    deny: tuple[str, ...] = DEFAULT_DENY_PATTERNS
    max_response_chars: int | None = None
    max_snippet_lines: int | None = None
    max_search_results: int | None = None
    max_tree_entries: int | None = None
    max_file_bytes: int | None = None


@dataclass(frozen=True)
class AppConfig:
    """Top-level application configuration."""

    repos: dict[str, RepoConfig]
    limits: LimitsConfig = field(default_factory=LimitsConfig)
    audit: AuditConfig = field(default_factory=AuditConfig)
    auth: AuthConfig = field(default_factory=AuthConfig)

    def require_repo(self, repo_name: str) -> RepoConfig:
        """Return a configured repository or raise a configuration error."""
        try:
            return self.repos[repo_name]
        except KeyError as exc:
            known = ", ".join(sorted(self.repos)) or "<none>"
            raise ConfigError(f"Unknown repo '{repo_name}'. Configured repos: {known}") from exc


def load_config(path: str | Path) -> AppConfig:
    """Load application configuration from a TOML file."""
    config_path = Path(path).expanduser().resolve()
    if not config_path.exists():
        raise ConfigError(f"Config file does not exist: {config_path}")

    with config_path.open("rb") as handle:
        data = tomllib.load(handle)

    base_dir = config_path.parent
    limits = _load_limits(data.get("limits", {}))
    audit = _load_audit(data.get("audit", {}), base_dir)
    auth = _load_auth(data.get("auth", {}))
    repos = _load_repos(data.get("repos", {}), limits, base_dir)

    if not repos:
        raise ConfigError("At least one repo must be configured under [repos.<name>].")

    return AppConfig(repos=repos, limits=limits, audit=audit, auth=auth)


def _load_limits(raw: dict[str, Any]) -> LimitsConfig:
    return LimitsConfig(
        max_response_chars=_int(raw, "max_response_chars", 20_000),
        max_snippet_lines=_int(raw, "max_snippet_lines", 80),
        max_search_results=_int(raw, "max_search_results", 50),
        max_tree_entries=_int(raw, "max_tree_entries", 500),
        max_file_bytes=_int(raw, "max_file_bytes", 2_000_000),
    )


def _load_audit(raw: dict[str, Any], base_dir: Path) -> AuditConfig:
    path_value = raw.get("path", "logs/audit.jsonl")
    return AuditConfig(
        enabled=bool(raw.get("enabled", True)),
        path=_resolve_path(path_value, base_dir),
    )


def _load_auth(raw: dict[str, Any]) -> AuthConfig:
    return AuthConfig(enabled=bool(raw.get("enabled", False)))


def _load_repos(raw: dict[str, Any], limits: LimitsConfig, base_dir: Path) -> dict[str, RepoConfig]:
    repos: dict[str, RepoConfig] = {}
    for name, repo_raw in raw.items():
        if not isinstance(repo_raw, dict):
            raise ConfigError(f"Repo config for '{name}' must be a table.")
        if "root" not in repo_raw:
            raise ConfigError(f"Repo '{name}' is missing required field 'root'.")

        repos[name] = RepoConfig(
            name=name,
            root=_resolve_path(repo_raw["root"], base_dir),
            description=str(repo_raw.get("description", "")),
            guidance=str(repo_raw.get("guidance", "")),
            tags=_tuple(repo_raw.get("tags", [])),
            default_branch=str(repo_raw.get("default_branch", "main")),
            allowed_branches=_tuple(repo_raw.get("allowed_branches", ["*"])),
            allow=_tuple(repo_raw.get("allow", ["**"])),
            deny=_tuple(repo_raw.get("deny", list(DEFAULT_DENY_PATTERNS))),
            max_response_chars=_optional_int(repo_raw, "max_response_chars", limits.max_response_chars),
            max_snippet_lines=_optional_int(repo_raw, "max_snippet_lines", limits.max_snippet_lines),
            max_search_results=_optional_int(repo_raw, "max_search_results", limits.max_search_results),
            max_tree_entries=_optional_int(repo_raw, "max_tree_entries", limits.max_tree_entries),
            max_file_bytes=_optional_int(repo_raw, "max_file_bytes", limits.max_file_bytes),
        )
    return repos


def _resolve_path(value: Any, base_dir: Path) -> Path:
    path = Path(str(value)).expanduser()
    if not path.is_absolute():
        path = base_dir / path
    return path.resolve(strict=False)


def _tuple(value: Any) -> tuple[str, ...]:
    if isinstance(value, str):
        return (value,)
    if not isinstance(value, list):
        raise ConfigError(f"Expected a string list, got: {value!r}")
    return tuple(str(item) for item in value)


def _int(raw: dict[str, Any], key: str, default: int) -> int:
    return int(raw.get(key, default))


def _optional_int(raw: dict[str, Any], key: str, default: int) -> int | None:
    if key not in raw:
        return None
    value = int(raw.get(key, default))
    if value <= 0:
        raise ConfigError(f"Repo limit '{key}' must be positive.")
    return value
