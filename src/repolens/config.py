"""Configuration loading for the read-only code gateway."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal
from typing import Any
import tomllib
import re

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
    path: Path = Path("logs/audit-%Y-%m-%d.jsonl")


@dataclass(frozen=True)
class MemoryConfig:
    """Server-side Markdown memory configuration."""

    enabled: bool = True
    path: Path = Path("memories")
    writable: bool = False
    max_chars: int = 20_000
    read_only_patterns: tuple[re.Pattern[str], ...] = ()
    ignored_patterns: tuple[re.Pattern[str], ...] = ()


@dataclass(frozen=True)
class AuthConfig:
    """Authentication and HTTP authorization server configuration."""

    enabled: bool = False
    issuer: str | None = None
    base_url: str | None = None
    session_secret: str | None = None
    signing_key: str | None = None
    token_ttl_seconds: int = 900
    refresh_token_ttl_seconds: int = 2_592_000
    sqlite_path: Path = Path("data/auth.db")
    require_https: bool = True
    token_audience: str = "/mcp"
    collect_fields: tuple[str, ...] = ("name", "email", "avatar_url")
    phone_storage: Literal["disabled", "masked", "plain"] = "disabled"
    clients: tuple["OAuthClientConfig", ...] = ()
    feishu: "FeishuAuthConfig" = field(default_factory=lambda: FeishuAuthConfig())


@dataclass(frozen=True)
class FeishuAuthConfig:
    """Feishu identity provider settings."""

    enabled: bool = False
    client_id: str | None = None
    client_secret: str | None = None
    authorize_url: str = "https://accounts.feishu.cn/open-apis/authen/v1/authorize"
    token_url: str = "https://open.feishu.cn/open-apis/authen/v2/oauth/token"
    userinfo_url: str = "https://open.feishu.cn/open-apis/authen/v1/user_info"
    redirect_path: str = "/oauth/feishu/callback"
    scope: tuple[str, ...] = ("contact:user.id:readonly", "contact:user.email:readonly")


@dataclass(frozen=True)
class OAuthClientConfig:
    """A statically registered OAuth client."""

    client_id: str
    client_secret: str | None = None
    name: str = ""
    redirect_uris: tuple[str, ...] = ()
    scopes: tuple[str, ...] = ("repolens.read",)


@dataclass(frozen=True)
class SearchConfig:
    """Search backend configuration."""

    backend: Literal["ripgrep", "zoekt"] = "ripgrep"
    fallback_backend: Literal["ripgrep", "disabled"] = "ripgrep"
    zoekt_base_url: str | None = None
    zoekt_index_dir: Path | None = None
    zoekt_repo_prefix: str = ""
    zoekt_result_limit: int = 200


@dataclass(frozen=True)
class RepoConfig:
    """Repository access policy and local checkout metadata."""

    name: str
    root: Path
    description: str = ""
    guidance: str = ""
    tags: tuple[str, ...] = ()
    default_branch: str = "main"
    auto_pull_enabled: bool = True
    auto_pull_interval_minutes: int = 60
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
    memory: MemoryConfig = field(default_factory=MemoryConfig)
    auth: AuthConfig = field(default_factory=AuthConfig)
    search: SearchConfig = field(default_factory=SearchConfig)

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
    memory = _load_memory(data.get("memory", {}), base_dir, limits)
    auth = _load_auth(data.get("auth", {}), base_dir)
    search = _load_search(data.get("search", {}), base_dir)
    repos = _load_repos(data.get("repos", {}), limits, base_dir)

    return AppConfig(repos=repos, limits=limits, audit=audit, memory=memory, auth=auth, search=search)


def _load_limits(raw: dict[str, Any]) -> LimitsConfig:
    return LimitsConfig(
        max_response_chars=_int(raw, "max_response_chars", 20_000),
        max_snippet_lines=_int(raw, "max_snippet_lines", 80),
        max_search_results=_int(raw, "max_search_results", 50),
        max_tree_entries=_int(raw, "max_tree_entries", 500),
        max_file_bytes=_int(raw, "max_file_bytes", 2_000_000),
    )


def _load_audit(raw: dict[str, Any], base_dir: Path) -> AuditConfig:
    path_value = raw.get("path", "logs/audit-%Y-%m-%d.jsonl")
    return AuditConfig(
        enabled=bool(raw.get("enabled", True)),
        path=_resolve_path(path_value, base_dir),
    )


def _load_memory(raw: dict[str, Any], base_dir: Path, limits: LimitsConfig) -> MemoryConfig:
    if raw and not isinstance(raw, dict):
        raise ConfigError("Memory config must be a table.")
    return MemoryConfig(
        enabled=bool(raw.get("enabled", True)),
        path=_resolve_path(raw.get("path", "../memories"), base_dir),
        writable=bool(raw.get("writable", False)),
        max_chars=_int(raw, "max_chars", limits.max_response_chars),
        read_only_patterns=_compile_patterns(_tuple(raw.get("read_only_patterns", [])), "read_only_patterns"),
        ignored_patterns=_compile_patterns(_tuple(raw.get("ignored_patterns", [])), "ignored_patterns"),
    )


def _load_auth(raw: dict[str, Any], base_dir: Path) -> AuthConfig:
    feishu_raw = raw.get("feishu", {})
    if feishu_raw and not isinstance(feishu_raw, dict):
        raise ConfigError("Auth config 'feishu' must be a table.")
    collect_fields = _tuple(raw.get("collect_fields", ["name", "email", "avatar_url"]))
    phone_storage = str(raw.get("phone_storage", "disabled")).lower()
    if phone_storage not in {"disabled", "masked", "plain"}:
        raise ConfigError("Auth config 'phone_storage' must be one of: disabled, masked, plain.")
    clients = _load_auth_clients(raw.get("clients", []))

    return AuthConfig(
        enabled=bool(raw.get("enabled", False)),
        issuer=_optional_str(raw.get("issuer")),
        base_url=_optional_str(raw.get("base_url")),
        session_secret=_optional_str(raw.get("session_secret")),
        signing_key=_optional_str(raw.get("signing_key")),
        token_ttl_seconds=_int(raw, "token_ttl_seconds", 900),
        refresh_token_ttl_seconds=_int(raw, "refresh_token_ttl_seconds", 2_592_000),
        sqlite_path=_resolve_path(raw.get("sqlite_path", "data/auth.db"), base_dir=base_dir),
        require_https=bool(raw.get("require_https", True)),
        token_audience=str(raw.get("token_audience", "/mcp")),
        collect_fields=collect_fields,
        phone_storage=phone_storage,
        clients=clients,
        feishu=FeishuAuthConfig(
            enabled=bool(feishu_raw.get("enabled", False)),
            client_id=_optional_str(feishu_raw.get("client_id")),
            client_secret=_optional_str(feishu_raw.get("client_secret")),
            authorize_url=str(feishu_raw.get("authorize_url", "https://accounts.feishu.cn/open-apis/authen/v1/authorize")),
            token_url=str(feishu_raw.get("token_url", "https://open.feishu.cn/open-apis/authen/v2/oauth/token")),
            userinfo_url=str(feishu_raw.get("userinfo_url", "https://open.feishu.cn/open-apis/authen/v1/user_info")),
            redirect_path=str(feishu_raw.get("redirect_path", "/oauth/feishu/callback")),
            scope=_tuple(feishu_raw.get("scope", ["contact:user.id:readonly", "contact:user.email:readonly"])),
        ),
    )


def _load_search(raw: dict[str, Any], base_dir: Path) -> SearchConfig:
    if raw and not isinstance(raw, dict):
        raise ConfigError("Search config must be a table.")
    backend = str(raw.get("backend", "ripgrep")).strip().lower()
    if backend not in {"ripgrep", "zoekt"}:
        raise ConfigError("Search config 'backend' must be one of: ripgrep, zoekt.")
    fallback_backend = str(raw.get("fallback_backend", "ripgrep")).strip().lower()
    if fallback_backend not in {"ripgrep", "disabled"}:
        raise ConfigError("Search config 'fallback_backend' must be one of: ripgrep, disabled.")
    result_limit = int(raw.get("zoekt_result_limit", 200))
    if result_limit <= 0:
        raise ConfigError("Search config 'zoekt_result_limit' must be positive.")
    return SearchConfig(
        backend=backend,
        fallback_backend=fallback_backend,
        zoekt_base_url=_optional_str(raw.get("zoekt_base_url")),
        zoekt_index_dir=_resolve_path(raw.get("zoekt_index_dir", "data/zoekt-index"), base_dir) if "zoekt_index_dir" in raw else None,
        zoekt_repo_prefix=str(raw.get("zoekt_repo_prefix", "")),
        zoekt_result_limit=result_limit,
    )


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
            auto_pull_enabled=bool(repo_raw.get("auto_pull_enabled", True)),
            auto_pull_interval_minutes=_repo_interval_minutes(repo_raw.get("auto_pull_interval_minutes", 60)),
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


def _repo_interval_minutes(value: Any) -> int:
    minutes = int(value)
    if minutes <= 0:
        raise ConfigError("Repo config 'auto_pull_interval_minutes' must be positive.")
    return minutes


def _optional_str(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def _load_auth_clients(value: Any) -> tuple[OAuthClientConfig, ...]:
    if not value:
        return ()
    if not isinstance(value, list):
        raise ConfigError("Auth config 'clients' must be an array of tables.")

    clients: list[OAuthClientConfig] = []
    for item in value:
        if not isinstance(item, dict):
            raise ConfigError("Each auth client must be a table.")
        client_id = _optional_str(item.get("client_id"))
        if not client_id:
            raise ConfigError("Each auth client must define 'client_id'.")
        redirect_uris = _tuple(item.get("redirect_uris", []))
        if not redirect_uris:
            raise ConfigError(f"Auth client '{client_id}' must define at least one redirect_uri.")
        clients.append(
            OAuthClientConfig(
                client_id=client_id,
                client_secret=_optional_str(item.get("client_secret")),
                name=str(item.get("name", client_id)),
                redirect_uris=redirect_uris,
                scopes=_tuple(item.get("scopes", ["repolens.read"])),
            )
        )
    return tuple(clients)


def _compile_patterns(patterns: tuple[str, ...], key: str) -> tuple[re.Pattern[str], ...]:
    compiled: list[re.Pattern[str]] = []
    for pattern in patterns:
        try:
            compiled.append(re.compile(pattern))
        except re.error as exc:
            raise ConfigError(f"Invalid memory {key} pattern {pattern!r}: {exc}") from exc
    return tuple(compiled)
