"""Admin console helpers for RepoLens."""

from __future__ import annotations

from datetime import date, datetime, timezone
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Any
from urllib.request import urlopen
from urllib.error import URLError
import json
import os
import fnmatch
import subprocess
import tomllib

from repolens.audit import AuditEvent
from repolens.config import AppConfig, RepoConfig, load_config
from repolens.repository import _validate_git_token
from repolens.zoekt_sync import ZoektSync

DEFAULT_ADMIN_PASSWORD = "1234567890"
DEFAULT_ADMIN_ALLOW = ("**",)
DEFAULT_ADMIN_DENY = (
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
DEFAULT_AUTO_PULL_ENABLED = True
DEFAULT_AUTO_PULL_INTERVAL_MINUTES = 60


class AdminService:
    """Mutable admin operations over RepoLens config and local repos."""

    def __init__(self, config_path: str | Path):
        self.config_path = Path(config_path).expanduser().resolve()
        self.reload()

    def reload(self) -> AppConfig:
        """Reload config from disk and refresh the app model."""
        self.config = load_config(self.config_path)
        self.base_dir = self.config_path.parent
        self.audit_logger = self._build_audit_logger()
        self.zoekt_sync = ZoektSync(self.config)
        return self.config

    def get_admin_password(self) -> str:
        """Return the configured admin password or the fallback default."""
        raw = self._load_raw_config()
        admin = raw.get("admin", {})
        if isinstance(admin, dict):
            password = str(admin.get("password", "")).strip()
            if password:
                return password
        return DEFAULT_ADMIN_PASSWORD

    def list_auth_users(self) -> list[dict[str, str]]:
        """Return configured local auth users for the OAuth login page."""
        raw = self._load_raw_config()
        return _load_admin_users(raw)

    def find_auth_user(self, name: str, phone: str) -> dict[str, str] | None:
        """Match a local auth user by normalized name and phone."""
        normalized_name = _normalize_person_name(name)
        normalized_phone = _normalize_phone(phone)
        if not normalized_name or not normalized_phone:
            return None
        for user in self.list_auth_users():
            if user["name"] == normalized_name and user["phone"] == normalized_phone:
                return user
        return None

    def add_auth_user(self, *, name: str, phone: str) -> None:
        """Persist a local auth user for name-and-phone login."""
        normalized_name = _normalize_person_name(name)
        normalized_phone = _normalize_phone(phone)
        if not normalized_name:
            raise ValueError("姓名不能为空。")
        if not normalized_phone:
            raise ValueError("手机号格式不正确。")

        current_config = self._load_raw_config()
        admin = current_config.setdefault("admin", {})
        if not isinstance(admin, dict):
            raise ValueError("Config key [admin] must be a table.")
        users = admin.setdefault("users", [])
        if not isinstance(users, list):
            raise ValueError("Config key [[admin.users]] must be an array of tables.")

        for user in _load_admin_users(current_config):
            if user["phone"] == normalized_phone:
                raise ValueError(f"手机号 {normalized_phone} 已存在。")

        users.append({"name": normalized_name, "phone": normalized_phone})
        self._write_raw_config(current_config)
        self.reload()

    def list_repos(self) -> list[dict[str, Any]]:
        """Return repo metadata plus current branch details for the admin UI."""
        repos: list[dict[str, Any]] = []
        for repo in self.config.repos.values():
            remotes = self.list_remote_branches(repo.root)
            local_branches = self.list_branches(repo.root)
            repos.append(
                {
                    "name": repo.name,
                    "root": str(repo.root),
                    "description": repo.description,
                    "guidance": repo.guidance,
                    "tags": list(repo.tags),
                    "default_branch": repo.default_branch,
                    "auto_pull_enabled": repo.auto_pull_enabled,
                    "auto_pull_interval_minutes": repo.auto_pull_interval_minutes,
                    "allowed_branches": list(repo.allowed_branches),
                    "current_branch": self.current_branch(repo.root),
                    "branches": local_branches,
                    "remote_branches": remotes,
                    "commit": self.current_commit(repo.root),
                }
            )
        return repos

    def add_repo(
        self,
        *,
        name: str,
        root: str,
        description: str = "",
        guidance: str = "",
        tags: list[str] | tuple[str, ...] | None = None,
        default_branch: str | None = None,
        auto_pull_enabled: bool = DEFAULT_AUTO_PULL_ENABLED,
        auto_pull_interval_minutes: int = DEFAULT_AUTO_PULL_INTERVAL_MINUTES,
    ) -> None:
        """Append a repo entry to the config and reload the active model."""
        repo_name = _normalize_repo_name(name)
        repo_root = Path(root).expanduser().resolve()
        if not repo_root.exists():
            raise FileNotFoundError(f"Repository path does not exist: {repo_root}")
        if not repo_root.is_dir():
            raise NotADirectoryError(f"Repository path is not a directory: {repo_root}")
        if not (repo_root / ".git").exists():
            raise ValueError(f"Repository path is not a Git checkout: {repo_root}")

        current_config = self._load_raw_config()
        repos_table = current_config.setdefault("repos", {})
        if not isinstance(repos_table, dict):
            raise ValueError("Config key [repos] must be a table.")
        if repo_name in repos_table:
            raise ValueError(f"Repo '{repo_name}' already exists.")

        branch = default_branch or self.current_branch(repo_root) or "main"
        _validate_git_token(branch, "branch")
        interval_minutes = _normalize_auto_pull_interval(auto_pull_interval_minutes)
        repos_table[repo_name] = {
            "root": os.fspath(repo_root),
            "description": description.strip(),
            "guidance": guidance.strip() or f"Use RepoLens for read-only inspection of {repo_name}.",
            "tags": [tag for tag in (_clean_tags(tags or []))],
            "default_branch": branch,
            "auto_pull_enabled": bool(auto_pull_enabled),
            "auto_pull_interval_minutes": interval_minutes,
            "allowed_branches": ["*"],
            "allow": list(DEFAULT_ADMIN_ALLOW),
            "deny": list(DEFAULT_ADMIN_DENY),
            "max_snippet_lines": self.config.limits.max_snippet_lines,
            "max_response_chars": self.config.limits.max_response_chars,
        }
        self._write_raw_config(current_config)
        self.reload()
        self.sync_repo_search_index(repo_name)

    def switch_repo_branch(self, repo_name: str, branch: str) -> None:
        """Switch a repo checkout to a branch and persist it as the default branch."""
        token = _validate_git_token(branch, "branch")
        repo = self.config.require_repo(repo_name)
        local_branches = set(self.list_branches(repo.root))
        remote_branches = set(self.list_remote_branches(repo.root))
        if token not in local_branches and token not in remote_branches:
            raise ValueError(f"Unknown branch '{token}' for repo '{repo_name}'.")
        if token in local_branches:
            self._git(repo.root, ["checkout", token])
        else:
            self._git(repo.root, ["fetch", "--prune", "origin"])
            self._git(repo.root, ["checkout", "-B", token, f"origin/{self._resolve_upstream_branch(repo.root, token)}"])

        current_config = self._load_raw_config()
        repos_table = current_config.get("repos", {})
        repo_table = repos_table.get(repo_name)
        if not isinstance(repo_table, dict):
            raise ValueError(f"Repo '{repo_name}' is missing from config.")
        repo_table["default_branch"] = token
        allowed = repo_table.get("allowed_branches", ["*"])
        if isinstance(allowed, list) and "*" not in allowed and token not in allowed:
            allowed.append(token)
            repo_table["allowed_branches"] = allowed
        self._write_raw_config(current_config)
        self.reload()

    def update_repo_auto_pull(self, repo_name: str, *, enabled: bool, interval_minutes: int) -> None:
        """Persist repo auto-pull settings."""
        repo = self.config.require_repo(repo_name)
        current_config = self._load_raw_config()
        repos_table = current_config.get("repos", {})
        repo_table = repos_table.get(repo.name)
        if not isinstance(repo_table, dict):
            raise ValueError(f"Repo '{repo_name}' is missing from config.")
        repo_table["auto_pull_enabled"] = bool(enabled)
        repo_table["auto_pull_interval_minutes"] = _normalize_auto_pull_interval(interval_minutes)
        self._write_raw_config(current_config)
        self.reload()

    def pull_repo(self, repo_name: str) -> dict[str, Any]:
        """Fetch and fast-forward the configured default branch for a repo."""
        repo = self.config.require_repo(repo_name)
        branch = self._ensure_branch_exists(repo.root, repo.default_branch)
        self._git(repo.root, ["fetch", "--prune", "origin"])
        upstream = self._resolve_upstream_branch(repo.root, branch)
        if branch in self.list_branches(repo.root):
            self._git(repo.root, ["checkout", branch])
            self._git(repo.root, ["pull", "--ff-only", "origin", upstream])
        else:
            self._git(repo.root, ["checkout", "-B", branch, f"origin/{upstream}"])
        payload = {
            "repo": repo.name,
            "branch": branch,
            "commit": self.current_commit(repo.root),
        }
        self.sync_repo_search_index(repo_name)
        return payload

    def repull_repo_branch(self, repo_name: str, branch: str | None = None) -> dict[str, Any]:
        """Delete a local branch and recreate it from origin to handle remote resets."""
        repo = self.config.require_repo(repo_name)
        target_branch = self._ensure_branch_exists(repo.root, branch or repo.default_branch)
        current_branch = self.current_branch(repo.root)
        if current_branch == target_branch:
            self._git(repo.root, ["checkout", "--detach"])
        self._git(repo.root, ["fetch", "--prune", "origin"])
        if target_branch in self.list_branches(repo.root):
            self._git(repo.root, ["branch", "-D", target_branch])
        upstream = self._resolve_upstream_branch(repo.root, target_branch)
        self._git(repo.root, ["checkout", "-B", target_branch, f"origin/{upstream}"])

        current_config = self._load_raw_config()
        repos_table = current_config.get("repos", {})
        repo_table = repos_table.get(repo_name)
        if not isinstance(repo_table, dict):
            raise ValueError(f"Repo '{repo_name}' is missing from config.")
        repo_table["default_branch"] = target_branch
        allowed = repo_table.get("allowed_branches", ["*"])
        if isinstance(allowed, list) and "*" not in allowed and target_branch not in allowed:
            allowed.append(target_branch)
            repo_table["allowed_branches"] = allowed
        self._write_raw_config(current_config)
        self.reload()
        payload = {
            "repo": repo.name,
            "branch": target_branch,
            "commit": self.current_commit(repo.root),
        }
        self.sync_repo_search_index(repo_name)
        return payload

    def sync_repo_search_index(self, repo_name: str) -> None:
        """Refresh Zoekt index for one repo when Zoekt mode is enabled."""
        repo = self.config.require_repo(repo_name)
        self.zoekt_sync.sync_repo(repo)

    def read_config_text(self) -> str:
        """Return the raw config file for display."""
        return self.config_path.read_text(encoding="utf-8")

    def get_system_status(self) -> dict[str, Any]:
        """Return runtime-oriented status for admin diagnostics."""
        search = self.config.search
        status = {
            "search_backend": search.backend,
            "fallback_backend": search.fallback_backend,
            "zoekt_base_url": search.zoekt_base_url or "",
            "zoekt_healthy": None,
            "zoekt_detail": "",
            "repo_count": len(self.config.repos),
        }
        if search.zoekt_base_url:
            try:
                with urlopen(f"{search.zoekt_base_url.rstrip('/')}/healthz", timeout=3) as response:
                    body = response.read().decode("utf-8", errors="replace").strip()
                status["zoekt_healthy"] = 200 <= getattr(response, "status", 200) < 300
                status["zoekt_detail"] = body or f"HTTP {getattr(response, 'status', 200)}"
            except URLError as exc:
                status["zoekt_healthy"] = False
                status["zoekt_detail"] = str(exc.reason or exc)
            except Exception as exc:
                status["zoekt_healthy"] = False
                status["zoekt_detail"] = str(exc)
        return status

    def list_audit_dates(self) -> list[str]:
        """Return available audit log dates sorted descending."""
        files = self._list_audit_files()
        dates: list[str] = []
        for path in files:
            parsed = _extract_date_from_path(path)
            if parsed:
                dates.append(parsed.isoformat())
                continue
            for entry in _read_jsonl_entries(path):
                ts = _entry_date(entry)
                if ts:
                    dates.append(ts.isoformat())
        return sorted(set(dates), reverse=True)

    def read_audit_entries(self, day: str | None = None, limit: int = 200) -> list[dict[str, Any]]:
        """Return audit events for a specific day or the most recent file."""
        files = self._list_audit_files()
        if not files:
            return []

        wanted = date.fromisoformat(day) if day else None
        target_files = files
        if day:
            target_files = [path for path in files if _extract_date_from_path(path) == wanted]
            if not target_files:
                target_files = files
        elif any(_extract_date_from_path(path) for path in files):
            newest = max((_extract_date_from_path(path) for path in files if _extract_date_from_path(path)), default=None)
            target_files = [path for path in files if _extract_date_from_path(path) == newest] if newest else files[-1:]
        else:
            target_files = files[-1:]

        entries: list[dict[str, Any]] = []
        for path in sorted(target_files):
            entries.extend(_read_jsonl_entries(path))
        if wanted:
            entries = [entry for entry in entries if _entry_date(entry) == wanted]
        entries.sort(key=lambda item: item.get("ts") or "", reverse=True)
        return entries[: max(1, int(limit))]

    def record_admin_event(self, tool: str, **metadata: Any) -> None:
        """Write an admin audit event."""
        self.audit_logger.record(AuditEvent(tool=tool, user="admin", metadata=metadata))

    def list_branches(self, root: Path) -> list[str]:
        """Return local branches for a repo checkout."""
        output = self._git(root, ["branch", "--format", "%(refname:short)"])
        branches = [line.strip() for line in output.splitlines() if line.strip()]
        return sorted(dict.fromkeys(branches))

    def list_remote_branches(self, root: Path) -> list[str]:
        """Return origin branches visible to the local checkout."""
        try:
            output = self._git(root, ["branch", "--remotes", "--format", "%(refname:short)"])
        except Exception:
            return []
        branches: list[str] = []
        for line in output.splitlines():
            value = line.strip()
            if not value or "->" in value:
                continue
            if value.startswith("origin/"):
                value = value[len("origin/") :]
            if value:
                branches.append(value)
        return sorted(dict.fromkeys(branches))

    def current_branch(self, root: Path) -> str | None:
        """Return the checked-out branch name when available."""
        try:
            return self._git(root, ["branch", "--show-current"]).strip() or None
        except Exception:
            return None

    def current_commit(self, root: Path) -> str | None:
        """Return the current HEAD commit when available."""
        try:
            return self._git(root, ["rev-parse", "HEAD"]).strip() or None
        except Exception:
            return None

    def _ensure_branch_exists(self, root: Path, branch: str) -> str:
        token = _validate_git_token(branch, "branch")
        if token not in self.list_branches(root) and token not in self.list_remote_branches(root):
            raise ValueError(f"Unknown branch '{token}'.")
        return token

    def _resolve_upstream_branch(self, root: Path, branch: str) -> str:
        token = _validate_git_token(branch, "branch")
        remote_branches = set(self.list_remote_branches(root))
        if token in remote_branches:
            return token
        matches = sorted(candidate for candidate in remote_branches if candidate.endswith(f"/{token}"))
        if matches:
            return matches[0]
        raise ValueError(f"Remote branch 'origin/{token}' does not exist.")

    def should_auto_pull(self, repo_name: str, branch: str) -> bool:
        """Return whether a branch is eligible for scheduled auto-pull."""
        repo = self.config.require_repo(repo_name)
        if not repo.auto_pull_enabled:
            return False
        branch_name = _validate_git_token(branch, "branch")
        patterns = repo.allowed_branches or ("*",)
        return any(pattern in {"*", "**"} or fnmatch.fnmatchcase(branch_name, pattern) for pattern in patterns)

    def _build_audit_logger(self):
        from repolens.audit import AuditLogger

        return AuditLogger(self.config.audit.path, enabled=self.config.audit.enabled)

    def _list_audit_files(self) -> list[Path]:
        template = str(self.config.audit.path)
        if "%" not in template:
            path = Path(template)
            return [path] if path.exists() else []

        parent = Path(template).parent
        pattern = Path(template).name
        glob = pattern.replace("%Y", "*").replace("%m", "*").replace("%d", "*").replace("%H", "*").replace("%M", "*").replace("%S", "*")
        if not parent.exists():
            return []
        return sorted(path for path in parent.glob(glob) if path.is_file())

    def _git(self, root: Path, args: list[str]) -> str:
        completed = subprocess.run(
            ["git", "-C", os.fspath(root), *args],
            check=True,
            capture_output=True,
            text=True,
            timeout=10,
        )
        return completed.stdout

    def _load_raw_config(self) -> dict[str, Any]:
        with self.config_path.open("rb") as handle:
            data = tomllib.load(handle)
        if not isinstance(data, dict):
            raise ValueError("RepoLens config root must be a TOML table.")
        return data

    def _write_raw_config(self, data: dict[str, Any]) -> None:
        encoded = _toml_document(data)
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        with NamedTemporaryFile("w", encoding="utf-8", dir=self.config_path.parent, delete=False) as handle:
            handle.write(encoded)
            temp_path = Path(handle.name)
        temp_path.replace(self.config_path)


def _extract_date_from_path(path: Path) -> date | None:
    digits = "".join(char if char.isdigit() else " " for char in path.stem).split()
    for token in digits:
        if len(token) == 8:
            try:
                return datetime.strptime(token, "%Y%m%d").date()
            except ValueError:
                continue
    parts = path.stem.split("-")
    for index in range(len(parts) - 2):
        candidate = "-".join(parts[index : index + 3])
        try:
            return date.fromisoformat(candidate)
        except ValueError:
            continue
    return None


def _normalize_repo_name(value: str) -> str:
    candidate = "".join(char if char.isalnum() or char in {"-", "_"} else "-" for char in value.strip().lower()).strip("-")
    if not candidate:
        raise ValueError("Repo name must contain letters or numbers.")
    return candidate


def _load_admin_users(raw: dict[str, Any]) -> list[dict[str, str]]:
    admin = raw.get("admin", {})
    if not admin:
        return []
    if not isinstance(admin, dict):
        raise ValueError("Config key [admin] must be a table.")
    users = admin.get("users", [])
    if not users:
        return []
    if not isinstance(users, list):
        raise ValueError("Config key [[admin.users]] must be an array of tables.")

    entries: list[dict[str, str]] = []
    for item in users:
        if not isinstance(item, dict):
            raise ValueError("Each [[admin.users]] entry must be a table.")
        name = _normalize_person_name(item.get("name", ""))
        phone = _normalize_phone(item.get("phone", ""))
        if not name or not phone:
            raise ValueError("Each [[admin.users]] entry must define both name and phone.")
        entries.append({"name": name, "phone": phone})
    entries.sort(key=lambda item: (item["name"], item["phone"]))
    return entries


def _normalize_person_name(value: Any) -> str:
    return " ".join(str(value).strip().split())


def _normalize_phone(value: Any) -> str:
    digits = "".join(char for char in str(value).strip() if char.isdigit())
    if len(digits) < 6:
        return ""
    return digits


def mask_phone(value: str) -> str:
    digits = _normalize_phone(value)
    if not digits:
        return ""
    if len(digits) <= 4:
        return "*" * len(digits)
    return "*" * (len(digits) - 4) + digits[-4:]


def _clean_tags(tags: list[str] | tuple[str, ...]) -> list[str]:
    cleaned: list[str] = []
    for tag in tags:
        text = str(tag).strip()
        if text:
            cleaned.append(text)
    return cleaned


def _normalize_auto_pull_interval(value: Any) -> int:
    minutes = int(value)
    if minutes <= 0:
        raise ValueError("自动拉取间隔必须为正整数分钟。")
    return minutes


def _toml_document(data: dict[str, Any]) -> str:
    lines: list[str] = []
    for key in ("limits", "audit", "memory", "auth", "admin"):
        if key in data:
            lines.extend(_toml_section([key], data[key]))
    repos = data.get("repos")
    if isinstance(repos, dict):
        for repo_name, repo_data in repos.items():
            lines.extend(_toml_section(["repos", repo_name], repo_data))
    for key, value in data.items():
        if key in {"limits", "audit", "memory", "auth", "admin", "repos"}:
            continue
        lines.extend(_toml_section([key], value))
    return "\n".join(lines).rstrip() + "\n"


def _toml_section(path: list[str], value: Any) -> list[str]:
    if not isinstance(value, dict):
        return _toml_key_values([], {path[-1]: value})

    lines = [f"[{'.'.join(path)}]"]
    lines.extend(_toml_key_values(path, value))
    lines.append("")
    return lines


def _toml_key_values(_path: list[str], data: dict[str, Any]) -> list[str]:
    lines: list[str] = []
    nested: list[tuple[str, dict[str, Any]]] = []
    table_arrays: list[tuple[str, list[dict[str, Any]]]] = []
    for key, value in data.items():
        if isinstance(value, dict):
            nested.append((key, value))
            continue
        if _is_table_array(value):
            table_arrays.append((key, value))
            continue
        lines.extend(_toml_assignment(key, value))
    for key, value in nested:
        lines.append("")
        lines.extend(_toml_section([*_path, key] if _path else [key], value))
    for key, items in table_arrays:
        for item in items:
            lines.append("")
            lines.extend(_toml_table_array([*_path, key] if _path else [key], item))
    return lines


def _toml_table_array(path: list[str], value: dict[str, Any]) -> list[str]:
    lines = [f"[[{'.'.join(path)}]]"]
    lines.extend(_toml_key_values(path, value))
    lines.append("")
    return lines


def _toml_assignment(key: str, value: Any) -> list[str]:
    if isinstance(value, bool):
        return [f"{key} = {'true' if value else 'false'}"]
    if isinstance(value, int):
        return [f"{key} = {value}"]
    if isinstance(value, Path):
        return [f'{key} = "{_escape_toml_string(os.fspath(value))}"']
    if isinstance(value, str):
        return [f'{key} = "{_escape_toml_string(value)}"']
    if isinstance(value, (list, tuple)):
        if not value:
            return [f"{key} = []"]
        if all(not isinstance(item, (list, tuple, dict)) for item in value):
            rendered = ", ".join(_toml_scalar(item) for item in value)
            return [f"{key} = [{rendered}]"]
        lines = [f"{key} = ["]
        for item in value:
            lines.append(f"  {_toml_scalar(item)},")
        lines.append("]")
        return lines
    if value is None:
        return []
    raise TypeError(f"Unsupported TOML value for key '{key}': {type(value)!r}")


def _toml_scalar(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    return f'"{_escape_toml_string(str(value))}"'


def _escape_toml_string(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"')


def _is_table_array(value: Any) -> bool:
    return isinstance(value, list) and all(isinstance(item, dict) for item in value)


def _read_jsonl_entries(path: Path) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        text = line.strip()
        if not text:
            continue
        try:
            entries.append(json.loads(text))
        except json.JSONDecodeError:
            entries.append({"ts": None, "tool": "invalid_json", "raw": text, "source": path.name})
    return entries


def _entry_date(entry: dict[str, Any]) -> date | None:
    ts = str(entry.get("ts") or "").strip()
    if not ts:
        return None
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00")).astimezone(timezone.utc).date()
    except ValueError:
        return None
