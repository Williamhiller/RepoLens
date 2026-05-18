"""MCP stdio server exposing read-only code tools."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Literal
import argparse
from contextlib import ExitStack
import json
import os

from repolens.audit import AuditEvent, AuditLogger
from repolens.config import load_config
from repolens.policy import PolicyEngine
from repolens.repo_refresh import RepoRefreshScheduler
from repolens.repository import RepositoryService

DEFAULT_CONFIG_ENV = "REPOLENS_CONFIG"
DEFAULT_HTTP_PORT = 18765
DEFAULT_CONFIG_PATH = "config/repolens.toml"


def create_service(config_path: str | Path) -> RepositoryService:
    """Create the repository service from a config file."""
    config = load_config(resolve_config_path(config_path))
    # `audit.path` may contain strftime tokens for per-day log rotation.
    audit = AuditLogger(config.audit.path, enabled=config.audit.enabled)
    return RepositoryService(config=config, policy=PolicyEngine(), audit=audit)


def create_service_with_overrides(config_path: str | Path, *, search_backend: str | None = None) -> RepositoryService:
    """Create a repository service with optional runtime config overrides."""
    config = load_config(resolve_config_path(config_path))
    if search_backend is not None and search_backend != config.search.backend:
        config = config.__class__(
            repos=config.repos,
            limits=config.limits,
            audit=config.audit,
            memory=config.memory,
            auth=config.auth,
            search=config.search.__class__(
                backend=search_backend,
                fallback_backend=config.search.fallback_backend,
                zoekt_base_url=config.search.zoekt_base_url,
                zoekt_repo_prefix=config.search.zoekt_repo_prefix,
                zoekt_result_limit=config.search.zoekt_result_limit,
            ),
        )
    audit = AuditLogger(config.audit.path, enabled=config.audit.enabled)
    return RepositoryService(config=config, policy=PolicyEngine(), audit=audit)


def _create_refresh_scheduler(config_path: str | Path, service: RepositoryService) -> RepoRefreshScheduler:
    from repolens.admin import AdminService

    config_path = resolve_config_path(config_path)
    admin = AdminService(config_path)

    def on_refresh() -> None:
        refreshed = create_service(config_path)
        service.config = refreshed.config
        service.audit = refreshed.audit
        service.memory = refreshed.memory
        service._commit_cache = {}

    return RepoRefreshScheduler(admin, on_refresh=on_refresh)


def create_mcp_server(
    config_path: str | Path,
    host: str = "127.0.0.1",
    port: int = 8000,
    search_backend: str | None = None,
):
    """Create the MCP server with read-only tools."""
    service = create_service_with_overrides(config_path, search_backend=search_backend)
    return build_mcp_server(service=service, host=host, port=port)


def build_mcp_server(
    *,
    service: RepositoryService,
    host: str = "127.0.0.1",
    port: int = 8000,
    json_response: bool = True,
    stateless_http: bool = False,
    auth=None,
    token_verifier=None,
):
    """Create the MCP server around an existing RepositoryService."""
    try:
        from mcp.server.fastmcp import FastMCP
    except ImportError as exc:
        raise RuntimeError("The 'mcp' package is required to run the MCP server. Install project dependencies first.") from exc

    fastmcp_kwargs: dict[str, Any] = {"host": host, "port": port}
    if token_verifier is not None:
        fastmcp_kwargs["token_verifier"] = token_verifier
    if auth is not None:
        fastmcp_kwargs["auth"] = auth
    if stateless_http:
        fastmcp_kwargs["stateless_http"] = True

    mcp = FastMCP("RepoLens", **fastmcp_kwargs)
    repo_index = _repo_index_description(service)
    gateway_description = (
        "Return RepoLens gateway guidance and configured repositories. "
        "Use this first when you do not know which repo names are available.\n\n"
        f"{repo_index}"
    )
    repo_scoped_description = (
        "Read-only code inspection tool. Choose the repo argument from the configured repo index below; "
        "call get_repo_context for policy boundaries before detailed inspection.\n\n"
        f"{repo_index}"
    )
    git_description = (
        "Read-only Git inspection tool. It returns only policy-visible paths and never executes arbitrary commands. "
        "Choose the repo argument from the configured repo index below.\n\n"
        f"{repo_index}"
    )
    memory_description = (
        "RepoLens memory inspection tool for curated Markdown context. "
        "Reads repo-scoped or global memories. Remote MCP clients can only list and read memories. "
        "Use command=list before command=read when you do not know memory names.\n\n"
        f"{repo_index}"
    )

    @mcp.tool(description=f"List configured RepoLens repositories with descriptions, tags, branches, and current commits.\n\n{repo_index}")
    def list_repos(user: str | None = None) -> str:
        """List repositories configured for this gateway."""
        return _render(service.list_repos(user=user), json_response)

    @mcp.tool(description=gateway_description)
    def get_gateway_context(user: str | None = None) -> str:
        """Return gateway usage guidance and configured repository discovery metadata."""
        return _render(service.get_gateway_context(user=user), json_response)

    @mcp.tool(description=repo_scoped_description)
    def get_repo_context(repo: str, branch: str | None = None, user: str | None = None) -> str:
        """Return repo policy boundaries, usage guidance, limits, and available read-only tools."""
        return _render(service.get_repo_context(repo, branch=branch, user=user), json_response)

    @mcp.tool(description=repo_scoped_description)
    def list_tree(repo: str, path: str = ".", branch: str | None = None, max_entries: int | None = None, user: str | None = None) -> str:
        """List visible files and directories under a repository path."""
        return _render(service.list_tree(repo, path=path, branch=branch, max_entries=max_entries, user=user), json_response)

    @mcp.tool(description=repo_scoped_description)
    def list_dir(
        repo: str,
        path: str = ".",
        branch: str | None = None,
        recursive: bool = False,
        max_entries: int | None = None,
        user: str | None = None,
    ) -> str:
        """List visible directories and files under a repository path, optionally recursively."""
        return _render(
            service.list_dir(repo, path=path, branch=branch, recursive=recursive, max_entries=max_entries, user=user),
            json_response,
        )

    @mcp.tool(description=repo_scoped_description)
    def find_files(
        repo: str,
        pattern: str = "*",
        path: str = ".",
        branch: str | None = None,
        max_results: int | None = None,
        include_glob: str | list[str] | None = None,
        exclude_glob: str | list[str] | None = None,
        file_extensions: list[str] | None = None,
        include_metadata: bool = False,
        user: str | None = None,
    ) -> str:
        """Find policy-visible files by filename or path glob."""
        return _render(
            service.find_files(
                repo,
                pattern=pattern,
                path=path,
                branch=branch,
                max_results=max_results,
                include_glob=include_glob,
                exclude_glob=exclude_glob,
                file_extensions=file_extensions,
                include_metadata=include_metadata,
                user=user,
            ),
            json_response,
        )

    @mcp.tool(description=repo_scoped_description)
    def read_snippet(
        repo: str,
        path: str,
        start_line: int = 1,
        end_line: int | None = None,
        branch: str | None = None,
        user: str | None = None,
    ) -> str:
        """Read a bounded snippet from a visible source file."""
        return _render(
            service.read_snippet(repo, path=path, start_line=start_line, end_line=end_line, branch=branch, user=user),
            json_response,
        )

    @mcp.tool(description=repo_scoped_description)
    def get_file_metadata(repo: str, path: str, branch: str | None = None, user: str | None = None) -> str:
        """Return safe metadata for a visible file or directory."""
        return _render(service.get_file_metadata(repo, path=path, branch=branch, user=user), json_response)

    @mcp.tool(description=repo_scoped_description)
    def search_code(
        repo: str,
        query: str,
        path: str = ".",
        branch: str | None = None,
        case_sensitive: bool = False,
        max_results: int | None = None,
        include_glob: str | list[str] | None = None,
        exclude_glob: str | list[str] | None = None,
        file_extensions: list[str] | None = None,
        max_preview_chars: int | None = None,
        files_only: bool = False,
        compact: bool = False,
        user: str | None = None,
    ) -> str:
        """Search visible source files for a literal string."""
        return _render(
            service.search_code(
                repo,
                query=query,
                path=path,
                branch=branch,
                case_sensitive=case_sensitive,
                max_results=max_results,
                include_glob=include_glob,
                exclude_glob=exclude_glob,
                file_extensions=file_extensions,
                max_preview_chars=max_preview_chars,
                files_only=files_only,
                compact=compact,
                user=user,
            ),
            json_response,
        )

    @mcp.tool(description=repo_scoped_description)
    def get_symbols_overview(repo: str, path: str, branch: str | None = None, compact: bool = False, user: str | None = None) -> str:
        """Return lightweight symbol definitions in a visible file."""
        return _render(service.get_symbols_overview(repo, path=path, branch=branch, compact=compact, user=user), json_response)

    @mcp.tool(description=repo_scoped_description)
    def search_for_pattern(
        repo: str,
        pattern: str,
        path: str = ".",
        branch: str | None = None,
        case_sensitive: bool = False,
        context_lines_before: int = 0,
        context_lines_after: int = 0,
        max_results: int | None = None,
        include_glob: str | list[str] | None = None,
        exclude_glob: str | list[str] | None = None,
        file_extensions: list[str] | None = None,
        max_preview_chars: int | None = None,
        compact: bool = True,
        user: str | None = None,
    ) -> str:
        """Search visible source files with a regular expression and optional line context."""
        return _render(
            service.search_for_pattern(
                repo,
                pattern=pattern,
                path=path,
                branch=branch,
                case_sensitive=case_sensitive,
                context_lines_before=context_lines_before,
                context_lines_after=context_lines_after,
                max_results=max_results,
                include_glob=include_glob,
                exclude_glob=exclude_glob,
                file_extensions=file_extensions,
                max_preview_chars=max_preview_chars,
                compact=compact,
                user=user,
            ),
            json_response,
        )

    @mcp.tool(description=repo_scoped_description)
    def find_symbol(
        repo: str,
        name: str,
        path: str = ".",
        branch: str | None = None,
        max_results: int | None = None,
        include_glob: str | list[str] | None = None,
        exclude_glob: str | list[str] | None = None,
        file_extensions: list[str] | None = None,
        compact: bool = False,
        user: str | None = None,
    ) -> str:
        """Find lightweight symbol definitions in visible source files."""
        return _render(
            service.find_symbol(
                repo,
                name=name,
                path=path,
                branch=branch,
                max_results=max_results,
                include_glob=include_glob,
                exclude_glob=exclude_glob,
                file_extensions=file_extensions,
                compact=compact,
                user=user,
            ),
            json_response,
        )

    @mcp.tool(description=repo_scoped_description)
    def find_references(
        repo: str,
        name: str,
        path: str = ".",
        branch: str | None = None,
        case_sensitive: bool = True,
        max_results: int | None = None,
        include_glob: str | list[str] | None = None,
        exclude_glob: str | list[str] | None = None,
        file_extensions: list[str] | None = None,
        max_preview_chars: int | None = None,
        compact: bool = False,
        user: str | None = None,
    ) -> str:
        """Find lightweight identifier references in visible source files."""
        return _render(
            service.find_references(
                repo,
                name=name,
                path=path,
                branch=branch,
                case_sensitive=case_sensitive,
                max_results=max_results,
                include_glob=include_glob,
                exclude_glob=exclude_glob,
                file_extensions=file_extensions,
                max_preview_chars=max_preview_chars,
                compact=compact,
                user=user,
            ),
            json_response,
        )

    @mcp.tool(description=git_description)
    def git_inspect(
        repo: str,
        command: Literal["history", "commit", "status", "diff"],
        path: str = ".",
        revision: str = "HEAD",
        base: str = "HEAD",
        target: str | None = None,
        branch: str | None = None,
        max_count: int | None = None,
        max_files: int | None = None,
        user: str | None = None,
    ) -> str:
        """Run one fixed read-only Git inspection command: history, commit, status, or diff."""
        normalized_command = command.strip().lower()
        if normalized_command == "history":
            result = service.get_git_history(repo, path=path, branch=branch, max_count=max_count, user=user)
        elif normalized_command == "commit":
            result = service.get_git_commit(repo, revision=revision, branch=branch, user=user)
        elif normalized_command == "status":
            result = service.get_git_status(repo, path=path, branch=branch, user=user)
        elif normalized_command == "diff":
            result = service.get_git_diff(
                repo,
                base=base,
                target=target,
                path=path,
                branch=branch,
                max_files=max_files,
                user=user,
            )
        else:
            raise ValueError("Unsupported git_inspect command. Use one of: history, commit, status, diff.")
        return _render(result, json_response)

    @mcp.tool(description=memory_description)
    def memory_inspect(
        command: Literal["list", "read"],
        repo: str | None = None,
        memory_name: str = "",
        topic: str = "",
        user: str | None = None,
    ) -> str:
        """Inspect curated Markdown memories for repo/business context."""
        if repo is not None:
            service.config.require_repo(repo)

        normalized_command = command.strip().lower()
        try:
            if normalized_command == "list":
                result = service.memory.list_memories(repo=repo, topic=topic)
            elif normalized_command == "read":
                result = service.memory.read_memory(memory_name, repo=repo)
            else:
                raise ValueError("Unsupported memory_inspect command. Use one of: list, read.")

            service.audit.record(
                AuditEvent(
                    tool="memory_inspect",
                    repo=repo,
                    user=user,
                    metadata={"command": normalized_command, "memory": memory_name or None, "topic": topic or None},
                )
            )
            return _render(result, json_response)
        except Exception as exc:
            service.audit.record(
                AuditEvent(
                    tool="memory_inspect",
                    repo=repo,
                    user=user,
                    allowed=False,
                    reason=str(exc),
                    metadata={"command": normalized_command, "memory": memory_name or None, "topic": topic or None},
                )
            )
            raise

    return mcp


def main(argv: list[str] | None = None) -> None:
    """Run the MCP server over stdio."""
    parser = argparse.ArgumentParser(description="Run the RepoLens read-only MCP server.")
    parser.add_argument("--config", default=os.getenv(DEFAULT_CONFIG_ENV, DEFAULT_CONFIG_PATH))
    parser.add_argument("--transport", choices=["stdio", "sse", "streamable-http"], default="stdio")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=DEFAULT_HTTP_PORT)
    parser.add_argument("--search-backend", choices=["ripgrep", "zoekt"], default=None)
    args = parser.parse_args(argv)

    if args.transport == "streamable-http":
        from repolens.http_app import create_http_app
        import uvicorn

        app = create_http_app(args.config, host=args.host, port=args.port, search_backend=args.search_backend)
        uvicorn.run(app, host=args.host, port=args.port)
        return

    service = create_service_with_overrides(args.config, search_backend=args.search_backend)
    scheduler = _create_refresh_scheduler(args.config, service)
    server = build_mcp_server(service=service, host=args.host, port=args.port)
    with ExitStack() as stack:
        scheduler.start()
        stack.callback(scheduler.stop)
        server.run(transport=args.transport)


def resolve_config_path(config_path: str | Path) -> Path:
    """Resolve a config path, preferring cwd and falling back to the project root."""
    path = Path(config_path).expanduser()
    if path.is_absolute() or path.exists():
        return path

    project_root = Path(__file__).resolve().parents[2]
    fallback = project_root / path
    if fallback.exists():
        return fallback
    return path


def _repo_index_description(service: RepositoryService) -> str:
    repos = service.list_repos()
    if not repos:
        return "Configured repos: <none>"

    lines = ["Configured repos:"]
    for repo in repos:
        tags = ", ".join(repo.get("tags") or ())
        description = repo.get("description") or "No description configured."
        guidance = repo.get("guidance") or "No repo guidance configured."
        lines.append(
            f"- {repo['name']}: {description} "
            f"tags=[{tags or 'none'}]; guidance={guidance}"
        )
    return "\n".join(lines)


def _json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False)


def _render(value: Any, json_response: bool) -> Any:
    return _json(value) if json_response else value


if __name__ == "__main__":
    main()
