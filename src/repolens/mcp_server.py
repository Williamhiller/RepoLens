"""MCP stdio server exposing read-only code tools."""

from __future__ import annotations

from pathlib import Path
from typing import Any
import argparse
import json
import os

from repolens.audit import AuditLogger
from repolens.config import load_config
from repolens.policy import PolicyEngine
from repolens.repository import RepositoryService

DEFAULT_CONFIG_ENV = "REPOLENS_CONFIG"
DEFAULT_HTTP_PORT = 18765
DEFAULT_CONFIG_PATH = "config/repolens.toml"


def create_service(config_path: str | Path) -> RepositoryService:
    """Create the repository service from a config file."""
    config = load_config(resolve_config_path(config_path))
    audit = AuditLogger(config.audit.path, enabled=config.audit.enabled)
    return RepositoryService(config=config, policy=PolicyEngine(), audit=audit)


def create_mcp_server(
    config_path: str | Path,
    host: str = "127.0.0.1",
    port: int = 8000,
):
    """Create the MCP server with read-only tools."""
    try:
        from mcp.server.fastmcp import FastMCP
    except ImportError as exc:
        raise RuntimeError("The 'mcp' package is required to run the MCP server. Install project dependencies first.") from exc

    service = create_service(config_path)
    mcp = FastMCP("RepoLens", host=host, port=port)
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

    @mcp.tool(description=f"List configured RepoLens repositories with descriptions, tags, branches, and current commits.\n\n{repo_index}")
    def list_repos(user: str | None = None) -> str:
        """List repositories configured for this gateway."""
        return _json(service.list_repos(user=user))

    @mcp.tool(description=gateway_description)
    def get_gateway_context(user: str | None = None) -> str:
        """Return gateway usage guidance and configured repository discovery metadata."""
        return _json(service.get_gateway_context(user=user))

    @mcp.tool(description=repo_scoped_description)
    def get_repo_context(repo: str, branch: str | None = None, user: str | None = None) -> str:
        """Return repo policy boundaries, usage guidance, limits, and available read-only tools."""
        return _json(service.get_repo_context(repo, branch=branch, user=user))

    @mcp.tool(description=repo_scoped_description)
    def list_tree(repo: str, path: str = ".", branch: str | None = None, max_entries: int | None = None, user: str | None = None) -> str:
        """List visible files and directories under a repository path."""
        return _json(service.list_tree(repo, path=path, branch=branch, max_entries=max_entries, user=user))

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
        return _json(service.list_dir(repo, path=path, branch=branch, recursive=recursive, max_entries=max_entries, user=user))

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
        return _json(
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
            )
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
        return _json(service.read_snippet(repo, path=path, start_line=start_line, end_line=end_line, branch=branch, user=user))

    @mcp.tool(description=repo_scoped_description)
    def get_file_metadata(repo: str, path: str, branch: str | None = None, user: str | None = None) -> str:
        """Return safe metadata for a visible file or directory."""
        return _json(service.get_file_metadata(repo, path=path, branch=branch, user=user))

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
        return _json(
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
            )
        )

    @mcp.tool(description=repo_scoped_description)
    def get_symbols_overview(repo: str, path: str, branch: str | None = None, compact: bool = False, user: str | None = None) -> str:
        """Return lightweight symbol definitions in a visible file."""
        return _json(service.get_symbols_overview(repo, path=path, branch=branch, compact=compact, user=user))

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
        return _json(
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
            )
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
        return _json(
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
            )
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
        return _json(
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
            )
        )

    return mcp


def main(argv: list[str] | None = None) -> None:
    """Run the MCP server over stdio."""
    parser = argparse.ArgumentParser(description="Run the RepoLens read-only MCP server.")
    parser.add_argument("--config", default=os.getenv(DEFAULT_CONFIG_ENV, DEFAULT_CONFIG_PATH))
    parser.add_argument("--transport", choices=["stdio", "sse", "streamable-http"], default="stdio")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=DEFAULT_HTTP_PORT)
    args = parser.parse_args(argv)

    server = create_mcp_server(args.config, host=args.host, port=args.port)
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


if __name__ == "__main__":
    main()
