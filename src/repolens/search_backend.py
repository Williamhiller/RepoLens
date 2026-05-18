"""Configurable lexical search backends."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import urlencode
import json
import re
import subprocess
import urllib.request

from repolens.config import AppConfig, RepoConfig
from repolens.policy import normalize_relative_path
from repolens.redaction import redact_secrets


@dataclass(frozen=True)
class GrepLineMatch:
    """One grep hit line."""

    path: str
    line: int
    text: str


class SearchBackend(Protocol):
    """Unified lexical search backend contract."""

    def list_files(
        self,
        *,
        root: Path,
        path: str,
        include_glob: tuple[str, ...],
        exclude_glob: tuple[str, ...],
        file_extensions: tuple[str, ...],
        max_results: int,
    ) -> tuple[list[str], bool]:
        ...

    def search_literal(
        self,
        *,
        query: str,
        root: Path,
        path: str,
        case_sensitive: bool,
        include_glob: tuple[str, ...],
        exclude_glob: tuple[str, ...],
        file_extensions: tuple[str, ...],
        max_results: int,
        max_preview_chars: int,
        files_only: bool,
    ) -> tuple[list[GrepLineMatch] | list[str], bool]:
        ...

    def search_pattern(
        self,
        *,
        pattern: str,
        root: Path,
        path: str,
        case_sensitive: bool,
        include_glob: tuple[str, ...],
        exclude_glob: tuple[str, ...],
        file_extensions: tuple[str, ...],
        max_results: int,
        max_preview_chars: int,
        context_lines_before: int,
        context_lines_after: int,
    ) -> tuple[dict[str, list[dict[str, Any]]], bool, int]:
        ...

    def search_identifier(
        self,
        *,
        name: str,
        root: Path,
        path: str,
        case_sensitive: bool,
        include_glob: tuple[str, ...],
        exclude_glob: tuple[str, ...],
        file_extensions: tuple[str, ...],
        max_results: int,
        max_preview_chars: int,
    ) -> tuple[list[GrepLineMatch], bool]:
        ...


class RipgrepBackend:
    """Fast lexical backend powered by ripgrep JSON output."""

    def __init__(self, repo: RepoConfig) -> None:
        self.repo = repo

    def list_files(
        self,
        *,
        root: Path,
        path: str,
        include_glob: tuple[str, ...],
        exclude_glob: tuple[str, ...],
        file_extensions: tuple[str, ...],
        max_results: int,
    ) -> tuple[list[str], bool]:
        args = ["rg", "--files", "--hidden"]
        for extension in file_extensions:
            args.extend(["-g", f"*{extension}"])
        for pattern in include_glob:
            args.extend(["-g", pattern])
        for pattern in exclude_glob:
            args.extend(["-g", f"!{pattern}"])
        args.append(path if path not in {"", "."} else ".")

        completed = subprocess.run(args, cwd=str(root), capture_output=True, text=True, timeout=20)
        if completed.returncode not in {0, 1}:
            raise RuntimeError(completed.stderr.strip() or "ripgrep file listing failed")
        entries = [normalize_relative_path(line.strip()) for line in completed.stdout.splitlines() if line.strip()]
        return entries[:max_results], len(entries) > max_results

    def search_literal(
        self,
        *,
        query: str,
        root: Path,
        path: str,
        case_sensitive: bool,
        include_glob: tuple[str, ...],
        exclude_glob: tuple[str, ...],
        file_extensions: tuple[str, ...],
        max_results: int,
        max_preview_chars: int,
        files_only: bool,
    ) -> tuple[list[GrepLineMatch] | list[str], bool]:
        args = self._base_args(include_glob, exclude_glob, file_extensions)
        args.extend(["--fixed-strings", "--json"])
        args.append("--case-sensitive" if case_sensitive else "--ignore-case")
        args.extend([query, path if path not in {"", "."} else "."])

        collected_lines: list[GrepLineMatch] = []
        collected_files: list[str] = []
        seen_files: set[str] = set()
        for record in self._run_json(args, cwd=root):
            if record.get("type") != "match":
                continue
            data = record.get("data") or {}
            rel = self._extract_relative_path(data)
            if not rel:
                continue
            if files_only:
                if rel not in seen_files:
                    seen_files.add(rel)
                    collected_files.append(rel)
                if len(collected_files) >= max_results + 1:
                    break
                continue
            collected_lines.append(
                GrepLineMatch(
                    path=rel,
                    line=int((data.get("line_number") or 0) or 0),
                    text=redact_secrets(str((data.get("lines") or {}).get("text") or "").strip())[:max_preview_chars],
                )
            )
            if len(collected_lines) >= max_results + 1:
                break

        if files_only:
            return collected_files[:max_results], len(collected_files) > max_results
        return collected_lines[:max_results], len(collected_lines) > max_results

    def search_pattern(
        self,
        *,
        pattern: str,
        root: Path,
        path: str,
        case_sensitive: bool,
        include_glob: tuple[str, ...],
        exclude_glob: tuple[str, ...],
        file_extensions: tuple[str, ...],
        max_results: int,
        max_preview_chars: int,
        context_lines_before: int,
        context_lines_after: int,
    ) -> tuple[dict[str, list[dict[str, Any]]], bool, int]:
        args = self._base_args(include_glob, exclude_glob, file_extensions)
        args.extend(["--json", "--pcre2"])
        args.append("--case-sensitive" if case_sensitive else "--ignore-case")
        if context_lines_before > 0:
            args.extend(["--before-context", str(context_lines_before)])
        if context_lines_after > 0:
            args.extend(["--after-context", str(context_lines_after)])
        args.extend([pattern, path if path not in {"", "."} else "."])

        grouped: dict[str, dict[int, dict[str, Any]]] = {}
        matched_positions: list[tuple[str, int]] = []
        for record in self._run_json(args, cwd=root):
            record_type = record.get("type")
            if record_type not in {"match", "context"}:
                continue
            data = record.get("data") or {}
            rel = self._extract_relative_path(data)
            if not rel:
                continue
            line_number = int((data.get("line_number") or 0) or 0)
            if line_number <= 0:
                continue
            bucket = grouped.setdefault(rel, {})
            bucket[line_number] = {
                "line": line_number,
                "text": redact_secrets(str((data.get("lines") or {}).get("text") or "").strip())[:max_preview_chars],
            }
            if record_type == "match":
                matched_positions.append((rel, line_number))

        total_matches = len(matched_positions)
        truncated = total_matches > max_results
        if truncated:
            allowed = matched_positions[:max_results]
            allowed_by_path: dict[str, set[int]] = {}
            for rel, line_number in allowed:
                allowed_by_path.setdefault(rel, set()).add(line_number)
            limited: dict[str, list[dict[str, Any]]] = {}
            for rel, lines in grouped.items():
                if rel not in allowed_by_path:
                    continue
                keep = allowed_by_path[rel]
                limited[rel] = [payload for line_no, payload in sorted(lines.items()) if line_no in keep]
            return limited, True, min(total_matches, max_results)

        return {rel: [payload for _, payload in sorted(lines.items())] for rel, lines in grouped.items()}, False, total_matches

    def search_identifier(
        self,
        *,
        name: str,
        root: Path,
        path: str,
        case_sensitive: bool,
        include_glob: tuple[str, ...],
        exclude_glob: tuple[str, ...],
        file_extensions: tuple[str, ...],
        max_results: int,
        max_preview_chars: int,
    ) -> tuple[list[GrepLineMatch], bool]:
        pattern = rf"(?<![\w$]){re.escape(name)}(?![\w$])"
        args = self._base_args(include_glob, exclude_glob, file_extensions)
        args.extend(["--json", "--pcre2"])
        args.append("--case-sensitive" if case_sensitive else "--ignore-case")
        args.extend([pattern, path if path not in {"", "."} else "."])

        matches: list[GrepLineMatch] = []
        for record in self._run_json(args, cwd=root):
            if record.get("type") != "match":
                continue
            data = record.get("data") or {}
            rel = self._extract_relative_path(data)
            if not rel:
                continue
            matches.append(
                GrepLineMatch(
                    path=rel,
                    line=int((data.get("line_number") or 0) or 0),
                    text=redact_secrets(str((data.get("lines") or {}).get("text") or "").strip())[:max_preview_chars],
                )
            )
            if len(matches) >= max_results + 1:
                break
        return matches[:max_results], len(matches) > max_results

    def _base_args(self, include_glob: tuple[str, ...], exclude_glob: tuple[str, ...], file_extensions: tuple[str, ...]) -> list[str]:
        args = ["rg", "--hidden", "--no-messages", "--line-number", "--color", "never"]
        for extension in file_extensions:
            args.extend(["-g", f"*{extension}"])
        for pattern in include_glob:
            args.extend(["-g", pattern])
        for pattern in exclude_glob:
            args.extend(["-g", f"!{pattern}"])
        return args

    def _run_json(self, args: list[str], *, cwd: Path) -> list[dict[str, Any]]:
        completed = subprocess.run(args, cwd=str(cwd), capture_output=True, text=True, timeout=20)
        if completed.returncode not in {0, 1}:
            raise RuntimeError(completed.stderr.strip() or "ripgrep search failed")
        rows: list[dict[str, Any]] = []
        for line in completed.stdout.splitlines():
            text = line.strip()
            if not text:
                continue
            rows.append(json.loads(text))
        return rows

    def _extract_relative_path(self, data: dict[str, Any]) -> str | None:
        text = (data.get("path") or {}).get("text")
        if not text:
            return None
        return normalize_relative_path(str(text))


class ZoektBackend:
    """Zoekt-backed lexical search backend."""

    def __init__(self, repo: RepoConfig, config: AppConfig) -> None:
        search = config.search
        if not search.zoekt_base_url:
            raise RuntimeError("Search backend 'zoekt' requires [search].zoekt_base_url.")
        self.repo = repo
        self.base_url = search.zoekt_base_url.rstrip("/")
        self.repo_name = f"{search.zoekt_repo_prefix}{repo.name}"
        self.repo_root_name = repo.root.name
        self.result_limit = max(search.zoekt_result_limit, 1)
        self._fallback_files = RipgrepBackend(repo)

    def list_files(
        self,
        *,
        root: Path,
        path: str,
        include_glob: tuple[str, ...],
        exclude_glob: tuple[str, ...],
        file_extensions: tuple[str, ...],
        max_results: int,
    ) -> tuple[list[str], bool]:
        return self._fallback_files.list_files(
            root=root,
            path=path,
            include_glob=include_glob,
            exclude_glob=exclude_glob,
            file_extensions=file_extensions,
            max_results=max_results,
        )

    def search_literal(self, **kwargs) -> tuple[list[GrepLineMatch] | list[str], bool]:
        payload = self._search_with_repo_fallback(
            raw=str(kwargs["query"]),
            path=str(kwargs["path"]),
            case_sensitive=bool(kwargs["case_sensitive"]),
            num=int(kwargs["max_results"]) + 1,
        )
        matches = self._flatten_matches(payload, max_preview_chars=int(kwargs["max_preview_chars"]))
        if bool(kwargs["files_only"]):
            files: list[str] = []
            seen: set[str] = set()
            for match in matches:
                if match.path in seen:
                    continue
                seen.add(match.path)
                files.append(match.path)
            max_results = int(kwargs["max_results"])
            return files[:max_results], len(files) > max_results
        max_results = int(kwargs["max_results"])
        return matches[:max_results], len(matches) > max_results

    def search_pattern(self, **kwargs) -> tuple[dict[str, list[dict[str, Any]]], bool, int]:
        pattern = str(kwargs["pattern"])
        payload = self._search_with_repo_fallback(
            raw=pattern,
            path=str(kwargs["path"]),
            case_sensitive=bool(kwargs["case_sensitive"]),
            num=int(kwargs["max_results"]) + 1,
            regex=True,
        )
        matches = self._flatten_matches(payload, max_preview_chars=int(kwargs["max_preview_chars"]))
        total = len(matches)
        max_results = int(kwargs["max_results"])
        truncated = total > max_results
        selected = matches[:max_results]
        grouped: dict[str, list[dict[str, Any]]] = {}
        for match in selected:
            grouped.setdefault(match.path, []).append({"line": match.line, "text": match.text})
        return grouped, truncated, min(total, max_results)

    def search_identifier(self, **kwargs) -> tuple[list[GrepLineMatch], bool]:
        name = str(kwargs["name"])
        payload = self._search_with_repo_fallback(
            raw=rf"(?<![\w$]){re.escape(name)}(?![\w$])",
            path=str(kwargs["path"]),
            case_sensitive=bool(kwargs["case_sensitive"]),
            num=int(kwargs["max_results"]) + 1,
            regex=True,
        )
        matches = self._flatten_matches(payload, max_preview_chars=int(kwargs["max_preview_chars"]))
        max_results = int(kwargs["max_results"])
        return matches[:max_results], len(matches) > max_results

    def _search(self, query: str, *, num: int) -> dict[str, Any]:
        params = urlencode({"q": query, "num": min(num, self.result_limit), "format": "json"})
        with urllib.request.urlopen(f"{self.base_url}/search?{params}", timeout=10) as response:
            payload = json.loads(response.read().decode("utf-8"))
        if isinstance(payload, dict) and isinstance(payload.get("result"), dict):
            return payload["result"]
        return payload

    def _search_with_repo_fallback(self, *, raw: str, path: str, case_sensitive: bool, num: int, regex: bool = False) -> dict[str, Any]:
        primary = self._search(self._build_query(raw, path=path, case_sensitive=case_sensitive, regex=regex), num=num)
        if primary.get("FileMatches") or self.repo_root_name == self.repo_name:
            return primary
        return self._search(
            self._build_query(raw, path=path, case_sensitive=case_sensitive, regex=regex, repo_name=self.repo_root_name),
            num=num,
        )

    def _build_query(self, raw: str, *, path: str, case_sensitive: bool, regex: bool = False, repo_name: str | None = None) -> str:
        terms = [f"r:{repo_name or self.repo_name}"]
        if path not in {"", "."}:
            terms.append(f"f:{path}")
        if regex:
            terms.append(raw)
        else:
            escaped = raw.replace('"', '\\"')
            terms.append(f'"{escaped}"')
        if case_sensitive:
            terms.append("case:yes")
        return " ".join(terms)

    def _flatten_matches(self, payload: dict[str, Any], *, max_preview_chars: int) -> list[GrepLineMatch]:
        matches: list[GrepLineMatch] = []
        for file_match in payload.get("FileMatches", []) or []:
            path = normalize_relative_path(str(file_match.get("FileName") or ""))
            line_matches = file_match.get("LineMatches") or []
            if line_matches:
                for chunk in line_matches:
                    line_number = int(chunk.get("LineNumber") or 0)
                    preview = redact_secrets(str(chunk.get("Line") or "").strip())[:max_preview_chars]
                    if path and line_number > 0:
                        matches.append(GrepLineMatch(path=path, line=line_number, text=preview))
                continue

            for chunk in file_match.get("Matches", []) or []:
                line_number = int(chunk.get("LineNum") or 0)
                fragments = chunk.get("Fragments") or []
                preview = "".join(
                    f"{fragment.get('Pre', '')}{fragment.get('Match', '')}{fragment.get('Post', '')}"
                    for fragment in fragments
                    if isinstance(fragment, dict)
                )
                preview = redact_secrets(preview.strip())[:max_preview_chars]
                if path and line_number > 0:
                    matches.append(GrepLineMatch(path=path, line=line_number, text=preview))
        return matches


def build_search_backend(repo: RepoConfig, config: AppConfig) -> SearchBackend:
    backend = config.search.backend
    if backend == "zoekt":
        try:
            return ZoektBackend(repo, config)
        except Exception:
            if config.search.fallback_backend == "ripgrep":
                return RipgrepBackend(repo)
            raise
    return RipgrepBackend(repo)
