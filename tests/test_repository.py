from pathlib import Path
import json
import re
import subprocess
import tempfile
import unittest
from typing import cast
from unittest.mock import patch

from repolens.audit import AuditLogger
from repolens.config import AppConfig, AuditConfig, LimitsConfig, MemoryConfig, RepoConfig
from repolens.errors import PolicyDenied
from repolens.policy import PolicyEngine
from repolens.repository import RepositoryService
from repolens.search_backend import GrepLineMatch, ZoektBackend


class RepositoryServiceTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        (self.root / "src").mkdir()
        (self.root / "src" / "app.py").write_text(
            "API_TOKEN = 'abcdef123456'\n\nclass OrderService:\n    def complete_order(self):\n        return 'done'\n",
            encoding="utf-8",
        )
        (self.root / "src" / "service.go").write_text(
            "package main\n\nfunc CompleteOrder() string {\n    return \"done\"\n}\n",
            encoding="utf-8",
        )
        (self.root / "src" / "ui.tsx").write_text(
            "export function OverviewPage() {\n    return 'done'\n}\n",
            encoding="utf-8",
        )
        (self.root / "secret").mkdir()
        (self.root / "secret" / "prod.env").write_text("PASSWORD=abcdef123\n", encoding="utf-8")

        repo = RepoConfig(
            name="demo",
            root=self.root,
            description="Demo service for order workflow tests.",
            guidance="Use this repo for read-only inspection of demo source files.",
            tags=("python", "go", "tsx"),
            allow=("src/**",),
            deny=("secret/**", "**/*token*"),
            max_snippet_lines=3,
            max_response_chars=5000,
        )
        config = AppConfig(
            repos={"demo": repo},
            limits=LimitsConfig(max_snippet_lines=3, max_search_results=10),
            audit=AuditConfig(enabled=False, path=self.root / "audit.jsonl"),
            memory=MemoryConfig(path=self.root / "memories", max_chars=5000),
        )
        self.service = RepositoryService(config=config, policy=PolicyEngine(), audit=AuditLogger(self.root / "audit.jsonl", enabled=False))

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def init_git_repo(self) -> None:
        subprocess.run(["git", "-C", str(self.root), "init", "-b", "main"], check=True, capture_output=True, text=True)
        subprocess.run(["git", "-C", str(self.root), "config", "user.email", "test@example.com"], check=True)
        subprocess.run(["git", "-C", str(self.root), "config", "user.name", "Test User"], check=True)
        subprocess.run(["git", "-C", str(self.root), "add", "."], check=True)
        subprocess.run(["git", "-C", str(self.root), "commit", "-m", "Initial commit"], check=True, capture_output=True, text=True)

    def test_read_snippet_limits_lines_and_redacts(self) -> None:
        result = self.service.read_snippet("demo", "src/app.py", start_line=1, end_line=5)

        self.assertEqual(result["start_line"], 1)
        self.assertEqual(result["end_line"], 3)
        self.assertTrue(result["truncated"])
        self.assertIn("<redacted>", result["content"])
        self.assertNotIn("abcdef123456", result["content"])

    def test_read_snippet_denies_blocked_path(self) -> None:
        with self.assertRaises(PolicyDenied):
            self.service.read_snippet("demo", "secret/prod.env")

    def test_search_code_only_returns_visible_files(self) -> None:
        result = self.service.search_code("demo", "done")

        self.assertEqual(len(result["matches"]), 3)
        self.assertEqual({match["path"] for match in result["matches"]}, {"src/app.py", "src/service.go", "src/ui.tsx"})

    def test_list_repos_includes_agent_context(self) -> None:
        result = self.service.list_repos()

        self.assertEqual(result[0]["description"], "Demo service for order workflow tests.")
        self.assertIn("read-only", result[0]["guidance"])
        self.assertEqual(result[0]["tags"], ("python", "go", "tsx"))

    def test_get_gateway_context_discovers_repositories(self) -> None:
        result = self.service.get_gateway_context()

        self.assertTrue(result["read_only"])
        self.assertEqual(result["repo_count"], 1)
        self.assertEqual(result["repos"][0]["name"], "demo")
        self.assertEqual(result["repos"][0]["description"], "Demo service for order workflow tests.")
        self.assertIn("get_repo_context", result["tools"])
        self.assertIn("git_inspect", result["tools"])
        self.assertIn("memory_inspect", result["tools"])
        self.assertNotIn("get_git_history", result["tools"])
        self.assertIn("Start here", result["usage"][0])

    def test_get_repo_context_returns_policy_boundaries(self) -> None:
        result = self.service.get_repo_context("demo")

        self.assertTrue(result["read_only"])
        self.assertEqual(result["allow"], ("src/**",))
        self.assertEqual(result["deny"], ("secret/**", "**/*token*"))
        self.assertIn("search_for_pattern", result["tools"])
        self.assertIn("git_inspect", result["tools"])
        self.assertIn("memory_inspect", result["tools"])
        self.assertTrue(result["memory"]["enabled"])
        self.assertFalse(result["memory"]["writable"])
        self.assertNotIn("get_git_diff", result["tools"])
        self.assertEqual(result["description"], "Demo service for order workflow tests.")

    def test_find_files_returns_paths_by_default(self) -> None:
        result = self.service.find_files("demo", "*.py")

        self.assertEqual(result["files"], ["src/app.py"])
        self.assertFalse(result["truncated"])

    def test_list_dir_can_return_recursive_dirs_and_files(self) -> None:
        result = self.service.list_dir("demo", ".", recursive=True)

        self.assertEqual(result["dirs"], ["src"])
        self.assertEqual(set(result["files"]), {"src/app.py", "src/service.go", "src/ui.tsx"})
        self.assertFalse(result["truncated"])

    def test_list_tree_truncates_only_when_more_entries_exist(self) -> None:
        exact = self.service.list_tree("demo", "src", max_entries=3)
        truncated = self.service.list_tree("demo", "src", max_entries=2)

        self.assertEqual(len(exact["entries"]), 3)
        self.assertFalse(exact["truncated"])
        self.assertEqual(len(truncated["entries"]), 2)
        self.assertTrue(truncated["truncated"])

    def test_find_files_can_include_metadata_and_filter_extensions(self) -> None:
        result = self.service.find_files("demo", "*", file_extensions=["tsx"], include_metadata=True)

        self.assertEqual(len(result["files"]), 1)
        self.assertEqual(result["files"][0]["path"], "src/ui.tsx")
        self.assertEqual(result["files"][0]["suffix"], ".tsx")

    def test_search_code_can_return_files_only_and_filter_globs(self) -> None:
        result = self.service.search_code("demo", "done", include_glob="**/*.go", files_only=True)

        self.assertEqual(result["files"], ["src/service.go"])
        self.assertNotIn("matches", result)

    def test_search_code_compact_omits_repeated_metadata(self) -> None:
        result = self.service.search_code("demo", "done", max_results=1, compact=True, max_preview_chars=4)

        self.assertEqual(result["repo"], "demo")
        self.assertEqual(len(result["matches"]), 1)
        self.assertTrue(result["truncated"])
        self.assertNotIn("repo", result["matches"][0])
        self.assertNotIn("branch", result["matches"][0])
        self.assertNotIn("commit", result["matches"][0])
        self.assertLessEqual(len(result["matches"][0]["preview"]), 4)

    def test_search_for_pattern_returns_grouped_regex_matches(self) -> None:
        result = self.service.search_for_pattern(
            "demo",
            r"return ['\"]done['\"]",
            include_glob=["**/*.py", "**/*.tsx"],
            context_lines_before=1,
            max_preview_chars=40,
        )

        self.assertEqual(set(result["matches"]), {"src/app.py", "src/ui.tsx"})
        self.assertIn("line", result["matches"]["src/app.py"][0])
        self.assertFalse(result["truncated"])

    def test_search_for_pattern_can_truncate_precisely(self) -> None:
        result = self.service.search_for_pattern("demo", "done", max_results=2)

        self.assertTrue(result["truncated"])
        self.assertLessEqual(sum(len(lines) for lines in result["matches"].values()), 2)

    def test_get_file_metadata_for_visible_file(self) -> None:
        result = self.service.get_file_metadata("demo", "src/app.py")

        self.assertEqual(result["kind"], "file")
        self.assertEqual(result["suffix"], ".py")
        self.assertTrue(result["readable"])
        self.assertGreater(result["size"], 0)

    def test_symbols_overview_for_python(self) -> None:
        result = self.service.get_symbols_overview("demo", "src/app.py")

        names = {symbol["name"] for symbol in result["symbols"]}
        self.assertIn("OrderService", names)
        self.assertIn("complete_order", names)

    def test_find_symbol_for_go(self) -> None:
        result = self.service.find_symbol("demo", "CompleteOrder")

        self.assertEqual(len(result["matches"]), 1)
        self.assertEqual(result["matches"][0]["name"], "CompleteOrder")

    def test_find_symbol_compact_and_filtered(self) -> None:
        result = self.service.find_symbol("demo", "Overview", file_extensions=["tsx"], compact=True)

        self.assertEqual(len(result["matches"]), 1)
        self.assertEqual(result["matches"][0]["path"], "src/ui.tsx")
        self.assertNotIn("repo", result["matches"][0])

    def test_find_references_matches_identifier_boundaries(self) -> None:
        result = self.service.find_references("demo", "done")

        self.assertEqual(len(result["matches"]), 3)
        self.assertEqual({match["path"] for match in result["matches"]}, {"src/app.py", "src/service.go", "src/ui.tsx"})

    def test_find_references_compact_and_preview_limit(self) -> None:
        result = self.service.find_references("demo", "done", compact=True, max_preview_chars=6)

        self.assertEqual(result["repo"], "demo")
        self.assertNotIn("repo", result["matches"][0])
        self.assertLessEqual(len(result["matches"][0]["preview"]), 6)

    def test_scan_skips_symlink_that_resolves_outside_repo(self) -> None:
        outside = self.root.parent / "outside_repolens_test.txt"
        outside.write_text("done\n", encoding="utf-8")
        try:
            (self.root / "src" / "outside.txt").symlink_to(outside)
            result = self.service.search_code("demo", "done")

            self.assertNotIn("src/outside.txt", {match["path"] for match in result["matches"]})
        finally:
            outside.unlink(missing_ok=True)

    def test_get_git_history_returns_visible_commits(self) -> None:
        self.init_git_repo()

        result = self.service.get_git_history("demo", "src")

        self.assertEqual(len(result["commits"]), 1)
        self.assertEqual(result["commits"][0]["subject"], "Initial commit")
        self.assertEqual({file["path"] for file in result["commits"][0]["files"]}, {"src/app.py", "src/service.go", "src/ui.tsx"})
        self.assertFalse(result["truncated"])

    def test_get_git_commit_filters_denied_files(self) -> None:
        self.init_git_repo()

        result = self.service.get_git_commit("demo", "HEAD")

        paths = {file["path"] for file in result["files"]}
        self.assertIn("src/app.py", paths)
        self.assertNotIn("secret/prod.env", paths)
        self.assertNotIn("src/token.txt", paths)

    def test_get_git_status_filters_denied_files(self) -> None:
        self.init_git_repo()
        (self.root / "src" / "app.py").write_text("print('changed')\n", encoding="utf-8")
        (self.root / "secret" / "prod.env").write_text("PASSWORD=changed\n", encoding="utf-8")
        (self.root / "src" / "new.py").write_text("print('new')\n", encoding="utf-8")

        result = self.service.get_git_status("demo")

        paths = {file["path"] for file in result["files"]}
        self.assertIn("src/app.py", paths)
        self.assertIn("src/new.py", paths)
        self.assertNotIn("secret/prod.env", paths)

    def test_get_git_diff_returns_limited_visible_patch(self) -> None:
        self.init_git_repo()
        (self.root / "src" / "app.py").write_text("API_TOKEN = 'changed-secret'\n", encoding="utf-8")
        (self.root / "secret" / "prod.env").write_text("PASSWORD=changed\n", encoding="utf-8")

        result = self.service.get_git_diff("demo", path="src")

        self.assertEqual(result["files"], ["src/app.py"])
        self.assertIn("diff --git", result["patch"])
        self.assertIn("<redacted>", result["patch"])
        self.assertNotIn("changed-secret", result["patch"])

    def test_zoekt_backend_parses_search_json_payload(self) -> None:
        zoekt_repo = RepoConfig(name="demo", root=self.root)
        zoekt_config = AppConfig(
            repos={"demo": zoekt_repo},
            limits=LimitsConfig(max_search_results=10),
            audit=AuditConfig(enabled=False, path=self.root / "audit.jsonl"),
            memory=MemoryConfig(path=self.root / "memories", max_chars=5000),
            search=self.service.config.search.__class__(backend="zoekt", fallback_backend="ripgrep", zoekt_base_url="http://zoekt.example"),
        )
        backend = ZoektBackend(zoekt_repo, zoekt_config)
        payload = {
            "result": {
                "FileMatches": [
                    {
                        "FileName": "src/app.py",
                        "LineMatches": [
                            {
                                "LineNumber": 7,
                                "Line": "TEST_TOKEN = \"abc\"",
                            }
                        ],
                    }
                ]
            }
        }

        class FakeResponse:
            def __enter__(self):
                return self

            def __exit__(self, *_) -> bool:
                return False

            def read(self) -> bytes:
                return json.dumps(payload).encode("utf-8")

        with patch("urllib.request.urlopen", return_value=FakeResponse()) as mocked_urlopen:
            matches, truncated = backend.search_literal(
                query="TEST_TOKEN",
                root=self.root,
                path=".",
                case_sensitive=False,
                include_glob=(),
                exclude_glob=(),
                file_extensions=(),
                max_results=10,
                max_preview_chars=200,
                files_only=False,
            )

        typed_matches = cast(list[GrepLineMatch], matches)
        first_match = cast(GrepLineMatch, typed_matches[0])
        self.assertFalse(truncated)
        self.assertEqual(len(typed_matches), 1)
        self.assertEqual(first_match.path, "src/app.py")
        self.assertEqual(first_match.line, 7)
        self.assertIn("/search?", mocked_urlopen.call_args.args[0])

    def test_get_git_commit_rejects_revision_ranges(self) -> None:
        self.init_git_repo()

        with self.assertRaises(ValueError):
            self.service.get_git_commit("demo", "HEAD..HEAD")

    def test_memory_store_lists_and_reads_repo_memory(self) -> None:
        memory_path = self.root / "memories" / "repos" / "demo" / "business"
        memory_path.mkdir(parents=True)
        (memory_path / "terms.md").write_text("订单 = order\nAPI_TOKEN = 'abcdef123456'\n", encoding="utf-8")

        listed = self.service.memory.list_memories(repo="demo")
        read = self.service.memory.read_memory("business/terms", repo="demo")

        self.assertEqual(listed["memories"], ["business/terms"])
        self.assertTrue(read["found"])
        self.assertIn("订单", read["content"])
        self.assertIn("<redacted>", read["content"])
        self.assertNotIn("abcdef123456", read["content"])

    def test_memory_writes_are_disabled_by_default(self) -> None:
        with self.assertRaises(PermissionError):
            self.service.memory.write_memory("business/terms", "订单 = order\n", repo="demo")

    def test_memory_store_can_write_when_enabled(self) -> None:
        repo = self.service.config.require_repo("demo")
        writable_service = RepositoryService(
            config=AppConfig(
                repos={"demo": repo},
                limits=self.service.config.limits,
                audit=self.service.config.audit,
                memory=MemoryConfig(path=self.root / "writable-memories", writable=True),
            ),
            policy=PolicyEngine(),
            audit=AuditLogger(self.root / "audit.jsonl", enabled=False),
        )

        result = writable_service.memory.write_memory("business/terms", "订单 = order\n", repo="demo")
        read = writable_service.memory.read_memory("business/terms", repo="demo")

        self.assertTrue(result["written"])
        self.assertEqual(read["content"], "订单 = order\n")

    def test_memory_store_respects_ignored_and_read_only_patterns(self) -> None:
        repo = self.service.config.require_repo("demo")
        service = RepositoryService(
            config=AppConfig(
                repos={"demo": repo},
                limits=self.service.config.limits,
                audit=self.service.config.audit,
                memory=MemoryConfig(
                    path=self.root / "guarded-memories",
                    writable=True,
                    read_only_patterns=(re.compile("demo/locked"),),
                    ignored_patterns=(re.compile("demo/private"),),
                ),
            ),
            policy=PolicyEngine(),
            audit=AuditLogger(self.root / "audit.jsonl", enabled=False),
        )

        with self.assertRaises(PermissionError):
            service.memory.write_memory("locked", "fixed\n", repo="demo")
        with self.assertRaises(ValueError):
            service.memory.read_memory("private", repo="demo")

    def test_memory_edit_rejects_empty_needle(self) -> None:
        repo = self.service.config.require_repo("demo")
        service = RepositoryService(
            config=AppConfig(
                repos={"demo": repo},
                limits=self.service.config.limits,
                audit=self.service.config.audit,
                memory=MemoryConfig(path=self.root / "editable-memories", writable=True),
            ),
            policy=PolicyEngine(),
            audit=AuditLogger(self.root / "audit.jsonl", enabled=False),
        )
        service.memory.write_memory("business/terms", "订单 = order\n", repo="demo")

        with self.assertRaises(ValueError):
            service.memory.edit_memory("business/terms", needle="", repl="x", mode="literal", repo="demo")

    def test_read_only_flags_follow_memory_writable_config(self) -> None:
        repo = self.service.config.require_repo("demo")
        service = RepositoryService(
            config=AppConfig(
                repos={"demo": repo},
                limits=self.service.config.limits,
                audit=self.service.config.audit,
                memory=MemoryConfig(path=self.root / "context-memories", writable=True),
            ),
            policy=PolicyEngine(),
            audit=AuditLogger(self.root / "audit.jsonl", enabled=False),
        )

        gateway = service.get_gateway_context()
        repo_context = service.get_repo_context("demo")

        self.assertFalse(gateway["read_only"])
        self.assertFalse(repo_context["read_only"])


if __name__ == "__main__":
    unittest.main()
