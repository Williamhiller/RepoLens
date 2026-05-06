from pathlib import Path
import tempfile
import unittest

from repolens.audit import AuditLogger
from repolens.config import AppConfig, AuditConfig, LimitsConfig, RepoConfig
from repolens.errors import PolicyDenied
from repolens.policy import PolicyEngine
from repolens.repository import RepositoryService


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
        )
        self.service = RepositoryService(config=config, policy=PolicyEngine(), audit=AuditLogger(self.root / "audit.jsonl", enabled=False))

    def tearDown(self) -> None:
        self.tmp.cleanup()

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
        self.assertIn("Start here", result["usage"][0])

    def test_get_repo_context_returns_policy_boundaries(self) -> None:
        result = self.service.get_repo_context("demo")

        self.assertTrue(result["read_only"])
        self.assertEqual(result["allow"], ("src/**",))
        self.assertEqual(result["deny"], ("secret/**", "**/*token*"))
        self.assertIn("search_for_pattern", result["tools"])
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


if __name__ == "__main__":
    unittest.main()
