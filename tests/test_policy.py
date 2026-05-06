from pathlib import Path
import tempfile
import unittest

from repolens.config import RepoConfig
from repolens.errors import PolicyDenied
from repolens.policy import PolicyEngine, normalize_relative_path


class PolicyEngineTest(unittest.TestCase):
    def test_normalize_rejects_absolute_paths(self) -> None:
        with self.assertRaises(PolicyDenied):
            normalize_relative_path("/etc/passwd")

    def test_normalize_rejects_traversal(self) -> None:
        with self.assertRaises(PolicyDenied):
            normalize_relative_path("../secret.txt")

    def test_deny_overrides_allow(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            (root / "src" / "public.py").write_text("print('ok')\n", encoding="utf-8")
            (root / "src" / "secrets").mkdir()
            (root / "src" / "secrets" / "prod.py").write_text("TOKEN='x'\n", encoding="utf-8")

            repo = RepoConfig(
                name="demo",
                root=root,
                allow=("src/**",),
                deny=("src/secrets/**",),
            )
            policy = PolicyEngine()

            allowed = policy.authorize(repo, "src/public.py")
            self.assertEqual(allowed.relative_path, "src/public.py")

            with self.assertRaises(PolicyDenied):
                policy.authorize(repo, "src/secrets/prod.py")

    def test_branch_allow_list(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            (root / "src" / "main.py").write_text("", encoding="utf-8")
            repo = RepoConfig(name="demo", root=root, allow=("src/**",), allowed_branches=("main", "release/*"))

            policy = PolicyEngine()
            policy.authorize(repo, "src/main.py", branch="release/1.0")

            with self.assertRaises(PolicyDenied):
                policy.authorize(repo, "src/main.py", branch="dev")


if __name__ == "__main__":
    unittest.main()
