from datetime import datetime, timedelta, timezone
from pathlib import Path
import json
import subprocess
import tempfile
import unittest

from repolens.admin import AdminService
from repolens.config import load_config
from repolens.repo_refresh import RepoRefreshScheduler

try:
    from repolens.http_app import create_http_app
    from starlette.testclient import TestClient
except ModuleNotFoundError:
    create_http_app = None
    TestClient = None


class AdminServiceTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.repo_one = self.root / "repo-one"
        self.repo_two = self.root / "repo-two"
        self.repo_one.mkdir()
        self.repo_two.mkdir()
        self._init_git_repo(self.repo_one, "main")
        self._init_git_repo(self.repo_two, "develop")

        self.config_path = self.root / "repolens.toml"
        self.audit_dir = self.root / "logs"
        self.audit_dir.mkdir()
        self.config_path.write_text(
            f"""
[audit]
enabled = true
path = "{self.audit_dir / "audit-%Y-%m-%d.jsonl"}"

[admin]
password = "1234567890"

[repos.demo]
root = "{self.repo_one}"
description = "Demo repo"
guidance = "Use it"
tags = ["python"]
default_branch = "main"
allowed_branches = ["*"]
allow = ["**"]
deny = ["**/.git/**"]
max_snippet_lines = 80
max_response_chars = 20000
auto_pull_enabled = true
auto_pull_interval_minutes = 60
""".strip(),
            encoding="utf-8",
        )
        self.admin = AdminService(self.config_path)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _init_git_repo(self, root: Path, initial_branch: str) -> None:
        subprocess.run(["git", "-C", str(root), "init", "-b", initial_branch], check=True, capture_output=True, text=True)
        subprocess.run(["git", "-C", str(root), "config", "user.email", "test@example.com"], check=True)
        subprocess.run(["git", "-C", str(root), "config", "user.name", "Test User"], check=True)
        (root / "README.md").write_text(f"# {root.name}\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(root), "add", "."], check=True)
        subprocess.run(["git", "-C", str(root), "commit", "-m", "Initial commit"], check=True, capture_output=True, text=True)
        subprocess.run(["git", "-C", str(root), "checkout", "-b", "feature/admin"], check=True, capture_output=True, text=True)
        subprocess.run(["git", "-C", str(root), "checkout", initial_branch], check=True, capture_output=True, text=True)

    def test_get_admin_password_reads_admin_section(self) -> None:
        self.assertEqual(self.admin.get_admin_password(), "1234567890")

    def test_add_repo_persists_config_and_reloads(self) -> None:
        self.admin.add_repo(name="repo-two", root=str(self.repo_two), description="Second repo", tags=["tools", "git"])

        reloaded = AdminService(self.config_path)
        repo = reloaded.config.require_repo("repo-two")
        self.assertEqual(repo.root, self.repo_two.resolve())
        self.assertEqual(repo.description, "Second repo")
        self.assertEqual(repo.default_branch, "develop")
        self.assertEqual(repo.tags, ("tools", "git"))
        self.assertTrue(repo.auto_pull_enabled)
        self.assertEqual(repo.auto_pull_interval_minutes, 60)

    def test_add_auth_user_persists_config_and_normalizes_phone(self) -> None:
        self.admin.add_auth_user(name=" 张三 ", phone="138-0013-8000")

        reloaded = AdminService(self.config_path)
        users = reloaded.list_auth_users()
        self.assertEqual(users, [{"name": "张三", "phone": "13800138000"}])

    def test_switch_repo_branch_updates_git_checkout_and_default_branch(self) -> None:
        self.admin.switch_repo_branch("demo", "feature/admin")

        refreshed = AdminService(self.config_path)
        repo = refreshed.config.require_repo("demo")
        self.assertEqual(repo.default_branch, "feature/admin")
        self.assertEqual(refreshed.current_branch(self.repo_one), "feature/admin")

    def test_update_repo_auto_pull_persists_settings(self) -> None:
        self.admin.update_repo_auto_pull("demo", enabled=False, interval_minutes=180)

        refreshed = AdminService(self.config_path)
        repo = refreshed.config.require_repo("demo")
        self.assertFalse(repo.auto_pull_enabled)
        self.assertEqual(repo.auto_pull_interval_minutes, 180)

    def test_repull_repo_branch_recreates_branch_from_origin(self) -> None:
        remote = self.root / "origin-demo.git"
        subprocess.run(["git", "init", "--bare", str(remote)], check=True, capture_output=True, text=True)
        subprocess.run(["git", "-C", str(self.repo_one), "remote", "add", "origin", str(remote)], check=True)
        subprocess.run(["git", "-C", str(self.repo_one), "push", "-u", "origin", "main"], check=True, capture_output=True, text=True)
        subprocess.run(["git", "-C", str(self.repo_one), "push", "-u", "origin", "feature/admin"], check=True, capture_output=True, text=True)
        subprocess.run(["git", "-C", str(self.repo_one), "checkout", "feature/admin"], check=True, capture_output=True, text=True)
        first_commit = subprocess.run(
            ["git", "-C", str(self.repo_one), "rev-parse", "HEAD"], check=True, capture_output=True, text=True
        ).stdout.strip()
        (self.repo_one / "README.md").write_text("# repo-one\nupdated\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(self.repo_one), "commit", "-am", "Update feature"], check=True, capture_output=True, text=True)
        subprocess.run(["git", "-C", str(self.repo_one), "push", "origin", "feature/admin"], check=True, capture_output=True, text=True)
        second_commit = subprocess.run(
            ["git", "-C", str(self.repo_one), "rev-parse", "HEAD"], check=True, capture_output=True, text=True
        ).stdout.strip()
        subprocess.run(["git", "-C", str(self.repo_one), "reset", "--hard", first_commit], check=True, capture_output=True, text=True)

        payload = self.admin.repull_repo_branch("demo", "feature/admin")

        self.assertEqual(payload["branch"], "feature/admin")
        self.assertEqual(payload["commit"], second_commit)
        self.assertEqual(self.admin.current_branch(self.repo_one), "feature/admin")
        self.assertEqual(self.admin.current_commit(self.repo_one), second_commit)

    def test_repo_refresh_scheduler_pulls_due_repo(self) -> None:
        remote = self.root / "origin-demo.git"
        subprocess.run(["git", "init", "--bare", str(remote)], check=True, capture_output=True, text=True)
        subprocess.run(["git", "-C", str(self.repo_one), "remote", "add", "origin", str(remote)], check=True)
        subprocess.run(["git", "-C", str(self.repo_one), "push", "-u", "origin", "main"], check=True, capture_output=True, text=True)

        clone = self.root / "repo-one-clone"
        subprocess.run(["git", "clone", str(remote), str(clone)], check=True, capture_output=True, text=True)
        subprocess.run(["git", "-C", str(clone), "config", "user.email", "test@example.com"], check=True)
        subprocess.run(["git", "-C", str(clone), "config", "user.name", "Test User"], check=True)
        (clone / "README.md").write_text("# repo-one\nscheduled\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(clone), "commit", "-am", "Scheduled update"], check=True, capture_output=True, text=True)
        subprocess.run(["git", "-C", str(clone), "push", "origin", "main"], check=True, capture_output=True, text=True)
        expected_commit = subprocess.run(
            ["git", "-C", str(clone), "rev-parse", "HEAD"], check=True, capture_output=True, text=True
        ).stdout.strip()

        self.admin.update_repo_auto_pull("demo", enabled=True, interval_minutes=60)
        scheduler = RepoRefreshScheduler(self.admin, on_refresh=None)
        now = datetime.now(timezone.utc)
        scheduler.run_due_once(now=now)
        results = scheduler.run_due_once(now=now + timedelta(hours=1, minutes=1))

        self.assertEqual(len(results), 1)
        self.assertTrue(results[0].ok)
        self.assertEqual(self.admin.current_commit(self.repo_one), expected_commit)

    def test_load_config_reads_repo_auto_pull_fields(self) -> None:
        config = load_config(self.config_path)
        repo = config.require_repo("demo")

        self.assertTrue(repo.auto_pull_enabled)
        self.assertEqual(repo.auto_pull_interval_minutes, 60)

    def test_read_audit_entries_filters_by_day(self) -> None:
        today = datetime.now(timezone.utc).date().isoformat()
        path = self.audit_dir / f"audit-{today}.jsonl"
        payloads = [
            {"ts": f"{today}T01:02:03+00:00", "tool": "list_repos", "repo": "demo", "user": "admin", "metadata": {"count": 1}},
            {"ts": f"{today}T02:02:03+00:00", "tool": "admin_switch_branch", "repo": "demo", "user": "admin", "metadata": {"branch": "main"}},
        ]
        path.write_text("\n".join(json.dumps(item) for item in payloads) + "\n", encoding="utf-8")

        entries = self.admin.read_audit_entries(today)

        self.assertEqual(len(entries), 2)
        self.assertEqual(entries[0]["tool"], "admin_switch_branch")
        self.assertEqual(self.admin.list_audit_dates(), [today])

    def test_load_config_allows_empty_repo_set_for_admin_bootstrap(self) -> None:
        empty_config = self.root / "empty-repolens.toml"
        empty_config.write_text(
            f"""
[audit]
enabled = true
path = "{self.audit_dir / 'audit-%Y-%m-%d.jsonl'}"

[admin]
password = "1234567890"
""".strip()
            + "\n",
            encoding="utf-8",
        )

        config = load_config(empty_config)

        self.assertEqual(config.repos, {})

    def test_http_admin_boots_with_empty_repo_set(self) -> None:
        if create_http_app is None or TestClient is None:
            self.skipTest("starlette is not installed in the current environment")
        empty_config = self.root / "empty-http-repolens.toml"
        empty_config.write_text(
            f"""
[audit]
enabled = true
path = "{self.audit_dir / 'audit-%Y-%m-%d.jsonl'}"

[admin]
password = "1234567890"
""".strip()
            + "\n",
            encoding="utf-8",
        )

        app = create_http_app(empty_config, host="127.0.0.1", port=18765)

        with TestClient(app) as client:
            response = client.get("/admin/login")
            self.assertEqual(response.status_code, 200)
            self.assertIn("管理员登录", response.text)

    def test_http_admin_login_flow_works_with_auth_disabled(self) -> None:
        if create_http_app is None or TestClient is None:
            self.skipTest("starlette is not installed in the current environment")
        app = create_http_app(self.config_path, host="127.0.0.1", port=18765)

        with TestClient(app) as client:
            login_page = client.get("/admin/login")
            self.assertEqual(login_page.status_code, 200)
            self.assertIn("管理员登录", login_page.text)

            dashboard = client.get("/admin", follow_redirects=False)
            self.assertEqual(dashboard.status_code, 303)
            self.assertEqual(dashboard.headers["location"], "/admin/login")

            logged_in = client.post("/admin/login", data={"password": "1234567890"}, follow_redirects=False)
            self.assertEqual(logged_in.status_code, 303)
            self.assertEqual(logged_in.headers["location"], "/admin")

    def test_http_local_auth_login_issues_authorization_code(self) -> None:
        if create_http_app is None or TestClient is None:
            self.skipTest("starlette is not installed in the current environment")
        self.admin.add_auth_user(name="张三", phone="13800138000")
        self.config_path.write_text(
            self.config_path.read_text(encoding="utf-8")
            + """

[auth]
enabled = true
base_url = "http://localhost:18765"
issuer = "http://localhost:18765"
session_secret = "session-secret"
signing_key = "signing-secret"
sqlite_path = "auth.db"
require_https = false

[[auth.clients]]
client_id = "claude-remote"
client_secret = "client-secret"
name = "Claude Remote MCP"
redirect_uris = ["https://claude.ai/api/mcp/auth_callback"]
scopes = ["repolens.read"]
""".strip()
            + "\n",
            encoding="utf-8",
        )

        app = create_http_app(self.config_path, host="127.0.0.1", port=18765)

        with TestClient(app) as client:
            authorize = client.get(
                "/authorize",
                params={
                    "response_type": "code",
                    "client_id": "claude-remote",
                    "redirect_uri": "https://claude.ai/api/mcp/auth_callback",
                    "scope": "repolens.read",
                    "state": "client-state-1",
                },
                follow_redirects=False,
            )
            self.assertEqual(authorize.status_code, 303)
            self.assertIn("/auth/login?state=", authorize.headers["location"])

            login_page = client.get(authorize.headers["location"])
            self.assertEqual(login_page.status_code, 200)
            self.assertIn("用户验证", login_page.text)

            signed_state = authorize.headers["location"].split("state=", 1)[1]
            logged_in = client.post(
                "/auth/login",
                data={"state": signed_state, "name": "张三", "phone": "13800138000"},
                follow_redirects=False,
            )
            self.assertEqual(logged_in.status_code, 302)
            self.assertIn("https://claude.ai/api/mcp/auth_callback?code=", logged_in.headers["location"])
            self.assertIn("state=client-state-1", logged_in.headers["location"])


if __name__ == "__main__":
    unittest.main()
