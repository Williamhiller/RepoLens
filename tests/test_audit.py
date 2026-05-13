from datetime import datetime, timezone
from pathlib import Path
import json
import tempfile
import unittest

from repolens.audit import AuditEvent, AuditLogger
from repolens.config import load_config


class AuditLoggerTest(unittest.TestCase):
    def test_record_uses_strftime_path_template(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            logger = AuditLogger(root / "audit-%Y-%m-%d.jsonl")

            logger.record(AuditEvent(tool="read_snippet", repo="demo"))

            expected = root / f"audit-{datetime.now(timezone.utc):%Y-%m-%d}.jsonl"
            self.assertTrue(expected.exists())
            payload = json.loads(expected.read_text(encoding="utf-8").strip())
            self.assertEqual(payload["tool"], "read_snippet")
            self.assertEqual(payload["repo"], "demo")

    def test_record_keeps_static_path_when_no_template_tokens_present(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            path = Path(tmpdir) / "audit.jsonl"
            logger = AuditLogger(path)

            logger.record(AuditEvent(tool="find_files"))

            self.assertTrue(path.exists())
            payload = json.loads(path.read_text(encoding="utf-8").strip())
            self.assertEqual(payload["tool"], "find_files")


class AuditConfigTest(unittest.TestCase):
    def test_load_config_uses_daily_audit_path_by_default(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            config_path = root / "repolens.toml"
            repo_root = root / "repo"
            repo_root.mkdir()
            config_path.write_text(
                """
[repos.demo]
root = "repo"
""".strip(),
                encoding="utf-8",
            )

            config = load_config(config_path)

            self.assertEqual(config.audit.path.resolve(), (root / "logs" / "audit-%Y-%m-%d.jsonl").resolve())
