from pathlib import Path
import tempfile
import unittest

from repolens.auth.feishu import explain_stored_fields, normalize_feishu_profile
from repolens.auth.store import AuthStore
from repolens.auth.tokens import TokenManager
from repolens.config import AuthConfig


class AuthStoreTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "auth.db"
        self.store = AuthStore(self.path)
        self.store.initialize()

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_upsert_user_persists_identity(self) -> None:
        user = self.store.upsert_user(
            provider="feishu",
            provider_user_id="ou_123",
            name="Alice",
            email="alice@example.com",
            avatar_url="https://example.com/avatar.png",
            phone=None,
            tenant_key="tenant-1",
            raw_profile_json='{"open_id":"ou_123"}',
        )

        loaded = self.store.get_user(user.user_id)
        self.assertIsNotNone(loaded)
        self.assertEqual(loaded.email, "alice@example.com")
        self.assertEqual(loaded.provider_user_id, "ou_123")


class TokenManagerTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "auth.db"
        self.store = AuthStore(self.path)
        self.store.initialize()
        self.user = self.store.upsert_user(
            provider="feishu",
            provider_user_id="ou_123",
            name="Alice",
            email="alice@example.com",
            avatar_url=None,
            phone=None,
            tenant_key=None,
            raw_profile_json="{}",
        )
        self.manager = TokenManager(
            issuer="https://repolens.example.com",
            audience="https://repolens.example.com/mcp",
            signing_key="secret-signing-key",
            access_ttl_seconds=60,
            refresh_ttl_seconds=3600,
            store=self.store,
        )

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_issue_and_verify_access_token(self) -> None:
        token = self.manager.issue_access_token(self.user, "claude-remote", "repolens.read")
        claims = self.manager.verify_access_token(token)

        self.assertEqual(claims.sub, self.user.user_id)
        self.assertEqual(claims.client_id, "claude-remote")
        self.assertEqual(claims.aud, "https://repolens.example.com/mcp")

    def test_refresh_token_rotation_revokes_old_token(self) -> None:
        refresh_token, _ = self.manager.issue_refresh_token(self.user, "claude-remote", "repolens.read")
        record = self.manager.rotate_refresh_token(refresh_token)

        self.assertEqual(record.user_id, self.user.user_id)
        with self.assertRaises(ValueError):
            self.manager.rotate_refresh_token(refresh_token)


class FeishuProfileMappingTest(unittest.TestCase):
    def test_phone_is_not_stored_by_default(self) -> None:
        config = AuthConfig(enabled=True, collect_fields=("name", "email", "avatar_url"), phone_storage="disabled")
        profile = normalize_feishu_profile(
            {
                "data": {
                    "open_id": "ou_123",
                    "name": "Alice",
                    "email": "alice@example.com",
                    "mobile": "13800138000",
                }
            },
            config,
        )

        self.assertIsNone(profile["phone"])
        self.assertFalse(explain_stored_fields(config)["stores_phone"])

    def test_phone_can_be_masked_when_enabled(self) -> None:
        config = AuthConfig(enabled=True, collect_fields=("name", "email", "phone"), phone_storage="masked")
        profile = normalize_feishu_profile(
            {
                "data": {
                    "open_id": "ou_123",
                    "name": "Alice",
                    "email": "alice@example.com",
                    "mobile": "13800138000",
                }
            },
            config,
        )

        self.assertEqual(profile["phone"], "*******8000")
        self.assertTrue(explain_stored_fields(config)["stores_phone"])


if __name__ == "__main__":
    unittest.main()
