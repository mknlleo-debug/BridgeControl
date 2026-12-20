import importlib.util
import json
import pathlib
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("bridge", ROOT / "pc" / "bridge.py")
bridge = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(bridge)

API_KEY = "sk-test-1234567890abcd"
BOT_TOKEN = "123456789:AAtest-token-1234567890xyz"


class FakeHandler(bridge.Handler):
    """Handler methods without a socket: capture JSON replies."""

    def __init__(self, local=False, csrf=False, ip="192.168.1.20"):
        self.local = local
        self.csrf = csrf
        self.ip = ip
        self.replies = []

    def is_local_client(self):
        return self.local

    def local_action_allowed(self):
        return self.local and self.csrf

    def client_ip(self):
        return self.ip

    def send_json(self, obj, code=200):
        self.replies.append((code, obj))


class ProviderTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        base = pathlib.Path(self.tmp.name)
        self.old = {name: getattr(bridge, name) for name in (
            "PROVIDERS_PATH", "GEMINI_KEY_PATH", "LOG_DIR",
            "AUDIT_PATH", "ERROR_PATH", "LAST_INPUT")}
        bridge.PROVIDERS_PATH = str(base / "providers.json")
        bridge.GEMINI_KEY_PATH = str(base / "gemini.key")
        bridge.LOG_DIR = str(base / "logs")
        bridge.AUDIT_PATH = str(base / "logs" / "audit.log")
        bridge.ERROR_PATH = str(base / "logs" / "errors.log")
        bridge.LAST_INPUT = [0.0]
        bridge.SCREEN["on"] = False
        self.phone = {"id": "phone1", "name": "Phone", "mode": "full"}
        self.local = {"id": "local", "name": "PC (local)", "mode": "full"}

    def tearDown(self):
        for name, value in self.old.items():
            setattr(bridge, name, value)
        self.tmp.cleanup()

    def save(self, data, **kw):
        return bridge.provider_update(data, who="test", **kw)

    def test_mask_secret(self):
        self.assertEqual(bridge.mask_secret(""), "")
        self.assertEqual(bridge.mask_secret(None), "")
        self.assertEqual(bridge.mask_secret("abc"), "••••")
        self.assertEqual(bridge.mask_secret("abcd"), "••••")
        self.assertEqual(bridge.mask_secret(API_KEY), "••••abcd")
        self.assertNotIn("1234567890", bridge.mask_secret(API_KEY))

    def test_defaults_and_validation_all_platforms(self):
        cfg = self.save({"platform": "offline"})
        self.assertEqual(cfg["platform"], "offline")

        cfg = self.save({"platform": "telegram", "bot_name": " my_bot ",
                         "bot_token": " " + BOT_TOKEN + " ",
                         "allowed_chat_id": "-1001234567890"})
        self.assertEqual(cfg["bot_name"], "my_bot")
        self.assertEqual(cfg["bot_token"], BOT_TOKEN)

        for platform, base_url, model in (
                ("gemini", "https://generativelanguage.googleapis.com/v1beta",
                 "gemini-3.5-flash-lite"),
                ("openai", "https://api.openai.com/v1", "gpt-4o-mini"),
                ("anthropic", "https://api.anthropic.com/v1",
                 "claude-3-5-sonnet-latest"),
                ("deepseek", "https://api.deepseek.com", "deepseek-chat"),
                ("openrouter", "https://openrouter.ai/api/v1",
                 "openai/gpt-4o-mini"),
                ("claude", "https://api.anthropic.com/v1",
                 "claude-3-5-sonnet-latest")):
            with self.subTest(platform=platform):
                cfg = self.save({"platform": platform, "api_key": API_KEY})
                self.assertEqual(cfg["base_url"], base_url)
                self.assertEqual(cfg["model"], model)

        cfg = self.save({"platform": "custom",
                         "base_url": "http://127.0.0.1:11434/v1/",
                         "model": "local-model"})
        self.assertEqual(cfg["base_url"], "http://127.0.0.1:11434/v1")
        cfg = self.save({"platform": "custom",
                         "base_url": "http://192.168.1.50:8080/v1",
                         "model": "lan-model", "api_key": API_KEY})
        self.assertEqual(cfg["model"], "lan-model")

    def test_validation_rejections_never_echo_secrets(self):
        bad = [
            {"platform": "nope"},
            {"platform": "telegram", "allowed_chat_id": "-1001"},
            {"platform": "telegram", "bot_token": BOT_TOKEN},
            {"platform": "telegram", "bot_token": BOT_TOKEN,
             "allowed_chat_id": "not-a-number"},
            {"platform": "telegram", "bot_token": BOT_TOKEN,
             "allowed_chat_id": "0"},
            {"platform": "telegram", "bot_token": BOT_TOKEN,
             "allowed_chat_id": "-1001", "bot_name": "x" * 65},
            {"platform": "gemini"},
            {"platform": "openai", "api_key": API_KEY,
             "base_url": "http://api.example.com/v1"},
            {"platform": "openai", "api_key": API_KEY,
             "base_url": "https://user:pass@api.example.com/v1"},
            {"platform": "openai", "api_key": API_KEY,
             "base_url": "https://api.example.com/v1?key=" + API_KEY},
            {"platform": "custom", "model": "m"},
            {"platform": "custom", "base_url": "https://example.com/v1"},
            {"platform": "custom", "base_url": "http://8.8.8.8/v1",
             "model": "m"},
            {"platform": "custom", "base_url": "ftp://example.com/v1",
             "model": "m"},
            {"platform": "claude", "api_key": API_KEY, "model": "has space"},
            {"platform": "claude", "api_key": API_KEY, "model": "x" * 129},
            {"platform": "openrouter", "api_key": "has space in key"},
            {"platform": "offline", "sync_keys_with_phone": "yes"},
        ]
        for data in bad:
            with self.subTest(data={k: "..." for k in data}):
                with self.assertRaises(ValueError) as ctx:
                    bridge.provider_merge(bridge.provider_blank(), data)
                self.assertNotIn(API_KEY, str(ctx.exception))
                self.assertNotIn(BOT_TOKEN, str(ctx.exception))

    def test_get_never_leaks_and_post_preserve_clear(self):
        pc = FakeHandler(local=True, csrf=True)
        pc.handle_providers_post(self.local, {
            "platform": "gemini", "api_key": API_KEY,
            "bot_token": BOT_TOKEN, "sync_keys_with_phone": True})
        self.assertEqual(pc.replies[-1][0], 200)
        self.assertNotIn(API_KEY, json.dumps(pc.replies[-1][1]))
        self.assertNotIn(BOT_TOKEN, json.dumps(pc.replies[-1][1]))
        public = pc.replies[-1][1]["providers"]
        self.assertTrue(public["api_key_set"])
        self.assertEqual(public["api_key_hint"], "••••abcd")
        self.assertTrue(public["bot_token_set"])

        # GET as the PC page and as a paired phone: hints only.
        for handler, client in ((FakeHandler(local=True, csrf=True),
                                 self.local),
                                (FakeHandler(local=False), self.phone)):
            handler.handle_providers_get(client)
            code, body = handler.replies[-1]
            self.assertEqual(code, 200)
            dumped = json.dumps(body)
            self.assertNotIn(API_KEY, dumped)
            self.assertNotIn(BOT_TOKEN, dumped)

        # Partial update with blank secrets preserves both keys.
        pc.handle_providers_post(self.local, {
            "model": "gemini-3.5-flash-lite", "api_key": "  ",
            "bot_token": ""})
        self.assertEqual(pc.replies[-1][0], 200)
        stored = bridge.provider_load()
        self.assertEqual(stored["api_key"], API_KEY)
        self.assertEqual(stored["bot_token"], BOT_TOKEN)
        self.assertTrue(stored["sync_keys_with_phone"])

        # Clear keys wipes both, platform stays selected.
        pc.handle_providers_post(self.local, {"clear_keys": True})
        self.assertEqual(pc.replies[-1][0], 200)
        stored = bridge.provider_load()
        self.assertEqual(stored["api_key"], "")
        self.assertEqual(stored["bot_token"], "")
        self.assertEqual(stored["platform"], "gemini")
        self.assertFalse(pc.replies[-1][1]["providers"]["api_key_set"])

    def test_post_auth(self):
        # Local without the page CSRF token: refused, nothing saved.
        handler = FakeHandler(local=True, csrf=False)
        handler.handle_providers_post(self.local, {
            "platform": "openai", "api_key": API_KEY})
        self.assertEqual(handler.replies[-1][0], 403)
        self.assertEqual(bridge.provider_load()["api_key"], "")

        # Unpaired: 401. Any paired phone (even full): 403, PC page only (C6).
        handler = FakeHandler(local=False)
        handler.handle_providers_post(None, {"platform": "offline"})
        self.assertEqual(handler.replies[-1][0], 401)
        handler.handle_providers_post(
            {"id": "p2", "name": "Reader", "mode": "read"},
            {"platform": "offline"})
        self.assertEqual(handler.replies[-1][0], 403)
        handler.handle_providers_post(self.phone, {
            "platform": "openai", "api_key": API_KEY})
        self.assertEqual(handler.replies[-1][0], 403)

    def test_sync_auth_and_flag(self):
        self.save({"platform": "openai", "api_key": API_KEY,
                   "sync_keys_with_phone": False})
        phone = FakeHandler(local=False)

        # The PC page itself may not use the sync route.
        pc = FakeHandler(local=True, csrf=True)
        pc.handle_providers_sync(self.local, {"direction": "pull"})
        self.assertEqual(pc.replies[-1][0], 403)
        # Unpaired: refused.
        phone.handle_providers_sync(None, {"direction": "pull"})
        self.assertEqual(phone.replies[-1][0], 403)
        # Public address: refused even for a paired phone.
        public_ip = FakeHandler(local=False, ip="8.8.8.8")
        public_ip.handle_providers_sync(self.phone, {"direction": "pull"})
        self.assertEqual(public_ip.replies[-1][0], 403)

        # Sync off: pull carries no secrets.
        phone.handle_providers_sync(self.phone, {"direction": "pull"})
        code, body = phone.replies[-1]
        self.assertEqual(code, 200)
        self.assertFalse(body["secrets_included"])
        # Withheld secret travels as a masked hint, never the real key.
        self.assertEqual(body["config"]["api_key"], "••••abcd")
        self.assertEqual(body["provider"]["api_key"], "••••abcd")
        self.assertNotIn(API_KEY, json.dumps(body))

        # Sync off: push applies non-secret fields, ignores secrets, and
        # cannot flip the sync flag on for itself.
        phone.handle_providers_sync(self.phone, {
            "direction": "push",
            "config": {"platform": "openai", "model": "gpt-4o",
                       "api_key": "sk-other-999988887777",
                       "updated_at": bridge.provider_load()["updated_at"] + 1000,
                       "sync_keys_with_phone": True}})
        code, body = phone.replies[-1]
        self.assertEqual(code, 200)
        self.assertTrue(body["secrets_ignored"])
        stored = bridge.provider_load()
        self.assertEqual(stored["model"], "gpt-4o")
        self.assertEqual(stored["api_key"], API_KEY)
        self.assertFalse(stored["sync_keys_with_phone"])

        # Owner turns sync on (PC page route): pull now includes the key,
        # push applies a new one, and the reply still never echoes it.
        self.save({"sync_keys_with_phone": True})
        phone.handle_providers_sync(self.phone, {"direction": "pull"})
        code, body = phone.replies[-1]
        self.assertTrue(body["secrets_included"])
        self.assertEqual(body["config"]["api_key"], API_KEY)

        new_key = "sk-newkey-555544443333"
        phone.handle_providers_sync(self.phone, {
            "direction": "push", "config": {"api_key": new_key,
                "updated_at": bridge.provider_load()["updated_at"] + 1000}})
        code, body = phone.replies[-1]
        self.assertEqual(code, 200)
        self.assertTrue(body["secrets_applied"])
        self.assertEqual(body["winner"], "phone")
        # The winning config carries the raw key back to the paired
        # phone (sync on); the redacted providers object never does.
        self.assertEqual(body["config"]["api_key"], new_key)
        self.assertNotIn(new_key, json.dumps(body["providers"]))
        self.assertEqual(bridge.provider_load()["api_key"], new_key)

        # Tailscale-range address is a private link too.
        tail = FakeHandler(local=False, ip="100.101.102.103")
        tail.handle_providers_sync(self.phone, {"direction": "pull"})
        self.assertEqual(tail.replies[-1][0], 200)

    def test_masked_secrets_never_overwrite_and_stale_push_loses(self):
        self.save({"platform": "openai", "api_key": API_KEY,
                   "bot_token": BOT_TOKEN, "sync_keys_with_phone": True})
        # Masked hints pushed back (either mask style) keep real secrets.
        cfg = self.save({"api_key": "••••abcd", "bot_token": "***xyz"})
        self.assertEqual(cfg["api_key"], API_KEY)
        self.assertEqual(cfg["bot_token"], BOT_TOKEN)

        # Phone shape: fields top-level and under config, source phone,
        # no direction. A stale updated_at loses to the PC config.
        stored = bridge.provider_load()
        self.assertIsInstance(stored["updated_at"], int)
        phone = FakeHandler(local=False)
        stale = {"platform": "claude", "api_key": "sk-stale-111122223333",
                 "sync_keys_with_phone": True,
                 "updated_at": stored["updated_at"] - 60000,
                 "source": "phone"}
        stale["config"] = dict(stale)
        phone.handle_providers_sync(self.phone, stale)
        code, body = phone.replies[-1]
        self.assertEqual(code, 200)
        self.assertEqual(body["winner"], "pc")
        self.assertEqual(body["config"]["platform"], "openai")
        self.assertEqual(body["config"]["api_key"], API_KEY)
        self.assertEqual(bridge.provider_load()["platform"], "openai")
        self.assertEqual(bridge.provider_load()["api_key"], API_KEY)

        # A fresh phone push wins and its timestamp is kept as a floor.
        fresh_at = stored["updated_at"] + 60000
        fresh = {"platform": "claude", "api_key": "sk-fresh-444455556666",
                 "sync_keys_with_phone": True, "updated_at": fresh_at,
                 "source": "phone"}
        fresh["config"] = dict(fresh)
        phone.handle_providers_sync(self.phone, fresh)
        code, body = phone.replies[-1]
        self.assertEqual(code, 200)
        self.assertEqual(body["winner"], "phone")
        self.assertEqual(bridge.provider_load()["platform"], "claude")
        self.assertGreaterEqual(bridge.provider_load()["updated_at"],
                                fresh_at)

    def test_secrets_scrubbed_from_logs(self):
        self.save({"platform": "telegram", "bot_token": BOT_TOKEN,
                   "allowed_chat_id": "-1001234567890",
                   "api_key": API_KEY})
        scrubbed = bridge.gemini_scrub(
            "key=%s token=%s" % (API_KEY, BOT_TOKEN))
        self.assertNotIn(API_KEY, scrubbed)
        self.assertNotIn(BOT_TOKEN, scrubbed)
        bridge.audit("test line with %s" % API_KEY)
        bridge.err("test error with %s" % BOT_TOKEN,
                   ValueError("boom " + API_KEY))
        audit_text = pathlib.Path(bridge.AUDIT_PATH).read_text(
            encoding="utf-8")
        error_text = pathlib.Path(bridge.ERROR_PATH).read_text(
            encoding="utf-8")
        self.assertNotIn(API_KEY, audit_text)
        self.assertNotIn(BOT_TOKEN, error_text)
        self.assertNotIn(API_KEY, error_text)
        self.assertTrue(bridge.is_secret_path(
            "C:\\BridgeControl\\providers.json"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
