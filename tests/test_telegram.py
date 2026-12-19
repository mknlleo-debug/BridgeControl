import importlib.util
import os
import pathlib
import shutil
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("bridge", ROOT / "pc" / "bridge.py")
bridge = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(bridge)


class TelegramTests(unittest.TestCase):
    def test_java_logic_authorization_routing_dedupe_redaction(self):
        javac = shutil.which("javac") or str(
            pathlib.Path.home() / "tools" / "jdk17" / "bin" / "javac")
        java = shutil.which("java") or str(
            pathlib.Path.home() / "tools" / "jdk17" / "bin" / "java")
        if not pathlib.Path(javac).exists() or not pathlib.Path(java).exists():
            self.skipTest("JDK not available for TelegramLogic harness")
        logic = (ROOT / "android" / "src" / "com" / "bridgecontrol"
                 / "app" / "TelegramLogic.java")
        harness = ROOT / "tests" / "java" / "TelegramLogicTest.java"
        with tempfile.TemporaryDirectory() as tmp:
            subprocess.run(
                [javac, "-encoding", "UTF-8", "-d", tmp,
                 str(logic), str(harness)],
                check=True, capture_output=True, text=True)
            out = subprocess.run(
                [java, "-cp", tmp, "TelegramLogicTest"],
                check=True, capture_output=True, text=True)
        self.assertIn("TelegramLogicTest OK", out.stdout)

    def test_polling_is_android_only_and_board_optional(self):
        android = ROOT / "android" / "src" / "com" / "bridgecontrol" / "app"
        poll = (android / "PollService.java").read_text(encoding="utf-8")
        client = (android / "TelegramClient.java").read_text(encoding="utf-8")
        main = (android / "MainActivity.java").read_text(encoding="utf-8")
        pc = (ROOT / "pc" / "bridge.py").read_text(encoding="utf-8")
        web = (ROOT / "pc" / "web" / "index.html").read_text(encoding="utf-8")

        self.assertIn('body.put("timeout", 25)', client)
        self.assertIn('"getUpdates"', client)
        self.assertIn('"sendMessage"', client)
        self.assertIn('"sendPhoto"', client)
        self.assertNotIn("getUpdates", pc)
        self.assertNotIn("api.telegram.org", pc)
        self.assertIn("telegramEligible", poll)
        self.assertIn("incrementTelegramIgnoredUnauthorized", poll)
        self.assertIn("saveTelegramHandled", poll)
        self.assertIn('"/api/exec"', poll)
        self.assertIn('"/api/screen/ask"', poll)
        self.assertIn('"/api/visual/stop"', poll)
        self.assertIn('"/api/stop"', poll)
        self.assertIn("Enable Telegram Listening", main)
        self.assertIn("تشغيل استقبال تيليجرام", main)
        self.assertIn("Board (Optional / Advanced)", main)
        self.assertIn("polling runs on the paired Android phone", web)
        self.assertNotIn("workers" + ".dev", main + poll + client + pc + web)

    def test_token_never_logged_by_telegram_code(self):
        android = ROOT / "android" / "src" / "com" / "bridgecontrol" / "app"
        for name in ("TelegramClient.java", "TelegramLogic.java",
                     "PollService.java", "Store.java"):
            text = (android / name).read_text(encoding="utf-8")
            self.assertNotIn("Log.", text, name)
            self.assertNotIn("System.out", text, name)
        client = (android / "TelegramClient.java").read_text(encoding="utf-8")
        self.assertIn("TelegramLogic.safeError", client)
        self.assertIn("TelegramLogic.redact", client)

    def test_new_platforms_keep_existing_ones(self):
        self.assertEqual(bridge.VERSION, "1.74.0")
        for platform in ("offline", "telegram", "gemini", "openai",
                         "anthropic", "deepseek", "openrouter", "claude",
                         "custom"):
            self.assertIn(platform, bridge.PROVIDER_PLATFORMS)
        self.assertEqual(
            bridge.PROVIDER_DEFAULTS["anthropic"]["base_url"],
            "https://api.anthropic.com/v1")
        self.assertEqual(
            bridge.PROVIDER_DEFAULTS["deepseek"]["model"], "deepseek-chat")


if __name__ == "__main__":
    unittest.main()
