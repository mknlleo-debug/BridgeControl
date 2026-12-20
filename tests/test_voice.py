import importlib.util
import pathlib
import time
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("bridge", ROOT / "pc" / "bridge.py")
bridge = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(bridge)


class FakeHandler(bridge.Handler):
    def __init__(self, local=False):
        self.local = local
        self.replies = []

    def is_local_client(self):
        return self.local

    def local_action_allowed(self):
        return self.local

    def send_json(self, obj, code=200):
        self.replies.append((code, obj))


class VoiceSourceTests(unittest.TestCase):
    """Voice tasks use the same PC-approval pipeline as typed tasks."""

    def setUp(self):
        self.old_audit = bridge.audit
        bridge.audit = lambda line: None
        bridge.SCREEN.update({"on": False, "control": False})
        with bridge.VISUAL_LOCK:
            bridge.VISUAL.update({
                "state": "idle", "session": "", "client_id": "",
                "client_name": "", "task": "", "mode": "guide", "step": 0,
                "max_steps": 30, "minutes": 15, "requested_at": 0,
                "started_at": 0, "until": 0, "last_activity": time.time(),
                "last_action_at": 0, "last_action": "", "log": [],
                "result": "", "error": "", "pending": None,
            })
        self.phone = {"id": "phone1", "name": "Phone", "mode": "full"}

    def tearDown(self):
        bridge.audit = self.old_audit

    def test_voice_request_waits_for_pc_approval(self):
        h = FakeHandler(local=False)
        h.handle_visual_request(self.phone, {
            "task": "افتح المفكرة", "mode": "drive",
            "source": "voice", "voice_lang": "ar-EG",
        })
        self.assertEqual(h.replies[-1][0], 200)
        self.assertEqual(h.replies[-1][1]["state"], "waiting_approval")
        pub = bridge.visual_public()
        self.assertEqual(pub["source"], "voice")
        self.assertEqual(pub["mode"], "drive")

    def test_unknown_source_falls_back_to_typed(self):
        h = FakeHandler(local=False)
        h.handle_visual_request(self.phone, {
            "task": "open notepad", "mode": "guide",
            "source": "shell", "voice_lang": "xx-YY",
        })
        self.assertEqual(h.replies[-1][0], 200)
        self.assertEqual(bridge.visual_public()["source"], "typed")

    def test_version_is_voice_release(self):
        self.assertEqual(bridge.VERSION, "1.75.6")

    def test_voice_logic_java(self):
        import shutil, subprocess, tempfile
        javac = shutil.which("javac"); java = shutil.which("java")
        if not javac or not java:
            self.skipTest("no JDK")
        with tempfile.TemporaryDirectory() as d:
            src = ROOT / "android" / "src" / "com" / "bridgecontrol" / "app" / "VoiceLogic.java"
            test = ROOT / "tests" / "java" / "VoiceLogicTest.java"
            subprocess.run([javac, "-encoding", "UTF-8", "-d", d,
                            str(src), str(test)], check=True)
            out = subprocess.run([java, "-cp", d, "VoiceLogicTest"],
                                 check=True, capture_output=True, text=True)
            self.assertIn("VoiceLogicTest OK", out.stdout)


if __name__ == "__main__":
    unittest.main()
