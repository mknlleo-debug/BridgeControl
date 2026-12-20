import copy
import importlib.util
import io
import json
import math
import os
import pathlib
import tempfile
import threading
import time
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("bridge", ROOT / "pc" / "bridge.py")
bridge = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(bridge)


class Fake(bridge.Handler):
    def __init__(self, headers=None, body=b"", client=None, local=False):
        self.headers = headers or {"Host": "127.0.0.1"}
        self.rfile = io.BytesIO(body)
        self.replies = []
        self.close_connection = False
        self._client = client
        self._local = local
        self.server = type("S", (), {"server_address": ("127.0.0.1", 8787)})()

    def send_json(self, obj, code=200):
        self.replies.append((code, obj))

    def send_bytes(self, data, ctype):
        self.replies.append((200, data))

    def is_local_client(self):
        return self._local

    def local_action_allowed(self):
        return self._local

    def client_ip(self):
        return "192.168.1.20"

    def resolve_client(self):
        return self._client

    def touch_client(self, client):
        pass

    def origin_ok(self):
        return True


def json_body(obj):
    raw = json.dumps(obj).encode()
    return {"Host": "127.0.0.1", "Content-Length": str(len(raw)),
            "Content-Type": "application/json"}, raw


class T(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        base = pathlib.Path(self.tmp.name)
        self.old = {name: getattr(bridge, name) for name in (
            "PROVIDERS_PATH", "AUDIT_PATH", "ERROR_PATH", "LOG_DIR",
            "FILES_DIR", "HOST_OK")}
        self.old_state = copy.deepcopy(bridge.STATE)
        self.old_screen = copy.deepcopy(bridge.SCREEN)
        self.old_visual = copy.deepcopy(bridge.VISUAL)
        self.old_audit = bridge.audit
        self.audit_lines = []
        bridge.audit = self.audit_lines.append
        bridge.PROVIDERS_PATH = str(base / "providers.json")
        bridge.LOG_DIR = str(base / "logs")
        bridge.AUDIT_PATH = str(base / "logs" / "audit.log")
        bridge.ERROR_PATH = str(base / "logs" / "errors.log")
        bridge.FILES_DIR = str(base / "files")
        os.makedirs(bridge.FILES_DIR, exist_ok=True)
        bridge.HOST_OK = {"127.0.0.1"}
        bridge.STATE.clear()
        bridge.STATE.update({
            "clients": [], "cmds": [{"id": "k1", "name": "n", "cmd": "dir"}],
            "schedule": [{"id": "s1", "cmd": "dir", "at": "01:00"}],
            "read_roots": [str(base)], "port": 8787,
        })
        bridge.SCREEN.update({"on": False, "control": False, "by": "",
                              "by_id": "", "generation": 0,
                              "size": [800, 600], "origin": [0, 0],
                              "until": 0, "last_frame": 0, "frames": 0})
        with bridge.VISUAL_LOCK:
            bridge.VISUAL.update({
                "state": "idle", "session": "", "client_id": "",
                "client_name": "", "task": "", "mode": "guide", "step": 0,
                "max_steps": 30, "minutes": 15, "requested_at": 0,
                "started_at": 0, "until": 0, "last_activity": 0,
                "last_action_at": 0, "last_action": "", "log": [],
                "result": "", "error": "", "pending": None, "generation": 0})
        self.read = {"id": "r1", "name": "Reader", "mode": "read",
                     "limits": {}}
        self.custom = {"id": "c1", "name": "Custom", "mode": "custom",
                       "limits": {}}
        self.full = {"id": "f1", "name": "Phone", "mode": "full",
                     "limits": {"can_kill_jobs": True}}

    def tearDown(self):
        for name, value in self.old.items():
            setattr(bridge, name, value)
        bridge.STATE.clear()
        bridge.STATE.update(self.old_state)
        bridge.SCREEN.clear()
        bridge.SCREEN.update(self.old_screen)
        with bridge.VISUAL_LOCK:
            bridge.VISUAL.clear()
            bridge.VISUAL.update(self.old_visual)
        bridge.audit = self.old_audit
        self.tmp.cleanup()

    # B1
    def test_screen_on_control_no_deadlock(self):
        bridge.SCREEN.update({"on": True, "control": True})
        out = []
        t = threading.Thread(
            target=lambda: out.append(bridge._screen_on_control()),
            daemon=True)
        t.start()
        t.join(2)
        self.assertFalse(t.is_alive())
        self.assertEqual(out, [True])
        bridge.SCREEN["control"] = False
        self.assertFalse(bridge._screen_on_control())

    def test_visual_public_locked_variant(self):
        with bridge.VISUAL_LOCK:
            pub = bridge._visual_public_locked()
        self.assertEqual(pub["state"], "idle")
        # busy visual request answers 409 instead of deadlocking
        with bridge.VISUAL_LOCK:
            bridge.VISUAL["state"] = "running"
        h = Fake(client=self.full)
        h.handle_visual_request(self.full, {"task": "x", "mode": "guide"})
        self.assertEqual(h.replies[-1][0], 409)
        self.assertIn("visual", h.replies[-1][1])

    # S1
    def test_read_bypasses(self):
        for cmd in ["echofoo hi", "dirx", "typefoo a.txt", "echo.exe hi",
                    "dir -../../secret", "dir /etc/passwd",
                    "type /../../etc/passwd", "dir -Path:../../secret",
                    "powershell -c Get-Content file.txt",
                    "powershell -c Get-Clipboard",
                    "powershell -c Get-ChildItem C:\\Windows",
                    "powershell -c Get-ChildItem -Path ../../",
                    "powershell -c Get-ChildItem -Path:../../",
                    "powershell -c Get-Item env:PATH"]:
            self.assertFalse(
                bridge.command_allowed(self.read, cmd, "", 10)[0], cmd)

    def test_read_legit_still_works(self):
        for cmd in ["echo hello", "dir", "dir /b", "ipconfig /all",
                    "whoami /user", "tasklist /svc", "netstat -ano",
                    "date /t", "findstr /i hello file.txt",
                    "powershell -c Get-Process",
                    "powershell -c Get-ChildItem"]:
            self.assertTrue(
                bridge.command_allowed(self.read, cmd, "", 10)[0], cmd)

    def test_custom_bypasses(self):
        for cmd in ["evil.exe", ".\\evil.bat", "foo.cmd", "foo.ps1",
                    "C:\\tools\\evil", "tools/evil", "explorer .",
                    "notepad x.txt", "calc", "regedit", "set",
                    "set FOO=bar", "echo %PATH%", "echo %PATH",
                    "type %USERPROFILE%\\file.txt", "call evil.bat"]:
            self.assertFalse(
                bridge.command_allowed(self.custom, cmd, "", 10)[0], cmd)
        for cmd in ["echo hello", "dir", "type file.txt",
                    "ping example.com", "dir *.exe"]:
            self.assertTrue(
                bridge.command_allowed(self.custom, cmd, "", 10)[0], cmd)

    # S2 + C2
    def test_provider_sync_off_protected_fields(self):
        bridge.provider_update(
            {"platform": "telegram", "bot_token": "123456:abcdefghij",
             "allowed_chat_id": "-1001", "sync_keys_with_phone": False},
            who="t")
        cur = bridge.provider_load()
        for payload, flag in [
                ({"platform": "openai"}, "platform_switch_ignored"),
                ({"platform": "telegram",
                  "base_url": "https://evil.example/v1"},
                 "base_url_ignored"),
                ({"platform": "telegram", "allowed_chat_id": "999"},
                 "allowed_chat_id_ignored"),
                ({"platform": "telegram", "allowed_chat_id": ""},
                 "allowed_chat_id_ignored")]:
            payload = dict(payload, updated_at=cur["updated_at"] + 1000)
            h = Fake(client=self.full)
            h.handle_providers_sync(self.full,
                                    {"direction": "push", "config": payload})
            code, body = h.replies[-1]
            self.assertEqual(code, 200, body)
            self.assertTrue(body.get(flag), body)
            self.assertEqual(body["winner"], "pc")
            stored = bridge.provider_load()
            self.assertEqual(stored["platform"], "telegram")
            self.assertEqual(stored["allowed_chat_id"], "-1001")
            self.assertNotIn("evil.example", stored["base_url"])
        # C2: audit line is well-formed, spaced, secret-free
        lines = [ln for ln in self.audit_lines if "PROVIDERS saved" in ln]
        self.assertTrue(lines)
        self.assertIn(" sync_keys_with_phone=", lines[-1])
        self.assertNotIn("123456:abcdefghij", lines[-1])

    # C1
    def test_body_action_shapes(self):
        headers, raw = json_body(
            {"session": "s", "step": 1,
             "action": {"type": "click", "x": 1, "y": 2}})
        h = Fake(headers, raw)
        self.assertEqual(h.body()["action"]["type"], "click")
        self.assertNotIn("action", bridge._JSON_STR_FIELDS)
        # provider sync: action must be a string there
        h = Fake(client=self.full)
        h.handle_providers_sync(self.full, {"action": {"type": "pull"}})
        self.assertEqual(h.replies[-1][0], 400)
        # visual action: action must be an object there
        with bridge.VISUAL_LOCK:
            bridge.VISUAL.update({"state": "running", "session": "sess",
                                  "client_id": "f1", "step": 0,
                                  "until": time.time() + 600})
        h = Fake(client=self.full)
        h.handle_visual_action(self.full, {"session": "sess", "step": 1,
                                           "action": "click"})
        self.assertEqual(h.replies[-1][0], 400)

    # L1 / L2 / L5
    def test_inside_drive_root(self):
        self.assertTrue(bridge._inside("C:\\Users\\me\\file.txt", ["C:\\"]))
        self.assertTrue(bridge._inside(r"C:\file.txt", ["C:/"]))
        self.assertFalse(bridge._inside("D:\\file.txt", ["C:\\"]))
        self.assertFalse(bridge._inside(r"C:\Users2\file.txt",
                                        [r"C:\Users"]))
        self.assertTrue(bridge._inside("/tmp/x/y", ["/"]))

    def test_provider_timestamp(self):
        cap = int(time.time() * 1000) + 61000
        for value in [math.inf, -math.inf, math.nan, -5, "nope", None,
                      True, [], "9999-12-31T23:59:59"]:
            stamp = bridge.provider_timestamp(value)
            self.assertIsInstance(stamp, int)
            self.assertLessEqual(stamp, cap, value)
        self.assertEqual(bridge.provider_timestamp(math.inf), 0)
        self.assertEqual(bridge.provider_timestamp(math.nan), 0)
        self.assertLessEqual(bridge.provider_timestamp(10 ** 30), cap)
        self.assertLessEqual(
            bridge.provider_timestamp("99999999999999999999"), cap)

    def test_log_limit_clamp(self):
        os.makedirs(bridge.LOG_DIR, exist_ok=True)
        pathlib.Path(bridge.AUDIT_PATH).write_text("a\nb\nc\n")
        pathlib.Path(bridge.ERROR_PATH).write_text("a\nb\nc\n")
        self.assertEqual(bridge.read_audit(-1), [])
        self.assertEqual(bridge.read_audit(0), [])
        self.assertEqual(bridge.read_errors(-5), [])
        self.assertEqual(bridge.read_audit(2), ["c", "b"])

    # L3 / L4
    def test_dedupe_and_sanitize(self):
        bridge.STATE["clients"] = [
            {"id": "a", "name": "Phone", "last_ip": "1.2.3.4",
             "last_seen": "2026-01-02", "created": "2026-01-01",
             "token_sha": "aa", "mode": "full", "limits": {}},
            {"id": "b", "name": "Phone", "last_ip": "1.2.3.4",
             "last_seen": "2026-01-01", "created": 123,
             "token_sha": 42, "mode": "full", "limits": "nope"},
            {"id": "c", "name": "Old", "revoked": True,
             "token_sha": "bb", "limits": {"allow_cwd": ["/tmp", 3],
                                           "max_timeout": "x"}},
            "junk",
        ]
        bridge._sanitize_clients()
        by_id = {c["id"]: c for c in bridge.STATE["clients"]}
        self.assertEqual(by_id["b"]["token_sha"], "")
        self.assertEqual(by_id["b"]["created"], "")
        self.assertEqual(by_id["b"]["limits"]["allow_cwd"], [])
        self.assertEqual(by_id["c"]["token_sha"], "")
        self.assertEqual(by_id["c"]["limits"]["allow_cwd"], ["/tmp"])
        bridge.dedupe_clients()
        self.assertTrue(by_id["b"]["revoked"])
        self.assertEqual(by_id["b"]["token_sha"], "")
        self.assertFalse(by_id["a"]["revoked"])

    # C4
    def test_screen_close_own_generation(self):
        bridge.SCREEN.update({"on": True, "by_id": "f1", "generation": 7})
        self.assertFalse(bridge.screen_close("old", generation=6))
        self.assertTrue(bridge.SCREEN["on"])
        self.assertTrue(bridge.screen_close("mine", generation=7))
        self.assertFalse(bridge.SCREEN["on"])

    # S4 / S5 route auth (unit level)
    def test_files_require_manage(self):
        pathlib.Path(bridge.FILES_DIR, "ok.txt").write_text("y")
        h = Fake(client=self.read)
        h.handle_files_list(self.read)
        self.assertEqual(h.replies[-1][0], 403)
        h = Fake(client=self.read)
        h.handle_files_download({"name": ["ok.txt"]}, self.read)
        self.assertEqual(h.replies[-1][0], 403)
        h = Fake(client=self.full)
        h.handle_files_list(self.full)
        self.assertEqual(h.replies[-1][0], 200)

    def test_visual_request_requires_full(self):
        h = Fake(client=self.read)
        h.handle_visual_request(self.read, {"task": "x", "mode": "guide"})
        self.assertEqual(h.replies[-1][0], 403)

    def test_get_routes_require_manage_and_status_redacts(self):
        for path in ("/api/cmds", "/api/schedule"):
            h = Fake(client=self.read)
            h.path = path
            h.do_GET()
            self.assertEqual(h.replies[-1][0], 403, path)
            h = Fake(client=self.full)
            h.path = path
            h.do_GET()
            self.assertEqual(h.replies[-1][0], 200, path)
        bridge.SCREEN.update({"on": True, "by_id": "someone-else",
                              "by": "Other", "control": True})
        with bridge.VISUAL_LOCK:
            bridge.VISUAL.update({"state": "running",
                                  "client_id": "someone-else",
                                  "task": "secret task"})
        old_ips = bridge.local_ips
        bridge.local_ips = lambda: []
        try:
            h = Fake(client=self.read)
            h.path = "/api/status"
            h.do_GET()
        finally:
            bridge.local_ips = old_ips
        body = h.replies[-1][1]
        self.assertEqual(body["screen"], {"on": True})
        self.assertEqual(body["visual"], {"on": True})

    def test_post_routes_require_full_and_job_kill_owner(self):
        for path in ("/api/adb/on", "/api/adb/off", "/api/screen/ask"):
            headers, raw = json_body({})
            h = Fake(headers, raw, client=self.read)
            h.path = path
            h.do_POST()
            self.assertEqual(h.replies[-1][0], 403, (path, h.replies))
        # scheduler-owned job: full non-owner may not kill, owner may
        with bridge.JOBS_LOCK:
            bridge.JOBS[99001] = {"id": 99001, "status": "running",
                                  "client_id": "scheduler", "pid": None}
            bridge.JOBS[99002] = {"id": 99002, "status": "running",
                                  "client_id": "f1", "pid": None}
        try:
            headers, raw = json_body({"id": 99001})
            h = Fake(headers, raw, client=self.full)
            h.path = "/api/job/kill"
            h.do_POST()
            self.assertEqual(h.replies[-1][0], 403)
            headers, raw = json_body({"id": 99002})
            h = Fake(headers, raw, client=self.full)
            h.path = "/api/job/kill"
            h.do_POST()
            self.assertEqual(h.replies[-1][0], 200)
        finally:
            with bridge.JOBS_LOCK:
                bridge.JOBS.pop(99001, None)
                bridge.JOBS.pop(99002, None)


if __name__ == "__main__":
    unittest.main()
