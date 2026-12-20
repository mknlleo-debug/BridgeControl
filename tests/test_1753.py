import importlib.util, io, os, pathlib, tempfile, threading, time, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("bridge", ROOT / "pc" / "bridge.py")
bridge = importlib.util.module_from_spec(SPEC); SPEC.loader.exec_module(bridge)

class Fake(bridge.Handler):
    def __init__(self, headers=None, body=b""):
        self.headers = headers or {}
        self.rfile = io.BytesIO(body)
        self.replies = []
        self.close_connection = False
    def send_json(self, obj, code=200): self.replies.append((code, obj))
    def is_local_client(self): return False
    def client_ip(self): return "192.168.1.20"

class T(unittest.TestCase):
    def test_version(self): self.assertEqual(bridge.VERSION, "1.75.6")

    def test_read_hardening(self):
        c = {"mode": "read", "limits": {}}
        for cmd in ["ipconfig /flushdns", "dir *.txt", "type C:secret.txt",
                    "where /r C:\\ python", "findstr /f:list.txt x",
                    r"type ..\..\providers.json", 'type a"b']:
            self.assertFalse(bridge.command_allowed(c, cmd, "", 10)[0], cmd)

    def test_custom_hardening(self):
        c = {"mode": "custom", "limits": {}}
        for cmd in ["py script.py", "cmd /k dir", "cmd.exe/c dir",
                    "reg save HKLM\\x out.hiv", "sc config svc start= auto",
                    "net use Z: \\\\srv\\share", "netsh advfirewall show",
                    "wsl ls", "bash -c ls", "git push", "pip install x",
                    "tar -cf a.tar .", "echo a^b", 'echo a"b']:
            self.assertFalse(bridge.command_allowed(c, cmd, "", 10)[0], cmd)

    def test_pure_ping(self):
        for cmd in ["ping -n:100 8.8.8.8", "ping -n=100 8.8.8.8",
                    "ping -n abc 8.8.8.8", "ping 999.1.1.1",
                    "ping -c:xyz host"]:
            self.assertFalse(bridge.pure_ok(cmd), cmd)
        self.assertTrue(bridge.pure_ok("ping -n:4 8.8.8.8"))

    def test_upload_read_only_and_replace_route(self):
        with tempfile.TemporaryDirectory() as d:
            h = Fake({"Content-Length": "3", "X-Filename": "a.txt"})
            h.handle_upload(d, {"mode": "read"}, allow_replace=True)
            self.assertEqual(h.replies[-1][0], 403)
            # replace only on files route: allow_replace=False keeps old file
            pathlib.Path(d, "a.txt").write_text("old")
            h = Fake({"Content-Length": "3", "X-Filename": "a.txt",
                      "X-Replace": "1"}, b"new")
            h.handle_upload(d, {"mode": "full"}, allow_replace=False)
            self.assertEqual(pathlib.Path(d, "a.txt").read_text(), "old")
            self.assertNotEqual(h.replies[-1][1]["name"], "a.txt")
            # replace on files route: path is final, no tmp left
            h = Fake({"Content-Length": "3", "X-Filename": "a.txt",
                      "X-Replace": "1"}, b"new")
            h.handle_upload(d, {"mode": "full"}, allow_replace=True)
            self.assertEqual(pathlib.Path(d, "a.txt").read_text(), "new")
            self.assertEqual(h.replies[-1][1]["path"],
                             os.path.join(d, "a.txt"))
            self.assertFalse([x for x in os.listdir(d)
                              if x.startswith(".tmp-")])

    def test_tmp_hidden_and_not_downloadable(self):
        with tempfile.TemporaryDirectory() as d:
            old = bridge.FILES_DIR; bridge.FILES_DIR = d
            try:
                pathlib.Path(d, ".tmp-abc").write_text("x")
                pathlib.Path(d, "ok.txt").write_text("y")
                h = Fake(); h.handle_files_list()
                names = [f["name"] for f in h.replies[-1][1]["files"]]
                self.assertNotIn(".tmp-abc", names); self.assertIn("ok.txt", names)
                h = Fake(); h.handle_files_download({"name": [".tmp-abc"]})
                self.assertEqual(h.replies[-1][0], 404)
            finally:
                bridge.FILES_DIR = old

    def test_provider_sync_stale_platform_clamp(self):
        with tempfile.TemporaryDirectory() as d:
            old = bridge.PROVIDERS_PATH
            bridge.PROVIDERS_PATH = str(pathlib.Path(d) / "providers.json")
            old_audit = bridge.audit; bridge.audit = lambda line: None
            try:
                bridge.provider_update(
                    {"platform": "openai", "api_key": "sk-test-1234567890",
                     "sync_keys_with_phone": False}, who="t")
                cur = bridge.provider_load()
                phone = {"id": "p", "name": "Phone", "mode": "full"}
                # missing timestamp = stale, PC wins
                h = Fake(); h.handle_providers_sync(phone, {
                    "direction": "push",
                    "config": {"platform": "openai", "model": "gpt-x"}})
                self.assertEqual(h.replies[-1][1]["winner"], "pc")
                # platform switch while sync off: ignored, secret intact
                h = Fake(); h.handle_providers_sync(phone, {
                    "direction": "push",
                    "config": {"platform": "gemini",
                               "api_key": "AIza-test-1234567890",
                               "updated_at": cur["updated_at"] + 1000}})
                self.assertTrue(h.replies[-1][1].get("platform_switch_ignored"))
                stored = bridge.provider_load()
                self.assertEqual(stored["platform"], "openai")
                self.assertEqual(stored["api_key"], "sk-test-1234567890")
                # future timestamp clamped to now+60s
                bridge.provider_update(
                    {"platform": "openai", "sync_keys_with_phone": True},
                    who="t")
                future = int(time.time() * 1000) + 10**12
                h = Fake(); h.handle_providers_sync(phone, {
                    "direction": "push",
                    "config": {"platform": "openai", "model": "gpt-4o",
                               "updated_at": future}})
                self.assertLessEqual(bridge.provider_load()["updated_at"],
                                     int(time.time() * 1000) + 61000)
            finally:
                bridge.PROVIDERS_PATH = old; bridge.audit = old_audit

    def test_cache_concurrency(self):
        errs = []
        def work():
            try:
                for _ in range(50):
                    bridge.local_ips(); bridge._scrub_cache()
                    bridge._scrub_invalidate()
            except Exception as e: errs.append(e)
        ts = [threading.Thread(target=work) for _ in range(8)]
        [t.start() for t in ts]; [t.join() for t in ts]
        self.assertEqual(errs, [])

    def test_screen_input_pointer_only(self):
        for kind in ("type", "key", "hotkey", "wait"):
            ok, why = bridge.screen_input(kind, 1, 1)
            self.assertFalse(ok, kind)

    def test_index_confirmation_format(self):
        h = (ROOT / "pc" / "web" / "index.html").read_text(encoding="utf-8")
        self.assertIn("fmtVisualAction(v.pending.action)", h)
        self.assertNotIn("esc(v.pending.action)", h)
        self.assertIn("$('provSync').addEventListener('change'", h)
        self.assertNotIn("'Content-Length':String(f.size)", h)

if __name__ == "__main__":
    unittest.main()
