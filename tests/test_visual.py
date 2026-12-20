import importlib.util
import json
import pathlib
import time
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("bridge", ROOT / "pc" / "bridge.py")
bridge = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(bridge)


class FakeHandler(bridge.Handler):
    """Handler methods without a socket: capture JSON replies."""

    def __init__(self, local=False):
        self.local = local
        self.replies = []

    def is_local_client(self):
        return self.local

    def local_action_allowed(self):
        return self.local

    def send_json(self, obj, code=200):
        self.replies.append((code, obj))


class VisualTests(unittest.TestCase):
    def setUp(self):
        self.old_audit = bridge.audit
        self.old_execute = bridge.execute_visual_action
        self.old_screen_close = bridge.screen_close
        self.old_visual_stop = bridge.visual_stop
        self.old_shutdown = bridge.SHUTTING_DOWN
        self.old_now_iso = bridge.now_iso
        self.old_save_state = bridge.save_state
        bridge.audit = lambda line: None
        bridge.screen_close = lambda why="stopped", **kw: bridge.SCREEN.update(
            {"on": False, "control": False, "by": "", "by_id": ""})
        bridge.SCREEN.update({"on": False, "control": False, "by": "",
                              "by_id": "", "size": [1920, 1080],
                              "origin": [-1920, 0], "until": 0,
                              "last_frame": time.time(), "frames": 0})
        with bridge.VISUAL_LOCK:
            bridge.VISUAL.update({
                "state": "idle", "session": "", "client_id": "",
                "client_name": "", "task": "", "mode": "guide", "step": 0,
                "max_steps": 30, "minutes": 15, "requested_at": 0,
                "started_at": 0, "until": 0, "last_activity": 0,
                "last_action_at": 0, "last_action": "", "log": [],
                "result": "", "error": "", "pending": None,
            })
        self.phone = {"id": "phone1", "name": "Phone", "mode": "full"}
        with bridge.STATE_LOCK:
            bridge.STATE["clients"] = [dict(self.phone, revoked=False)]

    def tearDown(self):
        bridge.audit = self.old_audit
        bridge.execute_visual_action = self.old_execute
        bridge.screen_close = self.old_screen_close
        bridge.visual_stop = self.old_visual_stop
        bridge.SHUTTING_DOWN = self.old_shutdown
        bridge.now_iso = self.old_now_iso
        bridge.save_state = self.old_save_state

    def request_and_approve(self, mode="guide", max_steps=30):
        phone = FakeHandler(local=False)
        phone.handle_visual_request(self.phone, {
            "task": "افتح الإعدادات", "mode": mode,
            "max_steps": max_steps, "minutes": 15,
        })
        self.assertEqual(phone.replies[-1][0], 200)
        session = phone.replies[-1][1]["session"]
        pc = FakeHandler(local=True)
        pc.handle_visual_decide({"session": session, "approve": True})
        self.assertEqual(pc.replies[-1][0], 200)
        return session

    def test_coordinate_mapping_with_negative_origin(self):
        self.assertEqual(
            bridge.visual_map_point(0, 0, [1920, 1080], [-1920, 0]),
            (-1920, 0))
        self.assertEqual(
            bridge.visual_map_point(1000, 1000, [1920, 1080], [-1920, 0]),
            (-1, 1079))
        self.assertEqual(
            bridge.visual_map_point(500, 500, [1001, 501], [10, 20]),
            (510, 270))

    def test_validate_all_action_kinds(self):
        size, origin = [1920, 1080], [0, 0]
        cases = [
            {"type": "move", "x": 1, "y": 2},
            {"type": "click", "x": 500, "y": 500, "target": "OK"},
            {"type": "double_click", "x": 500, "y": 500},
            {"type": "right_click", "x": 500, "y": 500},
            {"type": "drag", "x": 1, "y": 2, "x2": 900, "y2": 800},
            {"type": "scroll", "x": 500, "y": 500, "amount": -600},
            {"type": "type", "text": "مرحبا\nhello"},
            {"type": "key", "key": "enter"},
            {"type": "hotkey", "keys": ["ctrl", "s"]},
            {"type": "wait", "seconds": 1.5},
            {"type": "done", "message": "تم"},
            {"type": "ask_user", "message": "أكمل؟"},
        ]
        for raw in cases:
            with self.subTest(raw=raw):
                action = bridge.validate_visual_action(raw, size, origin)
                self.assertEqual(action["type"], raw["type"])

    def test_mock_gemini_json_and_rejections(self):
        mock = json.loads('{"type":"click","x":250,"y":750,'
                          '"target":"Settings","reason":"open settings"}')
        action = bridge.validate_visual_action(mock, [1000, 1000], [0, 0])
        self.assertEqual((action["px"], action["py"]), (250, 749))
        bad = [
            {"type": "shell", "text": "dir"},
            {"type": "click", "x": 1001, "y": 0},
            {"type": "click", "x": 1, "y": 1, "cmd": "dir"},
            {"type": "type", "text": "bad\x01"},
            {"type": "hotkey", "keys": ["ctrl", "alt", "delete"]},
            {"type": "key", "key": "launch_missiles"},
            {"type": "scroll", "x": 1, "y": 1, "amount": 0},
            {"type": "wait", "seconds": 99},
        ]
        for raw in bad:
            with self.subTest(raw=raw):
                with self.assertRaises(ValueError):
                    bridge.validate_visual_action(raw, [1000, 1000], [0, 0])

    def test_destructive_detection(self):
        for raw in (
                {"type": "click", "x": 1, "y": 1, "target": "Delete file"},
                {"type": "click", "x": 1, "y": 1, "target": "حذف"},
                {"type": "key", "key": "delete"},
                {"type": "hotkey", "keys": ["alt", "f4"]},
                {"type": "click", "x": 1, "y": 1,
                 "requires_confirmation": True}):
            action = bridge.validate_visual_action(raw, [100, 100], [0, 0])
            self.assertTrue(bridge.visual_action_needs_confirmation(action)[0])
        safe = bridge.validate_visual_action(
            {"type": "click", "x": 1, "y": 1, "target": "Settings"},
            [100, 100], [0, 0])
        self.assertFalse(bridge.visual_action_needs_confirmation(safe)[0])

    def test_approval_required_and_guide_never_executes(self):
        phone = FakeHandler(local=False)
        phone.handle_visual_request(self.phone, {
            "task": "test", "mode": "guide", "max_steps": 3})
        session = phone.replies[-1][1]["session"]
        phone.handle_visual_action(self.phone, {
            "session": session, "step": 1,
            "action": {"type": "click", "x": 1, "y": 1}})
        self.assertEqual(phone.replies[-1][0], 409)
        pc = FakeHandler(local=True)
        pc.handle_visual_decide({"session": session, "approve": True})
        self.assertFalse(bridge.SCREEN["control"])
        bridge.execute_visual_action = lambda *a, **k: (_ for _ in ()).throw(
            AssertionError("Guide executed"))
        phone.handle_visual_action(self.phone, {
            "session": session, "step": 1,
            "action": {"type": "click", "x": 500, "y": 500,
                       "target": "Settings"}})
        code, body = phone.replies[-1]
        self.assertEqual(code, 200)
        self.assertFalse(body["executed"])
        self.assertEqual(body["state"], "running")

    def test_drive_executes_and_step_order(self):
        session = self.request_and_approve("drive")
        self.assertTrue(bridge.SCREEN["control"])
        calls = []
        bridge.execute_visual_action = lambda action, generation=None: (
            calls.append(action) or (True, ""))
        phone = FakeHandler(local=False)
        phone.handle_visual_action(self.phone, {
            "session": session, "step": 2,
            "action": {"type": "click", "x": 1, "y": 1}})
        self.assertEqual(phone.replies[-1][0], 409)
        phone.handle_visual_action(self.phone, {
            "session": session, "step": 1,
            "action": {"type": "type", "text": "hello world"}})
        code, body = phone.replies[-1]
        self.assertEqual(code, 200)
        self.assertTrue(body["executed"])
        self.assertEqual(len(calls), 1)
        self.assertNotIn("text", body["action"])
        self.assertEqual(body["action"]["text_length"], 11)

    def test_destructive_confirmation_refuse_and_approve(self):
        session = self.request_and_approve("drive")
        calls = []
        bridge.execute_visual_action = lambda action, generation=None: (
            calls.append(action) or (True, ""))
        phone = FakeHandler(local=False)
        phone.handle_visual_action(self.phone, {
            "session": session, "step": 1,
            "action": {"type": "click", "x": 900, "y": 900,
                       "target": "Delete"}})
        self.assertEqual(phone.replies[-1][1]["state"],
                         "waiting_confirmation")
        self.assertEqual(calls, [])
        pc = FakeHandler(local=True)
        pc.handle_visual_confirm({"session": session, "approve": False})
        self.assertEqual(calls, [])
        self.assertEqual(bridge.VISUAL["state"], "running")
        with bridge.VISUAL_LOCK:
            bridge.VISUAL["last_action_at"] = 0
        phone.handle_visual_action(self.phone, {
            "session": session, "step": 2,
            "action": {"type": "click", "x": 900, "y": 900,
                       "target": "Delete"}})
        pc.handle_visual_confirm({"session": session, "approve": True})
        self.assertEqual(len(calls), 1)
        self.assertTrue(pc.replies[-1][1]["executed"])

    def test_stop_and_max_steps(self):
        session = self.request_and_approve("guide", max_steps=1)
        phone = FakeHandler(local=False)
        phone.handle_visual_action(self.phone, {
            "session": session, "step": 1,
            "action": {"type": "move", "x": 10, "y": 10}})
        self.assertEqual(phone.replies[-1][1]["state"], "stopped")
        self.assertFalse(bridge.SCREEN["on"])

        session = self.request_and_approve("drive", max_steps=5)
        phone.handle_visual_stop(self.phone, {"session": session})
        self.assertEqual(phone.replies[-1][1]["state"], "stopped")
        self.assertFalse(bridge.SCREEN["on"])
        self.assertFalse(bridge.SCREEN["control"])

    def test_screen_tick_defers_visual_stop_outside_lock(self):
        class OnePass:
            def __init__(self):
                self.calls = 0
            def is_set(self):
                self.calls += 1
                return self.calls > 1
            def wait(self, timeout):
                return True
        bridge.SHUTTING_DOWN = OnePass()
        with bridge.VISUAL_LOCK:
            bridge.VISUAL.update({
                "state": "waiting_approval",
                "requested_at": time.time() - bridge.VISUAL_APPROVAL_TTL - 1,
                "pending": None,
            })
        seen = []
        bridge.visual_stop = lambda why, state="stopped", result="", error="", **kw: seen.append(
            (why, state, bridge.VISUAL_LOCK.locked()))
        bridge.screen_tick()
        self.assertEqual(seen, [("approval timed out", "error", False)])

    def test_touch_client_saves_at_most_every_ten_minutes(self):
        saves = []
        bridge.save_state = lambda: saves.append(1)
        times = iter([
            "2026-12-18T18:01:00", "2026-12-18T18:09:59",
            "2026-12-18T18:09:59", "2026-12-18T18:10:00",
        ])
        bridge.now_iso = lambda: next(times)
        handler = FakeHandler(local=False)
        ips = iter(["192.168.1.2", "192.168.1.2",
                    "192.168.1.3", "192.168.1.3"])
        handler.client_ip = lambda: next(ips)
        with bridge.STATE_LOCK:
            bridge.STATE["clients"] = [dict(self.phone, revoked=False,
                                           last_seen="", last_ip="")]
        for _ in range(4):
            handler.touch_client(self.phone)
        # first save, same 10-minute bucket no save, IP change save,
        # next 10-minute bucket save
        self.assertEqual(len(saves), 3)

    def test_input_helper_stray_stderr_does_not_fail_explicit_ok(self):
        helper = bridge.InputHelper()
        class FakeProc:
            def poll(self):
                return None
        helper.proc = FakeProc()
        def fake_write(line):
            helper.stray.append("warning: harmless progress")
            helper.done[helper.seq] = (True, "1920x1080@-1920,0")
        helper._write = fake_write
        ok, result = helper.call("Capture-BridgeScreen 'x.jpg'",
                                 return_result=True)
        self.assertTrue(ok)
        self.assertEqual(result, "1920x1080@-1920,0")


if __name__ == "__main__":
    unittest.main(verbosity=2)

class Fix1751Test(unittest.TestCase):
    def test_scroll_notches_x120(self):
        a=bridge.validate_visual_action({"type":"scroll","x":500,"y":500,"amount":-5})
        self.assertEqual(a["amount"],-600)
    def test_hotkey_order_and_win_blocked(self):
        for keys in (["win","r"],["r","win"],["meta","x"]):
            with self.assertRaises(ValueError):
                bridge.validate_visual_action({"type":"hotkey","keys":keys})
        self.assertTrue(bridge.visual_action_needs_confirmation(
            bridge.validate_visual_action({"type":"hotkey","keys":["f4","alt"]}))[0])
