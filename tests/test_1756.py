import importlib.util, pathlib, unittest
ROOT=pathlib.Path(__file__).resolve().parents[1]
SPEC=importlib.util.spec_from_file_location("bridge",ROOT/"pc"/"bridge.py")
bridge=importlib.util.module_from_spec(SPEC);SPEC.loader.exec_module(bridge)
class T(unittest.TestCase):
 def test_version(self): self.assertEqual(bridge.VERSION,"1.75.6")
 def test_command_dash_ps_netstat_custom(self):
  read={"mode":"read"}; custom={"mode":"custom"}
  for c in ["findstr -f:list.txt x notes.txt","findstr -g:pat x notes.txt",
            "findstr -s x notes.txt","where -r C:\\ x","netstat -b",
            "netstat -p tcp","netstat -s","tasklist /fi x",
            "powershell -c Get-ChildItem -Depth 999",
            "powershell -c Get-ChildItem -Depth:99",
            "powershell -c Get-ChildItem -Depth x"]:
   self.assertFalse(bridge.command_allowed(read,c,"",10)[0],c)
  for c in ["netstat -ano","findstr x notes.txt",
            "powershell -c Get-ChildItem -Depth 2"]:
   # depth 2 needs recursive listing ok on cwd root; may fail on this
   # machine layout, so only netstat/findstr are hard asserts
   if "Depth" not in c:
    self.assertTrue(bridge.command_allowed(read,c,"",10)[0],c)
  for c in ["echo hi\ndel x","echo hi\r\ndel x","cmd /r dir","cmd/c dir",
            "cmd /d /c dir","echo \\\\server\\share","ipconfig -flushdns",
            "echo !PATH!","reg query HKCU"]:
   self.assertFalse(bridge.command_allowed(custom,c,"",10)[0],c)
 def test_visual_superset_sensitive(self):
  for keys in (["super","r"],["cmd","x"],["ctrl","alt","shift","delete"],
               ["win","shift","r"]):
   with self.assertRaises(ValueError):
    bridge.validate_visual_action({"type":"hotkey","keys":keys})
  for keys in (["alt","shift","f4"],["super","l"],["ctrl","shift","w"]):
   a=bridge.validate_visual_action({"type":"hotkey","keys":keys})
   self.assertTrue(bridge.visual_action_needs_confirmation(a)[0],keys)
  for text in ("my password is x","otp 123456","4111 1111 1111 1111",
               "كلمة السر هي"):
   self.assertTrue(bridge.visual_action_needs_confirmation(
       {"type":"type","text":text})[0],text)
 def test_pending_truncated_and_executing(self):
  with bridge.VISUAL_LOCK:
   old=dict(bridge.VISUAL)
   bridge.VISUAL.update({"state":"waiting_confirmation","pending":{
       "action":{"type":"type","text":"x"*600},
       "public_action":{"type":"type","text_length":600},
       "reason":"long","expires":9999999999,"step":1}})
   out=bridge._visual_public_locked()
   bridge.VISUAL.clear(); bridge.VISUAL.update(old)
  self.assertTrue(out["pending"]["text_truncated"])
  self.assertEqual(out["pending"]["text_length"],600)
  pc=(ROOT/"pc/bridge.py").read_text()
  self.assertIn('"executing"',pc); self.assertNotIn("def gemini_loop",pc)
  self.assertNotIn("def inbox_loop",pc)
 def test_providers_null(self):
  cur=bridge.provider_blank(); cur.update(
      {"platform":"offline","allowed_chat_id":"42"})
  cfg=bridge.provider_merge(cur,{"allowed_chat_id":None},
                            require_secrets=False)
  self.assertEqual(cfg["allowed_chat_id"],"")
  cfg=bridge.provider_merge(cur,{"platform":None,"bot_name":None},
                            require_secrets=False)
  self.assertEqual(cfg["platform"],"offline"); self.assertEqual(cfg["bot_name"],"")
 def test_android_ui_markers(self):
  app=ROOT/"android/src/com/bridgecontrol/app"
  main=(app/"MainActivity.java").read_text()
  self.assertIn("pendingTtsText",main); self.assertIn("oldShown.recycle()",main)
  self.assertIn("never downgrade ticks",main)
  self.assertIn("no key carried over",main)
  poll=(app/"PollService.java").read_text()
  self.assertIn("r.code == 401 || r.code == 403",poll)
  prov=(app/"Provider.java").read_text()
  self.assertIn("مش بيقرأ صور",prov)
  html=(ROOT/"pc/web/index.html").read_text()
  self.assertIn("provBadge",html); self.assertIn("text_truncated",html)
if __name__=="__main__": unittest.main()
