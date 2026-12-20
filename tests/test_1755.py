import importlib.util, pathlib, unittest
ROOT=pathlib.Path(__file__).resolve().parents[1]
SPEC=importlib.util.spec_from_file_location("bridge",ROOT/"pc"/"bridge.py")
bridge=importlib.util.module_from_spec(SPEC);SPEC.loader.exec_module(bridge)
class T(unittest.TestCase):
 def test_version(self): self.assertEqual(bridge.VERSION,"1.75.6")
 def test_read_hardening(self):
  read={"mode":"read"}
  for c in [r"type notes.txt,..\..\secret.txt","type credentials::$DATA","findstr /s x notes.txt","findstr /g:pat notes.txt","powershell -c Get-WmiObject",r"powershell -c Get-ChildItem -Path HKCU:\x","powershell -c Get-ChildItem -Pa sub","ipconfig /flushdns","ipconfig -flushdns"]:
   self.assertFalse(bridge.command_allowed(read,c,"",10)[0],c)
  for c in ["findstr x notes.txt","powershell -c Get-Date","pwsh -c Get-Date","ipconfig /all"]:
   self.assertTrue(bridge.command_allowed(read,c,"",10)[0],c)
 def test_visual_type_confirm(self):
  self.assertFalse(bridge.visual_action_needs_confirmation({"type":"type","text":"hello"})[0])
  for a in [{"type":"type","text":"hi\n"},{"type":"type","text":"del x"},{"type":"type","text":"x"*501},{"type":"hotkey","keys":["ctrl","v"]},{"type":"key","key":"win"}]:
   self.assertTrue(bridge.visual_action_needs_confirmation(a)[0],a)
 def test_android_active_set_and_ui_preview(self):
  tc=(ROOT/"android/src/com/bridgecontrol/app/TelegramClient.java").read_text()
  self.assertIn("HashSet",tc);self.assertIn("cancelActive",tc)
  html=(ROOT/"pc/web/index.html").read_text()
  self.assertIn("text_preview",html);self.assertIn("esc(v.pending.text_preview)",html)
if __name__=="__main__": unittest.main()
