import importlib.util, pathlib, unittest, tempfile, os
ROOT=pathlib.Path(__file__).resolve().parents[1]
SPEC=importlib.util.spec_from_file_location("bridge",ROOT/"pc"/"bridge.py"); bridge=importlib.util.module_from_spec(SPEC); SPEC.loader.exec_module(bridge)
class T(unittest.TestCase):
 def test_version(self): self.assertEqual(bridge.VERSION,"1.75.6")
 def test_read_forbid(self):
  c={"mode":"read","limits":{}}
  for cmd in [r"dir \\server\share","ipconfig /release","type PROVID~1.JSO","wmic process get commandline",'type a"b']:
   self.assertFalse(bridge.command_allowed(c,cmd,"",10)[0],cmd)
 def test_risky_relative(self):
  c={"mode":"custom","limits":{}}
  for cmd in ["echo x > out.bat","python script.py","curl http://x","powershell -c ls"]:
   self.assertFalse(bridge.command_allowed(c,cmd,"",10)[0],cmd)
 def test_stop_exempt_and_providers_local(self):
  src=(ROOT/"pc"/"bridge.py").read_text()
  self.assertIn('"/api/stop", "/api/clients/revoke"',src)
  self.assertIn("provider settings change on the PC page only",src)
 def test_caches(self):
  self.assertTrue(hasattr(bridge,"_scrub_cache")); self.assertTrue(hasattr(bridge,"_IPS_CACHE"))
 def test_index_stop_ok(self):
  h=(ROOT/"pc"/"web"/"index.html").read_text()
  self.assertIn("toast('الإيقاف فشل:",h); self.assertIn("screen_control",h)
if __name__=="__main__": unittest.main()
