from __future__ import annotations
import json,stat,struct,subprocess,sys,tempfile,unittest,zipfile
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from zip_structure_audit import audit
class ZipAuditTests(unittest.TestCase):
 def setUp(self): self.tmp=tempfile.TemporaryDirectory(prefix="zip audit "); self.path=Path(self.tmp.name)/"fixture.zip"
 def tearDown(self): self.tmp.cleanup()
 def make(self,items):
  with zipfile.ZipFile(self.path,"w",compression=zipfile.ZIP_DEFLATED) as z:
   for name,data in items: z.writestr(name,data)
 def test_clean_archive(self):
  self.make([("readme.txt",b"hello")]); r=audit(self.path); self.assertEqual(r["entries_total"],1); self.assertEqual(r["entries_with_findings"],0)
 def test_parent_and_absolute_path(self):
  self.make([("../escape.txt",b"x"),("C:\\outside.txt",b"y"),("/rooted.txt",b"z")]); r=audit(self.path)
  self.assertIn("parent_traversal",r["entries"][0]["findings"]); self.assertIn("absolute_path",r["entries"][1]["findings"]); self.assertIn("absolute_path",r["entries"][2]["findings"])
 def test_windows_alternate_data_stream_names(self):
  self.make([("invoice.txt:secret",b"x"),("nested/item.txt:$DATA",b"y"),("regular.txt",b"z")]); r=audit(self.path)
  self.assertIn("alternate_data_stream",r["entries"][0]["findings"]); self.assertIn("alternate_data_stream",r["entries"][1]["findings"])
  self.assertNotIn("alternate_data_stream",r["entries"][2]["findings"])
 def test_windows_reserved_names_and_trailing_dot_or_space(self):
  self.make([("NUL.txt",b"x"),("nested/COM1.log",b"y"),("superscript/COM¹.txt",b"z"),("report.txt.",b"a"),("report.txt ",b"b"),("ordinary.txt",b"c")]); r=audit(self.path)
  for index in (0,1,2): self.assertIn("windows_reserved_name",r["entries"][index]["findings"])
  for index in (3,4): self.assertIn("windows_trailing_dot_or_space",r["entries"][index]["findings"])
  self.assertEqual(r["entries"][5]["findings"],[])
 def test_duplicate_name_and_case_collision(self):
  with zipfile.ZipFile(self.path,"w",compression=zipfile.ZIP_DEFLATED) as z:
   z.writestr("A.txt",b"1"); z.writestr("a.txt",b"2"); z.writestr("A.txt",b"3")
  r=audit(self.path); self.assertIn("case_collision",r["entries"][1]["findings"]); self.assertIn("duplicate_name",r["entries"][2]["findings"])
 def test_unicode_normalization_collision(self):
  self.make([("caf\u00e9.txt",b"composed"),("cafe\u0301.txt",b"decomposed")]); r=audit(self.path)
  self.assertIn("unicode_normalization_collision",r["entries"][1]["findings"])
 def test_symlink_metadata(self):
  info=zipfile.ZipInfo("link"); info.create_system=3; info.external_attr=(stat.S_IFLNK|0o777)<<16
  with zipfile.ZipFile(self.path,"w",compression=zipfile.ZIP_DEFLATED) as z: z.writestr(info,"target")
  self.assertIn("symlink",audit(self.path)["entries"][0]["findings"])
 def test_entry_size_and_compression_ratio_limits(self):
  self.make([("large.bin",b"a"*10000)]); r=audit(self.path,max_expanded_bytes=100,max_ratio=2)
  self.assertIn("entry_size_limit",r["entries"][0]["findings"]); self.assertIn("compression_ratio_limit",r["entries"][0]["findings"])
 def test_total_expanded_size_limit_is_independent_of_entry_limit(self):
  self.make([("a.bin",b"a"*80),("b.bin",b"b"*80)])
  r=audit(self.path,max_expanded_bytes=100,max_total_expanded_bytes=100)
  self.assertEqual(r["expanded_bytes_total"],160)
  self.assertEqual(r["entries_with_findings"],0)
  self.assertIn("total_expanded_size_limit",r["global_findings"])
  self.assertEqual(r["limits"]["max_total_expanded_bytes"],100)
 def test_encrypted_flag(self):
  self.make([("secret.bin",b"data")]); data=bytearray(self.path.read_bytes())
  local=data.find(b"PK\x03\x04"); central=data.find(b"PK\x01\x02")
  data[local+6:local+8]=struct.pack("<H",1); data[central+8:central+10]=struct.pack("<H",1); self.path.write_bytes(data)
  self.assertIn("encrypted",audit(self.path)["entries"][0]["findings"])
 def test_entry_count_and_output_limits(self):
  self.make([("a",b"x"),("b",b"y"),("c",b"z")]); r=audit(self.path,max_entries=2,output_limit=1)
  self.assertIn("entry_count_limit",r["global_findings"]); self.assertTrue(r["entries_truncated"]); self.assertEqual(len(r["entries"]),1)
 def test_invalid_limits(self):
  self.make([])
  with self.assertRaises(ValueError): audit(self.path,max_entries=0)
  with self.assertRaises(ValueError): audit(self.path,max_ratio=0)
  with self.assertRaises(ValueError): audit(self.path,max_ratio=float("nan"))
  with self.assertRaises(ValueError): audit(self.path,max_ratio=float("inf"))
  with self.assertRaises(ValueError): audit(self.path,max_total_expanded_bytes=-1)
 def test_corrupt_archive(self):
  self.path.write_bytes(b"not zip")
  with self.assertRaises(zipfile.BadZipFile): audit(self.path)
 def test_read_only(self):
  self.make([("file",b"original")]); before=self.path.read_bytes(); audit(self.path); self.assertEqual(self.path.read_bytes(),before)
 def test_cli_json_warning_exit(self):
  self.make([("../bad",b"x")]); script=str(Path(__file__).resolve().parents[1]/"zip_structure_audit.py")
  p=subprocess.run([sys.executable,script,str(self.path),"--format","json"],capture_output=True,text=True,encoding="utf-8")
  self.assertEqual(p.returncode,1); self.assertIn("parent_traversal",json.loads(p.stdout)["entries"][0]["findings"])
 def test_cli_clean_success(self):
  self.make([("safe.txt",b"ok")]); script=str(Path(__file__).resolve().parents[1]/"zip_structure_audit.py")
  p=subprocess.run([sys.executable,script,str(self.path)],capture_output=True,text=True,encoding="utf-8"); self.assertEqual(p.returncode,0,p.stderr)
 def test_cli_total_expanded_limit_json(self):
  self.make([("a.bin",b"a"*80),("b.bin",b"b"*80)]); script=str(Path(__file__).resolve().parents[1]/"zip_structure_audit.py")
  p=subprocess.run([sys.executable,script,str(self.path),"--max-total-expanded-bytes","100","--format","json"],capture_output=True,text=True,encoding="utf-8")
  self.assertEqual(p.returncode,1,p.stderr); report=json.loads(p.stdout)
  self.assertEqual(report["expanded_bytes_total"],160); self.assertIn("total_expanded_size_limit",report["global_findings"])
