import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from safepaste.core import analyze,read_text,MAX_BYTES,MAX_WARNINGS

def categories(s): return {x["category"] for x in analyze(s)["findings"]}
class Core(unittest.TestCase):
    def test_empty(self): self.assertEqual(analyze("")["warning_count"],0)
    def test_ordinary(self): self.assertFalse(categories("echo hello"))
    def test_delete_lexical(self): self.assertIn("delete",categories("example remove-item placeholder"))
    def test_cmd_case(self): self.assertIn("delete",categories("example DEL placeholder"))
    def test_disk(self): self.assertIn("disk-reset",categories("example format-volume placeholder"))
    def test_system(self): self.assertIn("system-change",categories("documentation sudo placeholder"))
    def test_transfer(self): self.assertIn("network",categories("documentation curl placeholder"))
    def test_execution(self): self.assertIn("execution",categories("documentation invoke-expression placeholder"))
    def test_credential_equals(self): self.assertIn("credential",categories("placeholder --password=FIXTURE_ONLY"))
    def test_auth(self): self.assertIn("credential",categories("Authorization: Bearer FIXTURE_ONLY"))
    def test_encoded(self): self.assertIn("encoded-input",categories("documentation encodedcommand placeholder"))
    def test_network_pipe(self): self.assertIn("network-to-shell",categories("documentation curl placeholder | bash"))
    def test_split_pipe(self): self.assertIn("network-to-shell",categories("documentation curl placeholder |\n bash"))
    def test_continuation(self): self.assertIn("continuation",categories("some text \\\n next"))
    def test_invisible(self): self.assertIn("hidden-character",categories("hello\u202eworld"))
    def test_normal_crlf(self): self.assertNotIn("hidden-character",categories("hello\r\nworld"))
    def test_bare_cr(self): self.assertIn("hidden-character",categories("hello\r"))
    def test_long_joined_pipeline(self): self.assertIn("network-to-shell",categories("documentation curl placeholder" + chr(92) + "\n example |\n bash"))
    def test_multiline(self): self.assertIn("multiple-lines",categories("one\ntwo"))
    def test_report_no_literals(self): self.assertNotIn("FIXTURE_ONLY",json.dumps(analyze("password=FIXTURE_ONLY")))
    def test_report_no_source(self): self.assertNotIn("very-private-command-line",json.dumps(analyze("very-private-command-line")))
    def test_cap(self): self.assertGreater(analyze("documentation DEL\n"*(MAX_WARNINGS+1))["omitted_warnings"],0)
    def test_bound(self):
        with self.assertRaises(ValueError): analyze("A"*(MAX_BYTES+1))
    def test_utf8_file(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"input.txt"; p.write_bytes("тест\r\n".encode())
            self.assertEqual(read_text(str(p)),"тест\r\n")
    def test_invalid_utf8(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"input.txt"; p.write_bytes(b"\xff")
            with self.assertRaises(ValueError): read_text(str(p))
    def test_cli_json(self):
        p=subprocess.run([sys.executable,"-m","safepaste","--stdin","--json"],input=b"password=FIXTURE_ONLY",capture_output=True)
        self.assertEqual(p.returncode,1); self.assertNotIn(b"FIXTURE_ONLY",p.stdout)
        self.assertEqual(json.loads(p.stdout)["warning_count"],1)
    def test_cli_benign(self):
        p=subprocess.run([sys.executable,"-m","safepaste","--stdin","--json"],input=b"hello",capture_output=True)
        self.assertEqual(p.returncode,0)
    def test_cli_error(self):
        p=subprocess.run([sys.executable,"-m","safepaste","--stdin"],input=b"\xff",capture_output=True)
        self.assertEqual(p.returncode,2)
if __name__=="__main__": unittest.main()
