import contextlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path

from helpers import INJECTION, build_pe
from harvest import cli


def run(*args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = cli.main(list(args))
    return code, out.getvalue(), err.getvalue()


class Cli(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.root = Path(self.dir.name)
        self.addCleanup(self.dir.cleanup)
        (self.root / "app.py").write_text("import hashlib\nhashlib.md5(b'x')\nrsa.generate_private_key(65537, 4096)\n")
        (self.root / "tool.exe").write_bytes(build_pe({"kernel32.dll": INJECTION}))
        (self.root / "clean.txt").write_text("nothing to see")

    def test_text_report_and_summary(self):
        code, out, _ = run(str(self.root))
        self.assertEqual(code, 0)
        self.assertIn("app.py:2  [WEAK NOW]", out)
        self.assertIn("(py.md5, CWE-328)", out)
        self.assertIn("(malware.inject, T1055)", out)
        self.assertIn("3 finding(s) in 3 file(s), 0 skipped", out)
        self.assertIn("1 weak now, 1 quantum risk", out)
        self.assertIn("highest malware risk: 55/100", out)

    def test_fail_on_levels(self):
        self.assertEqual(run(str(self.root), "--fail-on", "never")[0], 0)
        self.assertEqual(run(str(self.root), "--fail-on", "weak")[0], 1)
        self.assertEqual(run(str(self.root / "clean.txt"), "--fail-on", "quantum")[0], 0)
        self.assertEqual(run(str(self.root / "tool.exe"), "--fail-on", "malware")[0], 1)  # risk 55 >= 50
        only_quantum = self.root / "q.py"
        only_quantum.write_text("rsa.generate_private_key(65537, 4096)\n")
        self.assertEqual(run(str(only_quantum), "--fail-on", "weak")[0], 0)
        self.assertEqual(run(str(only_quantum), "--fail-on", "quantum")[0], 1)

    def test_missing_path(self):
        code, _, err = run(str(self.root / "nope"))
        self.assertEqual(code, 2)
        self.assertIn("Path not found", err)

    def test_json(self):
        data = json.loads(run(str(self.root), "--format", "json")[1])
        self.assertEqual(data["summary"]["files"], 3)
        self.assertEqual(data["summary"]["highest_risk"], 55)
        names = {f["path"] for f in data["files"]}
        self.assertEqual(names, {"app.py", "tool.exe"})  # clean files are left out
        self.assertEqual(next(f for f in data["files"] if f["path"] == "tool.exe")["verdict"], "high risk")

    def test_sarif(self):
        sarif = json.loads(run(str(self.root), "--format", "sarif")[1])
        self.assertEqual(sarif["version"], "2.1.0")
        results = sarif["runs"][0]["results"]
        by_rule = {r["ruleId"]: r for r in results}
        self.assertEqual(by_rule["py.md5"]["locations"][0]["physicalLocation"]["region"]["startLine"], 2)
        self.assertEqual(by_rule["py.md5"]["level"], "error")
        self.assertEqual(by_rule["py.rsa"]["level"], "note")
        self.assertEqual(by_rule["malware.inject"]["locations"][0]["physicalLocation"]["region"]["startLine"], 1)  # binary: no real line
        self.assertEqual(by_rule["py.md5"]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], "app.py")
        ids = {r["id"] for r in sarif["runs"][0]["tool"]["driver"]["rules"]}
        self.assertEqual(ids, set(by_rule))
        self.assertNotIn("py.sha2", ids)  # good findings are not results

    def test_output_file(self):
        target = self.root / "out.sarif"
        self.assertEqual(run(str(self.root / "app.py"), "--format", "sarif", "-o", str(target))[1], "")
        self.assertEqual(json.loads(target.read_text())["version"], "2.1.0")

    def test_sarif_paths_are_valid_uris(self):
        (self.root / "my file#1 \u00e9.py").write_text("import hashlib\nhashlib.md5(b'x')\n")
        uris = {r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
                for r in json.loads(run(str(self.root), "--format", "sarif")[1])["runs"][0]["results"]}
        self.assertIn("my%20file%231%20%C3%A9.py", uris)
        self.assertTrue(all(all(c.isascii() and (c.isalnum() or c in "-._~/%") for c in u) for u in uris), uris)

    def test_unwritable_output_is_an_error_message_not_a_crash(self):
        code, _, err = run(str(self.root), "-o", str(self.root))  # a folder cannot be written as a file
        self.assertEqual(code, 2)
        self.assertIn("Could not write", err)

    def test_library_folders_and_links_are_skipped(self):
        (self.root / ".venv").mkdir()
        (self.root / ".venv" / "lib.py").write_text("password = 'a'")
        outside = Path(tempfile.mkdtemp())
        (outside / "secret.py").write_text("password = 'b'")
        os.symlink(outside / "secret.py", self.root / "link.py")
        os.symlink(outside, self.root / "linked_folder")
        out = run(str(self.root))[1]
        self.assertNotIn("lib.py", out)
        self.assertNotIn("secret.py", out)
        self.assertIn("SKIPPED", out)
        self.assertNotRegex(out, r"link\.py:\d")  # named as skipped, never read

    def test_hostile_file_name_cannot_drive_the_terminal(self):
        try:
            (self.root / "a\x1b[2Jb.py").write_text("password = 'x'")
        except OSError:
            self.skipTest("this file system refuses control characters in names")
        out = run(str(self.root))[1]
        self.assertNotIn("\x1b", out)
        self.assertIn("a\\x1b[2Jb.py", out)

    def test_too_large_file_is_skipped_not_loaded(self):
        big = self.root / "big.bin"
        with open(big, "wb") as file:
            file.truncate(30_000_000)
        out = run(str(big))[1]
        self.assertIn("SKIPPED", out)
        self.assertIn("larger than 20 MB", out)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "no named pipes on this system")
    def test_special_file_does_not_hang(self):
        fifo = self.root / "pipe"
        os.mkfifo(fifo)
        self.assertIn("SKIPPED", run(str(self.root))[1])


if __name__ == "__main__":
    unittest.main()
