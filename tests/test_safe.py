"""The safe list, the summary text and the Help words (no window needed)."""
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from harvest import helptext, safe, scanner, view
from harvest.model import Finding, Report


class SafeList(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        patch = mock.patch.object(safe, "FILE", Path(self.dir.name) / "safe_hashes.txt")
        patch.start()
        self.addCleanup(patch.stop)

    def test_marked_file_keeps_every_finding_and_score_but_gets_a_label(self):
        path = Path(self.dir.name) / "weak.py"
        path.write_text("import hashlib\nh = hashlib.md5(b'x')\n")
        before = scanner.read_file(path)
        self.assertTrue(before.findings and not before.safe)
        self.assertTrue(safe.add(before.sha256, "weak.py\nevil"))
        self.assertFalse(safe.add(before.sha256))
        after = scanner.read_file(path)
        self.assertTrue(after.safe)
        self.assertEqual(after.findings, before.findings)
        self.assertEqual(after.score, before.score)
        self.assertTrue(any("still shown" in n for n in after.notes))
        self.assertTrue(view.row_name(after, "").startswith("\u2713 "))

    def test_mark_can_be_removed(self):
        safe.add("d" * 64, "x")
        safe.add("e" * 64, "y")
        self.assertTrue(safe.remove("d" * 64))
        self.assertEqual(safe.load(), {"e" * 64})
        self.assertFalse(safe.remove("d" * 64))

    def test_changed_file_loses_the_mark(self):
        path = Path(self.dir.name) / "a.py"
        path.write_text("x = 1\n")
        safe.add(scanner.read_file(path).sha256)
        path.write_text("import hashlib\nh = hashlib.md5(b'x')\n")
        self.assertFalse(scanner.read_file(path).safe)

    def test_garbage_lines_are_ignored(self):
        safe.FILE.write_text("not a hash\n" + "b" * 63 + "\n" + "C" * 64 + "  # upper case ok\n")
        self.assertEqual(safe.load(), {"c" * 64})


class Words(unittest.TestCase):
    def test_summary_lists_worst_first_and_next_steps(self):
        a, b = Report("x/a.py"), Report("x/b.py")
        a.findings = [Finding(1, "WEAK NOW", "w", "r1")]
        b.findings = [Finding(1, "SUSPICIOUS", "s", "malware.x", weight=60)]
        text = view.summary_text([a, b], "x", 10)
        self.assertLess(text.index("b.py"), text.index("a.py"))
        self.assertIn("10 file(s) scanned, 2 with findings", text)
        self.assertIn("virustotal.com", text)

    def test_help_has_four_tabs_credit_and_ai_statement(self):
        self.assertEqual([name for name, _ in helptext.TABS], ["Guide", "Controls", "Purpose", "Credits"])
        text = " ".join(str(v) for _name, content in helptext.TABS for _kind, v in content)
        self.assertIn("I designed", text)
        self.assertIn("AI (Claude", text)
        self.assertIn("assisting tool", text)
        self.assertIn("NIST", text)

    def test_every_help_row_has_a_known_kind(self):
        for _name, content in helptext.TABS:
            for kind, value in content:
                self.assertIn(kind, "hpbkr")
                self.assertTrue(isinstance(value, str) or len(value) >= 2)


if __name__ == "__main__":
    unittest.main()
