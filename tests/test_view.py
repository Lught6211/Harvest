"""What the window decides, tested without a window."""
import unittest

from harvest import view
from harvest.model import LEVELS, Finding, Report


def report(path, *labels, **fields):
    r = Report(path, **fields)
    r.findings = [Finding(i + 1, label, "advice", f"rule.{i}", (), 50 if label == "SUSPICIOUS" else 0) for i, label in enumerate(labels)]
    return r


class Looks(unittest.TestCase):
    def test_every_level_has_a_name_colour_and_tint(self):
        for label in LEVELS:
            self.assertTrue(view.SHOWN[label] and view.COLOURS[label] and view.TINTS[label], label)
            self.assertNotIn(" ", view.slug(label))

    def test_risk_colour_bands(self):
        self.assertEqual([view.risk_colour(n) for n in (0, 1, 25, 50, 75, 100)],
                         ["#3ecf8e", "#f4c542", "#ff9f43", "#f2555a", "#c066d9", "#c066d9"])


class Ordering(unittest.TestCase):
    def test_worst_file_first_and_unreadable_last(self):
        files = [Report("e.bin", error="Not scanned"), report("good.py", "STRONG"), report("quantum.py", "QUANTUM RISK"),
                 report("weak.py", "WEAK NOW"), report("bad.exe", "KNOWN MALWARE"), report("odd.ps1", "SUSPICIOUS")]
        self.assertEqual([r.path for r in view.sort_reports(files)],
                         ["bad.exe", "odd.ps1", "weak.py", "quantum.py", "good.py", "e.bin"])

    def test_same_level_sorts_by_risk_then_name(self):
        low, high = report("a.ps1", "SUSPICIOUS"), report("b.ps1", "SUSPICIOUS", "SUSPICIOUS")
        self.assertEqual([r.path for r in view.sort_reports([low, high])], ["b.ps1", "a.ps1"])

    def test_findings_sorted_filtered_and_marked(self):
        found = [Finding(5, "QUANTUM RISK", "q"), Finding(5, "WEAK NOW", "w"), Finding(2, "STRONG", "s")]
        self.assertEqual([f.label for f in view.sort_findings(found)], ["WEAK NOW", "QUANTUM RISK", "STRONG"])
        self.assertEqual([f.label for f in view.visible_findings(found, {"WEAK NOW"})], ["QUANTUM RISK", "STRONG"])
        self.assertEqual(view.line_marks(found), {5: "WEAK NOW", 2: "STRONG"})  # the more urgent level wins a shared line
        self.assertEqual(view.tally(found)["QUANTUM RISK"], 1)


class MarkedLines(unittest.TestCase):
    def known(self, code="a\nb\nc"):
        r = Report("x.txt", sha256="ab" * 32)
        r.code = code
        r.findings = [Finding(1, "KNOWN MALWARE", "known", "known.sha256"), Finding(2, "SUSPICIOUS", "s", "malware.x")]
        return r

    def test_known_file_is_marked_whole_unless_lines_were_picked(self):
        r = self.known()
        self.assertEqual(view.marked_lines(r, {}), {1, 2, 3})
        self.assertEqual(view.marked_lines(r, {r.sha256: "all"}), {1, 2, 3})
        self.assertEqual(view.marked_lines(r, {r.sha256: [3]}), {3})

    def test_a_file_that_is_not_known_marks_nothing(self):
        r = self.known()
        r.findings = r.findings[1:]
        self.assertEqual(view.marked_lines(r, {r.sha256: "all"}), frozenset())

    def test_marked_lines_win_over_other_levels(self):
        r = self.known()
        marks = view.line_marks(r.findings, view.marked_lines(r, {}))
        self.assertEqual(marks, {1: "KNOWN MALWARE", 2: "KNOWN MALWARE", 3: "KNOWN MALWARE"})
        self.assertEqual(view.line_marks(r.findings, {3}), {1: "KNOWN MALWARE", 2: "SUSPICIOUS", 3: "KNOWN MALWARE"})


class Text(unittest.TestCase):
    def test_hidden_characters_become_visible(self):
        shown = view.prepare("if (a\u202e) {\x00\ttab \u200bzero\U0001F600\n}")
        for raw in ("\u202e", "\x00", "\u200b", "\U0001F600"):
            self.assertNotIn(raw, shown)
        self.assertIn("\u2039U+202E\u203a", shown)
        self.assertIn("\u2039U+0000\u203a", shown)
        self.assertIn("\t", shown)  # a tab is ordinary

    def test_line_numbers_still_match_after_preparing(self):
        code = "a\n\u202eb\n\x00\nc"
        self.assertEqual(view.prepare(code).count("\n"), code.count("\n"))

    def test_long_lines_and_long_files_are_cut(self):
        shown = view.prepare("x" * (view.MAX_LINE + 500))
        self.assertLess(len(shown), view.MAX_LINE + 100)
        self.assertIn("500 more characters", shown)
        lines = view.prepare("\n".join("l" * 3 for _ in range(view.MAX_SHOWN_LINES + 10))).split("\n")
        self.assertEqual(len(lines), view.MAX_SHOWN_LINES + 1)
        self.assertIn("more lines not shown", lines[-1])

    def test_short_text_is_unchanged(self):
        self.assertEqual(view.prepare("a = 1\nb = 2\n"), "a = 1\nb = 2\n")

    def test_reference_links_only_for_well_formed_ids(self):
        self.assertEqual(view.reference_url("T1055.012"), "https://attack.mitre.org/techniques/T1055/012/")
        self.assertEqual(view.reference_url("T1027"), "https://attack.mitre.org/techniques/T1027/")
        self.assertEqual(view.reference_url("CWE-327"), "https://cwe.mitre.org/data/definitions/327.html")
        for bad in ("T1055/../x", "CWE-", "CWE-12a", "t1055", "", "http://evil.example", "T1055.1"):
            self.assertEqual(view.reference_url(bad), "", bad)

    def test_fix_text_holds_advice_rule_action_and_links(self):
        text = view.fix_text(Finding(7, "WEAK NOW", "Use SHA-256", "crypto.md5", ("CWE-328",), 0))
        for part in ("line 7", "Use SHA-256", "crypto.md5", "Fix these first", "cwe.mitre.org"):
            self.assertIn(part, text)
        self.assertIn("good sign", view.fix_text(Finding(1, "STRONG", "AES-GCM")))

    def test_file_labels(self):
        self.assertEqual(view.file_label("/scan/a/b.py", "/scan"), "a/b.py".replace("/", __import__("os").sep))
        self.assertEqual(view.file_label("/elsewhere/c.py", "/scan"), "c.py")
        self.assertEqual(view.file_label("/x/d.py", ""), "d.py")

    def test_header_facts(self):
        self.assertEqual(view.header_facts(Report("a", kind="pe", imphash="a" * 32)), "pe \u00b7 imphash aaaaaaaaaaaa\u2026")
        self.assertEqual(view.header_facts(Report("a", kind="text")), "text")


if __name__ == "__main__":
    unittest.main()
