import re
import unittest

from harvest import rules
from harvest.rulebook import BUILTIN


class Prefilter(unittest.TestCase):
    def test_every_example_that_should_match_passes_the_quick_check(self):
        for r in BUILTIN:
            for example in r.hit:
                data = example if isinstance(example, bytes) else example.encode()
                self.assertTrue(rules.could_match(r, data, lambda d=data: d.lower()), r.id)

    def test_quick_check_reads_plain_text_and_choices(self):
        cases = {rb"(?i)vssadmin\s+delete": ((b"vssadmin",), True), rb"abc[0-9]+xyz": ((b"abc",), False),
                 rb"(?i)DownloadString|\biwr\b": ((b"downloadstring", b"iwr"), True), rb"foo|ba": ((), False),
                 rb"ab+cdef": ((b"cdef",), False)}
        for pattern, expected in cases.items():
            self.assertEqual(rules.required(re.compile(pattern)), expected, pattern)

    def test_rule_is_skipped_only_when_its_text_is_missing(self):
        r = rules.rule("test.rule", "SUSPICIOUS", "x", r"(?i)DownloadString|DownloadFile", r"(?i)\bIEX\b")
        self.assertEqual(rules.run([r], b"nothing here"), [])
        self.assertEqual(rules.run([r], b"x downloadfile y iex z")[0].rule, "test.rule")
        self.assertEqual(rules.run([r], b"x downloadfile y"), [])


if __name__ == "__main__":
    unittest.main()
