import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from harvest import scanner, yara


def one(text):
    rules, skipped, _ = yara.parse(text)
    assert len(rules) == 1, skipped
    return rules[0]


def hits(rule_text, data):
    return yara.matches(one(rule_text), data)


class Strings(unittest.TestCase):
    def test_text_string_and_any_of_them(self):
        rule = 'rule A { strings: $a = "evil" $b = "worse" condition: any of them }'
        self.assertTrue(hits(rule, b"so evil"))
        self.assertFalse(hits(rule, b"fine"))

    def test_all_of_them_needs_every_string(self):
        rule = 'rule A { strings: $a = "one" $b = "two" condition: all of them }'
        self.assertTrue(hits(rule, b"one two"))
        self.assertFalse(hits(rule, b"one"))

    def test_nocase_and_fullword(self):
        self.assertTrue(hits('rule A { strings: $a = "Evil" nocase condition: $a }', b"EVIL"))
        rule = 'rule A { strings: $a = "cmd" fullword condition: $a }'
        self.assertTrue(hits(rule, b"run cmd now"))
        self.assertFalse(hits(rule, b"cmdline"))

    def test_wide_string(self):
        rule = 'rule A { strings: $a = "AB" wide condition: $a }'
        self.assertTrue(hits(rule, b"A\x00B\x00"))
        self.assertFalse(hits(rule, b"AB"))
        both = 'rule A { strings: $a = "AB" wide ascii condition: $a }'
        self.assertTrue(hits(both, b"AB") and hits(both, b"A\x00B\x00"))

    def test_text_escapes(self):
        self.assertTrue(hits(r'rule A { strings: $a = "a\x41\n\\" condition: $a }', b"aA\n\\"))

    def test_hex_with_wildcards_jumps_and_alternatives(self):
        rule = "rule A { strings: $h = { 4D 5A ?? 00 [1-3] ( 50 | 51 ) 4? } condition: $h }"
        self.assertTrue(hits(rule, b"MZ\x99\x00\xff\xff\x51\x45"))
        self.assertFalse(hits(rule, b"MZ\x99\x00\xff\xff\x52\x45"))
        self.assertFalse(hits(rule, b"MZ\x99\x00\xff\xff\x51\x55"))

    def test_regex_string_flags(self):
        rule = "rule A { strings: $r = /ab+c/i condition: $r }"
        self.assertTrue(hits(rule, b"xABBBC"))
        self.assertFalse(hits(rule, b"ac"))

    def test_anonymous_strings(self):
        self.assertTrue(hits('rule A { strings: $ = "x1y" $ = "q9" condition: all of them }', b"x1y q9"))


class Conditions(unittest.TestCase):
    def test_and_or_not_and_parentheses(self):
        rule = 'rule A { strings: $a = "aa" $b = "bb" condition: ($a or $b) and not $b }'
        self.assertTrue(hits(rule, b"aa"))
        self.assertFalse(hits(rule, b"aa bb"))

    def test_counts_and_numeric_of(self):
        rule = 'rule A { strings: $a = "x1" condition: #a >= 3 }'
        self.assertTrue(hits(rule, b"x1 x1 x1"))
        self.assertFalse(hits(rule, b"x1 x1"))
        two = 'rule A { strings: $a = "p1" $b = "p2" $c = "p3" condition: 2 of ($a, $b) or 2 of ($*) }'
        self.assertTrue(hits(two, b"p1 p3"))
        self.assertFalse(hits(two, b"p1"))

    def test_none_of_and_prefix_set(self):
        rule = 'rule A { strings: $s1 = "aa" $s2 = "bb" $t = "cc" condition: none of ($s*) }'
        self.assertTrue(hits(rule, b"cc"))
        self.assertFalse(hits(rule, b"aa"))

    def test_filesize_and_units(self):
        rule = 'rule A { condition: filesize < 1KB and filesize > 2 }'
        self.assertTrue(hits(rule, b"abc"))
        self.assertFalse(hits(rule, b"a" * 2000))

    def test_uint_header_check(self):
        rule = "rule A { strings: $a = \"x1\" condition: uint16(0) == 0x5A4D and $a }"
        self.assertTrue(hits(rule, b"MZ x1"))
        self.assertFalse(hits(rule, b"ZM x1"))
        self.assertFalse(hits(rule, b"M"))  # reading past the end is false, not an error
        self.assertTrue(hits("rule A { condition: uint16be(0) == 0x4D5A }", b"MZ"))

    def test_at_and_in(self):
        self.assertTrue(hits('rule A { strings: $a = "ab" condition: $a at 2 }', b"xxab"))
        self.assertFalse(hits('rule A { strings: $a = "ab" condition: $a at 1 }', b"xxab"))
        self.assertTrue(hits('rule A { strings: $a = "ab" condition: $a in (0..filesize) }', b"xxab"))
        self.assertFalse(hits('rule A { strings: $a = "ab" condition: $a in (0..1) }', b"xxab"))

    def test_division_by_zero_is_false_not_a_crash(self):
        self.assertFalse(hits("rule A { condition: 4 \\ (filesize - 3) == 1 }", b"abc"))


class Files(unittest.TestCase):
    def test_comments_tags_meta_and_two_rules(self):
        text = '''// header
        import "pe"
        /* block */ rule One : tag1 tag2 {
            meta: description = "bad thing" score = 80 flag = true
            strings: $a = "http://" // not a comment end
            condition: $a
        }
        rule Two { strings: $b = "zz" condition: $b }'''
        rules, skipped, notes = yara.parse(text)
        self.assertEqual([r.name for r in rules], ["One", "Two"])
        self.assertEqual(rules[0].weight, 60)            # score 80 is capped
        self.assertIn("bad thing", rules[0].advice)
        self.assertEqual(rules[1].weight, yara.DEFAULT_WEIGHT)
        self.assertTrue(notes and not skipped)
        self.assertTrue(yara.matches(rules[0], b"go to http://x"))

    def test_unsupported_rules_are_listed_and_the_next_rule_still_loads(self):
        text = '''import "pe"
        rule NeedsModule { condition: pe.number_of_sections > 3 }
        rule Xored { strings: $a = "mz" xor condition: $a }
        private rule Hidden { strings: $a = "q1" condition: $a }
        rule Loop { strings: $a = "q2" condition: for any i in (1..3) : ( $a ) }
        rule Broken { strings: $a = "q3" condition: $nope }
        rule Good { strings: $a = "ok" condition: $a }'''
        rules, skipped, _ = yara.parse(text)
        self.assertEqual([r.name for r in rules], ["Good"])
        self.assertEqual([n for n, _ in skipped], ["NeedsModule", "Xored", "Hidden", "Loop", "Broken"])

    def test_dangerous_regex_is_refused(self):
        for bad in ("/(a+)+b/", "/x{9999}y/", "/a*/", "/(a|a)*b/", "/(.*a){12}b/", "/a.*b.*c.*d/"):
            rules, skipped, _ = yara.parse("rule A { strings: $a = %s condition: $a }" % bad)
            self.assertFalse(rules, bad)
            self.assertEqual(len(skipped), 1, bad)

    def test_ordinary_regexes_are_still_accepted(self):
        for ok in (r"/https?:\/\/[a-z0-9.]+\/x/", "/a.*b/", "/[a-z]{2,4}\\.exe/i"):
            self.assertEqual(len(yara.parse("rule A { strings: $a = %s condition: $a }" % ok)[0]), 1, ok)

    def test_odd_numbers_and_repeated_sections_are_errors_not_crashes(self):
        for text in ("rule A { condition: filesize < 05A4D }", "rule A { condition: filesize < 04 }",
                     'rule A { strings: $a = "q" condition: $a strings: $b = "z" }',
                     'rule A { condition: true condition: false }'):
            rules, skipped, _ = yara.parse(text)
            self.assertEqual(len(rules) + len(skipped), 1, text)

    def test_garbage_never_raises(self):
        for text in ("", "rule", "rule A {", "rule A { condition: }", "{ } } {", "rule A { strings: $a = { 4 } condition: $a }",
                     "rule A { strings: $a = { [1] 41 } condition: $a }", "/* never ends", 'rule A { strings: $a = "x condition: $a }',
                     "rule A { condition: " + "(" * 5000 + "true" + ")" * 5000 + " }", "\x00\xff" * 100):
            yara.parse(text)

    def test_big_rule_set_loads_and_runs_fast(self):
        text = "\n".join(f'rule R{i} {{ strings: $a = "needle{i}xyz" $b = {{ 4D 5A ?? {i % 256:02X} }} condition: any of them }}'
                         for i in range(3000))
        start = time.time()
        rules, skipped, _ = yara.parse(text)
        self.assertEqual((len(rules), len(skipped)), (3000, 0))
        data = b"x" * 1_000_000 + b"needle7xyz"
        found, finished = yara.run(rules, data)
        self.assertTrue(finished)
        self.assertEqual([f.rule for f in found], ["yara.R7"])
        self.assertLess(time.time() - start, 20)


class Scanning(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        folder = Path(self.dir.name)
        (folder / "set.yar").write_text('rule Bad_Thing { meta: description = "demo" strings: $a = "zq-demo-marker" condition: $a }')
        patcher = mock.patch.object(yara, "FOLDER", folder)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_scan_reports_a_match_as_suspicious_with_a_note(self):
        report = scanner.analyze("a.txt", b"hello zq-demo-marker")
        found = [f for f in report.findings if f.rule == "yara.Bad_Thing"]
        self.assertEqual([f.label for f in found], ["SUSPICIOUS"])
        self.assertTrue(any("YARA rules loaded" in n for n in report.notes))

    def test_no_match_no_finding(self):
        report = scanner.analyze("a.txt", b"nothing here")
        self.assertFalse([f for f in report.findings if f.rule.startswith("yara.")])

    def test_match_inside_zip_member(self):
        import io, zipfile
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as z:
            z.writestr("inner.txt", "zq-demo-marker")
        report = scanner.analyze("a.zip", buffer.getvalue())
        self.assertTrue([f for f in report.findings if f.rule == "yara.Bad_Thing"])

    def test_time_limit_stops_the_rules_and_says_so(self):
        many = "\n".join(f'rule T{i} {{ strings: $a = "unlikely-{i}-text" condition: $a }}' for i in range(200))
        (Path(self.dir.name) / "many.yar").write_text(many)
        with mock.patch.object(yara, "SCAN_SECONDS", 0.0):
            report = scanner.analyze("a.txt", b"hello zq-demo-marker")
        self.assertTrue(any("time limit ran out" in n for n in report.notes))

    def test_changed_file_is_reread(self):
        (Path(self.dir.name) / "more.yara").write_text('rule Second { strings: $a = "other-marker" condition: $a }')
        self.assertEqual(len(yara.load()[0]), 2)

    def test_oversized_rule_file_is_ignored(self):
        (Path(self.dir.name) / "big.yar").write_bytes(b" " * (yara.MAX_FILE_BYTES + 5))
        self.assertEqual(len(yara.load()[0]), 1)



class Importing(unittest.TestCase):
    def test_import_keeps_good_drops_noisy_and_unsupported(self):
        from harvest import learn
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            source, ordinary, out = tmp / "set.yar", tmp / "ordinary.txt", tmp / "out"
            ordinary.write_text("a normal file with the word common inside")
            source.write_text('rule Good { strings: $a = "zq-rare-marker" condition: $a }\n'
                              'rule Noisy { strings: $a = "common" condition: $a }\n'
                              'rule Needs { condition: pe.is_dll() }\n')
            kept, skipped, noisy = learn.import_yara(source, benign=[ordinary], folder=out)
            self.assertEqual((kept, noisy, [n for n, _ in skipped]), (1, ["Noisy"], ["Needs"]))
            with mock.patch.object(yara, "FOLDER", out):
                self.assertEqual([r.name for r in yara.load()[0]], ["Good"])

    def test_import_refuses_a_folder_without_rules(self):
        from harvest import learn
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(learn.LearnError):
                learn.import_yara(tmp, benign=[])

    def test_unreadable_rule_file_is_skipped_not_fatal(self):
        from harvest import learn
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "big.yar").write_bytes(b" " * 50)
            with mock.patch.object(yara, "MAX_IMPORT_BYTES", 10):
                kept, skipped, _ = learn.import_yara(tmp, benign=[], folder=Path(tmp) / "out")
            self.assertEqual((kept, len(skipped)), (0, 1))

    def test_a_set_bigger_than_one_rule_file_is_split_and_loads_back(self):
        from harvest import learn
        with tempfile.TemporaryDirectory() as tmp:
            source, out = Path(tmp) / "big.yar", Path(tmp) / "out"
            source.write_text("\n".join(f'rule R{i} {{ strings: $a = "marker-{i}-padding-{"x" * 200}" condition: $a }}' for i in range(300)))
            with mock.patch.object(yara, "MAX_FILE_BYTES", 40_000):
                self.assertLess(40_000, source.stat().st_size)
                kept, _, _ = learn.import_yara(source, benign=[], folder=out)
                self.assertEqual(kept, 300)
                self.assertGreater(len(list(out.glob("*.yar"))), 1)
                self.assertEqual(len(yara.load(out)[0]), 300)
            learn.import_yara(source, benign=[], folder=out)  # importing again replaces, never doubles up
            self.assertEqual(len(yara.load(out)[0]), 300)



class Speed(unittest.TestCase):
    def test_cheap_checks_run_before_string_searches(self):
        rule = one('rule A { strings: $a = "needle" condition: $a and uint16(0) == 0x5A4D }')
        self.assertEqual(rule.condition[1][0], "cmp")       # the header check was moved in front
        data = b"needle" + b"x" * 100
        searched = []
        real = rule.strings["$a"]

        class Spy:
            pattern, flags = real.pattern, real.flags

            def search(self, data):
                searched.append(1)
                return real.search(data)
        spy = rule._replace(strings={"$a": Spy()})
        self.assertFalse(yara.matches(spy, data))            # not MZ
        self.assertEqual(searched, [])                       # so the string was never searched
        self.assertTrue(yara.matches(spy, b"MZ" + data))
        self.assertEqual(searched, [1])

    def test_a_string_shared_by_many_rules_is_searched_once_per_file(self):
        rules, _, _ = yara.parse("\n".join(f'rule S{i} {{ strings: $a = "shared-needle" condition: $a and filesize > {i} }}' for i in range(20)))
        self.assertEqual(len({id(r.strings["$a"]) for r in rules}), 1)
        calls = []
        real = rules[0].strings["$a"]

        class Spy:
            pattern, flags = real.pattern, real.flags

            def search(self, data):
                calls.append(1)
                return real.search(data)
        spy = Spy()
        swapped = [r._replace(strings={"$a": spy}) for r in rules]
        found, _ = yara.run(swapped, b"has shared-needle in it " * 5)
        self.assertEqual((len(found), len(calls)), (20, 1))

    def test_reordering_never_changes_the_answer(self):
        cases = {
            "$a and filesize > 3": lambda d: b"needle" in d and len(d) > 3,
            "filesize > 3 and $a": lambda d: b"needle" in d and len(d) > 3,
            "$a or filesize > 100": lambda d: b"needle" in d or len(d) > 100,
            "not $a and filesize < 10": lambda d: b"needle" not in d and len(d) < 10,
            "#a >= 2 and uint8(0) == 120": lambda d: d.count(b"needle") >= 2 and d[:1] == b"x",
            "uint8(0) == 120 or $a": lambda d: d[:1] == b"x" or b"needle" in d,
        }
        for cond, expected in cases.items():
            for data in (b"xx needle needle", b"yy", b"x" * 200, b"", b"needle"):
                self.assertEqual(hits(f'rule A {{ strings: $a = "needle" condition: {cond} }}', data), expected(data), (cond, data[:12]))


if __name__ == "__main__":
    unittest.main()
