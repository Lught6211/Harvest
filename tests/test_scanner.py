"""Whole-file behaviour: sample files, reading from disk, line numbers, the answer-key challenge."""
import contextlib
import io
import os
import tempfile
import unittest
from unittest import mock
from pathlib import Path

import helpers  # noqa: F401  (puts tools/ on the path)
import challenge
from harvest import scanner

SAMPLES = Path(__file__).parents[1] / "samples"


def lines_and_rules(report):
    return [(f.line, f.rule) for f in report.findings]


class Samples(unittest.TestCase):
    def test_python_sample(self):
        report = scanner.read_file(SAMPLES / "weak_sample.py")
        self.assertEqual([line for line, _ in lines_and_rules(report)], [5, 6, 7, 8, 9, 10])

    def test_other_file_types(self):
        expected = {"weak_sample.dll": ["crypto.md5", "crypto.ec"], "weak_sample.exe": ["crypto.sha1", "crypto.weak-cipher", "crypto.rsa"],
                    "weak_sample.js": ["crypto.md5"], "weak_sample.pem": ["crypto.private-key"]}
        for name, rules in expected.items():
            self.assertEqual([r for _, r in lines_and_rules(scanner.read_file(SAMPLES / name))], rules, name)

    def test_binary_view_shows_matches_with_offsets(self):
        report = scanner.read_file(SAMPLES / "weak_sample.dll")
        self.assertIn("0x", report.code)
        self.assertIn("MD5CryptoServiceProvider", report.code.split("\n")[report.findings[0].line - 1])


class Reading(unittest.TestCase):
    def test_line_numbers_match_the_shown_text_for_every_line_ending(self):
        for ending in (b"\n", b"\r\n", b"\r"):
            report = scanner.analyze("a.py", b"x = 1" + ending + b"y = 2" + ending + b"password = 'a'" + ending)
            self.assertEqual([f.line for f in report.findings], [3], ending)
            self.assertEqual(report.code.split("\n")[2], "password = 'a'")

    def test_byte_order_marks(self):
        self.assertEqual([f.line for f in scanner.analyze("a.py", b"\xef\xbb\xbfx = 1\npassword = 'a'\n").findings], [2])
        self.assertEqual([f.line for f in scanner.analyze("a.py", "x = 1\npassword = 'a'\n".encode("utf-16")).findings], [2])

    def test_broken_python_still_checked_for_malware_and_secrets(self):
        report = scanner.analyze("a.py", b"(\r\nvssadmin delete shadows\nAKIAIOSFODNN7EXAMPLE")
        self.assertEqual(lines_and_rules(report), [(2, "malware.ransom-backup-delete"), (3, "secret.aws-key")])
        self.assertTrue(any("NOT read" in n for n in report.notes))

    def test_secrets_in_comments_still_count(self):
        self.assertEqual(lines_and_rules(scanner.analyze("a.py", b"# key AKIAIOSFODNN7EXAMPLE\n")), [(1, "secret.aws-key")])

    def test_languages(self):
        cases = {"a.js": b"db.query('select * from t where id=' + id);", "a.java": b'MessageDigest.getInstance("MD5");',
                 "a.php": b"include($_GET['p']);", "a.c": b"strcpy(a, b);", "a.go": b"tls.Config{InsecureSkipVerify: true}",
                 "a.sh": b"curl -k https://x", "a.cs": b"var h = SHA1.Create();", "a.env": b"DB_PASSWORD=hunter22x\n"}
        for name, data in cases.items():
            self.assertTrue(scanner.analyze(name, data).findings, name)

    def test_post_quantum_use_is_shown_as_good(self):
        report = scanner.analyze("a.java", b'KeyPairGenerator.getInstance("ML-DSA-65");')
        self.assertEqual([f.label for f in report.findings], ["STRONG"])
        self.assertEqual(scanner.analyze("a.py", b"import oqs\n").findings[0].rule, "py.post-quantum")

    def test_certificates_for_the_quantum_inventory(self):
        import base64
        rsa_sha1 = b"\x30\x82\x01\x00" + bytes.fromhex("06092a864886f70d010105") + bytes.fromhex("06092a864886f70d010101")
        pem = b"-----BEGIN CERTIFICATE-----\n" + base64.b64encode(rsa_sha1) + b"\n-----END CERTIFICATE-----\n"
        self.assertEqual(sorted(f.rule for f in scanner.analyze("site.pem", pem).findings), ["cert.rsa-key", "cert.sha1-rsa"])
        self.assertEqual(sorted(f.rule for f in scanner.analyze("site.der", rsa_sha1).findings), ["cert.rsa-key", "cert.sha1-rsa"])

    def test_read_file_errors(self):
        with tempfile.TemporaryDirectory() as folder:
            self.assertIn("Not a file", scanner.read_file(folder).error)
            self.assertIn("Not a file", scanner.read_file(Path(folder, "missing")).error)
            path = Path(folder, "a.py")
            with open(path, "wb") as file:
                file.truncate(3_000_000)
            self.assertIn("larger than 2 MB", scanner.read_file(path).error)

    def test_status_line(self):
        self.assertEqual(scanner.status_line(scanner.analyze("a.py", b"password = 'a'\nimport hashlib\nhashlib.sha256(b'x')")), "1 problem(s), 1 good.")


class AnswerKey(unittest.TestCase):
    def test_challenge_files(self):
        with contextlib.redirect_stdout(io.StringIO()):
            found, expected, false_alarms = challenge.main()
        self.assertEqual(found, expected)
        self.assertLessEqual(false_alarms, 1)  # the textbook that quotes API names


class TrojanSource(unittest.TestCase):
    def test_hidden_direction_characters_in_code_are_flagged_on_their_line(self):
        code = "x = 1\n# fine\nlevel = 'user\u202e \u2066'\n".encode()
        found = [f for f in scanner.analyze("a.py", code).findings if f.rule == "malware.trojan-source"]
        self.assertEqual([f.line for f in found], [3])
        c_style = scanner.analyze("a.c", "/* \u202e */ int x;\n".encode())  # inside a comment is exactly where the trick hides
        self.assertIn("malware.trojan-source", [f.rule for f in c_style.findings])

    def test_ordinary_right_to_left_text_and_other_files_are_not_flagged(self):
        self.assertFalse([f for f in scanner.analyze("a.py", "print('shalom \u05e9\u05dc\u05d5\u05dd')\n".encode()).findings if f.rule == "malware.trojan-source"])
        self.assertFalse([f for f in scanner.analyze("a.txt", "a \u202e b".encode()).findings if f.rule == "malware.trojan-source"])


class PhpCode(unittest.TestCase):
    def rules_on(self, source, name="a.php"):
        return [(f.line, f.rule) for f in scanner.analyze(name, source.encode()).findings]

    def test_the_usual_php_holes_are_found_on_the_right_line(self):
        found = self.rules_on('<?php\n$id = $_GET["id"];\nmysqli_query($db, "SELECT * FROM u WHERE id=" . $_GET["id"]);\n'
                              'system("ping " . $_GET["h"]);\necho "Hi " . $_GET["n"];\ninclude($_GET["p"]);\n')
        for expected in ((3, "vuln.php-sql-injection"), (4, "vuln.php-command-injection"), (5, "vuln.php-xss"), (6, "vuln.file-include")):
            self.assertIn(expected, found)

    def test_web_shells_are_malware_even_with_an_odd_extension(self):
        for name in ("shell.php", "up.php5", "x.phtml", "y.pht"):
            self.assertIn((1, "malware.webshell"), self.rules_on("<?php @eval($_POST['k']); ?>", name))

    def test_safe_php_is_quiet(self):
        safe = '<?php\n$s = $db->prepare("SELECT * FROM u WHERE id = ?");\n$s->execute([$_GET["id"]]);\necho htmlspecialchars($_GET["n"]);\n'
        self.assertEqual([r for r in self.rules_on(safe) if r[1].startswith(("vuln.php", "malware"))], [])
        self.assertEqual(self.rules_on("<?php // eval($_POST['x']) in a comment is still hidden-code worth a look\n"), [(1, "malware.webshell")])


class Robustness(unittest.TestCase):
    def test_a_bug_on_one_file_is_reported_and_the_scan_goes_on(self):
        with tempfile.TemporaryDirectory() as folder:
            (Path(folder) / "a.py").write_text("x = 1\n")
            (Path(folder) / "b.py").write_text("x = 2\n")
            real = scanner.analyze
            calls = []

            def flaky(path, data, *args, **kwargs):
                calls.append(path)
                if len(calls) == 1:
                    raise KeyError("boom")
                return real(path, data, *args, **kwargs)

            with mock.patch.object(scanner, "analyze", flaky):
                reports = [scanner.read_file(p) for p in scanner.walk(folder)]
        self.assertEqual(len(reports), 2)
        self.assertIn("internal error (KeyError)", reports[0].error)
        self.assertEqual(reports[1].error, "")

    def test_a_folder_reached_twice_is_scanned_once(self):
        with tempfile.TemporaryDirectory() as folder:
            (Path(folder) / "a.py").write_text("x = 1\n")
            walked = list(os.walk(folder))
            with mock.patch.object(scanner.os, "walk", lambda *a, **k: iter(walked + walked)):
                self.assertEqual(len(list(scanner.walk(folder))), 1)


if __name__ == "__main__":
    unittest.main()
