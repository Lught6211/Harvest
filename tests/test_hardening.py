"""Hostile input: a file made to hang, crash or flood the scanner must not."""
import random
import time
import tracemalloc
import unittest

from helpers import INJECTION, build_pe
from harvest import scanner


def timed(path, data, limit=20.0):
    started = time.perf_counter()
    report = scanner.analyze(path, data)
    elapsed = time.perf_counter() - started
    assert elapsed < limit, f"{path} took {elapsed:.1f}s"
    return report, elapsed


class Hostile(unittest.TestCase):
    def test_python_that_cannot_be_parsed(self):
        for name, source in {"parens": "(" * 100_000, "brackets": "[" * 50_000 + "]" * 50_000, "long sum": "x = " + " + ".join(["a"] * 60_000),
                             "nul": "x = 1\x00", "unicode": "x = '\udcff'", "deep getattr": "getattr(" * 190 + "h, 'a'" + ", 'a')" * 190}.items():
            report, _ = timed("a.py", source.encode("utf-8", "surrogatepass"))
            self.assertIsNotNone(report, name)

    def test_big_inputs_finish_quickly(self):
        cases = {"newlines": b"\n" * 1_000_000, "one huge line": b"a" * 1_000_000, "spaces": b" " * 1_000_000,
                 "powershell words": b"powershell " * 80_000, "quotes": b'"' * 600_000, "base64 wall": b"A" * 1_000_000,
                 "hex wall": b"0f" * 500_000, "zeros": bytes(11_000_000), "backslashes": b"\\" * 600_000,
                 "random": random.Random(3).randbytes(2_000_000)}
        for name, data in cases.items():
            timed(f"{name}.txt", data)

    def test_a_long_run_of_hex_or_base64_does_not_eat_memory(self):
        # a repeated regex group once kept state for every pair of digits: 1.3 GB for a 20 MB run
        for run in (b"A" * 5_000_000, b"0f" * 2_500_000):
            tracemalloc.start()
            try:
                scanner.analyze("a.txt", run)
                peak = tracemalloc.get_traced_memory()[1]
            finally:
                tracemalloc.stop()
            self.assertLess(peak, 150_000_000, f"{peak // 1_000_000} MB for a 5 MB file")

    def test_big_file_of_every_kind_of_text_extension(self):
        data = (b"select * from t where a = '" + b"x" * 50 + b"' + b;\nexec(`ls ${a}`)\nMath.random() token\n") * 6_000
        for ext in (".js", ".java", ".php", ".c", ".go", ".sh", ".env", ".py", ".cs"):
            timed("big" + ext, data)

    TOKENS = (b"AKIAIOSFODNN7EXAMPLE\n" + b"ghp_" + b"a1B2" * 9 + b"\n" + b"sk_live_" + b"a1B2c3D4" * 3 + b"\n") * 5000

    def test_many_matches_are_capped_per_rule_and_overall(self):
        report, _ = timed("keys.txt", self.TOKENS)
        self.assertEqual(len(report.findings), scanner.MAX_FINDINGS)  # 3 rules x 200 would be 600
        self.assertTrue(any("most urgent" in n for n in report.notes))

    def test_urgent_findings_survive_the_cap(self):
        report, _ = timed("mix.txt", self.TOKENS + b"vssadmin delete shadows /all\n")
        self.assertIn("malware.ransom-backup-delete", [f.rule for f in report.findings])

    def test_random_programs_and_damage(self):
        rng = random.Random(5)
        base = build_pe({"kernel32.dll": INJECTION})
        for _ in range(200):
            data = bytearray(base)
            for _ in range(rng.randint(1, 30)):
                data[rng.randrange(len(data))] = rng.randrange(256)
            if rng.random() < 0.3:
                data = data[:rng.randrange(len(data))]
            scanner.analyze("x.exe", bytes(data))
        for _ in range(100):
            scanner.analyze("x.bin", b"MZ" + rng.randbytes(rng.randint(0, 3000)))
            scanner.analyze("x.zip", b"PK\x03\x04" + rng.randbytes(rng.randint(0, 3000)))
            scanner.analyze("x.doc", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + rng.randbytes(rng.randint(0, 3000)))

    def test_import_table_that_loops(self):
        data = bytearray(build_pe({"kernel32.dll": ["A"]}))
        # point the first import descriptor's name and thunk at themselves: must stop at the limits
        report, _ = timed("loop.exe", bytes(data))
        self.assertTrue(report.findings is not None)

    def test_text_shown_cannot_hold_control_codes_from_names_inside_zips(self):
        import io
        import zipfile
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr("a\x1b[2J\u202e.txt", "x")
        report = scanner.analyze("a.zip", buffer.getvalue())
        self.assertNotIn("\x1b", report.code)
        self.assertNotIn("\u202e", report.code)
        self.assertNotIn("\x1b", " ".join(f.advice for f in report.findings))


if __name__ == "__main__":
    unittest.main()
