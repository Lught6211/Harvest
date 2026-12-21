import tempfile
import unittest
from pathlib import Path

from harvest import scanner

from helpers import INJECTION, build_pe, with_dos_sentence

MB = 1_000_000


class Large(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.root = Path(self.dir.name)

    def write(self, name, head, padding):
        path = self.root / name
        with open(path, "wb") as f:
            f.write(head)
            f.write(bytes(padding))
        return path

    def test_program_over_20_mb_is_scanned(self):
        path = self.write("big.dll", build_pe(is_dll=True), 25 * MB)
        report = scanner.read_file(path)
        self.assertEqual(report.error, "")
        self.assertEqual(report.kind, "pe")

    def test_text_over_20_mb_is_still_refused(self):
        path = self.write("big.txt", b"hello", 25 * MB)
        self.assertIn("larger than 20 MB", scanner.read_file(path).error)

    def test_renamed_program_counts_as_program(self):
        path = self.write("big.txt", build_pe(), 25 * MB)
        self.assertEqual(scanner.read_file(path).error, "")

    def test_broken_pe_header_is_explained_and_flagged(self):
        data = b"MZ" + bytes(0x3A) + (0x7FFF).to_bytes(4, "little") + bytes(200)
        for name, flagged in (("a.dll", True), ("a.bin", False)):
            report = scanner.analyze(name, data)
            self.assertTrue(any("PE header could not be read" in n for n in report.notes))
            self.assertEqual(any(f.rule == "pe.bad-header" for f in report.findings), flagged)

    def test_old_ne_program_is_not_flagged(self):
        data = b"MZ" + bytes(0x3A) + (0x80).to_bytes(4, "little") + bytes(0x40) + b"NE" + bytes(100)
        report = scanner.analyze("old.exe", data)
        self.assertFalse(any(f.rule == "pe.bad-header" for f in report.findings))

    def test_program_carrying_another_program_is_not_called_disguised(self):
        # installers and drivers carry whole programs; the inner one is checked under a made-up name, which is not a disguise
        outer = build_pe({"kernel32.dll": ["ExitProcess"]}, is_dll=True, overlay=with_dos_sentence(build_pe({"kernel32.dll": INJECTION})))
        report = scanner.analyze("carrier.dll", outer)
        rules = {f.rule for f in report.findings}
        self.assertIn("hidden.program-plain", rules)
        self.assertNotIn("file.disguised-program", rules)
        self.assertIn("malware.inject", rules)


if __name__ == "__main__":
    unittest.main()
