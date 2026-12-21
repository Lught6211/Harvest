import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from harvest import cache, scanner, yara
from harvest.detectors import malware


class Cache(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.root = Path(self.dir.name)
        env = mock.patch.dict(os.environ)
        env.start()
        self.addCleanup(env.stop)
        os.environ.pop("HARVEST_NO_CACHE", None)
        for module, name, value in ((cache, "FOLDER", self.root / "cache"), (malware, "LIST", self.root / "bad_hashes.txt"),
                                    (yara, "FOLDER", self.root / "yara")):
            patcher = mock.patch.object(module, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        malware.known_bad.cache_clear()
        self.addCleanup(malware.known_bad.cache_clear)
        self.file = self.root / "weak.py"
        self.file.write_text("import hashlib\nh = hashlib.md5(b'x')\n")

    def test_second_scan_comes_from_the_cache_and_matches_the_first(self):
        first = scanner.read_file(self.file)
        with mock.patch.object(scanner, "analyze", side_effect=AssertionError("scanned again")):
            second = scanner.read_file(self.file)
        self.assertEqual((first.findings, first.code, first.notes, first.sha256), (second.findings, second.code, second.notes, second.sha256))
        self.assertTrue(first.findings)

    def test_path_comes_from_the_file_asked_for_and_name_is_part_of_the_key(self):
        scanner.read_file(self.file)
        copy = self.root / "copy.py"
        copy.write_bytes(self.file.read_bytes())
        self.assertEqual(scanner.read_file(copy).path, str(copy))
        renamed = self.root / "weak.txt"
        renamed.write_bytes(self.file.read_bytes())
        with mock.patch.object(scanner, "analyze", wraps=scanner.analyze) as spy:
            scanner.read_file(renamed)
            spy.assert_called_once()   # a different name can mean different rules, so it is scanned

    def test_changed_content_is_scanned_again(self):
        scanner.read_file(self.file)
        self.file.write_text("print('clean now')\n")
        self.assertEqual(scanner.read_file(self.file).findings, [])

    def test_anything_that_changes_the_answer_invalidates_every_result(self):
        before = cache.stamp()
        self.assertEqual(before, cache.stamp())
        (self.root / "yara").mkdir()
        (self.root / "yara" / "a.yar").write_text('rule A { strings: $a = "zz-q" condition: $a }')
        after_yara = cache.stamp()
        self.assertNotEqual(before, after_yara)
        (self.root / "bad_hashes.txt").write_text("0" * 64)
        self.assertNotEqual(after_yara, cache.stamp())

    def test_marking_malware_takes_effect_at_once_despite_the_cache(self):
        report = scanner.read_file(self.file)
        self.assertNotIn("KNOWN MALWARE", [f.label for f in report.findings])
        malware.add_fingerprints(report.sha256)
        self.assertIn("KNOWN MALWARE", [f.label for f in scanner.read_file(self.file).findings])

    def test_errors_are_never_remembered_and_a_broken_cache_is_ignored(self):
        report = scanner.Report("x", error="Not scanned: boom")
        cache.store("k", "s", report)
        self.assertIsNone(cache.lookup("k", "s"))
        scanner.read_file(self.file)
        (self.root / "cache" / "results.sqlite").write_bytes(b"garbage garbage garbage")
        self.assertTrue(scanner.read_file(self.file).findings)           # still scans
        cache.FOLDER.joinpath("results.sqlite").unlink()
        cache.FOLDER.joinpath("results.sqlite").mkdir()                    # cannot even be opened
        self.assertTrue(scanner.read_file(self.file).findings)

    def test_old_entries_are_removed_when_the_cache_is_full(self):
        with mock.patch.object(cache, "MAX_ENTRIES", 20), mock.patch.object(cache, "PRUNE_ONE_IN", 1):
            for i in range(60):
                cache.store(f"k{i}", "s", scanner.Report("x", code=str(i)))
        db = sqlite3.connect(cache.FOLDER / "results.sqlite")
        count = db.execute("SELECT COUNT(*) FROM r").fetchone()[0]
        db.close()
        self.assertLessEqual(count, 22)

    def test_can_be_turned_off(self):
        with mock.patch.dict(os.environ, {"HARVEST_NO_CACHE": "1"}):
            scanner.read_file(self.file)
        self.assertFalse((self.root / "cache").exists())


if __name__ == "__main__":
    unittest.main()
