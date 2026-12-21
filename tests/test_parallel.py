import tempfile
import unittest
from pathlib import Path
from unittest import mock

from harvest import cli, scanner


def make_folder(root, count):
    for i in range(count):
        (root / f"weak{i}.py").write_text("import hashlib\nh = hashlib.md5(b'x')\n")
    (root / "evil.ps1").write_text("cmd /c vssadmin delete shadows /all /quiet\n")


def rules_of(pairs):
    return sorted((Path(path).name, sorted(f.rule for f in report.findings)) for path, report in pairs)


class Parallel(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.root = Path(self.dir.name)
        make_folder(self.root, 12)

    def test_several_processes_give_the_same_answers_as_one(self):
        paths = list(scanner.walk(self.root))
        one = rules_of(scanner.scan_all(paths, workers=1))
        with mock.patch.object(scanner, "PARALLEL_FROM", 4):
            many = rules_of(scanner.scan_all(paths, workers=2))
        self.assertEqual(one, many)
        self.assertEqual(len(many), 13)

    def test_a_scan_with_few_files_stays_in_one_process(self):
        with mock.patch.object(scanner, "make_pool", side_effect=AssertionError("pool started")):
            self.assertEqual(len(list(scanner.scan_all(scanner.walk(self.root), workers=4))), 13)

    def test_pool_that_cannot_start_falls_back_to_one_process(self):
        with mock.patch.object(scanner, "PARALLEL_FROM", 4), mock.patch.object(scanner, "make_pool", side_effect=OSError):
            self.assertEqual(len(list(scanner.scan_all(scanner.walk(self.root), workers=2))), 13)

    def test_dying_worker_does_not_lose_files(self):
        class Broken:
            def __init__(self, *args, **kwargs):
                pass

            def submit(self, *args):
                from concurrent.futures import Future
                future = Future()
                future.set_exception(RuntimeError("worker died"))
                return future

            def shutdown(self, **kwargs):
                pass

        with mock.patch.object(scanner, "PARALLEL_FROM", 4), mock.patch.object(scanner, "make_pool", Broken):
            got = list(scanner.scan_all(scanner.walk(self.root), workers=2))
        self.assertEqual(len(got), 13)
        self.assertFalse(any(report.error for _path, report in got))

    def test_silent_workers_are_given_up_on_and_no_file_is_lost(self):
        class Silent:
            def __init__(self, *args, **kwargs):
                pass

            def submit(self, *args):
                from concurrent.futures import Future
                return Future()  # never finishes

            def shutdown(self, **kwargs):
                pass

        with mock.patch.object(scanner, "PARALLEL_FROM", 4), mock.patch.object(scanner, "make_pool", Silent), \
                mock.patch.object(scanner, "STALL_SECONDS", 0.2):
            got = list(scanner.scan_all(scanner.walk(self.root), workers=2))
        self.assertEqual(len(got), 13)
        self.assertIn("no result from the worker processes", scanner.fell_back)

    def test_big_files_are_read_here_not_in_a_worker(self):
        with mock.patch.object(scanner, "PARALLEL_FROM", 4), mock.patch.object(scanner, "BIG_FILE", 1):
            with mock.patch.object(scanner, "make_pool") as pool:
                got = list(scanner.scan_all(scanner.walk(self.root), workers=2))
        self.assertEqual(len(got), 13)
        pool.return_value.submit.assert_not_called()

    def test_no_yara_switch_loads_no_rules(self):
        from harvest import yara
        with mock.patch.dict("os.environ", {"HARVEST_NO_YARA": "1"}):
            self.assertEqual(yara.load()[0], ())

    def test_command_line_top_lists_the_worst_file_first(self):
        text = cli.render_top([r for _p, r in scanner.scan_all(scanner.walk(self.root), workers=1)], [], 3)
        first = text.splitlines()[0]
        self.assertIn("evil.ps1", first)
        self.assertIn("malware.", first)


if __name__ == "__main__":
    unittest.main()
