"""Drives the window's own code with stand-ins for Tk.

This catches mistakes in Harvest's logic (wrong names, wrong arguments, wrong order of steps).
It cannot show how the real window looks or behaves: that needs a person with a screen."""
import importlib
import json
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

from harvest import view
from harvest.model import Finding, Report


class Widget:
    """Stands in for any Tk widget. It keeps a log of calls and ignores what the tests do not need."""

    def __init__(self, *args, **options):
        self.log = []
        self.chunks = []

    def __getattr__(self, name):
        def call(*args, **options):
            self.log.append((name, args))
        return call

    def winfo_children(self):
        return []

    def insert(self, _where, chars, *more, **options):  # a text box: text, tags, text, tags ... (a paned window passes options)
        if options:
            self.log.append(("insert", (chars,), options))
            return
        self.chunks.append(chars)
        self.chunks.extend(more[1::2])

    def delete(self, *_args):
        self.chunks = []

    def text(self):
        return "".join(self.chunks)


class Tree(Widget):
    def __init__(self, *args, **options):
        super().__init__(*args, **options)
        self.rows, self.picked, self.count = {}, (), 0

    def insert(self, _parent, _index, values=(), tags=()):
        self.count += 1
        row = f"I{self.count:04d}"
        self.rows[row] = (tuple(values), tuple(tags))
        return row

    def get_children(self, *_args):
        return tuple(self.rows)

    def delete(self, *rows):
        for row in rows:
            self.rows.pop(row, None)

    def selection(self):
        return self.picked

    def selection_set(self, row):
        self.picked = (row,)


class Var:
    def __init__(self, value=""):
        self.value = value

    def set(self, value):
        self.value = value

    def get(self):
        return self.value


def fake_tkinter():
    tk, ttk, dialogs, boxes = (types.ModuleType(name) for name in ("tkinter", "tkinter.ttk", "tkinter.filedialog", "tkinter.messagebox"))
    for name in ("Frame", "Label", "Entry", "Toplevel", "Tk"):
        setattr(tk, name, Widget)
    tk.Text, tk.StringVar = Widget, Var
    for name in ("Frame", "Label", "Button", "Scrollbar", "PanedWindow", "Style"):
        setattr(ttk, name, Widget)
    ttk.Treeview = Tree
    tk.filedialog, tk.messagebox, tk.ttk = dialogs, boxes, ttk
    return {"tkinter": tk, "tkinter.ttk": ttk, "tkinter.filedialog": dialogs, "tkinter.messagebox": boxes}


def pump(app, limit=200):
    """Run the window's polling by hand until the scan is over."""
    for _ in range(limit):
        app.poll()
        if not app.polling:
            return
        import time
        time.sleep(0.02)
    raise AssertionError("scan did not finish")


class Window(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.modules = mock.patch.dict(sys.modules, {**fake_tkinter(), "tkinterdnd2": None})
        cls.modules.start()
        sys.modules.pop("harvest.app", None)
        cls.module = importlib.import_module("harvest.app")

    @classmethod
    def tearDownClass(cls):
        cls.modules.stop()
        sys.modules.pop("harvest.app", None)

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.root = Path(self.dir.name)
        (self.root / "evil.ps1").write_text("cmd /c vssadmin delete shadows /all /quiet\nSet-MpPreference -DisableRealtimeMonitoring $true\n")
        (self.root / "weak.py").write_text("import hashlib\nh = hashlib.md5(b'x')\n")
        (self.root / "clean.txt").write_text("nothing to see\n")
        self.app = self.module.App(Widget())

    def open(self, *paths, **options):
        self.app.open_paths(paths, **options)
        pump(self.app)

    def test_folder_scan_lists_only_files_with_findings_worst_first(self):
        self.open(self.root)
        self.assertEqual([Path(r.path).name for r in self.app.reports], ["evil.ps1", "weak.py"])
        self.assertEqual(self.app.current, self.app.reports[0])
        self.assertEqual([values[0] for values, _tags in self.app.file_table.rows.values()], ["evil.ps1", "weak.py"])
        self.assertIn("3 file(s) scanned, 2 with findings", self.app.status.get())
        self.assertIn("vssadmin", self.app.code.text())
        self.assertRegex(self.app.meter_text.get(), r"^risk \d+/100")
        self.assertEqual(self.app.table.count, len(view.visible_findings(self.app.current.findings, set())))

    def test_one_clean_file_is_still_shown(self):
        self.open(self.root / "clean.txt")
        self.assertEqual([Path(r.path).name for r in self.app.reports], ["clean.txt"])
        self.assertEqual(self.app.meter_text.get(), "no sign of malware found")
        self.assertEqual(self.app.file_table.rows, {})  # no sidebar for one file

    def test_file_list_can_be_hidden_and_shown_again(self):
        self.open(self.root)
        self.assertTrue(self.app.list_shown)
        self.app.toggle_list()
        self.assertFalse(self.app.list_shown)
        self.app.toggle_list()
        self.assertTrue(self.app.list_shown)

    def test_hidden_file_list_stays_hidden_for_the_next_scan_and_never_appears_for_one_file(self):
        self.open(self.root)
        self.app.toggle_list()
        self.open(self.root)
        self.assertFalse(self.app.list_shown)
        self.app.toggle_list()
        self.open(self.root / "clean.txt")
        self.assertFalse(self.app.list_shown)

    def test_folder_with_nothing_found_says_so_without_overclaiming(self):
        (self.root / "evil.ps1").unlink()
        (self.root / "weak.py").unlink()
        self.open(self.root)
        self.assertEqual(self.app.reports, [])
        self.assertIn("Nothing found. This does not prove they are safe.", self.app.status.get())

    def test_two_dropped_files_scan_both(self):
        self.open(self.root / "weak.py", self.root / "clean.txt")
        self.assertEqual([Path(r.path).name for r in self.app.reports], ["weak.py"])
        self.assertIn("2 file(s) scanned", self.app.status.get())

    def test_results_of_an_older_scan_are_ignored(self):
        stale = Report("stale.py")
        stale.findings = [Finding(1, "WEAK NOW", "old")]
        self.app.generation = 5
        self.app.results.put((4, "report", stale))
        self.app.results.put((4, "done", 1))
        self.app.poll()
        self.assertEqual(self.app.reports, [])
        self.assertIsNone(self.app.current)

    def test_a_huge_folder_cannot_push_the_worst_file_out_of_the_list(self):
        with mock.patch.object(view, "MAX_LISTED_FILES", 3):
            self.app.root_path = str(self.root)
            for i in range(10):
                self.app.add_report(self.report(f"w{i}.py", "WEAK NOW"))
            self.app.add_report(self.report("zzz-bad.exe", "KNOWN MALWARE"))
            self.app.finish(11)
        self.assertEqual(len(self.app.reports), 3)
        self.assertEqual(self.app.reports[0].path, "zzz-bad.exe")
        self.assertEqual(self.app.dropped, 8)
        self.assertIn("Showing the 3 most urgent", self.app.status.get())

    @staticmethod
    def report(path, label):
        r = Report(path, code="x = 1")
        r.findings = [Finding(1, label, "problem", "rule.x")]
        return r

    def test_clicking_a_level_hides_and_shows_it(self):
        self.open(self.root)
        before = len(self.app.rows)
        self.assertGreater(before, 1)
        self.app.toggle("SUSPICIOUS")
        self.assertLess(len(self.app.rows), before)
        self.assertTrue(all(f.label != "SUSPICIOUS" for f in self.app.rows.values()))
        self.app.toggle("SUSPICIOUS")
        self.assertEqual(len(self.app.rows), before)

    def test_choosing_a_finding_shows_its_fix(self):
        self.open(self.root)
        self.app.table.picked = (next(iter(self.app.rows)),)
        self.app.jump(None)
        self.assertIn("rule: ", self.app.note.text())

    def test_choosing_another_file_shows_it_and_resets_filters(self):
        self.open(self.root)
        second = self.app.file_table.get_children()[1]
        self.app.hidden = {"QUANTUM RISK"}
        self.app.file_table.picked = (second,)
        self.app.pick_file(None)
        self.assertEqual(Path(self.app.current.path).name, "weak.py")
        self.assertEqual(self.app.hidden, set())

    def test_export_writes_sarif_and_json(self):
        self.open(self.root)
        for name, check in (("out.sarif", lambda d: d["version"] == "2.1.0"), ("out.json", lambda d: d["tool"] == "Harvest")):
            target = self.root / name
            with mock.patch.object(self.module.filedialog, "asksaveasfilename", lambda **_: str(target), create=True):
                self.app.export()
            self.assertTrue(check(json.loads(target.read_text())), name)

    def test_marking_asks_first_then_rescans_and_says_so(self):
        self.open(self.root / "evil.ps1")
        with mock.patch.object(self.module.messagebox, "askyesno", lambda *a: False, create=True), \
                mock.patch.object(self.module.learn, "mark_malware") as mark:
            self.app.mark()
            mark.assert_not_called()
        with mock.patch.object(self.module.messagebox, "askyesno", lambda *a: True, create=True), \
                mock.patch.object(self.module.learn, "mark_malware", return_value=(True, False)) as mark:
            self.app.mark()
            mark.assert_called_once()
        pump(self.app)
        self.assertTrue(self.app.status.get().startswith("Remembered."))

    def test_marking_keeps_the_file_list(self):
        self.open(self.root)
        before = [values[0] for values, _tags in self.app.file_table.rows.values()]
        self.app.pick_file(None)
        with mock.patch.object(self.module.messagebox, "askyesno", lambda *a: True, create=True), \
                mock.patch.object(self.module.learn, "mark_malware", return_value=(True, False)):
            self.app.mark()
            pump(self.app)
        self.assertEqual([values[0] for values, _tags in self.app.file_table.rows.values()], before)
        self.assertEqual([Path(r.path).name for r in self.app.reports], ["evil.ps1", "weak.py"])
        self.assertEqual(Path(self.app.current.path).name, "evil.ps1")
        self.assertTrue(self.app.status.get().startswith("Remembered."))

    def test_marking_passes_the_selected_lines_only(self):
        self.open(self.root / "evil.ps1")
        rows = list(self.app.rows)
        self.app.table.picked = tuple(rows[:1])
        line = self.app.rows[rows[0]].line
        with mock.patch.object(self.module.messagebox, "askyesno", lambda *a: True, create=True), \
                mock.patch.object(self.module.learn, "mark_malware", return_value=(True, False)) as mark:
            self.app.mark()
            pump(self.app)
        self.assertEqual(mark.call_args[0][1], [line])
        with mock.patch.object(self.module.messagebox, "askyesno", lambda *a: True, create=True), \
                mock.patch.object(self.module.learn, "mark_malware", return_value=(True, False)) as mark:
            self.app.table.picked = ()
            self.app.mark()
            pump(self.app)
        self.assertEqual(mark.call_args[0][1], [])

    def test_marking_needs_a_scanned_file(self):
        self.app.mark()
        self.assertEqual(self.app.status.get(), "Open a file first.")
        self.app.current = Report("big.bin", error="Not scanned: larger than 20 MB.")
        self.app.copy_for_ai()
        self.assertEqual(self.app.status.get(), "Open a file first.")

    def test_copy_for_ai_copies_facts_and_redacts_secrets(self):
        secret = self.root / "cfg.ps1"
        secret.write_text("password=hunter2hunter2\nvssadmin delete shadows /all\nMY PRIVATE DIARY\n")
        self.open(secret)
        self.app.copy_for_ai()
        copied = next(args[0] for name, args in self.app.root.log if name == "clipboard_append")
        self.assertIn("sha256", copied)
        self.assertNotIn("DIARY", copied)
        self.assertNotIn("hunter2", copied)

    def test_import_list_reads_a_bounded_amount(self):
        lines = self.root / "hashes.txt"
        lines.write_text("a" * 64 + "\nnot a hash\n")
        with mock.patch.object(self.module.filedialog, "askopenfilename", lambda **_: str(lines), create=True), \
                mock.patch.object(self.module, "add_fingerprints", return_value=1) as add:
            self.app.import_list()
        add.assert_called_once()
        self.assertIn("Added 1 new fingerprint", self.app.status.get())

    def test_a_bug_while_showing_results_does_not_leave_the_window_stuck(self):
        with mock.patch.object(self.module.App, "finish", side_effect=RuntimeError("boom")), mock.patch("traceback.print_exception"):
            self.open(self.root / "weak.py")
        self.assertFalse(self.app.polling)
        self.assertIn("Internal error: RuntimeError: boom", self.app.status.get())
        self.open(self.root / "weak.py")  # and the next scan works
        self.assertEqual(Path(self.app.current.path).name, "weak.py")

    def test_a_failing_button_is_shown_in_the_status_bar(self):
        with mock.patch("traceback.print_exception"):
            self.app.report_error(ValueError, ValueError("bad"), None)
        self.assertEqual(self.app.status.get(), "Internal error: ValueError: bad")
        self.assertEqual(self.app.root.report_callback_exception, self.app.report_error)

    def test_an_error_inside_the_worker_shows_in_the_window(self):
        with mock.patch.object(self.module, "read_file", side_effect=RuntimeError("boom")):
            self.open(self.root)
        self.assertIn("Scan stopped: RuntimeError: boom", self.app.status.get())


if __name__ == "__main__":
    unittest.main()
