"""Desktop window. It reads files and never runs them. It never uses the network."""
import os
import queue
import re
import sys
import threading
import tkinter as tk
import traceback
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from harvest import learn, prefs, report as exports, safe, view
from harvest.detectors.malware import add_fingerprints
from harvest.model import LEVELS, verdict
from harvest.overlay import Help
from harvest import cache
from harvest.scanner import read_file, scan_all, status_line, walk

try:  # optional, only needed for drag and drop: pip install tkinterdnd2
    from tkinterdnd2 import DND_FILES, TkinterDnD
except Exception:  # missing, or broken on this Python: drag and drop is optional
    TkinterDnD = None

BACK, PANEL, TEXT, MUTED, RULE = "#101113", "#1b1c20", "#d6d6d2", "#8b8b86", "#2a2b2f"
HOVER = "#17181c"   # a table row under the mouse
ACCENT, SELECTED, CHIP = "#7aa2ff", "#222a40", "#1b1c20"
MONO = "Consolas"
MAX_LIST_BYTES = 50_000_000  # a list of fingerprints is never this big

def dark_theme(root):
    style = ttk.Style(root)
    style.theme_use("clam")  # the native Windows theme ignores custom colours
    root.configure(background=BACK)
    style.configure(".", background=BACK, foreground=TEXT, fieldbackground=BACK,
                    bordercolor=RULE, lightcolor=BACK, darkcolor=BACK, font=("Segoe UI", 10))
    style.configure("Menu.TButton", borderwidth=0, padding=(12, 7), foreground="#a5a5a0", width=0)
    style.map("Menu.TButton", background=[("active", PANEL)], foreground=[("active", ACCENT)])
    style.configure("Treeview", background=BACK, rowheight=30, borderwidth=0)
    style.map("Treeview", background=[("selected", SELECTED)])
    style.configure("Treeview.Heading", background=BACK, foreground=MUTED, padding=(8, 4), borderwidth=0)
    style.map("Treeview.Heading", background=[("active", BACK)])
    style.configure("TPanedwindow", background=RULE)
    for orient in ("Vertical", "Horizontal"):
        bar = orient + ".TScrollbar"
        try:   # thin bars with no arrow buttons
            style.layout(bar, [(orient + ".Scrollbar.trough", {"sticky": "nswe", "children": [
                (orient + ".Scrollbar.thumb", {"expand": "1", "sticky": "nswe"})]})])
        except tk.TclError:
            pass
        style.configure(bar, background="#2c2d33", troughcolor=BACK, arrowcolor=MUTED, borderwidth=0, width=10)
        style.map(bar, background=[("active", "#44454d")])


def dark_text(parent, **options):
    return tk.Text(parent, background=BACK, foreground=TEXT, selectbackground="#3a3b40",
                   borderwidth=0, highlightthickness=0, padx=8, pady=8, state="disabled", **options)


def fill(box, text):
    box.configure(state="normal")
    box.delete("1.0", "end")
    box.insert("end", text)
    box.configure(state="disabled")


class Tip:
    """A small note that appears when the mouse rests on a widget for half a second."""
    DELAY = 500

    def __init__(self, widget, text):
        self.widget, self.text, self.window, self.job = widget, text, None, None
        widget.bind("<Enter>", self.schedule, add="+")
        widget.bind("<Leave>", self.hide, add="+")
        widget.bind("<ButtonPress>", self.hide, add="+")

    def schedule(self, _event=None):
        self.hide()
        self.job = self.widget.after(self.DELAY, self.show)

    def show(self):
        self.job = None
        self.window = tk.Toplevel(self.widget)
        self.window.wm_overrideredirect(True)
        tk.Label(self.window, text=self.text, background=PANEL, foreground=TEXT, padx=8, pady=5, justify="left",
                 wraplength=320, font=("Segoe UI", 10), borderwidth=1, relief="solid").pack()
        self.window.wm_geometry(f"+{self.widget.winfo_rootx()}+{self.widget.winfo_rooty() + self.widget.winfo_height() + 4}")

    def hide(self, _event=None):
        if self.job:
            self.widget.after_cancel(self.job)
            self.job = None
        if self.window:
            self.window.destroy()
            self.window = None


TIPS = {
    "\u2630": "Show or hide the file list (Ctrl+B)",
    "Open file": "Choose one file to check (Ctrl+O). You can also drop a file on the window.",
    "Open folder": "Check every file in a folder, including sub-folders (Ctrl+Shift+O). Esc stops a long scan.",
    "Mark as safe": "Mark this file as safe, or remove the mark. It only adds a tick: every finding and the risk number stay visible. The file is not changed.",
    "Mark as malware": "Tell Harvest this file is malware. It saves the file's fingerprint (or only the selected lines) so future scans flag it. The file itself is not changed.",
    "Import fingerprints": "Load a list of known-bad SHA-256 fingerprints from a text file.",
    "Export": "Save all listed results as a report file (.json, or .sarif for code-review tools).",
    "Copy result": "Copy this file's result as text: name, fingerprint, risk and findings. File contents are not copied.",
    "Copy for AI": "Copy a safe summary (hashes, import names, short strings with secrets removed) to paste into an AI chat. Read it first.",
    "Help": "Guide, keyboard shortcuts, what Harvest is for, credits and references (F1).",
}


def hover(tree):
    """Light up the table row under the mouse. The row keeps its colour tags; only a 'hover' tag is added and removed."""
    state = {"row": None}
    tree.tag_configure("hover", background=HOVER)

    def clear():
        row = state["row"]
        if row and tree.exists(row):
            tree.item(row, tags=tuple(t for t in tree.item(row, "tags") if t != "hover"))
        state["row"] = None

    def move(event):
        row = tree.identify_row(event.y)
        if row == state["row"]:
            return
        clear()
        if row:
            tree.item(row, tags=tuple(tree.item(row, "tags")) + ("hover",))
            state["row"] = row

    tree.bind("<Motion>", move)
    tree.bind("<Leave>", lambda _event: clear())


def scrolled(tree):
    """Put a scrollbar beside a table."""
    bar = ttk.Scrollbar(tree.master, command=tree.yview)
    tree.configure(yscrollcommand=bar.set)
    bar.pack(side="right", fill="y")
    tree.pack(side="left", fill="both", expand=True)


class App:
    def __init__(self, root):
        self.root = root
        self.reports = []          # every listed result of the current scan
        self.current = None        # the report on screen
        self.root_path = ""        # folder being scanned, for short names
        self.hidden = set()        # levels switched off in the list
        self.rows = {}             # findings table row -> Finding
        self.files = {}            # file list row -> Report
        self.results = queue.Queue()
        self.generation = 0        # a newer scan makes older results stale
        self.polling = False       # one loop reads the queue, however many scans were started
        self.single = False        # one file was opened: show it even when clean
        self.dropped = 0           # files with findings that did not fit in the list
        self.banner = ""           # what to say about the whole scan
        self.after_scan = ""       # message to add once the scan ends
        self.failure = ""
        self.have_list = False     # this scan has several files to list
        self.scanned = 0           # files done so far in this scan
        self.stopped = False       # the person pressed Esc
        self.prefs = prefs.load()  # window choices kept between runs
        self.list_open = self.prefs.get("list_open") is not False   # the person's choice: show the file list when there is one
        self.sort_mode = "name" if self.prefs.get("sort") == "name" else "risk"
        width = self.prefs.get("list_width")
        self.sidebar_width = width if isinstance(width, int) and 150 <= width <= 900 else 290
        self.summary_row = None    # the first row of the file list: the scan summary
        self.scanned_count = 0
        self.help = Help(root)
        self.list_shown = False    # the file list is inside the window right now
        self.size = 11             # code text size, changed with Ctrl+plus / Ctrl+minus
        self.tweens = {}           # running animations by name
        self.shown = {}            # number each counter shows right now
        self.meter_now = 0.0       # width of the risk bar right now, 0 to 1
        self.pulsing = False       # the scanning sweep is running
        self.sweep_at = 0.0
        root.report_callback_exception = self.report_error
        self.build()

    def report_error(self, kind, value, trace):
        """Tk calls this when a button or event handler fails. A windowed .exe has no console, so show it in the window."""
        traceback.print_exception(kind, value, trace)
        self.status.set(f"Internal error: {kind.__name__}: {value}")

    # ---------------------------------------------------------------- layout
    def build(self):
        root = self.root
        root.title("Harvest")
        size = str(self.prefs.get("geometry", ""))
        root.geometry(size if re.fullmatch(r"\d{3,4}x\d{3,4}", size) else "1250x780")
        root.minsize(980, 520)
        root.protocol("WM_DELETE_WINDOW", self.close)
        dark_theme(root)
        self.name_text = tk.StringVar(value="no file")
        self.status = tk.StringVar(value="Drop a file or folder to check it.")
        self.notes_text = tk.StringVar()
        self.meter_text = tk.StringVar()
        self.digest = tk.StringVar()

        menu = ttk.Frame(root, padding=(4, 2))
        menu.pack(fill="x")
        for text, command in (("\u2630", self.toggle_list), ("Open file", self.choose_file), ("Open folder", self.choose_folder),
                              ("Mark as safe", self.mark_safe), ("Mark as malware", self.mark), ("Import fingerprints", self.import_list),
                              ("Export", self.export), ("Copy result", self.copy_result), ("Copy for AI", self.copy_for_ai), ("Help", self.show_help)):
            button = ttk.Button(menu, text=text, command=command, style="Menu.TButton", cursor="hand2")
            button.pack(side="left")
            Tip(button, TIPS[text])
        ttk.Label(menu, text="Harvest", foreground=ACCENT, font=("Segoe UI", 10, "bold")).pack(side="right", padx=12)
        tk.Frame(root, background=RULE, height=1).pack(fill="x")

        head = ttk.Frame(root, padding=(14, 10, 14, 0))
        head.pack(fill="x")
        left = ttk.Frame(head)
        left.pack(side="left", fill="x", expand=True)
        ttk.Label(left, textvariable=self.name_text, font=(MONO, 14, "bold")).pack(anchor="w")
        ttk.Label(left, textvariable=self.status, foreground=MUTED).pack(anchor="w")
        ttk.Label(left, textvariable=self.notes_text, foreground=MUTED, wraplength=760, justify="left").pack(anchor="w")
        right = ttk.Frame(head)
        right.pack(side="right")
        self.meter_label = tk.Label(right, textvariable=self.meter_text, background=BACK, foreground=MUTED,
                                    font=("Segoe UI", 12, "bold"), anchor="e")
        self.meter_label.pack(anchor="e")
        trough = tk.Frame(right, background=RULE, height=6, width=260)
        trough.pack(anchor="e", pady=(4, 0))
        self.meter_fill = tk.Frame(trough, background=MUTED)
        self.meter_fill.place(relx=0, rely=0, relwidth=0, relheight=1)

        tally = ttk.Frame(root, padding=(14, 10, 14, 10))
        tally.pack(fill="x")
        self.counters = {}
        for label in LEVELS:
            chip = tk.Frame(tally, background=CHIP, cursor="hand2")
            chip.pack(side="left", padx=(0, 8))
            dot = tk.Label(chip, text="\u25cf", background=CHIP, foreground=view.COLOURS[label], padx=8)
            dot.pack(side="left")
            counter = tk.Label(chip, text=f"{view.SHOWN[label]} 0", background=CHIP, foreground=MUTED, pady=5, font=("Segoe UI", 10))
            counter.pack(side="left", padx=(0, 10))
            for part in (chip, dot, counter):
                part.bind("<Button-1>", lambda _event, level=label: self.toggle(level))
            Tip(counter, f"Click to hide or show {view.SHOWN[label]} findings")
            self.counters[label] = counter
        self.activity = tk.Frame(root, background=BACK, height=2)  # a light sweeps along it while a scan runs
        self.activity.pack(fill="x")
        self.sweep = tk.Frame(self.activity, background=MUTED)
        self.strip = tk.Frame(root, background=RULE, height=3)  # share of each level
        self.strip.pack(fill="x")

        foot = ttk.Frame(root, padding=(14, 3))
        foot.pack(side="bottom", fill="x")
        ttk.Label(foot, text="reads files, never runs them, never uses the network", foreground=MUTED).pack(side="left")
        # an entry so the fingerprint can be selected and copied
        tk.Entry(foot, textvariable=self.digest, width=74, state="readonly", readonlybackground=BACK,
                 foreground=MUTED, borderwidth=0, highlightthickness=0, justify="right",
                 font=(MONO, 9)).pack(side="right")

        body = ttk.Frame(root)
        body.pack(fill="both", expand=True)
        self.outer = ttk.PanedWindow(body, orient="horizontal")   # file list | everything else, drag the line between
        self.outer.pack(fill="both", expand=True)
        root.bind("<Control-b>", lambda _event: self.toggle_list())
        root.bind("<Escape>", lambda _event: self.escape())
        root.bind("<F1>", lambda _event: self.show_help())
        root.bind("<F3>", lambda _event: self.step_finding(1))
        root.bind("<Shift-F3>", lambda _event: self.step_finding(-1))
        root.bind("<Control-Shift-O>", lambda _event: self.choose_folder())
        self.sidebar = ttk.Frame(self.outer, width=290)
        self.sidebar.pack_propagate(False)
        self.find_text = tk.StringVar()
        self.find_box = tk.Entry(self.sidebar, textvariable=self.find_text, background=PANEL, foreground=TEXT,
                                 insertbackground=TEXT, borderwidth=0, highlightthickness=0, font=(MONO, 10))
        self.find_box.pack(side="top", fill="x", padx=6, pady=(2, 4), ipady=3)
        self.find_box.bind("<KeyRelease>", lambda _event: self.fill_files())
        self.find_box.bind("<Escape>", lambda event: self.clear_filter() or "break")
        root.bind("<Control-f>", lambda _event: self.find_box.focus_set())
        self.file_table = ttk.Treeview(self.sidebar, columns=("file", "risk"), show="headings", selectmode="browse")
        self.file_table.heading("file", text="files", anchor="w", command=lambda: self.sort_files("name"))
        self.file_table.heading("risk", text="risk", anchor="w", command=lambda: self.sort_files("risk"))
        self.file_table.column("file", width=220, stretch=True)
        self.file_table.column("risk", width=50, stretch=False)
        scrolled(self.file_table)
        hover(self.file_table)
        self.file_menu = self.make_menu((("Copy path", self.copy_path), ("Copy SHA-256", self.copy_hash), ("Open folder", self.open_folder)))
        self.file_table.bind("<Button-3>", lambda event: self.popup(self.file_table, self.file_menu, event))
        self.file_table.bind("<<TreeviewSelect>>", self.pick_file)
        self.main = ttk.Frame(self.outer)
        self.outer.add(self.main, weight=1)

        panes = ttk.PanedWindow(self.main, orient="vertical")
        panes.pack(fill="both", expand=True)
        source = ttk.Frame(panes)
        bottom = ttk.Frame(panes)
        panes.add(source, weight=3)
        panes.add(bottom, weight=2)

        self.code = dark_text(source, height=5, wrap="none", font=(MONO, self.size))
        self.code.bind("<Control-MouseWheel>", lambda event: self.zoom(1 if event.delta > 0 else -1) or "break")
        for keys, step in (("<Control-equal>", 1), ("<Control-plus>", 1), ("<Control-minus>", -1)):
            root.bind(keys, lambda _event, step=step: self.zoom(step))
        root.bind("<Control-0>", lambda _event: self.zoom(0))
        down = ttk.Scrollbar(source, command=self.code.yview)
        across = ttk.Scrollbar(source, orient="horizontal", command=self.code.xview)
        self.code.configure(yscrollcommand=down.set, xscrollcommand=across.set)
        down.pack(side="right", fill="y")
        across.pack(side="bottom", fill="x")
        self.code.pack(fill="both", expand=True)
        self.code.tag_configure("current", relief="solid", borderwidth=1)
        self.code.tag_configure("number", foreground="#66665f")

        across_bottom = ttk.PanedWindow(bottom, orient="horizontal")   # findings | suggested fix, drag the line between
        across_bottom.pack(fill="both", expand=True)
        findings = ttk.Frame(across_bottom)
        advice_box = tk.Frame(across_bottom, background=PANEL)
        across_bottom.add(findings, weight=3)
        across_bottom.add(advice_box, weight=1)
        self.accent = tk.Frame(advice_box, background=MUTED, width=5)  # takes the colour of the finding
        self.accent.pack(side="left", fill="y")
        tk.Label(advice_box, text="SUGGESTED FIX", background=PANEL, foreground="#ffffff", anchor="w",
                 padx=8, pady=8, font=("Segoe UI", 12, "bold")).pack(fill="x")
        self.note = dark_text(advice_box, width=36, height=5, wrap="word", font=("Segoe UI", 11))
        self.note.configure(background=PANEL)
        self.note.pack(fill="both", expand=True)
        self.table = ttk.Treeview(findings, columns=("line", "level", "rule", "finding"), show="headings", height=5, selectmode="extended")
        for column, width in (("line", 60), ("level", 130), ("rule", 170), ("finding", 420)):
            self.table.heading(column, text=column, anchor="w")
            self.table.column(column, width=width, stretch=column == "finding")
        scrolled(self.table)
        hover(self.table)
        self.finding_menu = self.make_menu((("Copy finding", self.copy_finding), ("Copy rule id", self.copy_rule)))
        self.table.bind("<Button-3>", lambda event: self.popup(self.table, self.finding_menu, event))
        self.table.bind("<<TreeviewSelect>>", self.jump)

        for label in LEVELS:
            name = view.slug(label)
            colour = view.COLOURS[label]
            self.code.tag_configure(name, foreground=colour)
            self.code.tag_configure("tint_" + name, background=view.TINTS[label])
            self.table.tag_configure(name, foreground=colour)
            self.file_table.tag_configure(name, foreground=colour)
        self.code.tag_raise("current")
        self.code.tag_raise("sel")

        hint = ("Drop a file or folder here, or click to choose a file" if TkinterDnD else "Click to choose a file") + "\n\nPress F1 for help"
        self.invite = tk.Label(source, text=hint, background=BACK, foreground=MUTED, cursor="hand2", font=("Segoe UI", 16))
        self.invite.place(relx=0.5, rely=0.5, anchor="center")
        self.invite.bind("<Button-1>", lambda _event: self.choose_file())
        root.bind("<Control-o>", lambda _event: self.choose_file())
        if TkinterDnD:
            root.drop_target_register(DND_FILES)
            root.dnd_bind("<<Drop>>", lambda event: self.open_paths(root.tk.splitlist(event.data)))
        if not self.prefs.get("seen_help"):
            root.after(600, self.show_help)   # the first time only

    # ---------------------------------------------------------------- scanning (in a worker thread)
    def open_paths(self, paths, after=""):
        paths = [str(Path(p)) for p in paths]
        if not paths:
            return
        self.generation += 1
        folder = len(paths) == 1 and Path(paths[0]).is_dir()
        self.reports, self.current, self.hidden = [], None, set()
        self.root_path = paths[0] if folder else ""
        self.single = len(paths) == 1 and not folder
        self.dropped, self.failure, self.after_scan, self.banner = 0, "", after, ""
        self.scanned, self.stopped = 0, False
        self.file_table.delete(*self.file_table.get_children())
        self.files.clear()
        self.status.set("Scanning...")
        threading.Thread(target=self.work, args=(paths, self.generation), daemon=True).start()
        if not self.polling:
            self.polling = True
            self.root.after(60, self.poll)
            if not self.pulsing:
                self.pulse()

    def work(self, paths, generation):
        """Runs in a thread. It only reads files and queues results; widgets stay in the main thread."""
        count, scanning = 0, None
        try:
            everything = (path for given in paths for path in walk(given))
            scanning = scan_all(everything, cache.stamp())
            for _path, report in scanning:
                if generation != self.generation:
                    return
                report.code = view.prepare(report.code)  # also keeps memory small for big files
                count += 1
                self.results.put((generation, "report", report))
                if count % 25 == 0:
                    self.results.put((generation, "progress", count))
        except Exception as error:  # a bug must show in the window, not vanish in a thread
            self.results.put((generation, "error", f"{type(error).__name__}: {error}"))
        finally:
            if scanning:
                scanning.close()  # stops the extra processes
        self.results.put((generation, "done", count))

    def stop(self):
        """Esc: end the scan and show what was found so far. Older results are ignored through the generation."""
        if not self.polling or self.stopped:
            return
        self.generation += 1
        self.stopped = True
        self.results.put((self.generation, "done", self.scanned))

    def poll(self):
        done = False
        try:
            while True:
                generation, kind, payload = self.results.get_nowait()
                if generation != self.generation:
                    continue
                if kind == "report":
                    self.add_report(payload)
                elif kind == "progress":
                    self.scanned = payload
                    self.status.set(f"Scanning... {payload:,} files done. Press Esc to stop.")
                elif kind == "error":
                    self.failure = payload
                elif kind == "rescanned":
                    done = True
                    self.replace_report(*payload)
                else:
                    done = True
                    self.finish(payload)
        except queue.Empty:
            pass
        except Exception as error:  # a bug here must not leave the window stuck on "Scanning..."
            self.report_error(type(error), error, error.__traceback__)
            done = True
        if done:
            self.polling = False
        else:
            self.root.after(60, self.poll)

    def add_report(self, report):
        if not (report.findings or report.error or self.single):
            return  # files with nothing to report are not listed
        self.reports.append(report)
        if len(self.reports) >= 2 * view.MAX_LISTED_FILES:
            self.trim()

    def place_list(self):
        """Show the file list when there is one and the person has not hidden it."""
        want = self.have_list and self.list_open
        if want and not self.list_shown:
            self.sidebar.configure(width=self.sidebar_width)
            self.outer.insert(0, self.sidebar, weight=0)
        elif self.list_shown and not want:
            self.remember_width()
            self.outer.forget(self.sidebar)
        self.list_shown = want

    def toggle_list(self):
        self.list_open = not self.list_open
        self.place_list()

    def trim(self):
        """Keep the most urgent files and count the rest, so a huge folder cannot hide the worst file."""
        ordered = view.sort_reports(self.reports)
        self.dropped += max(0, len(ordered) - view.MAX_LISTED_FILES)
        self.reports = ordered[:view.MAX_LISTED_FILES]

    def finish(self, count):
        self.trim()
        ordered = self.reports
        many = len(ordered) > 1 or bool(self.root_path)
        self.find_text.set("")
        self.have_list = many
        self.fill_files()
        self.place_list()
        notes = [self.after_scan] if self.after_scan else []
        if self.stopped:
            notes.append(f"Stopped early, about {count} file(s) scanned, {len(ordered) + self.dropped} with findings so far.")
        elif not self.single:
            notes.append(f"{count} file(s) scanned, {len(ordered) + self.dropped} with findings.")
        if not ordered:
            notes.append("Nothing found. This does not prove they are safe.")
        if self.dropped:
            notes.append(f"Showing the {len(ordered)} most urgent. The command line lists every file.")
        if self.failure:
            notes.append("Scan stopped: " + self.failure)
        self.banner = " ".join(notes)
        self.scanned_count = count
        if many and ordered:
            self.show_summary()
            self.file_table.selection_set(self.summary_row)
        else:
            self.show(ordered[0] if ordered else None)

    def fill_files(self):
        """(Re)build the file list: the summary row, then the files whose names contain the filter text, in the chosen order."""
        wanted = self.find_text.get().strip().lower()
        self.file_table.delete(*self.file_table.get_children())
        self.files.clear()
        self.summary_row = None
        arrow = " \u25be"
        self.file_table.heading("file", text="files" + (arrow if self.sort_mode == "name" else ""))
        self.file_table.heading("risk", text="risk" + (arrow if self.sort_mode == "risk" else ""))
        if not self.have_list:
            return
        self.summary_row = self.file_table.insert("", "end", values=("\u25c6  Scan summary", ""), tags=())
        for report in view.sort_by(self.reports, self.sort_mode):
            label = view.row_name(report, self.root_path)
            if wanted in label.lower():
                worst = view.worst_label(report)
                row = self.file_table.insert("", "end", values=(label, report.score or ""), tags=(view.slug(worst),) if worst else ())
                self.files[row] = report

    def sort_files(self, mode):
        self.sort_mode = mode
        self.fill_files()

    def clear_filter(self):
        self.find_text.set("")
        self.fill_files()

    def zoom(self, step):
        """Bigger or smaller code text; 0 puts it back to the normal size."""
        self.size = 11 if step == 0 else min(24, max(7, self.size + step))
        self.code.configure(font=(MONO, self.size))

    # ---------------------------------------------------------------- showing a result
    def show(self, report):
        self.current = report
        self.invite.place_forget()
        if report is None:
            for text in (self.digest, self.notes_text):
                text.set("")
            self.name_text.set("no findings")
            self.status.set(self.banner)
            fill(self.note, "")
            self.paint_code("", [])
            self.fill_table([])
            self.update_tally([])
            self.update_meter(0)
            return
        self.paint_code(report.code, report.findings, view.marked_lines(report, learn.load_marks()))
        self.fill_table(report.findings)
        self.update_tally(report.findings)
        self.update_meter(report.score, report.error)
        self.name_text.set(Path(report.path).name + ("   \u2713 marked safe by you" if report.safe else ""))
        facts = "" if report.error else view.header_facts(report)
        self.status.set("  ".join(part for part in (self.banner, status_line(report), facts) if part))
        self.notes_text.set("Not checked: " + "; ".join(dict.fromkeys(report.notes)) if report.notes else "")
        self.digest.set(f"sha-256 {report.sha256}" if report.sha256 else "")
        first = view.sort_findings(report.findings)
        self.accent.configure(background=view.COLOURS[first[0].label] if first else MUTED)
        fill(self.note, view.fix_text(first[0]) if first else ("" if report.error else "No action found. This does not prove the file is safe."))

    def paint_code(self, code, findings, marked=frozenset()):
        marks = view.line_marks(findings, marked)
        lines = code.split("\n") if code else []
        self.code.configure(state="normal")
        self.code.delete("1.0", "end")
        pieces = []   # one insert for the whole file: far fewer calls into Tk
        for number, text in enumerate(lines, 1):
            level = marks.get(number)
            pieces += ["\u258c" if level else " ", (view.slug(level),) if level else (), f"{number:>5}  ", "number", text + "\n", ()]
        if pieces:
            self.code.insert("end", *pieces)
        for line, level in marks.items():
            if line <= len(lines):
                self.code.tag_add("tint_" + view.slug(level), f"{line}.0", f"{line + 1}.0")
        self.code.configure(state="disabled")

    def fill_table(self, findings):
        self.table.delete(*self.table.get_children())
        self.rows.clear()
        for f in view.visible_findings(findings, self.hidden):
            row = self.table.insert("", "end", values=(f.line, view.SHOWN[f.label], f.rule, f.advice), tags=(view.slug(f.label),))
            self.rows[row] = f

    def update_tally(self, findings):
        counts = view.tally(findings)
        for label, counter in self.counters.items():
            off = label in self.hidden
            counter.configure(foreground=MUTED if off or not counts[label] else TEXT)
            self.tween("count " + label, self.shown.get(label, 0), counts[label],
                       lambda value, label=label, counter=counter: self.show_count(label, counter, round(value)))
        for child in self.strip.winfo_children():
            child.destroy()
        position = 0.0
        for label in LEVELS:
            if counts[label]:
                share = counts[label] / len(findings)
                tk.Frame(self.strip, background=view.COLOURS[label]).place(relx=position, relwidth=share, relheight=1)
                position += share

    def show_count(self, label, counter, number):
        self.shown[label] = number
        counter.configure(text=f"{view.SHOWN[label]} {number}")

    def update_meter(self, score, error=""):
        colour = view.risk_colour(score) if score else MUTED
        self.meter_fill.configure(background=colour)
        self.tween("meter", self.meter_now, min(score, 100) / 100, self.move_meter, frames=16)
        self.meter_text.set(error or (f"risk {score}/100 \u00b7 {verdict(score)}" if score else "no sign of malware found"))
        self.meter_label.configure(foreground=colour)

    # ---------------------------------------------------------------- movement
    def tween(self, key, start, end, apply, frames=10):
        """Move a value from start to end in small steps (fast, then slowing). A newer move with the same key replaces the old one.
        The last step always lands exactly on end."""
        token = self.tweens[key] = object()

        def step(i=1):
            if self.tweens.get(key) is not token:
                return
            if i >= frames or start == end:
                apply(end)
                return
            apply(start + (end - start) * (1 - (1 - i / frames) ** 3))
            self.root.after(16, step, i + 1)

        step()

    def move_meter(self, width):
        self.meter_now = width
        self.meter_fill.place(relx=0, rely=0, relwidth=width, relheight=1)

    def pulse(self):
        """While a scan runs, slide a small light along the thin bar under the counters."""
        if not self.polling:
            self.pulsing = False
            self.sweep.place_forget()
            return
        self.pulsing = True
        self.sweep_at = (self.sweep_at + 0.02) % 1.2
        self.sweep.place(relx=self.sweep_at - 0.2, rely=0, relwidth=0.2, relheight=1)
        self.root.after(30, self.pulse)

    # ---------------------------------------------------------------- the scan summary, finding steps, right-click menus
    def show_summary(self):
        """After a folder scan: totals, the worst files and what to do next, in the main area."""
        self.current = None
        self.invite.place_forget()
        self.name_text.set("Scan summary")
        self.status.set(self.banner)
        self.notes_text.set("")
        self.digest.set("")
        fill(self.code, view.summary_text(self.reports, self.root_path, self.scanned_count, self.dropped))
        self.fill_table([])
        everything = [f for r in self.reports for f in r.findings]
        self.update_tally(everything)
        self.update_meter(max((r.score for r in self.reports), default=0))
        self.accent.configure(background=MUTED)
        fill(self.note, "Click a file in the list to see its findings and the suggested fix.")

    def step_finding(self, direction):
        """F3 / Shift+F3: select the next or previous finding of the open file."""
        rows = self.table.get_children()
        if rows:
            selected = self.table.selection()
            at = rows.index(selected[-1]) if selected and selected[-1] in rows else (-1 if direction > 0 else 0)
            row = rows[(at + direction) % len(rows)]
            self.table.selection_set(row)
            self.table.see(row)
            self.jump(None)
        return "break"

    def make_menu(self, items):
        menu = tk.Menu(self.root, tearoff=0, background=PANEL, foreground=TEXT, activebackground=SELECTED,
                       activeforeground="#ffffff", borderwidth=0, font=("Segoe UI", 10))
        for label, command in items:
            menu.add_command(label=label, command=command)
        return menu

    def popup(self, tree, menu, event):
        row = tree.identify_row(event.y)
        if not row or row == self.summary_row:
            return
        tree.selection_set(row)
        try:
            menu.tk_popup(event.x_root, event.y_root)
        finally:
            menu.grab_release()

    def selected_report(self):
        selected = self.file_table.selection()
        return self.files.get(selected[0]) if selected else None

    def copy_text(self, text, what):
        self.root.clipboard_clear()
        self.root.clipboard_append(text)
        self.status.set(f"Copied {what}.")

    def copy_path(self):
        report = self.selected_report()
        if report:
            self.copy_text(report.path, "the path")

    def copy_hash(self):
        report = self.selected_report()
        if report and report.sha256:
            self.copy_text(report.sha256, "the SHA-256")

    def open_folder(self):
        report = self.selected_report()
        folder = Path(report.path).parent if report else None
        if folder and folder.is_dir() and hasattr(os, "startfile"):
            os.startfile(str(folder))   # opens the folder in Explorer; it never opens the file itself
        else:
            self.status.set("Opening a folder is only set up for Windows.")

    def chosen_findings(self):
        return [self.rows[row] for row in self.table.selection() if row in self.rows]

    def copy_finding(self):
        found = self.chosen_findings()
        if found:
            self.copy_text("\n".join(f"line {f.line}  [{view.SHOWN[f.label]}]  {f.rule or '-'}  {f.advice}" for f in found), "the finding")

    def copy_rule(self):
        found = [f.rule for f in self.chosen_findings() if f.rule]
        if found:
            self.copy_text("\n".join(dict.fromkeys(found)), "the rule id")

    # ---------------------------------------------------------------- help, remembered choices, closing
    def show_help(self, tab=0):
        self.prefs["seen_help"] = True
        self.help.toggle(tab if isinstance(tab, int) else 0)

    def escape(self):
        if self.help.is_open:
            self.help.close()
        else:
            self.stop()

    def remember_width(self):
        width = self.sidebar.winfo_width()
        if isinstance(width, int) and width > 120:
            self.sidebar_width = width

    def save_prefs(self):
        if self.list_shown:
            self.remember_width()
        data = dict(self.prefs)
        size = re.match(r"(\d+)x(\d+)", str(self.root.geometry()))
        if size:
            data["geometry"] = f"{size[1]}x{size[2]}"
        data.update(list_open=self.list_open, list_width=self.sidebar_width, sort=self.sort_mode)
        prefs.save(data)

    def close(self):
        self.save_prefs()
        self.root.destroy()

    # ---------------------------------------------------------------- reacting to clicks
    def toggle(self, level):
        self.hidden ^= {level}
        if self.current:
            self.fill_table(self.current.findings)
            self.update_tally(self.current.findings)

    def pick_file(self, _event):
        selected = self.file_table.selection()
        if selected and selected[0] == self.summary_row:
            if self.current is not None:
                self.show_summary()
            return
        report = self.files.get(selected[0]) if selected else None
        if report is not None and report is not self.current:
            self.hidden.clear()
            self.show(report)

    def jump(self, _event):
        selected = self.table.selection()
        if not selected or selected[0] not in self.rows:
            return
        f = self.rows[selected[0]]
        line = min(f.line, view.MAX_SHOWN_LINES + 1)
        self.code.tag_remove("current", "1.0", "end")
        self.code.tag_add("current", f"{line}.0", f"{line + 1}.0")
        self.code.see(f"{line}.0")
        self.accent.configure(background=view.COLOURS[f.label])
        fill(self.note, view.fix_text(f))

    # ---------------------------------------------------------------- buttons
    def choose_file(self):
        path = filedialog.askopenfilename(filetypes=[("All files", "*.*"), ("Python", "*.py")])
        if path:
            self.open_paths([path])

    def choose_folder(self):
        path = filedialog.askdirectory(title="Choose a folder to check")
        if path:
            self.open_paths([path])

    def scanned_file(self):
        """The open file, if it was really scanned and still exists."""
        if self.current and not self.current.error and Path(self.current.path).is_file():
            return Path(self.current.path)
        self.status.set("Open a file first.")
        return None

    def mark(self):
        path = self.scanned_file()
        if not path:
            return
        lines = sorted({self.rows[row].line for row in self.table.selection() if row in self.rows})
        what = (f"the {len(lines)} selected line(s) as the malware part. The file is still marked as malware.\n\n" if lines
                else "the whole file.\n\nTip: select lines in the findings table first to mark only those.\n\n")
        if not messagebox.askyesno("Mark as malware", f"Mark {what}Harvest will remember the file's fingerprint, "
                                   "the fingerprint of its imports (its family), and facts about it (not the file)."):
            return
        try:
            added, family = learn.mark_malware(path, lines)
        except (OSError, learn.LearnError) as error:
            self.status.set(f"Could not save: {error if isinstance(error, learn.LearnError) else type(error).__name__}")
            return
        self.rescan(path, ("Remembered." if added else "Already remembered.") + (" Family fingerprint saved too." if family else ""))

    def mark_safe(self):
        path = self.scanned_file()
        if not path:
            return
        if any(f.label == "KNOWN MALWARE" for f in self.current.findings):
            self.status.set("Known malware cannot be marked safe. Remove its line from bad_hashes.txt first.")
            return
        if self.current.safe:
            if not messagebox.askyesno("Remove the safe mark", f"Remove the safe mark from {path.name}?"):
                return
            try:
                safe.remove(self.current.sha256)
            except OSError as error:
                self.status.set(f"Could not save: {type(error).__name__}")
                return
            self.rescan(path, "Safe mark removed.")
            return
        if not messagebox.askyesno("Mark as safe", f"Mark {path.name} as safe?\n\nHarvest will remember its fingerprint (SHA-256) and put a tick "
                                   "on any file with the same fingerprint. Nothing is hidden: the findings and the risk number stay visible, "
                                   "and you can remove the mark later with this same button. The file is not changed and your antivirus is not told."):
            return
        try:
            added = safe.add(self.current.sha256, path.name)
        except OSError as error:
            self.status.set(f"Could not save: {type(error).__name__}")
            return
        self.rescan(path, "Marked as safe." if added else "Already marked as safe.")

    def rescan(self, path, message):
        """Check one file again and replace its result in place, so the file list stays."""
        generation = self.generation

        def work():
            try:
                report = read_file(path)
                report.code = view.prepare(report.code)
                self.results.put((generation, "rescanned", (report, message)))
            except Exception as error:
                self.results.put((generation, "error", f"{type(error).__name__}: {error}"))
        self.status.set("Checking again...")
        threading.Thread(target=work, daemon=True).start()
        if not self.polling:
            self.polling = True
            self.root.after(60, self.poll)
            if not self.pulsing:
                self.pulse()

    def replace_report(self, report, message):
        was_current = self.current is not None and self.current.path == report.path
        self.reports = [report if r.path == report.path else r for r in self.reports] or [report]
        for row, old in self.files.items():
            if old.path == report.path:
                worst = view.worst_label(report)
                self.file_table.item(row, values=(view.row_name(report, self.root_path), report.score or ""),
                                     tags=(view.slug(worst),) if worst else ())
                self.files[row] = report
        self.banner = message
        if was_current or self.current is None:
            self.show(report)

    def import_list(self):
        path = filedialog.askopenfilename(title="Choose a list of SHA-256 fingerprints",
                                          filetypes=[("Text or CSV", "*.txt *.csv"), ("All files", "*.*")])
        if not path:
            return
        try:
            with open(path, "rb") as file:
                added = add_fingerprints(file.read(MAX_LIST_BYTES).decode("utf-8", "ignore"))
        except OSError as error:
            self.status.set(f"Could not import: {type(error).__name__}")
            return
        self.status.set(f"Added {added} new fingerprint(s). Open the file again to check it against them.")

    def export(self):
        if not self.reports and not self.current:
            self.status.set("Nothing to export yet.")
            return
        path = filedialog.asksaveasfilename(defaultextension=".json", filetypes=[("JSON", "*.json"), ("SARIF", "*.sarif")])
        if not path:
            return
        reports = self.reports or [self.current]
        write = exports.to_sarif if path.lower().endswith(".sarif") else exports.to_json
        try:
            Path(path).write_text(write(reports, self.root_path or str(Path(reports[0].path).parent)), encoding="utf-8")
        except OSError as error:
            self.status.set(f"Could not save: {type(error).__name__}")
            return
        self.status.set(f"Saved {Path(path).name}")

    def copy_result(self):
        if not self.current:
            self.status.set("Nothing to copy yet.")
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(view.result_text(self.current))
        self.status.set("Copied: file name, hash, rule names and notes. The file itself is not included.")

    def copy_for_ai(self):
        path = self.scanned_file()
        if not path:
            return
        try:
            text = learn.ai_summary(self.current, learn.read_limited(path))
        except (OSError, learn.LearnError) as error:
            self.status.set(f"Could not read: {error if isinstance(error, learn.LearnError) else type(error).__name__}")
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(text)
        self.status.set("Copied: hashes, import names and short strings (secrets removed), not the file. Read it before you paste it.")


def main():
    window = TkinterDnD.Tk() if TkinterDnD else tk.Tk()
    app = App(window)
    if len(sys.argv) > 1:
        app.open_paths(sys.argv[1:])
    window.mainloop()


if __name__ == "__main__":
    main()
