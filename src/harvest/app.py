"""Desktop window. It reads files and never runs them. It never uses the network."""
import queue
import sys
import threading
import tkinter as tk
import traceback
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from harvest import learn, report as exports, view
from harvest.detectors.malware import add_fingerprints
from harvest.model import LEVELS, verdict
from harvest import cache
from harvest.scanner import read_file, status_line, walk

try:  # optional, only needed for drag and drop: pip install tkinterdnd2
    from tkinterdnd2 import DND_FILES, TkinterDnD
except Exception:  # missing, or broken on this Python: drag and drop is optional
    TkinterDnD = None

BACK, PANEL, TEXT, MUTED, RULE = "#101113", "#222327", "#d6d6d2", "#8b8b86", "#2a2b2f"
MONO = "Consolas"
MAX_LIST_BYTES = 50_000_000  # a list of fingerprints is never this big

GUIDE = """HOW TO USE

1. Drop a file or a whole folder on this window, or use Open file / Open folder.
2. The big number is the malware risk, 0 to 100. The coloured lines are what was found.
3. Click a finding to jump to its line. The suggested fix is in the box beside the list.
4. Click a coloured count (weak now, quantum risk ...) to hide or show that level.

WHAT THE LEVELS MEAN
known malware  Matches a fingerprint you or a list taught it. Do not open the file.
suspicious     Behaves like malware, or is built like it. Check it before you trust it.
weak now       Broken or unsafe today. Fix this.
quantum risk   Safe today, but a future quantum computer breaks it. Plan to replace it.
good           Considered safe today. For quantum risk, "good" includes ML-KEM / ML-DSA.

THE RISK NUMBER
It adds up independent warning signs. Several weak signs together raise it.
Under 25: low. 25 to 49: worth a close look. 50 to 74: high. 75 and up: likely malicious.
The weights are hand-set estimates. Use the number to decide what to look at first, not as proof.

TEACHING IT NEW MALWARE
"Mark as malware": remembers the open file (its fingerprint, and the family fingerprint of its
imports). It also saves facts about the file (not the file) in the learned folder, for new rules.
"Import fingerprints": adds SHA-256 values from a text or CSV list.
To undo, delete the line in bad_hashes.txt beside the app.

OTHER BUTTONS
Export: saves the result as JSON or SARIF (GitHub code scanning reads SARIF).
Copy for AI: copies hashes, import names and a few short readable strings (passwords, tokens and URL logins
are removed), not the file. Read it before you paste it into an AI chat.

WHAT IS CHECKED
Python files: read by structure. Programs (.exe, .dll): sections, imports, entry point.
Hidden programs inside other files (plain, XOR, base64, hex) and inside zip files are unpacked in memory.
Other files: patterns only, so a match is a hint. Notes under the file name say what was NOT checked.

SAFETY
Harvest reads files. It never runs them, never writes them to disk and never uses the network.
It is not an antivirus. Keep your antivirus on."""


def dark_theme(root):
    style = ttk.Style(root)
    style.theme_use("clam")  # the native Windows theme ignores custom colours
    root.configure(background=BACK)
    style.configure(".", background=BACK, foreground=TEXT, fieldbackground=BACK,
                    bordercolor=RULE, lightcolor=BACK, darkcolor=BACK, font=("Segoe UI", 10))
    style.configure("Menu.TButton", borderwidth=0, padding=(10, 5), foreground="#a5a5a0", width=0)
    style.map("Menu.TButton", background=[("active", PANEL)], foreground=[("active", TEXT)])
    style.configure("Treeview", background=BACK, rowheight=26, borderwidth=0)
    style.map("Treeview", background=[("selected", PANEL)])
    style.configure("Treeview.Heading", background=BACK, foreground=MUTED, padding=(8, 4), borderwidth=0)
    style.map("Treeview.Heading", background=[("active", BACK)])
    style.configure("TPanedwindow", background=RULE)
    for bar in ("Vertical.TScrollbar", "Horizontal.TScrollbar"):
        style.configure(bar, background=PANEL, troughcolor=BACK, arrowcolor=MUTED, borderwidth=0)
        style.map(bar, background=[("active", "#3a3b40")])


def dark_text(parent, **options):
    return tk.Text(parent, background=BACK, foreground=TEXT, selectbackground="#3a3b40",
                   borderwidth=0, highlightthickness=0, padx=8, pady=8, state="disabled", **options)


def fill(box, text):
    box.configure(state="normal")
    box.delete("1.0", "end")
    box.insert("end", text)
    box.configure(state="disabled")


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
        self.list_open = True      # the person's choice: show the file list when there is one
        self.list_shown = False    # the file list is inside the window right now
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
        root.geometry("1250x780")
        root.minsize(720, 500)
        dark_theme(root)
        self.name_text = tk.StringVar(value="no file")
        self.status = tk.StringVar(value="Drop a file or folder to check it.")
        self.notes_text = tk.StringVar()
        self.meter_text = tk.StringVar()
        self.digest = tk.StringVar()

        menu = ttk.Frame(root, padding=(4, 2))
        menu.pack(fill="x")
        for text, command in (("\u2630", self.toggle_list), ("Open file", self.choose_file), ("Open folder", self.choose_folder),
                              ("Mark as malware", self.mark), ("Import fingerprints", self.import_list),
                              ("Export", self.export), ("Copy for AI", self.copy_for_ai), ("Guide", self.guide)):
            ttk.Button(menu, text=text, command=command, style="Menu.TButton").pack(side="left")
        ttk.Label(menu, text="Harvest", foreground=MUTED).pack(side="right", padx=10)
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

        tally = ttk.Frame(root, padding=(14, 8, 14, 8))
        tally.pack(fill="x")
        self.counters = {}
        for label in LEVELS:
            tk.Label(tally, text="\u25a0", background=BACK, foreground=view.COLOURS[label]).pack(side="left")
            counter = tk.Label(tally, text=f"{view.SHOWN[label]} 0", background=BACK, foreground=MUTED, cursor="hand2")
            counter.pack(side="left", padx=(2, 22))
            counter.bind("<Button-1>", lambda _event, level=label: self.toggle(level))
            self.counters[label] = counter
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
        self.sidebar = ttk.Frame(self.outer, width=290)
        self.sidebar.pack_propagate(False)
        self.file_table = ttk.Treeview(self.sidebar, columns=("file", "risk"), show="headings", selectmode="browse")
        self.file_table.heading("file", text="files with findings", anchor="w")
        self.file_table.heading("risk", text="risk", anchor="w")
        self.file_table.column("file", width=220, stretch=True)
        self.file_table.column("risk", width=50, stretch=False)
        scrolled(self.file_table)
        self.file_table.bind("<<TreeviewSelect>>", self.pick_file)
        self.main = ttk.Frame(self.outer)
        self.outer.add(self.main, weight=1)

        panes = ttk.PanedWindow(self.main, orient="vertical")
        panes.pack(fill="both", expand=True)
        source = ttk.Frame(panes)
        bottom = ttk.Frame(panes)
        panes.add(source, weight=3)
        panes.add(bottom, weight=2)

        self.code = dark_text(source, height=5, wrap="none", font=(MONO, 11))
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
        self.table = ttk.Treeview(findings, columns=("line", "level", "finding"), show="headings", height=5, selectmode="extended")
        for column, width in (("line", 60), ("level", 130), ("finding", 420)):
            self.table.heading(column, text=column, anchor="w")
            self.table.column(column, width=width, stretch=column == "finding")
        scrolled(self.table)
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

        hint = "Drop a file or folder here, or click to choose a file" if TkinterDnD else "Click to choose a file"
        self.invite = tk.Label(source, text=hint, background=BACK, foreground=MUTED, cursor="hand2", font=("Segoe UI", 16))
        self.invite.place(relx=0.5, rely=0.5, anchor="center")
        self.invite.bind("<Button-1>", lambda _event: self.choose_file())
        root.bind("<Control-o>", lambda _event: self.choose_file())
        if TkinterDnD:
            root.drop_target_register(DND_FILES)
            root.dnd_bind("<<Drop>>", lambda event: self.open_paths(root.tk.splitlist(event.data)))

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
        self.file_table.delete(*self.file_table.get_children())
        self.files.clear()
        self.status.set("Scanning...")
        threading.Thread(target=self.work, args=(paths, self.generation), daemon=True).start()
        if not self.polling:
            self.polling = True
            self.root.after(60, self.poll)

    def work(self, paths, generation):
        """Runs in a thread. It only reads files and queues results; widgets stay in the main thread."""
        count, stamp = 0, cache.stamp()
        try:
            for given in paths:
                for path in walk(given):
                    if generation != self.generation:
                        return
                    report = read_file(path, stamp)
                    report.code = view.prepare(report.code)  # also keeps memory small for big files
                    count += 1
                    self.results.put((generation, "report", report))
        except Exception as error:  # a bug must show in the window, not vanish in a thread
            self.results.put((generation, "error", f"{type(error).__name__}: {error}"))
        self.results.put((generation, "done", count))

    def poll(self):
        done = False
        try:
            while True:
                generation, kind, payload = self.results.get_nowait()
                if generation != self.generation:
                    continue
                if kind == "report":
                    self.add_report(payload)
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
            self.outer.insert(0, self.sidebar, weight=0)
        elif self.list_shown and not want:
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
        self.file_table.delete(*self.file_table.get_children())
        self.files.clear()
        if many:
            for report in ordered:
                worst = view.worst_label(report)
                row = self.file_table.insert("", "end", values=(view.file_label(report.path, self.root_path), report.score or ""),
                                             tags=(view.slug(worst),) if worst else ())
                self.files[row] = report
        self.have_list = many
        self.place_list()
        notes = [self.after_scan] if self.after_scan else []
        if not self.single:
            notes.append(f"{count} file(s) scanned, {len(ordered) + self.dropped} with findings.")
        if not ordered:
            notes.append("Nothing found. This does not prove they are safe.")
        if self.dropped:
            notes.append(f"Showing the {len(ordered)} most urgent. The command line lists every file.")
        if self.failure:
            notes.append("Scan stopped: " + self.failure)
        self.banner = " ".join(notes)
        self.show(ordered[0] if ordered else None)
        if many and ordered:
            self.file_table.selection_set(self.file_table.get_children()[0])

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
        self.name_text.set(Path(report.path).name)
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
        for number, text in enumerate(lines, 1):
            level = marks.get(number)
            self.code.insert("end", "\u258c" if level else " ", (view.slug(level),) if level else (),
                             f"{number:>5}  ", "number", text + "\n")
        for line, level in marks.items():
            if line <= len(lines):
                self.code.tag_add("tint_" + view.slug(level), f"{line}.0", f"{line + 1}.0")
        self.code.configure(state="disabled")

    def fill_table(self, findings):
        self.table.delete(*self.table.get_children())
        self.rows.clear()
        for f in view.visible_findings(findings, self.hidden):
            row = self.table.insert("", "end", values=(f.line, view.SHOWN[f.label], f.advice), tags=(view.slug(f.label),))
            self.rows[row] = f

    def update_tally(self, findings):
        counts = view.tally(findings)
        for label, counter in self.counters.items():
            off = label in self.hidden
            counter.configure(text=f"{view.SHOWN[label]} {counts[label]}", foreground=MUTED if off or not counts[label] else TEXT)
        for child in self.strip.winfo_children():
            child.destroy()
        position = 0.0
        for label in LEVELS:
            if counts[label]:
                share = counts[label] / len(findings)
                tk.Frame(self.strip, background=view.COLOURS[label]).place(relx=position, relwidth=share, relheight=1)
                position += share

    def update_meter(self, score, error=""):
        colour = view.risk_colour(score) if score else MUTED
        self.meter_fill.configure(background=colour)
        self.meter_fill.place(relx=0, rely=0, relwidth=min(score, 100) / 100, relheight=1)
        self.meter_text.set(error or (f"risk {score}/100 \u00b7 {verdict(score)}" if score else "no sign of malware found"))
        self.meter_label.configure(foreground=colour)

    # ---------------------------------------------------------------- reacting to clicks
    def toggle(self, level):
        self.hidden ^= {level}
        if self.current:
            self.fill_table(self.current.findings)
            self.update_tally(self.current.findings)

    def pick_file(self, _event):
        selected = self.file_table.selection()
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

    def replace_report(self, report, message):
        was_current = self.current is not None and self.current.path == report.path
        self.reports = [report if r.path == report.path else r for r in self.reports] or [report]
        for row, old in self.files.items():
            if old.path == report.path:
                worst = view.worst_label(report)
                self.file_table.item(row, values=(view.file_label(report.path, self.root_path), report.score or ""),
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

    def guide(self):
        window = tk.Toplevel(self.root)
        window.title("Guide")
        window.configure(background=BACK)
        text = dark_text(window, width=92, height=40, wrap="word", font=(MONO, 11))
        text.pack(fill="both", expand=True)
        fill(text, GUIDE)


def main():
    window = TkinterDnD.Tk() if TkinterDnD else tk.Tk()
    app = App(window)
    if len(sys.argv) > 1:
        app.open_paths(sys.argv[1:])
    window.mainloop()


if __name__ == "__main__":
    main()
