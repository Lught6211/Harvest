"""Desktop window for the scanner. Reads the file; never runs it."""
import hashlib
import sys
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from harvest.detectors.malware import add_fingerprints
from harvest.scanner import read_file, recommend

try:  # optional, only needed for drag and drop: pip install tkinterdnd2
    from tkinterdnd2 import DND_FILES, TkinterDnD
except ImportError:
    TkinterDnD = None

BACK, PANEL, TEXT, MUTED, RULE = "#101113", "#222327", "#d6d6d2", "#8b8b86", "#2a2b2f"
# most urgent first: label -> (colour, name on screen)
LEVELS = {"KNOWN MALWARE": ("#c066d9", "known malware"), "SUSPICIOUS": ("#ff9f43", "suspicious"),
          "WEAK NOW": ("#f2555a", "weak now"), "QUANTUM RISK": ("#f4c542", "quantum risk"),
          "STRONG": ("#3ecf8e", "good")}
MONO = "Consolas"
# dark tint of each colour, for the background of a flagged line
TINTS = {"KNOWN MALWARE": "#35193b", "SUSPICIOUS": "#3d2a10", "WEAK NOW": "#3d1a1e",
         "QUANTUM RISK": "#37300f", "STRONG": "#123524"}

GUIDE = """HOW TO USE

1. Click "Open file", or drop a file on this window.
2. Read the findings at the bottom. The suggested fix is in the box beside them.
3. Click a finding to jump to its line.

TEACHING IT NEW MALWARE
"Mark as malware": remembers the open file. Use only when you are sure.
"Import fingerprints": adds SHA-256 values from a text or CSV list.
To undo, delete the line in bad_hashes.txt beside the app.

LEVELS
known malware  Do not open the file.
suspicious     Check before you trust it.
weak now       Fix this.
quantum risk   Plan to replace it.
good           Cryptography considered safe today. No action needed.

TEACHING IT NEW MALWARE
"Mark as malware": remembers the open file. Use only when you are sure.
"Import fingerprints": adds SHA-256 values from a text or CSV list.
To undo, delete the line in bad_hashes.txt beside the app.

COLOURS
Purple  KNOWN MALWARE: do not open the file.
Orange  SUSPICIOUS: check before you trust it.
Red     WEAK NOW: fix this.
Yellow  QUANTUM RISK: plan to replace it.
Green   STRONG: good choice.

HOW MUCH TO TRUST A RESULT
.py files: the code structure is read.
Other files: only known names are searched, so a match is just a hint.
No findings does not prove a file is safe.

The scanner reads files. It never runs them.
It cannot decrypt anything.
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


def rule(parent):
    tk.Frame(parent, background=RULE, height=1).pack(fill="x")


def build(root):
    root.title("Harvest")
    root.geometry("1150x740")
    root.minsize(900, 600)
    dark_theme(root)
    name_text = tk.StringVar(value="no file")
    status = tk.StringVar(value="Open a file to check it.")
    digest = tk.StringVar()
    opened = []  # the file on screen
    details = {}  # table row -> finding

    menu = ttk.Frame(root, padding=(4, 2))
    menu.pack(fill="x")
    ttk.Label(menu, text="Harvest", foreground=MUTED).pack(side="right", padx=10)
    rule(root)

    head = ttk.Frame(root, padding=(14, 10, 14, 6))
    head.pack(fill="x")
    ttk.Label(head, textvariable=name_text, font=(MONO, 14, "bold")).pack(side="left")
    ttk.Label(head, textvariable=status, foreground=MUTED).pack(side="left", padx=14)

    tally = ttk.Frame(root, padding=(14, 0, 14, 8))
    tally.pack(fill="x")
    counters = {}
    for label, (colour, shown) in LEVELS.items():
        tk.Label(tally, text="\u25a0", background=BACK, foreground=colour).pack(side="left")
        counter = tk.Label(tally, text=f"{shown} 0", background=BACK, foreground=MUTED)
        counter.pack(side="left", padx=(2, 22))
        counters[label] = counter

    strip = tk.Frame(root, background=RULE, height=3)  # share of each level
    strip.pack(fill="x")

    foot = ttk.Frame(root, padding=(14, 3))
    foot.pack(side="bottom", fill="x")
    ttk.Label(foot, text="reads files, never runs them", foreground=MUTED).pack(side="left")
    # an entry so the fingerprint can be selected and copied
    tk.Entry(foot, textvariable=digest, width=74, state="readonly", readonlybackground=BACK,
             foreground=MUTED, borderwidth=0, highlightthickness=0, justify="right",
             font=(MONO, 9)).pack(side="right")

    panes = ttk.PanedWindow(root, orient="vertical")
    panes.pack(fill="both", expand=True)
    source = ttk.Frame(panes)
    bottom = ttk.Frame(panes)
    panes.add(source, weight=3)
    panes.add(bottom, weight=2)

    view = dark_text(source, height=5, wrap="none", font=(MONO, 11))
    down = ttk.Scrollbar(source, command=view.yview)
    across = ttk.Scrollbar(source, orient="horizontal", command=view.xview)
    view.configure(yscrollcommand=down.set, xscrollcommand=across.set)
    down.pack(side="right", fill="y")
    across.pack(side="bottom", fill="x")
    view.pack(fill="both", expand=True)
    view.tag_configure("current", relief="solid", borderwidth=1)
    view.tag_configure("number", foreground="#66665f")

    advice_box = tk.Frame(bottom, background=PANEL)
    advice_box.pack(side="right", fill="y")
    accent = tk.Frame(advice_box, background=MUTED, width=5)  # takes the colour of the finding
    accent.pack(side="left", fill="y")
    tk.Label(advice_box, text="SUGGESTED FIX", background=PANEL, foreground="#ffffff", anchor="w",
             padx=8, pady=8, font=("Segoe UI", 12, "bold")).pack(fill="x")
    note = dark_text(advice_box, width=44, height=5, wrap="word", font=("Segoe UI", 11))
    note.configure(background=PANEL)
    note.pack(fill="both", expand=True)
    table = ttk.Treeview(bottom, columns=("line", "level", "finding"), show="headings", height=5)
    for column, width in (("line", 60), ("level", 130), ("finding", 420)):
        table.heading(column, text=column, anchor="w")
        table.column(column, width=width, stretch=column == "finding")
    table.pack(fill="both", expand=True)

    for label, (colour, _) in LEVELS.items():
        view.tag_configure(label, foreground=colour)
        table.tag_configure(label, foreground=colour)
        view.tag_configure(f"tint {label}", background=TINTS[label])
    view.tag_raise("current")
    view.tag_raise("sel")

    hint = "Drop a file here, or click to choose one" if TkinterDnD else "Click to choose a file"
    invite = tk.Label(source, text=hint, background=BACK, foreground=MUTED, cursor="hand2",
                      font=("Segoe UI", 16))
    invite.place(relx=0.5, rely=0.5, anchor="center")

    def fingerprint(path):
        with open(path, "rb") as file:
            return hashlib.file_digest(file, "sha256").hexdigest()

    def show(path):
        code, findings, message = read_file(path)
        invite.place_forget()
        order = list(LEVELS)
        findings = sorted(findings, key=lambda f: (order.index(f[1]), f[0]))
        marks = {}  # line -> most urgent level on it
        for line, label, _ in findings:
            marks.setdefault(line, label)

        view.configure(state="normal")
        view.delete("1.0", "end")
        for number, text in enumerate(code.split("\n"), 1):
            view.insert("end", "\u258c" if number in marks else " ", (marks[number],) if number in marks else ())
            view.insert("end", f"{number:>5}  ", "number")
            view.insert("end", f"{text}\n")
        for line, label in marks.items():
            view.tag_add(f"tint {label}", f"{line}.0", f"{line + 1}.0")
        view.configure(state="disabled")

        table.delete(*table.get_children())
        details.clear()
        for line, label, advice in findings:
            row = table.insert("", "end", values=(line, LEVELS[label][1], advice), tags=(label,))
            details[row] = (line, label, advice)

        for child in strip.winfo_children():
            child.destroy()
        position = 0
        for label, (colour, shown) in LEVELS.items():
            count = sum(found == label for _, found, _ in findings)
            counters[label].configure(text=f"{shown} {count}", foreground=TEXT if count else MUTED)
            if count:
                share = count / len(findings)
                tk.Frame(strip, background=colour).place(relx=position, relwidth=share, relheight=1)
                position += share

        opened[:] = [path] if Path(path).is_file() else []
        try:
            digest.set(f"sha-256 {fingerprint(path)}" if opened else "")
        except OSError:
            opened.clear()
            digest.set("")
        accent.configure(background=LEVELS[findings[0][1]][0] if findings else MUTED)
        fill(note, recommend(findings) if code else "")
        name_text.set(Path(path).name)
        status.set(message)

    def choose(_event=None):
        path = filedialog.askopenfilename(filetypes=[("All files", "*.*"), ("Python", "*.py")])
        if path:
            show(path)

    def mark():
        if not opened:
            status.set("Open a file first.")
            return
        if messagebox.askyesno("Mark as malware", "Are you sure this file is malware?"):
            try:
                add_fingerprints(fingerprint(opened[0]))
            except OSError as error:
                status.set(f"Could not save: {type(error).__name__}")
                return
            show(opened[0])

    def import_list():
        path = filedialog.askopenfilename(title="Choose a list of SHA-256 fingerprints",
                                          filetypes=[("Text or CSV", "*.txt *.csv"), ("All files", "*.*")])
        if not path:
            return
        try:
            added = add_fingerprints(Path(path).read_text(errors="ignore"))
        except OSError as error:
            status.set(f"Could not import: {type(error).__name__}")
            return
        if opened:
            show(opened[0])
        status.set(f"Added {added} new fingerprint(s).")

    def guide():
        window = tk.Toplevel(root)
        window.title("Guide")
        window.configure(background=BACK)
        text = dark_text(window, width=75, height=34, wrap="word", font=(MONO, 11))
        text.pack(fill="both", expand=True)
        fill(text, GUIDE)

    def jump(_event):
        if not table.selection():
            return
        line, label, advice = details[table.selection()[0]]
        view.tag_remove("current", "1.0", "end")
        view.tag_add("current", f"{line}.0", f"{line + 1}.0")
        view.see(f"{line}.0")
        accent.configure(background=LEVELS[label][0])
        fill(note, f"line {line} \u00b7 {LEVELS[label][1]}\n\n{advice}\n\n{recommend([(line, label, advice)])}")

    for text, command in (("Open", choose), ("Mark as malware", mark),
                          ("Import fingerprints", import_list), ("Guide", guide)):
        ttk.Button(menu, text=text, command=command, style="Menu.TButton").pack(side="left")
    invite.bind("<Button-1>", choose)
    table.bind("<<TreeviewSelect>>", jump)
    if TkinterDnD:
        root.drop_target_register(DND_FILES)
        root.dnd_bind("<<Drop>>", lambda event: show(root.tk.splitlist(event.data)[0]))
    return show


def main():
    window = TkinterDnD.Tk() if TkinterDnD else tk.Tk()
    open_file = build(window)
    if len(sys.argv) > 1:
        open_file(sys.argv[1])
    window.mainloop()


if __name__ == "__main__":
    main()
