"""The Help window: a see-through panel over the main window, with tabs down the side. It fades in and out."""
import tkinter as tk

from harvest.helptext import TABS

BACK, PANEL, TEXT, MUTED, RULE, ACCENT = "#101113", "#17181b", "#d6d6d2", "#8b8b86", "#2a2b2f", "#7aa2ff"
ACTIVE = "#1f2433"
MONO = "Consolas"
SEE_THROUGH = 0.95   # how solid the panel is, 1 is fully solid


class Help:
    def __init__(self, root):
        self.root, self.window, self.rows, self.active = root, None, [], 0

    @property
    def is_open(self):
        return self.window is not None

    def toggle(self, tab=0):
        self.close() if self.is_open else self.open(tab)

    def open(self, tab=0):
        if self.is_open:
            return
        root = self.root
        win = self.window = tk.Toplevel(root)
        win.wm_overrideredirect(True)
        win.configure(background="#000000")
        win.wm_geometry(f"{root.winfo_width()}x{root.winfo_height()}+{root.winfo_rootx()}+{root.winfo_rooty()}")
        self.fade(0.0, SEE_THROUGH)
        card = tk.Frame(win, background=BACK, highlightbackground=RULE, highlightthickness=1)
        card.place(relx=0.5, rely=0.5, anchor="center", relwidth=0.82, relheight=0.84)
        side = tk.Frame(card, background=PANEL, width=200)
        side.pack(side="left", fill="y")
        side.pack_propagate(False)
        tk.Label(side, text="Help", background=PANEL, foreground="#ffffff", font=("Segoe UI", 18, "bold"),
                 anchor="w", padx=20, pady=18).pack(fill="x")
        self.rows = []
        for index, (name, _content) in enumerate(TABS):
            row = tk.Label(side, text=name, background=PANEL, foreground=MUTED, anchor="w", padx=20, pady=10,
                           font=("Segoe UI", 11), cursor="hand2")
            row.pack(fill="x")
            row.bind("<Button-1>", lambda _event, i=index: self.select(i))
            row.bind("<Enter>", lambda _event, i=index: self.hover(i, True))
            row.bind("<Leave>", lambda _event, i=index: self.hover(i, False))
            self.rows.append(row)
        tk.Label(side, text="Esc to close", background=PANEL, foreground=MUTED, font=("Segoe UI", 9),
                 anchor="w", padx=20).pack(side="bottom", fill="x", pady=14)
        body = tk.Frame(card, background=BACK)
        body.pack(side="left", fill="both", expand=True)
        self.text = tk.Text(body, background=BACK, foreground=TEXT, borderwidth=0, highlightthickness=0, wrap="word",
                            padx=34, pady=26, font=("Segoe UI", 11), cursor="arrow", spacing1=2, spacing3=4, state="disabled")
        self.text.pack(fill="both", expand=True)
        for name, options in (("h", {"font": ("Segoe UI", 15, "bold"), "foreground": "#ffffff", "spacing1": 18, "spacing3": 8}),
                              ("p", {"lmargin1": 0, "lmargin2": 0}),
                              ("b", {"lmargin1": 16, "lmargin2": 32}),
                              ("key", {"font": (MONO, 11, "bold"), "foreground": ACCENT}),
                              ("desc", {"foreground": TEXT}),
                              ("title", {"font": ("Segoe UI", 11, "bold"), "foreground": "#ffffff", "spacing1": 10}),
                              ("note", {"foreground": MUTED}),
                              ("url", {"font": (MONO, 10), "foreground": ACCENT})):
            self.text.tag_configure(name, **options)
        close = tk.Label(card, text="\u2715", background=BACK, foreground=MUTED, font=("Segoe UI", 13), cursor="hand2", padx=10)
        close.place(relx=1.0, x=-8, y=8, anchor="ne")
        close.bind("<Button-1>", lambda _event: self.close())
        close.bind("<Enter>", lambda _event: close.configure(foreground="#ffffff"))
        close.bind("<Leave>", lambda _event: close.configure(foreground=MUTED))
        win.bind("<Escape>", lambda _event: self.close())
        win.bind("<Button-1>", lambda event: self.close() if event.widget is win else None)
        win.focus_force()
        self.select(tab)

    def hover(self, index, on):
        if index != self.active and self.is_open:
            self.rows[index].configure(background="#1c1d21" if on else PANEL, foreground=TEXT if on else MUTED)

    def select(self, index):
        self.active = index
        for i, row in enumerate(self.rows):
            row.configure(background=ACTIVE if i == index else PANEL, foreground=ACCENT if i == index else MUTED)
        pieces = []
        for kind, value in TABS[index][1]:
            if kind in ("h", "p", "b"):
                pieces += [("\u2022  " if kind == "b" else "") + value + "\n", kind]
            elif kind == "k":
                pieces += [value[0] + "\n", "key", value[1] + "\n", "desc"]
            else:   # a reference
                pieces += [value[0] + "\n", "title", value[1] + "\n", "note", value[2] + "\n", "url"]
        self.text.configure(state="normal")
        self.text.delete("1.0", "end")
        self.text.insert("end", *pieces)
        self.text.configure(state="disabled")
        self.text.yview_moveto(0)

    def fade(self, start, end, then=None, frames=10):
        """Change how see-through the panel is, in small steps. Some systems cannot do this; then it just appears."""
        win = self.window

        def step(i=0):
            if win is not self.window and then is None:
                return
            try:
                win.attributes("-alpha", start + (end - start) * i / frames)
            except tk.TclError:
                i = frames
            if i < frames:
                win.after(15, step, i + 1)
            elif then:
                then()
        step()

    def close(self):
        win, self.window = self.window, None
        if win is None:
            return
        self.fade_out(win)

    def fade_out(self, win):
        def step(i=0):
            try:
                win.attributes("-alpha", SEE_THROUGH * (1 - i / 6))
            except tk.TclError:
                i = 6
            if i < 6:
                win.after(15, step, i + 1)
            else:
                win.destroy()
        step()
