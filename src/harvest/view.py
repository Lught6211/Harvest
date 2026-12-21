"""Everything the window decides, with no Tk in it, so tests can run it."""
import re
from pathlib import Path

from harvest.model import LEVELS
from harvest.scanner import ACTIONS

SHOWN = {"KNOWN MALWARE": "known malware", "SUSPICIOUS": "suspicious", "WEAK NOW": "weak now",
         "QUANTUM RISK": "quantum risk", "STRONG": "good"}
COLOURS = {"KNOWN MALWARE": "#c066d9", "SUSPICIOUS": "#ff9f43", "WEAK NOW": "#f2555a", "QUANTUM RISK": "#f4c542", "STRONG": "#3ecf8e"}
TINTS = {"KNOWN MALWARE": "#35193b", "SUSPICIOUS": "#3d2a10", "WEAK NOW": "#3d1a1e", "QUANTUM RISK": "#37300f", "STRONG": "#123524"}
RISK_COLOURS = ((75, "#c066d9"), (50, "#f2555a"), (25, "#ff9f43"), (1, "#f4c542"), (0, "#3ecf8e"))
MAX_SHOWN_LINES = 20_000   # Tk gets slow past this
MAX_LINE = 2_000           # a minified file can be one 20 MB line
MAX_LISTED_FILES = 1_000
# Characters that change what text looks like without being visible: controls, text-direction switches
# (the "Trojan Source" trick), zero-width characters and characters outside the basic plane.
HIDDEN = re.compile("[\x00-\x08\x0b-\x1f\x7f-\x9f\u061c\u180e\u200b-\u200f\u2028\u2029\u202a-\u202e"
                    "\u2060-\u2064\u2066-\u2069\ufeff\U00010000-\U0010ffff]")
TAG = re.compile(r"^(?:T(\d{4})(?:\.(\d{3}))?|CWE-(\d{1,5}))$")


def slug(label):
    """A tag name with no spaces (Tk splits names at spaces)."""
    return label.replace(" ", "_")


def risk_colour(score):
    return next(colour for floor, colour in RISK_COLOURS if score >= floor)


def urgency(label):
    return LEVELS.index(label)


def worst_label(report):
    """The most urgent level among the findings, or None when there are none."""
    labels = [f.label for f in report.findings]
    return min(labels, key=urgency) if labels else None


def sort_reports(reports):
    """Files that need attention first: worst level, then highest risk, then name."""
    def key(report):
        worst = worst_label(report)
        return (urgency(worst) if worst else len(LEVELS), -report.score, str(report.path))
    return sorted(reports, key=key)


def sort_findings(findings):
    return sorted(findings, key=lambda f: (urgency(f.label), f.line))


def visible_findings(findings, hidden):
    return [f for f in sort_findings(findings) if f.label not in hidden]


def marked_lines(report, marks):
    """Lines to show as known malware. A file that matches a known fingerprint is marked whole,
    unless the person picked particular lines when they marked it."""
    if not any(f.rule == "known.sha256" for f in report.findings):
        return frozenset()
    picked = marks.get(report.sha256)
    if isinstance(picked, list):
        return frozenset(picked)
    return frozenset(range(1, report.code.count("\n") + 2))


def line_marks(findings, marked=frozenset()):
    """line -> most urgent level on that line. Lines the person marked as malware always show as known malware."""
    marks = {line: "KNOWN MALWARE" for line in marked}
    for f in sort_findings(findings):
        marks.setdefault(f.line, f.label)
    return marks


def prepare(code):
    """The text to put in the window: hidden characters made visible, long files and lines cut."""
    lines = code.split("\n", MAX_SHOWN_LINES)
    more = len(lines) > MAX_SHOWN_LINES
    del lines[MAX_SHOWN_LINES:]
    shown = []
    for line in lines:
        if len(line) > MAX_LINE:
            line = line[:MAX_LINE] + f" \u2026 ({len(line) - MAX_LINE:,} more characters)"
        shown.append(HIDDEN.sub(lambda m: f"\u2039U+{ord(m.group()):04X}\u203a", line))
    if more:
        shown.append("... more lines not shown ...")
    return "\n".join(shown)


def reference_url(tag):
    m = TAG.match(tag)
    if not m:
        return ""
    if m.group(3):
        return f"https://cwe.mitre.org/data/definitions/{m.group(3)}.html"
    return f"https://attack.mitre.org/techniques/T{m.group(1)}/" + (f"{m.group(2)}/" if m.group(2) else "")


def fix_text(finding):
    """Text for the suggested-fix panel."""
    parts = [f"line {finding.line} \u00b7 {SHOWN[finding.label]}", finding.advice]
    if finding.rule:
        parts.append("rule: " + finding.rule + (f" \u00b7 {', '.join(finding.tags)}" if finding.tags else ""))
    parts.append(ACTIONS.get(finding.label, "Nothing to do. This is a good sign."))
    links = [url for url in map(reference_url, finding.tags) if url]
    if links:
        parts.append("More: " + "  ".join(links))
    return "\n\n".join(parts)


def tally(findings):
    return {label: sum(f.label == label for f in findings) for label in LEVELS}


def row_name(report, root):
    """The name in the file list: a tick in front of files the person marked as safe."""
    return ("\u2713 " if report.safe else "") + file_label(report.path, root)


def file_label(path, root):
    """Short name for the file list: relative to the scanned folder when there is one."""
    try:
        return str(Path(path).relative_to(root)) if root else Path(path).name
    except ValueError:
        return Path(path).name


def header_facts(report):
    facts = [report.kind]
    if report.imphash:
        facts.append(f"imphash {report.imphash[:12]}\u2026")
    return " \u00b7 ".join(facts)


def result_text(report):
    """Everything worth sending when reporting a miss or a false alarm. No file contents, only names, hashes and rule ids."""
    lines = [f"file: {Path(report.path).name}", f"sha256: {report.sha256}", f"kind: {report.kind}, {report.size:,} bytes",
             f"malware risk: {report.score}/100 ({report.verdict})"]
    if report.imphash:
        lines.append(f"imphash: {report.imphash}")
    lines += [f"not checked: {note}" for note in report.notes]
    lines += [f"line {f.line}  [{f.label}]  {f.rule or '-'}  {f.advice}" for f in report.findings if f.label != "STRONG"]
    return "\n".join(lines)


def sort_by(reports, mode):
    """The file list order: 'risk' (worst first, the default) or 'name'."""
    if mode == "name":
        return sorted(reports, key=lambda r: str(r.path).lower())
    return sort_reports(reports)


NEXT_STEPS = {
    "KNOWN MALWARE": "Do not open the known-malware files. Isolate or delete them.",
    "SUSPICIOUS": "Check suspicious files first: open one, read the flagged lines, and upload its SHA-256 (not the file) to virustotal.com.",
    "WEAK NOW": "Fix the 'weak now' findings. Each one has a suggested fix.",
    "QUANTUM RISK": "Plan to replace 'quantum risk' cryptography over time. It is safe today.",
}


def summary_text(reports, root, scanned, dropped=0, limit=5):
    """The page shown after a folder scan: totals, the worst files, and what to do next. No file contents."""
    counts = {label: sum(tally(r.findings)[label] for r in reports) for label in LEVELS}
    lines = ["SCAN SUMMARY", "", f"{scanned:,} file(s) scanned, {len(reports) + dropped:,} with findings.", ""]
    shown = [label for label in LEVELS if counts[label]]
    lines += [f"  {SHOWN[label]:<14}{counts[label]:>6}" for label in shown] or ["  nothing found"]
    worst = sort_reports(reports)[:limit]
    if worst:
        lines += ["", "WORST FILES", ""]
        lines += [f"  {r.score:>3}  {row_name(r, root)}" for r in worst]
    marked = sum(r.safe for r in reports)
    if marked:
        lines += ["", f"{marked} file(s) you marked safe (\u2713) are still listed with all their findings."]
    lines += ["", "WHAT TO DO NEXT", ""]
    steps = [NEXT_STEPS[label] for label in LEVELS if counts[label] and label in NEXT_STEPS]
    steps += ["Click a file in the list to see its findings.",
              "A false alarm? Open the file and press Mark as safe.",
              "Nothing found does not prove the files are safe." if not shown else ""]
    lines += [f"  {n}. {text}" for n, text in enumerate([s for s in steps if s], 1)]
    return "\n".join(lines)
