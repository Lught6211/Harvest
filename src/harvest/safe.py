"""Files the person has said are fine, remembered by SHA-256. This only adds a label: every finding stays visible and
the risk number stays, because the person can be wrong and a copy of a file could be used to hide something.
The file is a plain list: one SHA-256 per line, then an optional  # name. Delete a line to undo."""
from harvest import rules

FILE = rules.HOME / "safe_hashes.txt"
MAX_LINES = 100_000
_seen = (None, frozenset())   # (modification time, hashes) so each scan reads the list once


def load():
    global _seen
    try:
        stamp = FILE.stat().st_mtime_ns
    except OSError:
        return frozenset()
    if _seen[0] != stamp:
        found = set()
        try:
            lines = FILE.read_text(encoding="utf-8", errors="replace").splitlines()[:MAX_LINES]
        except OSError:
            return frozenset()
        for line in lines:
            word = line.split("#", 1)[0].strip().lower()
            if len(word) == 64 and all(c in "0123456789abcdef" for c in word):
                found.add(word)
        _seen = (stamp, frozenset(found))
    return _seen[1]


def add(sha256, name=""):
    """Remember a fingerprint. Returns False when it was already listed."""
    if sha256 in load():
        return False
    name = " ".join(str(name).split())[:80]
    FILE.parent.mkdir(parents=True, exist_ok=True)
    with open(FILE, "a", encoding="utf-8") as handle:
        handle.write(f"{sha256}  # {name}\n" if name else f"{sha256}\n")
    return True


def remove(sha256):
    """Take a fingerprint off the list. Returns False when it was not there."""
    if sha256 not in load():
        return False
    keep = [line for line in FILE.read_text(encoding="utf-8", errors="replace").splitlines()
            if line.split("#", 1)[0].strip().lower() != sha256]
    FILE.write_text("".join(line + "\n" for line in keep), encoding="utf-8")
    return True


def apply(report):
    """Label a report whose fingerprint is on the list. Nothing is hidden and the score is not changed."""
    if report.sha256 and report.sha256 in load():
        report.safe = True
        report.notes.append("You marked this file as safe (safe_hashes.txt). Its findings are still shown: check you were right")
    return report
