"""Remembers the result for a file that has not changed, so checking the same folder again is fast.

A remembered result is used only when the file's bytes, its name AND everything that could change the answer are
the same: Harvest's own code, the known-bad list, custom and YARA rules, and the advisory database. Change any of
them and every remembered result is ignored. Set HARVEST_NO_CACHE=1 to turn it off. A cache problem never stops a scan."""
import hashlib
import json
import os
import random
import sqlite3
import sys
from pathlib import Path

from harvest import advisories, rules as rule_engine, yara
from harvest.detectors import malware
from harvest.model import Finding, Report
from harvest.rules import HOME

FOLDER = HOME / "cache"
PACKAGE = Path(__file__).parent
MAX_ENTRIES = 20000
PRUNE_ONE_IN = 50          # counting the rows on every store is slow, so tidy up now and then
ready = set()              # databases this process has already set up
MAX_ENTRY_CHARS = 1_500_000


def enabled():
    return not os.environ.get("HARVEST_NO_CACHE")


def stamp():
    """A short fingerprint of everything that decides what a scan finds. Compute it once per scan."""
    parts = []

    def add(path):
        try:
            info = path.stat()
            parts.append((path.name, info.st_size, info.st_mtime_ns))
        except OSError:
            parts.append((path.name, 0, 0))
    if getattr(sys, "frozen", False):
        add(Path(sys.executable))
    else:
        for path in sorted(PACKAGE.rglob("*.py")):
            add(path)
    add(malware.LIST)
    for folder, pattern in ((rule_engine.APPROVED, "*.json"), (yara.FOLDER, "*")):
        if folder.is_dir():
            for path in sorted(folder.glob(pattern)):
                add(path)
    add(advisories.database())
    return hashlib.sha256(repr(parts).encode()).hexdigest()[:32]


def connect():
    FOLDER.mkdir(parents=True, exist_ok=True)
    path = FOLDER / "results.sqlite"
    # short wait: when several scan processes write at once, losing one cache entry is better than waiting for it
    db = sqlite3.connect(path, timeout=0.25)
    try:
        if path not in ready:
            db.execute("PRAGMA journal_mode=WAL")   # readers and one writer at a time, and no wait for the disk on every file
            db.execute("CREATE TABLE IF NOT EXISTS r (key TEXT PRIMARY KEY, stamp TEXT, used REAL, body TEXT)")
            ready.add(path)
        db.execute("PRAGMA synchronous=NORMAL")
    except sqlite3.Error:
        db.close()   # a damaged file must not leave the handle open
        raise
    return db


def key_for(data, name):
    return hashlib.sha256(data).hexdigest() + "|" + name


def lookup(key, current):
    """The remembered Report for this key, or None."""
    if not enabled():
        return None
    try:
        db = connect()
        try:
            row = db.execute("SELECT stamp, body FROM r WHERE key=?", (key,)).fetchone()
        finally:
            db.close()
        if not row or row[0] != current:
            return None
        item = json.loads(row[1])
        return Report("", code=item["code"], findings=[Finding(f[0], f[1], f[2], f[3], tuple(f[4]), f[5]) for f in item["findings"]],
                      notes=list(item["notes"]), kind=item["kind"], size=item["size"], sha256=item["sha256"], imphash=item["imphash"])
    except (sqlite3.Error, OSError, ValueError, KeyError, IndexError, TypeError):
        return None


def store(key, current, report):
    if not enabled() or report.error:
        return
    body = json.dumps({"code": report.code, "findings": [list(f) for f in report.findings], "notes": report.notes, "kind": report.kind,
                       "size": report.size, "sha256": report.sha256, "imphash": report.imphash})
    if len(body) > MAX_ENTRY_CHARS:
        return
    try:
        db = connect()
        try:
            with db:
                db.execute("INSERT OR REPLACE INTO r VALUES (?,?,strftime('%s','now'),?)", (key, current, body))
                extra = db.execute("SELECT COUNT(*) FROM r").fetchone()[0] - MAX_ENTRIES if random.randrange(PRUNE_ONE_IN) == 0 else 0
                if extra > 0:
                    db.execute("DELETE FROM r WHERE key IN (SELECT key FROM r ORDER BY used LIMIT ?)", (extra + MAX_ENTRIES // 10,))
        finally:
            db.close()
    except (sqlite3.Error, OSError):
        pass
