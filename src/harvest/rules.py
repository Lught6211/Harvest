"""Rule engine: a rule is a label, advice and regular expressions that must ALL match.

Built-in rules live in rulebook.py. Rules approved by a person live as JSON files in
<app folder>/rules/approved. Every rule carries examples that must match (hit) and must not
match (miss), and the tests check them, so a rule cannot silently stop working."""
import json
import os
import re
import sys
from pathlib import Path
from typing import NamedTuple

from harvest.model import LEVELS, Finding

def data_home():
    """Where Harvest keeps what it learns (fingerprints, learned samples, approved rules)."""
    if os.environ.get("HARVEST_HOME"):
        return Path(os.environ["HARVEST_HOME"])
    if getattr(sys, "frozen", False):  # the .exe keeps its data beside itself
        return Path(sys.executable).parent
    root = Path(__file__).parents[2]
    if (root / "pyproject.toml").is_file():  # run from a source checkout (also `pip install -e`)
        return root
    # a normal install: never write into the Python folder
    return Path(os.environ.get("APPDATA") or os.environ.get("XDG_DATA_HOME") or Path.home() / ".local" / "share") / "harvest"


HOME = data_home()
APPROVED = HOME / "rules" / "approved"
MAX_PATTERNS, MAX_PATTERN_LENGTH, MAX_AI_WEIGHT = 6, 240, 60
MAX_HITS_PER_RULE = 200
MAX_ANCHORS = 1000  # candidate places tried for a rule with a `near` limit
ID_FORMAT = re.compile(r"^[a-z0-9][a-z0-9_.-]{2,59}$")
WINDOWS_DEVICES = {"con", "prn", "aux", "nul", *(f"com{i}" for i in range(1, 10)), *(f"lpt{i}" for i in range(1, 10))}
NESTED_REPEAT = re.compile(r"\((?:[^()\\]|\\.)*[+*](?:[^()\\]|\\.)*\)\s*(?:[+*]|\{\d+,\d*\})")


class Rule(NamedTuple):
    id: str
    label: str
    advice: str
    patterns: tuple              # compiled bytes patterns; ALL must match
    tags: tuple = ()
    weight: int = 0
    langs: frozenset = None      # file extensions it applies to; None means any file
    kinds: frozenset = None      # sniffed file kinds it applies to; None means any
    api: bool = False            # names a Windows function: stronger when really imported
    hit: tuple = ()
    miss: tuple = ()
    near: int = 0                # with several patterns: all must match within this many bytes (0 = anywhere in the file)


def rule(id, label, advice, *patterns, tags=(), weight=0, langs=None, kinds=None, api=False, hit=(), miss=(), near=0):
    """Build a rule from plain text patterns. (?i) at the start makes a pattern ignore case."""
    return Rule(id, label, advice, tuple(re.compile(p.encode()) for p in patterns), tuple(tags), weight,
                frozenset(langs) if langs else None, frozenset(kinds) if kinds else None, api,
                tuple(hit), tuple(miss), near)


def applies(r, ext, kind):
    return (r.langs is None or ext in r.langs) and (r.kinds is None or kind in r.kinds)


def run(rules, data, ext="", kind="", skip=frozenset()):
    """Return Findings with byte positions in `data`. A rule with several patterns fires once.
    A rule with one pattern fires on every match, so each line gets marked."""
    hits = []
    for r in rules:
        if r.id in skip or not applies(r, ext, kind):
            continue
        found = [pattern.search(data) for pattern in r.patterns]
        if not all(found):
            continue
        if len(r.patterns) == 1:
            for count, m in enumerate(r.patterns[0].finditer(data)):
                if count >= MAX_HITS_PER_RULE:
                    break
                hits.append(Finding(m.start(), r.label, r.advice, r.id, r.tags, r.weight))
        elif not r.near:
            hits.append(Finding(found[-1].start(), r.label, r.advice, r.id, r.tags, r.weight))
        else:
            at = next_to_the_others(r, data)
            if at is not None:
                hits.append(Finding(at, r.label, r.advice, r.id, r.tags, r.weight))
    return hits


def next_to_the_others(r, data):
    """Position of a match of the last pattern that has every other pattern within r.near bytes, or None.
    Two halves of one behaviour sit together; two common words far apart in a big file prove nothing."""
    for count, m in enumerate(r.patterns[-1].finditer(data)):
        if count >= MAX_ANCHORS:
            break
        start, end = max(m.start() - r.near, 0), m.end() + r.near
        if all(p.search(data, start, end) for p in r.patterns[:-1]):
            return m.start()
    return None


def mask_comments(data, ext):
    """Blank out comments, keeping strings and every position, so a comment cannot trigger a rule.
    shortcut: regular-expression literals in JavaScript can fool this; use a real tokenizer if it matters."""
    if ext in C_STYLE:
        pattern = C_COMMENTS
    elif ext in HASH_STYLE:
        pattern = HASH_COMMENTS
    else:
        return data

    def blank(m):
        text = m.group()
        if text[:1] in (b'"', b"'", b"`"):
            return text
        return re.sub(rb"[^\n]", b" ", text)

    return pattern.sub(blank, data)


C_STYLE = {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".java", ".kt", ".scala", ".groovy", ".cs", ".go",
           ".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".m", ".php", ".rs", ".swift"}
HASH_STYLE = {".rb", ".sh", ".bash", ".yml", ".yaml", ".toml", ".conf", ".ini", ".properties", ".env"}
STRING = rb"\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'"
C_COMMENTS = re.compile(STRING + rb"|`(?:\\.|[^`\\])*`|//[^\n]*|/\*.*?\*/", re.S)
HASH_COMMENTS = re.compile(STRING + rb"|#[^\n]*")


# ---- rules written by people (and proposed by the AI helper, then approved by a person) ----

def check_rule_dict(item):
    """Return a list of problems with a rule written as a dict. Empty list means it is acceptable.
    This is a cheap check only. It cannot prove a pattern is free of slow backtracking;
    harvest.learn runs the timing and false-alarm tests before a rule is approved."""
    problems = []
    if not isinstance(item, dict):
        return ["not an object"]
    rule_id = str(item.get("id", ""))
    if not ID_FORMAT.match(rule_id) or rule_id.split(".")[0] in WINDOWS_DEVICES:  # the id becomes a file name
        problems.append("id must be 3-60 chars: a-z 0-9 _ . - (and not a Windows device name such as con or nul)")
    if item.get("label") not in LEVELS[1:4]:
        problems.append("label must be SUSPICIOUS, WEAK NOW or QUANTUM RISK")
    if not isinstance(item.get("advice"), str) or not 10 <= len(item["advice"]) <= 200:
        problems.append("advice must be 10-200 characters")
    patterns = item.get("all_of")
    if not isinstance(patterns, list) or not 1 <= len(patterns) <= MAX_PATTERNS:
        return problems + [f"all_of must be a list of 1-{MAX_PATTERNS} patterns"]
    for text in patterns:
        if not isinstance(text, str) or not 6 <= len(text) <= MAX_PATTERN_LENGTH:
            problems.append(f"each pattern must be 6-{MAX_PATTERN_LENGTH} characters")
            continue
        if NESTED_REPEAT.search(text):
            problems.append(f"pattern can backtrack badly: {text[:40]}")
        try:
            compiled = re.compile(text.encode())
        except (re.error, UnicodeEncodeError, RecursionError, OverflowError, MemoryError):
            problems.append(f"pattern does not compile: {text[:40]}")
            continue
        if compiled.search(b""):
            problems.append(f"pattern matches empty text: {text[:40]}")
    weight = item.get("weight", 0)
    if not isinstance(weight, int) or not 0 <= weight <= MAX_AI_WEIGHT:
        problems.append(f"weight must be 0-{MAX_AI_WEIGHT}")
    for key in ("hit", "miss"):
        examples = item.get(key)
        if not isinstance(examples, list) or not examples or not all(isinstance(x, str) for x in examples):
            problems.append(f"{key} must be a list of example texts")
    return problems


def rule_from_dict(item):
    return rule(item["id"], item["label"], item["advice"], *item["all_of"],
                tags=tuple(str(t) for t in item.get("tags", ()))[:6], weight=item.get("weight", 0),
                hit=item.get("hit", ()), miss=item.get("miss", ()))


def load_approved(folder=None):
    """Return (rules, notes). A bad file is skipped and named in the notes, never silently."""
    folder = Path(folder) if folder else APPROVED
    rules, notes = [], []
    for path in sorted(folder.glob("*.json")) if folder.is_dir() else []:
        try:
            item = json.loads(path.read_text(encoding="utf-8"))
            problems = check_rule_dict(item)
            if problems:
                notes.append(f"Custom rule {path.name} ignored: {problems[0]}")
                continue
            rules.append(rule_from_dict(item))
        except Exception as error:  # a broken rule file must never stop a scan
            notes.append(f"Custom rule {path.name} ignored: {type(error).__name__}")
    return rules, notes
