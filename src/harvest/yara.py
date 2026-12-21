"""Reads YARA rule files and matches them against file bytes. Plain Python, no network, nothing is run.

Only the common part of YARA is understood: text, hex and regex strings; the modifiers nocase, wide,
ascii and fullword; conditions with and / or / not, comparisons, filesize, uint8/16/32 (and big-endian),
`N of`, `any of`, `all of`, `none of`, `#count`, `$s at N` and `$s in (a..b)`. A rule that needs more
(modules such as pe, xor or base64 strings, for loops, private or global rules) is skipped and listed,
never silently ignored. A rule that fires is SUSPICIOUS: a reason to look closer, not proof."""
import os
import re
import time
from functools import lru_cache
from pathlib import Path
from typing import NamedTuple

from harvest.model import Finding
from harvest.rules import HOME

FOLDER = HOME / "yara"
MAX_FILE_BYTES = 5_000_000      # a rule file in the yara folder; import splits bigger sets into pieces this size
MAX_IMPORT_BYTES = 100_000_000
MAX_RULES = 20_000
MAX_STRINGS = 200
MAX_MATCHES = 1000       # matches counted per string
JUMP_LIMIT = 512         # shortcut: an open hex jump [-] is capped at this many bytes; upgrade only if real rules need more
MAX_TOTAL_JUMP = 1024
DEFAULT_WEIGHT = 35
SCAN_SECONDS = 3         # shortcut: per file and everything unpacked from it; a faster matcher would not need a budget
SECTIONS = {"meta", "strings", "condition"}
MODIFIERS = {"nocase", "wide", "ascii", "fullword", "private"}
UNSUPPORTED_MODIFIERS = {"xor", "base64", "base64wide"}
FUNCTIONS = {"uint8": (1, False, False), "uint16": (2, False, False), "uint32": (4, False, False),
             "int8": (1, True, False), "int16": (2, True, False), "int32": (4, True, False),
             "uint16be": (2, False, True), "uint32be": (4, False, True),
             "int16be": (2, True, True), "int32be": (4, True, True)}
RULE_START = re.compile(r"^[ \t]*(?:(?:private|global)[ \t]+)*rule[ \t]+[A-Za-z_]", re.M)
SKIP = re.compile(r"(?:\s+|//[^\n]*|/\*.*?\*/)*", re.S)
TOKEN = re.compile(r'''(?P<str>"(?:\\.|[^"\\\n])*")|(?P<var>[$#@!][A-Za-z0-9_]*\*?)|(?P<num>0x[0-9A-Fa-f]+|\d+(?:KB|MB)?)
                       |(?P<id>[A-Za-z_][A-Za-z0-9_]*)|(?P<op><=|>=|==|!=|<<|>>|[{}()\[\]:=<>,.+\-*\\%&|^~/])''', re.X)
QUANTIFIER = re.compile(rb"\{(\d+)(?:,(\d*))?\}")
HEX_PIECE = re.compile(r"\s*(?:([0-9A-Fa-f?]{2})|\[(\d*)(?:-(\d*))?\]|([()|~]))")


class Unsupported(Exception):
    """A rule uses something this reader does not understand."""


class ParseError(Exception):
    pass


class Token(NamedTuple):
    kind: str
    value: str
    start: int


PATTERNS = {}


def intern(pattern):
    """One compiled pattern per distinct text, so a string that many rules share is searched once per file."""
    return PATTERNS.setdefault((pattern.pattern, pattern.flags), pattern)


class YaraRule(NamedTuple):
    name: str
    meta: dict
    strings: dict       # $name -> compiled bytes pattern
    condition: tuple
    source: str         # the rule's own text, so a filtered copy can be saved
    weight: int
    advice: str


class Lexer:
    def __init__(self, text):
        self.text, self.pos, self.tok = text, 0, None

    def peek(self):
        if self.tok is None:
            self.pos = SKIP.match(self.text, self.pos).end()
            if self.text.startswith("/*", self.pos):
                raise ParseError("comment never ends")
            if self.pos >= len(self.text):
                self.tok = Token("eof", "", self.pos)
            else:
                m = TOKEN.match(self.text, self.pos)
                if not m:
                    raise ParseError(f"unexpected character {self.text[self.pos]!r}")
                self.tok = Token(m.lastgroup, m.group(), self.pos)
                self.pos = m.end()
        return self.tok

    def next(self):
        token = self.peek()
        self.tok = None
        return token

    def expect(self, value):
        token = self.next()
        if token.value != value:
            raise ParseError(f"expected {value!r}, found {token.value!r}")

    def raw_hex(self):
        """Text between { and }, read from the { just peeked."""
        start = self.peek().start
        end = self.text.find("}", start)
        if end < 0:
            raise ParseError("hex string never ends")
        self.tok, self.pos = None, end + 1
        return self.text[start + 1:end]

    def raw_regex(self):
        """(pattern, flags) of the /.../ just peeked."""
        start = self.peek().start
        i = start + 1
        while i < len(self.text) and self.text[i] != "/":
            if self.text[i] == "\n":
                raise ParseError("regex never ends")
            i += 2 if self.text[i] == "\\" else 1
        if i >= len(self.text):
            raise ParseError("regex never ends")
        flags = re.match(r"[is]*", self.text[i + 1:]).group()
        self.tok, self.pos = None, i + 1 + len(flags)
        return self.text[start + 1:i], flags


# ---- strings ----

def to_int(text):
    return int(text, 16) if text[:2].lower() == "0x" else int(text)


def text_bytes(token):
    out, body, i = bytearray(), token[1:-1], 0
    escapes = {"n": 10, "t": 9, "r": 13, "\\": 92, '"': 34}
    while i < len(body):
        c = body[i]
        if c != "\\":
            out += c.encode("utf-8")
            i += 1
        elif body[i + 1:i + 2] == "x" and re.fullmatch(r"[0-9A-Fa-f]{2}", body[i + 2:i + 4]):
            out.append(int(body[i + 2:i + 4], 16))
            i += 4
        else:
            out.append(escapes.get(body[i + 1:i + 2], ord(body[i + 1:i + 2] or "\\")))
            i += 2
    return bytes(out)


def compile_text(raw, mods):
    if not raw:
        raise ParseError("empty string")
    ascii_form = re.escape(raw)
    wide_form = b"".join(re.escape(bytes([b])) + b"\x00" for b in raw)
    if "wide" in mods and "fullword" in mods:
        raise Unsupported("wide fullword string")
    if "wide" in mods:
        body = wide_form if "ascii" not in mods else b"(?:" + ascii_form + b"|" + wide_form + b")"
    else:
        body = ascii_form
    if "fullword" in mods:
        body = rb"(?<![A-Za-z0-9_])" + body + rb"(?![A-Za-z0-9_])"
    return re.compile(body, re.I if "nocase" in mods else 0)


def nibbles(pair):
    hi, lo = pair
    his = range(16) if hi == "?" else [int(hi, 16)]
    los = range(16) if lo == "?" else [int(lo, 16)]
    return [h * 16 + l for h in his for l in los]


def compile_hex(body):
    out, jumps, depth, rest = [], 0, 0, body
    while rest.strip():
        m = HEX_PIECE.match(rest)
        if not m:
            raise ParseError("bad hex string")
        rest = rest[m.end():]
        pair, low, high, mark = m.groups()
        if pair:
            if pair == "??":
                out.append(".")
            elif "?" not in pair:
                out.append(re.escape(bytes([int(pair, 16)]).decode("latin-1")))
            else:
                out.append("[" + "".join(re.escape(chr(b)) for b in nibbles(pair)) + "]")
        elif mark == "~":
            raise Unsupported("negated hex byte")
        elif mark:
            depth += 1 if mark == "(" else -1 if mark == ")" else 0
            out.append({"(": "(?:", ")": ")", "|": "|"}[mark])
        else:
            if not out or out[-1] in ("(?:", "|"):
                raise ParseError("hex jump in a bad place")
            if high is None:                       # [n] or [-]
                low, high = low, low if low else ""
            top = int(high) if high else JUMP_LIMIT
            bottom = int(low) if low else 0
            if bottom > top:
                raise ParseError("hex jump goes backwards")
            jumps += top
            out.append(f".{{{bottom},{top}}}")
        if depth < 0:
            raise ParseError("unbalanced brackets in hex string")
    if depth or not out or out[-1].startswith(".{") or out[0].startswith(".{"):
        raise ParseError("hex string cannot start or end with a jump")
    if jumps > MAX_TOTAL_JUMP:
        raise Unsupported("long hex jumps")
    return re.compile("".join(out).encode("latin-1"), re.S)


def is_cheap_regex(text):
    """True when a regex cannot make Python's matcher blow up: no repeated group, at most two open-ended repeats.
    shortcut: this refuses some harmless rules too; loosen it only with a matcher that cannot backtrack."""
    plain = re.sub(rb"\\.", b"x", text)
    plain = re.sub(rb"\[\^?\]?[^\]]*\]", b"c", plain)
    if re.search(rb"\)\s*[*+{]", plain):
        return False
    return len(re.findall(rb"[*+]|\{\d+,\}", plain)) <= 2


def compile_regex(pattern, flags, mods):
    text = pattern.encode("utf-8")
    for m in QUANTIFIER.finditer(text):
        if int(m.group(1)) > 1000 or int(m.group(2) or 0) > 1000:
            raise Unsupported("regex repeat too large")
    if not is_cheap_regex(text):
        raise Unsupported("regex can backtrack badly")
    try:
        compiled = re.compile(text, (re.I if "i" in flags or "nocase" in mods else 0) | (re.S if "s" in flags else 0))
    except (re.error, RecursionError, OverflowError, MemoryError):
        raise Unsupported("regex this reader cannot compile")
    if compiled.search(b""):
        raise Unsupported("regex matches empty text")
    return compiled


def parse_strings(lx):
    found, anonymous = {}, 0
    while lx.peek().kind == "var":
        ident = lx.next().value
        if not ident.startswith("$"):
            raise ParseError("bad string name")
        if ident == "$":
            anonymous += 1
            ident = f"$anon{anonymous}"
        if ident in found or len(found) >= MAX_STRINGS:
            raise ParseError("too many or repeated strings")
        lx.expect("=")
        first = lx.peek()
        if first.kind == "str":
            value = lx.next().value
            kind = "text"
        elif first.value == "{":
            value, kind = lx.raw_hex(), "hex"
        elif first.value == "/":
            value, kind = lx.raw_regex(), "regex"
        else:
            raise ParseError("bad string value")
        mods = set()
        while lx.peek().kind == "id" and lx.peek().value not in SECTIONS:
            word = lx.next().value
            if word in UNSUPPORTED_MODIFIERS:
                raise Unsupported(f"{word} string")
            if word not in MODIFIERS:
                raise ParseError(f"unknown modifier {word}")
            mods.add(word)
        found[ident] = intern(compile_text(text_bytes(value), mods) if kind == "text"
                              else compile_hex(value) if kind == "hex" else compile_regex(*value, mods))
    return found


def parse_meta(lx):
    meta = {}
    while lx.peek().kind == "id" and lx.peek().value not in SECTIONS:
        key = lx.next().value
        lx.expect("=")
        sign = -1 if lx.peek().value == "-" and lx.next() else 1
        token = lx.next()
        if token.kind == "str":
            meta[key] = text_bytes(token.value).decode("utf-8", "replace")
        elif token.kind == "num" and token.value[-2:] not in ("KB", "MB"):
            meta[key] = sign * to_int(token.value)
        elif token.value in ("true", "false"):
            meta[key] = token.value == "true"
        else:
            raise ParseError("bad meta value")
    return meta


# ---- conditions ----

HEAVY = {"str", "count", "at", "in", "of"}


def cost(node):
    """How much work a condition needs: string searches are costly, number checks are nearly free."""
    if not isinstance(node, tuple):
        return 0
    return (10 if node[0] in HEAVY else 0) + sum(cost(part) for part in node[1:])


def cheaper_first(kind, left, right):
    """A and B, A or B: the same either way, so check the cheaper side first and skip the string searches when it decides."""
    return (kind, right, left) if cost(right) < cost(left) else (kind, left, right)


class Condition:
    def __init__(self, lx, strings):
        self.lx, self.strings = lx, strings

    def need(self, ident):
        if ident not in self.strings:
            raise ParseError(f"undefined string {ident}")
        return ident

    def expression(self):
        left = self.conjunction()
        while self.lx.peek().value == "or" and self.lx.peek().kind == "id":
            self.lx.next()
            left = cheaper_first("or", left, self.conjunction())
        return left

    def conjunction(self):
        left = self.negation()
        while self.lx.peek().value == "and" and self.lx.peek().kind == "id":
            self.lx.next()
            left = cheaper_first("and", left, self.negation())
        return left

    def negation(self):
        if self.lx.peek().value == "not" and self.lx.peek().kind == "id":
            self.lx.next()
            return ("not", self.negation())
        return self.comparison()

    def comparison(self):
        left = self.sum()
        if self.lx.peek().value in ("==", "!=", "<", "<=", ">", ">="):
            return ("cmp", self.lx.next().value, left, self.sum())
        return left

    def sum(self):
        left = self.product()
        while self.lx.peek().value in ("+", "-"):
            left = ("bin", self.lx.next().value, left, self.product())
        return left

    def product(self):
        left = self.primary()
        while self.lx.peek().value in ("*", "\\", "%"):
            left = ("bin", self.lx.next().value, left, self.primary())
        return left

    def id_set(self):
        lx, names = self.lx, []
        if lx.peek().value == "them":
            lx.next()
            return list(self.strings)
        lx.expect("(")
        while True:
            token = lx.next()
            if token.kind != "var" or not token.value.startswith("$"):
                raise Unsupported("this kind of string set")
            if token.value.endswith("*"):
                names += [s for s in self.strings if s.startswith(token.value[:-1])]
            else:
                names.append(self.need(token.value))
            if lx.peek().value == ",":
                lx.next()
                continue
            lx.expect(")")
            break
        if not names:
            raise ParseError("empty string set")
        return names

    def primary(self):
        lx = self.lx
        token = lx.next()
        kind, value = token.kind, token.value
        if value == "(":
            node = self.expression()
            lx.expect(")")
            return node
        if kind == "num":
            number = to_int(value[:-2]) * (1024 if value.endswith("KB") else 1024 ** 2) if value[-2:] in ("KB", "MB") else to_int(value)
            if lx.peek().value == "of" and lx.peek().kind == "id":
                lx.next()
                return ("of", number, self.id_set())
            return ("num", number)
        if kind == "id":
            if value in ("true", "false"):
                return ("bool", value == "true")
            if value == "filesize":
                return ("size",)
            if value in ("any", "all", "none"):
                lx.expect("of")
                return ("of", value, self.id_set())
            if value in FUNCTIONS:
                lx.expect("(")
                node = self.expression()
                lx.expect(")")
                return ("int", FUNCTIONS[value], node)
            raise Unsupported(f"uses {value}")
        if kind == "var":
            if value.startswith("#"):
                return ("count", self.need("$" + value[1:]))
            if not value.startswith("$") or value.endswith("*"):
                raise Unsupported("@ or ! operators")
            ident = self.need(value)
            if lx.peek().value == "at" and lx.peek().kind == "id":
                lx.next()
                return ("at", ident, self.sum())
            if lx.peek().value == "in" and lx.peek().kind == "id":
                lx.next()
                lx.expect("(")
                low = self.sum()
                lx.expect(".")
                lx.expect(".")
                high = self.sum()
                lx.expect(")")
                return ("in", ident, low, high)
            return ("str", ident)
        raise ParseError(f"unexpected {value!r}")


class Matcher:
    """Finds each string at most once per file, and only when the condition asks."""

    def __init__(self, data, strings, shared=None):
        self.data, self.strings = data, strings
        self.seen, self.where = shared if shared is not None else ({}, {})   # shared by every rule run on this file

    def found(self, ident):
        pattern = self.strings[ident]
        if pattern not in self.seen:
            self.seen[pattern] = pattern.search(self.data) is not None
        return self.seen[pattern]

    def offsets(self, ident):
        pattern = self.strings[ident]
        if pattern not in self.where:
            self.where[pattern] = [m.start() for _, m in zip(range(MAX_MATCHES), pattern.finditer(self.data))]
        return self.where[pattern]


def number(node, m):
    value = evaluate(node, m)
    return value if isinstance(value, int) and not isinstance(value, bool) else (int(value) if value is not None else None)


def evaluate(node, m):
    """Value of a condition: a number, a bool, or None when undefined (undefined counts as false)."""
    op = node[0]
    if op in ("num", "bool"):
        return node[1]
    if op == "size":
        return len(m.data)
    if op == "str":
        return m.found(node[1])
    if op == "count":
        return len(m.offsets(node[1]))
    if op == "not":
        value = evaluate(node[1], m)
        return None if value is None else not value
    if op == "and":
        return bool(evaluate(node[1], m)) and bool(evaluate(node[2], m))
    if op == "or":
        return bool(evaluate(node[1], m)) or bool(evaluate(node[2], m))
    if op == "of":
        mode, names = node[1], node[2]
        needed = len(names) if mode == "all" else 1 if mode == "any" else 1 if mode == "none" else mode
        count = 0
        for ident in names:
            count += bool(m.found(ident))
            if mode != "none" and count >= needed:
                return True
        return count == 0 if mode == "none" else False
    if op in ("at", "in"):
        where = m.offsets(node[1])
        if op == "at":
            at = number(node[2], m)
            return at is not None and at in where
        low, high = number(node[2], m), number(node[3], m)
        return low is not None and high is not None and any(low <= w <= high for w in where)
    if op == "int":
        (width, signed, big), inner = node[1], node[2]
        at = number(inner, m)
        if at is None or at < 0 or at + width > len(m.data):
            return None
        return int.from_bytes(m.data[at:at + width], "big" if big else "little", signed=signed)
    left, right = number(node[2], m), number(node[3], m)
    if left is None or right is None:
        return None
    if op == "cmp":
        return {"==": left == right, "!=": left != right, "<": left < right,
                "<=": left <= right, ">": left > right, ">=": left >= right}[node[1]]
    if node[1] in ("\\", "%") and right == 0:
        return None
    return {"+": left + right, "-": left - right, "*": left * right,
            "\\": left // right if right else 0, "%": left % right if right else 0}[node[1]]


# ---- rules and files ----

def parse_rule(lx, text, notes):
    start = lx.peek().start
    modifiers = []
    while lx.peek().value in ("private", "global"):
        modifiers.append(lx.next().value)
    lx.expect("rule")
    name = lx.next().value
    notes["name"] = name
    if modifiers:
        raise Unsupported(f"{modifiers[0]} rule")
    if lx.peek().value == ":":
        lx.next()
        while lx.peek().kind == "id":
            lx.next()
    lx.expect("{")
    meta, strings, condition, done = {}, {}, None, set()
    while lx.peek().value != "}":
        section = lx.next().value
        lx.expect(":")
        if section in done or (section == "strings" and condition is not None):
            raise ParseError(f"{section} section out of place")
        done.add(section)
        if section == "meta":
            meta = parse_meta(lx)
        elif section == "strings":
            strings = parse_strings(lx)
        elif section == "condition":
            condition = Condition(lx, strings).expression()
        else:
            raise ParseError(f"unknown section {section}")
    end = lx.next().start + 1
    if condition is None:
        raise ParseError("no condition")
    score = meta.get("score")
    weight = min(max(score, 15), 60) if isinstance(score, int) and not isinstance(score, bool) else DEFAULT_WEIGHT
    described = str(meta.get("description", ""))[:90]
    advice = f"Matches YARA rule {name[:50]}" + (f" ({described})" if described else "") + ". A match is a reason to look closer, not proof."
    return YaraRule(name, meta, strings, condition, text[start:end], weight, advice[:200])


def parse(text):
    """Return (rules, skipped, notes). skipped is a list of (rule name, reason)."""
    lx, rules, skipped, notes = Lexer(text), [], [], []
    while True:
        try:
            token = lx.peek()
            if token.kind == "eof":
                break
            if token.value in ("import", "include"):
                what = lx.next().value
                notes.append(f"{what} {lx.next().value} is not followed")
                continue
            state = {}
            try:
                rules.append(parse_rule(lx, text, state))
            except (Unsupported, ParseError) as error:
                skipped.append((state.get("name", "?"), str(error) if isinstance(error, Unsupported) else f"cannot read: {error}"))
                nxt = RULE_START.search(text, token.start + 1)
                if not nxt:
                    break
                lx.pos, lx.tok = nxt.start(), None
        except (ParseError, RecursionError) as error:
            skipped.append(("?", f"cannot read: {error}"))
            break
        if len(rules) > MAX_RULES:
            notes.append(f"Only the first {MAX_RULES} rules are used")
            break
    return rules, skipped, notes


def matches(rule, data, shared=None):
    try:
        return bool(evaluate(rule.condition, Matcher(data, rule.strings, shared)))
    except (RecursionError, ArithmeticError):
        return False


def run(rules, data, seconds=SCAN_SECONDS):
    """(findings, finished). Rules are tried until the time budget is used up; then the rest are left out."""
    found, deadline, shared = [], time.monotonic() + seconds, ({}, {})
    for count, r in enumerate(rules):
        if count % 50 == 0 and time.monotonic() > deadline:
            return found, False
        if matches(r, data, shared):
            found.append(Finding(1, "SUSPICIOUS", r.advice, f"yara.{r.name}"[:60], (), r.weight))
    return found, True


def read_rule_file(path, limit=MAX_FILE_BYTES):
    with open(path, "rb") as file:
        raw = file.read(limit + 1)
    if len(raw) > limit:
        raise ValueError(f"larger than {limit // 1_000_000} MB")
    return raw.decode("utf-8", "replace")


@lru_cache(maxsize=4)
def load_cached(listing):
    rules, skipped, seen = [], 0, set()
    for path, _, _ in listing:
        try:
            found, bad, _ = parse(read_rule_file(path))
        except (OSError, ValueError):
            continue
        for r in found:
            if r.name not in seen and len(rules) < MAX_RULES:
                seen.add(r.name)
                rules.append(r)
        skipped += len(bad)
    return tuple(rules), skipped


def load(folder=None):
    """(rules, notes) from every .yar / .yara file in the folder. Rereads only when a file changed."""
    if os.environ.get("HARVEST_NO_YARA") and folder is None:
        return (), ["YARA rules switched off (HARVEST_NO_YARA)"]
    folder = Path(folder) if folder else FOLDER
    files = sorted(p for p in folder.glob("*") if p.suffix.lower() in (".yar", ".yara") and p.is_file()) if folder.is_dir() else []
    if not files:
        return (), []
    try:
        listing = tuple((str(p), p.stat().st_mtime_ns, p.stat().st_size) for p in files)
    except OSError:
        return (), []
    rules, skipped = load_cached(listing)
    note = f"{len(rules):,} YARA rules loaded" + (f", {skipped:,} skipped (unsupported features)" if skipped else "")
    return rules, [note]
