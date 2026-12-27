"""Reads a file in memory, runs every check and returns a Report. It never runs what it reads and never
writes to disk: archives and hidden payloads are unpacked in memory only."""
import ast
import hashlib
import os
import re
import struct
import time
from concurrent.futures import FIRST_COMPLETED, wait
from itertools import chain, islice
from pathlib import Path

from harvest import rules as rule_engine
from harvest import advisories, cache, safe, yara
from harvest.detectors import certs, deobfuscate, dotnet, elf, macho, macros, taint
from harvest.detectors import pe as pe_reader
from harvest.detectors.crypto import find_crypto
from harvest.detectors.file_structure import check_name, check_ole, read_zip, sniff
from harvest.detectors.hardcoded_secrets import find_secrets, find_secrets_text
from harvest.detectors.malware import check_identity
from harvest.detectors.pyast import Names
from harvest.detectors.python_risks import find_risks
from harvest.detectors.util import Strings, snippet
from harvest.model import LEVELS, Finding, Report
from harvest.rulebook import DOTNET, JS, MACROS, MALWARE, SECRETS, VULNERABILITY

MAX_PYTHON_BYTES = 2_000_000
MAX_BYTES = 20_000_000
MAX_PROGRAM_BYTES = 500_000_000   # programs and libraries are often far bigger than scripts
PROGRAM_KINDS = {"pe", "elf", "macho"}
MAX_DEPTH = 3
MAX_FINDINGS = 500
MAX_HIDDEN_PIECES = 12
MAX_ARCHIVE_BYTES = 100_000_000
API_RULES = {r.id for r in MALWARE if r.api}
API_RULE_LIST = [r for r in MALWARE if r.api]
MAX_SHOWN_CONSTANTS = 300
MAX_MACRO_LINES = 3000
NOT_IMPORTED = 0.6   # a function name that is only text in the file counts for less than a real import
SKIP_FOLDERS = {".git", ".hg", ".svn", ".venv", "venv", "node_modules", "site-packages", "__pycache__", ".tox", ".mypy_cache"}
SKIP_EXTENSIONS = {".png", ".jpg", ".jpeg", ".gif", ".ico", ".bmp", ".webp", ".mp3", ".mp4", ".mov", ".avi", ".mkv",
                   ".woff", ".woff2", ".ttf", ".eot", ".otf", ".pyc", ".class"}
JOINED_TEXT = re.compile(rb"([\"'])[ \t]*[&+][ \t]*\1")  # "vss" & "admin" -> "vssadmin"
KIND_NAMES = {"elf": "Linux program (ELF)", "macho": "macOS program (Mach-O)", "ole": "Office document (old format)",
              "pdf": "PDF document", "lnk": "Windows shortcut", "archive": "archive (not a zip)", "binary": "binary file"}


class Context:
    """Shared by one scan and everything unpacked from it, so the limits apply to the whole tree."""

    def __init__(self):
        self.custom, self.notes = rule_engine.load_approved()
        self.yara, yara_notes = ((), []) if os.environ.get("HARVEST_NO_YARA") else yara.load()
        self.yara_left, self.yara_cut = yara.SCAN_SECONDS, False
        self.notes += yara_notes
        self.hidden_left = MAX_HIDDEN_PIECES
        self.archive_bytes = 0


def size_limit(path):
    """How big a file may be. Only a real program (judged by its first bytes, not its name) may pass MAX_BYTES."""
    if Path(path).suffix.lower() in (".py", ".pyw"):
        return MAX_PYTHON_BYTES
    try:
        with open(path, "rb") as handle:
            return MAX_PROGRAM_BYTES if sniff(handle.read(8192)) in PROGRAM_KINDS else MAX_BYTES
    except OSError:
        return MAX_BYTES


def normalise_text(data):
    """UTF-8 with \\n line ends, so a line number means the same thing in the file and on screen."""
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        data = data.decode("utf-16", "replace").encode("utf-8")
    elif data[:3] == b"\xef\xbb\xbf":
        data = data[3:]
    return data.replace(b"\r\n", b"\n").replace(b"\r", b"\n")


def line_numbers(data, positions):
    """Line number of each byte position, in one pass over the data."""
    result, count, last = {}, 0, 0
    for at in sorted(set(positions)):
        at = min(at, len(data))
        count += data.count(b"\n", last, at)
        last = at
        result[at] = count + 1
    return result


def weigh_api(f, imported):
    """A Windows function name counts fully when the program really imports it."""
    if f.rule in API_RULES and not imported:
        return f._replace(weight=round(f.weight * NOT_IMPORTED), advice=f.advice + " (names are in the file but not imported)")
    return f


def hidden_pieces(data, outer_kind, name, ctx, depth, anchor):
    """Findings about programs and text hidden inside `data`. anchor(offset, text) gives a line number."""
    hits = []
    for piece in deobfuscate.find_hidden(data):
        if ctx.hidden_left <= 0:
            hits.append(Finding(anchor(piece.offset, "more hidden content"), "SUSPICIOUS",
                                "Stopped checking hidden content: too many pieces", "hidden.limit", (), 5))
            break
        ctx.hidden_left -= 1
        line = anchor(piece.offset, f"hidden {piece.how}")
        if piece.is_program:
            plain = piece.how == "plain"
            weight = 12 if plain and outer_kind == "pe" else 60 if plain else 55
            tags = ("T1027.009",) if plain else ("T1027", "T1140")
            hits.append(Finding(line, "SUSPICIOUS", f"A Windows program is hidden inside this file ({piece.how}); Harvest checked it separately",
                                "hidden.program-plain" if plain else "hidden.program-encoded", tags, weight))
            if depth < MAX_DEPTH:
                child = analyze(f"{name}[{piece.how}]", piece.payload, depth + 1, ctx)
                hits += [f._replace(line=line, advice=f"Inside the hidden program: {f.advice}")
                         for f in child.findings if f.label != "STRONG" and not f.rule.startswith("file.")]  # the made-up child name is not a disguise
        else:
            text = deobfuscate.as_text(piece.payload)
            for f in rule_engine.run(MALWARE + ctx.custom, text, "", "text"):
                hits.append(f._replace(line=line, advice=f"Hidden ({piece.how}) text: {f.advice}"))
    return hits


def scan_python(text, ctx, notes):
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError, OverflowError):
        notes.append("Python structure was NOT read (the file is not valid Python); only text patterns were checked")
        return []
    try:
        names = Names(tree)
        flows = taint.find_flows(tree, names)
        covered = {(line, tags[0]) for line, _, _, _, tags in flows}   # the flow finding explains these better
        found = find_crypto(tree, names) + [r for r in find_risks(tree, names) if (r[0], r[4][0] if r[4] else "") not in covered] \
            + flows + find_secrets(tree)
    except RecursionError:
        notes.append("Python structure was only partly read (nested too deeply)")
        return []
    return [Finding(*item) for item in found]


def scan_text(name, ext, data, kind, ctx, depth, notes):
    """Source code, scripts, settings files and plain text. Returns (code to show, findings)."""
    data = normalise_text(data)
    code = data.decode("utf-8", "replace")
    raw = rule_engine.run(MALWARE + ctx.custom + SECRETS, data, ext, kind)
    raw += rule_engine.run(VULNERABILITY, rule_engine.mask_comments(data, ext), ext, kind)
    hits = [weigh_api(f, False) for f in raw]
    lines = line_numbers(data, [f.line for f in hits])
    hits = [f._replace(line=lines[f.line]) for f in hits]
    joined = JOINED_TEXT.sub(b"", data)  # the same lines, with text pieces glued back together
    if joined != data:
        extra = rule_engine.run(MALWARE + ctx.custom, joined, ext, kind, skip={f.rule for f in hits})
        glued = line_numbers(joined, [f.line for f in extra])
        hits += [weigh_api(f._replace(line=glued[f.line], advice=f.advice + " (hidden by splitting the text)"), False) for f in extra]
    if advisories.ecosystem_of(name):
        found, more = advisories.check(name, data)
        hits += found
        notes += more
    if ext in (".py", ".pyw"):
        hits += scan_python(code, ctx, notes)
    else:
        if ext in JS:
            hits += [Finding(*item) for item in taint.find_js_flows(code)]
        if ext in rule_engine.C_STYLE | rule_engine.HASH_STYLE:
            notes.append("Not a Python file: text patterns only, so a match is a hint, not proof")
        secrets = [Finding(*item) for item in find_secrets_text(data)]
        if secrets:
            at = line_numbers(data, [f.line for f in secrets])
            hits += [f._replace(line=at[f.line]) for f in secrets]
    if b"BEGIN CERTIFICATE" in data:
        at = line_numbers(data, [data.find(b"BEGIN CERTIFICATE")])
        hits += [f._replace(line=next(iter(at.values()))) for f in certs.check_certificate(data)]

    def anchor(offset, _text):
        return line_numbers(data, [offset])[min(offset, len(data))]

    hits += hidden_pieces(data, "text", name, ctx, depth, anchor)
    return code, hits, None


def scan_pe(name, ext, data, ctx, depth, notes):
    pe = pe_reader.parse(data)
    if pe is None:
        code, hits, parsed = scan_binary(name, ext, data, "binary", ctx, depth, notes)
        return code, hits + bad_header(ext, data, notes), parsed
    lines, where = pe_reader.describe(pe, len(data))
    hits = pe_reader.check(pe, where, data)
    if pe.managed:
        notes.append(".NET program: only names inside it are checked; its code is not decompiled")
    notes.append("A certificate, if attached, is not checked for validity")

    imported = set()
    names = pe.names
    blob = "\n".join(names).encode("latin-1", "replace")
    for f in rule_engine.run(API_RULE_LIST, blob):
        imported.add(f.rule)
        index = blob.count(b"\n", 0, f.line)
        hits.append(f._replace(line=where.get(f"import:{names[index]}", where["imports"])))

    strings = Strings(data)
    if strings.truncated:
        notes.append("Only the first 24 MB of text inside the file was checked")
    found = rule_engine.run(MALWARE + ctx.custom + SECRETS + VULNERABILITY, strings.blob, ext, "pe", skip=imported)
    for f in found:
        offset, text = strings.piece(f.line)
        lines.append(f"0x{offset:08X}  {snippet(text)}")
        hits.append(weigh_api(f._replace(line=len(lines)), False))

    if pe.managed:
        hits += scan_dotnet(pe, data, lines)

    def anchor(offset, label):
        lines.append(f"0x{offset:08X}  {label}")
        return len(lines)

    hits += hidden_pieces(data, "pe", name, ctx, depth, anchor)
    return "\n".join(lines), hits, pe


def bad_header(ext, data, notes):
    """The file starts with MZ but has no valid PE header. Say why, and flag it when it claims to be a program."""
    at = int.from_bytes(data[0x3C:0x40], "little") if len(data) >= 0x40 else -1
    found = data[at:at + 4] if 0 <= at <= len(data) else b""
    notes.append(f"Starts like a Windows program (MZ) but the PE header could not be read "
                 f"(header offset 0x{max(at, 0):X}, found {found[:4].hex() or 'nothing'}); its code was not checked")
    if ext in (".exe", ".dll", ".sys", ".scr", ".ocx") and found[:2] not in (b"NE", b"LE", b"LX"):
        return [Finding(1, "SUSPICIOUS", "Claims to be a Windows program but its header is broken, which can hide it from scanners "
                        "(or the file is damaged)", "pe.bad-header", ("T1027",), 20)]
    return []


def scan_dotnet(pe, data, lines):
    """Rules over the names and text constants inside a .NET program. Adds the text constants to the view."""
    found = dotnet.heaps(pe, data)
    listed = dotnet.names(found.get("#Strings", b""))
    constants = dotnet.texts(found.get("#US", b""))
    if not listed and not constants:
        return []
    lines.append("")
    lines.append(f".NET       {len(listed):,} names and {len(constants):,} text constants (the code itself is not decompiled)")
    anchor = len(lines)
    for offset, text in constants[:MAX_SHOWN_CONSTANTS]:
        lines.append(f"  0x{offset:06X}  {snippet(text.encode('utf-8', 'replace'), 100)}")
    if len(constants) > MAX_SHOWN_CONSTANTS:
        lines.append(f"  ... {len(constants) - MAX_SHOWN_CONSTANTS:,} more not shown")
    blob = "\n".join(listed + [t for _, t in constants]).encode("utf-8", "replace")[:8_000_000]
    hits = [f._replace(line=anchor) for f in rule_engine.run(DOTNET, blob, "", "dotnet")]
    if dotnet.odd_name_share(listed) >= 0.4:
        hits.append(Finding(anchor, "SUSPICIOUS", "Most names inside this .NET program are unreadable, which obfuscators do to hide the code",
                            "dotnet.unreadable-names", ("T1027.002",), 25))
    return hits


def scan_macros(modules, lines, ctx):
    """Show each macro module in the view and check its code. Findings point at the line in the view."""
    hits = []
    for name, source in modules:
        lines.append("")
        lines.append(f"MACRO      {snippet(name.encode('utf-8', 'replace'), 60)}  ({len(source):,} characters)")
        base = len(lines)
        shown = source.split("\n")[:MAX_MACRO_LINES]
        lines.extend(snippet(line.encode("utf-8", "replace"), 200) for line in shown)
        text = "\n".join(shown).encode("utf-8", "replace")
        found = rule_engine.run(MALWARE + MACROS + ctx.custom, text, ".vbs", "macro")
        numbers = line_numbers(text, [f.line for f in found])
        hits += [f._replace(line=base + numbers[f.line], advice="In the macro code: " + f.advice) for f in found]
    return hits


def read_macros(data, lines, ctx, notes):
    try:
        modules = macros.extract(data)
    except (ValueError, struct.error, IndexError, OverflowError, MemoryError, RecursionError):
        notes.append("Macro code could not be read (damaged or unusual file); only the presence of macros is detected")
        return []
    if not modules:
        return []
    return scan_macros(modules, lines, ctx)


def scan_binary(name, ext, data, kind, ctx, depth, notes):
    lines = [f"FILE       {KIND_NAMES.get(kind, kind)}, {len(data):,} bytes", "", "MATCHES    text found inside the file"]
    notes.append("Only readable text inside the file is checked, not its code")
    if kind == "archive":
        notes.append("This archive type is not opened (only zip is); its contents were not checked")
    strings = Strings(data)
    if strings.truncated:
        notes.append("Only the first 24 MB of text inside the file was checked")
    hits = []
    for f in rule_engine.run(MALWARE + ctx.custom + SECRETS + VULNERABILITY, strings.blob, ext, kind):
        offset, text = strings.piece(f.line)
        lines.append(f"0x{offset:08X}  {snippet(text)}")
        hits.append(weigh_api(f._replace(line=len(lines)), False))
    if kind == "elf":
        hits += elf.check(data)
    if kind == "macho":
        hits += macho.check(data)
    if kind == "ole":
        hits += [f._replace(line=1) for f in check_ole(data)]
        hits += read_macros(data, lines, ctx, notes)
    if kind == "binary" and ext in (".der", ".cer", ".crt"):
        hits += [f._replace(line=1) for f in certs.check_certificate(data)]

    def anchor(offset, label):
        lines.append(f"0x{offset:08X}  {label}")
        return len(lines)

    hits += hidden_pieces(data, kind, name, ctx, depth, anchor)
    return "\n".join(lines), hits, None


def scan_zip(name, ext, data, ctx, depth, notes):
    members, problems = read_zip(data)
    lines = [f"FILE       zip archive, {len(members)} files, {len(data):,} bytes", "", "CONTENTS"]
    hits = [f._replace(line=1) for f in problems]
    for member, content, member_hits in members:
        size = f"{len(content):>12,}" if content is not None else f"{'?':>12}"
        lines.append(f"  {snippet(member.encode('utf-8', 'replace'), 70):<70}{size}")
        line = len(lines)
        hits += [f._replace(line=line) for f in member_hits]
        if Path(member).name.lower() == "vbaproject.bin" and ext in (".docx", ".xlsx", ".pptx"):
            hits.append(Finding(line, "SUSPICIOUS", "Macros inside a file type that cannot hold macros", "office.macro-in-plain-format", ("T1059.005",), 35))
        if content is None or depth >= MAX_DEPTH:
            continue
        ctx.archive_bytes += len(content)
        if ctx.archive_bytes > MAX_ARCHIVE_BYTES:
            hits.append(Finding(line, "SUSPICIOUS", "Archive unpacks to too much data; the rest was not checked", "zip.too-large", (), 5))
            break
        child = analyze(member, content, depth + 1, ctx)
        shown = snippet(member.encode("utf-8", "replace"), 40)
        hits += [f._replace(line=line, advice=f"In {shown}: {f.advice}") for f in child.findings]
    notes.append("Files inside the zip were each checked in memory; password-protected ones cannot be")
    return "\n".join(lines), hits, None


def finish(hits, code):
    """Clamp line numbers, drop repeats, keep the most urgent findings if there are too many."""
    count = code.count("\n") + 1
    seen, unique = set(), []
    for f in hits:
        f = f._replace(line=max(1, min(f.line, count)))
        if f not in seen:
            seen.add(f)
            unique.append(f)
    unique.sort(key=lambda f: (LEVELS.index(f.label), f.line, f.rule))
    del unique[MAX_FINDINGS:]
    return sorted(unique, key=lambda f: (f.line, LEVELS.index(f.label), f.rule))


LISTED = " (inside a list of detection rules: this describes malware, it is not malware)"


def is_rule_list(data):
    """YARA or Sigma rules, or Harvest's own rulebook. Their text is full of the very strings they hunt for.
    shortcut: a real malware file could copy this shape to lower its score; the findings stay listed, their points drop to 0."""
    return (data.count(b"condition:") >= 2 and (b"strings:" in data or b"detection:" in data)) or (b"hit=[" in data and b"miss=[" in data)


NAMED_FILES = {"dockerfile": ".dockerfile", "containerfile": ".dockerfile", "jenkinsfile": ".groovy", "gemfile": ".rb",
               "rakefile": ".rb", "vagrantfile": ".rb", "makefile": ".sh", "pkgbuild": ".sh",
               "sshd_config": ".sshd_config"}  # names with no extension


def analyze(path, data, depth=0, ctx=None):
    """Check the bytes of one file. `path` is used for its name only."""
    ctx = ctx or Context()
    name = Path(str(path)).name
    ext = Path(name).suffix.lower() or NAMED_FILES.get(name.lower(), "")
    kind = sniff(data)
    report = Report(str(path), size=len(data), kind=kind, sha256=hashlib.sha256(data).hexdigest())
    if depth == 0:
        report.notes += ctx.notes
    notes, parsed = [], None
    if kind == "text":
        code, hits, parsed = scan_text(name, ext, data, kind, ctx, depth, notes)
    elif kind == "pe":
        code, hits, parsed = scan_pe(name, ext, data, ctx, depth, notes)
    elif kind == "zip":
        code, hits, parsed = scan_zip(name, ext, data, ctx, depth, notes)
    else:
        code, hits, parsed = scan_binary(name, ext, data, kind, ctx, depth, notes)
    imports = 0
    if isinstance(parsed, pe_reader.Pe):
        report.imphash, imports = parsed.imphash, len(parsed.names)
    hits += [f._replace(line=1) for f in check_identity(data, report.sha256, report.imphash, imports)]
    hits += [f._replace(line=1) for f in check_name(path, kind)]
    if ctx.yara:
        started = time.monotonic()
        found, finished = yara.run(ctx.yara, data, ctx.yara_left)
        ctx.yara_left = max(0.0, ctx.yara_left - (time.monotonic() - started))
        ctx.yara_cut |= not finished
        hits += found
    if depth == 0 and ctx.yara_cut:
        report.notes.append("Only some YARA rules were checked: the time limit ran out. Use a smaller rule set for faster scans")
    if kind == "text" and is_rule_list(data):
        hits = [f._replace(weight=0, advice=f.advice + LISTED) if f.rule.startswith(("malware.", "yara.")) else f
                for f in hits]
        notes.append("Looks like a list of detection rules: matches inside it describe malware, they are not malware")
    report.code = code
    report.findings = finish(hits, code)
    report.notes += notes
    if len(hits) > MAX_FINDINGS:
        report.notes.append(f"Only the {MAX_FINDINGS} most urgent findings are listed")
    return report


def read_file(path, stamp=None):
    """Read and check one file from disk. `stamp` is cache.stamp(), computed once for a whole scan."""
    started = time.perf_counter()
    report = read_and_check(path, stamp)
    report.seconds = time.perf_counter() - started
    return report


def read_and_check(path, stamp):
    path = Path(path)
    report = Report(str(path))
    try:
        if not path.is_file():
            report.error = "Not a file."
            return report
        limit = size_limit(path)
        if path.stat().st_size > limit:
            report.error = f"Not scanned: larger than {limit // 1_000_000} MB."
            return report
        data = path.read_bytes()
    except (OSError, MemoryError) as error:
        report.error = f"Not scanned: {type(error).__name__}"
        return report
    try:
        stamp = stamp or (cache.stamp() if cache.enabled() else "")
        key = cache.key_for(data, path.name)
        remembered = cache.lookup(key, stamp)
        if remembered:
            remembered.path = str(path)
            return safe.apply(remembered)
        report = analyze(path, data)
        cache.store(key, stamp, report)
        return safe.apply(report)
    except Exception as error:  # a bug on one odd file must not end the whole scan, and must not pass unseen
        report.error = f"Not scanned: internal error ({type(error).__name__}). Please report this kind of file."
        return report


PARALLEL_FROM = 64         # a scan with fewer files is faster in one process than starting several
BIG_FILE = 50_000_000      # bigger files are read here, one at a time, so workers never hold several at once
STALL_SECONDS = 180        # no result from any worker for this long: give up on the workers
fell_back = ""             # why the last scan stopped using workers, for the command line to tell the person


def default_workers():
    """HARVEST_WORKERS=1 turns the extra processes off. Otherwise leave a core or two for the window."""
    try:
        return max(1, int(os.environ["HARVEST_WORKERS"]))
    except (KeyError, ValueError):
        return max(1, min(6, (os.cpu_count() or 1) - 1))


def _quiet_worker():
    import signal
    signal.signal(signal.SIGINT, signal.SIG_IGN)  # Ctrl+C belongs to the main process, which stops the workers


def make_pool(workers):
    from concurrent.futures import ProcessPoolExecutor  # only a big scan needs it; it pulls in multiprocessing
    return ProcessPoolExecutor(max_workers=workers, initializer=_quiet_worker)


def scan_all(paths, stamp=None, workers=None):
    """Yield (path, Report) for every path, in any order. A big scan uses several processes.
    If they cannot start or one dies, the rest is read in this process, so the scan never fails because of them.
    Close the generator to stop early."""
    paths = iter(paths)
    workers = default_workers() if workers is None else workers
    first = list(islice(paths, PARALLEL_FROM))
    paths = chain(first, paths)
    if workers < 2 or len(first) < PARALLEL_FROM:
        for path in paths:
            yield path, read_file(path, stamp)
        return
    try:
        pool = make_pool(workers)
    except (OSError, ValueError, NotImplementedError):
        for path in paths:
            yield path, read_file(path, stamp)
        return
    global fell_back
    fell_back = ""
    waiting = {}
    try:
        while True:
            while len(waiting) < workers * 4:
                path = next(paths, None)
                if path is None:
                    break
                try:
                    big = Path(path).stat().st_size > BIG_FILE
                except OSError:
                    big = True  # let read_file report it
                if big:
                    yield path, read_file(path, stamp)
                else:
                    waiting[pool.submit(read_file, path, stamp)] = path
            if not waiting:
                return
            done, _ = wait(waiting, timeout=STALL_SECONDS, return_when=FIRST_COMPLETED)
            if not done:  # workers alive but silent: seen on some Windows setups. Finish in this process instead.
                fell_back = f"no result from the worker processes for {STALL_SECONDS} s; the rest was scanned in one process"
                pool.shutdown(wait=False, cancel_futures=True)
                for left in list(waiting.values()) + list(paths):
                    yield left, read_file(left, stamp)
                return
            for future in done:
                path = waiting.pop(future)
                try:
                    yield path, future.result()
                except Exception:  # a worker died: read this file here and stop using the pool
                    yield path, read_file(path, stamp)
                    pool.shutdown(wait=False, cancel_futures=True)
                    for left in list(waiting.values()) + list(paths):
                        yield left, read_file(left, stamp)
                    return
    finally:
        pool.shutdown(wait=False, cancel_futures=True)


def folder_id(folder):
    """Which folder this really is, so a junction or mount that leads back into the scan is noticed."""
    try:
        info = os.stat(folder)
    except OSError:
        return None
    return (info.st_dev, info.st_ino) if info.st_ino else None


def walk(root, on_skip=lambda path, reason: None):
    """Every regular file under a folder (or the file itself). Links are not followed."""
    root = Path(root)
    if not root.is_dir():
        yield root
        return
    seen = set()
    is_junction = getattr(os.path, "isjunction", lambda path: False)  # Python 3.12+ on Windows
    for folder, subfolders, files in os.walk(root, onerror=lambda e: on_skip(e.filename, type(e).__name__)):
        here = folder_id(folder)
        if here is not None and here in seen:
            subfolders[:] = []  # already scanned: a loop
            continue
        seen.add(here)
        subfolders[:] = sorted(f for f in subfolders if f not in SKIP_FOLDERS and not Path(folder, f).is_symlink()
                               and not is_junction(Path(folder, f)))
        for name in sorted(files):
            path = Path(folder, name)
            if path.suffix.lower() in SKIP_EXTENSIONS:
                continue
            if path.is_symlink() or not path.is_file():
                on_skip(path, "not a normal file")
                continue
            yield path


# most urgent first
ACTIONS = {
    "KNOWN MALWARE": "Do not open it. Delete it and run a full antivirus scan. If you already ran it, "
                     "disconnect from the internet and change your passwords from another device.",
    "SUSPICIOUS": "Do not run it until you know where it came from. Upload its SHA-256 (not the file) to virustotal.com "
                  "and read the detections. If you wrote it yourself, read the flagged lines.",
    "WEAK NOW": "Fix these first (see Advice). Change any password or key that is written in the file.",
    "QUANTUM RISK": "Not an emergency. Plan the replacement, starting with data that must stay secret for years.",
}


def recommend(findings):
    found = {f[1] for f in findings}
    steps = [f"{label}: {action}" for label, action in ACTIONS.items() if label in found]
    return "\n".join(steps) or "No action found. This does not prove the file is safe."


def status_line(report):
    if report.error:
        return report.error
    good = len(report.findings) - report.problems
    score = f" Risk {report.score}/100, {report.verdict}." if report.score else ""
    return f"{report.problems} problem(s), {good} good.{score}"
