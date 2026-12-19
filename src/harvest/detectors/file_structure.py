"""How a file is built: what it really is, disguises, Office macros, and zip contents (read in memory only)."""
import io
import lzma
import re
import zipfile
import zlib
from pathlib import Path

from harvest.detectors.util import printable
from harvest.model import Finding

PROGRAMS = {".exe", ".dll", ".sys", ".scr", ".com", ".ocx", ".cpl", ".pyd", ".efi", ".drv", ".mui", ".node", ".bin"}
DOCUMENTS = {".pdf", ".doc", ".docx", ".docm", ".xls", ".xlsx", ".xlsm", ".ppt", ".pptx", ".rtf", ".csv", ".txt",
             ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".mp3", ".mp4", ".html", ".htm", ".xml", ".json"}
DOUBLE_NAME = re.compile(r"\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|gif|txt|mp[34]|zip)\s*\.(exe|scr|com|bat|cmd|js|vbs|ps1|lnk|hta|jar)$", re.I)
HIDING_CHARACTERS = "\u202e\u202d\u2066\u2067\u2068\u200f"
RUNNABLE = {"pe", "elf", "macho", "lnk"}
MAX_MEMBERS, MAX_MEMBER_BYTES, MAX_UNPACKED_BYTES, BOMB_RATIO = 200, 20_000_000, 100_000_000, 200
MAGIC = ((b"\x7fELF", "elf"), (b"\xfe\xed\xfa\xce", "macho"), (b"\xfe\xed\xfa\xcf", "macho"), (b"\xce\xfa\xed\xfe", "macho"),
         (b"\xcf\xfa\xed\xfe", "macho"), (b"PK\x03\x04", "zip"), (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole"),
         (b"%PDF", "pdf"), (b"L\0\0\0\x01\x14\x02\0", "lnk"), (b"Rar!", "archive"), (b"7z\xbc\xaf\x27\x1c", "archive"),
         (b"\x1f\x8b", "archive"), (b"BZh", "archive"), (b"\xfd7zXZ", "archive"))
VBA_MARKERS = tuple(name.encode("utf-16-le") for name in ("_VBA_PROJECT", "VBA"))


def sniff(data):
    """What the content really is: pe, elf, macho, zip, ole, pdf, lnk, archive, text or binary."""
    if data[:2] == b"MZ":
        return "pe"
    for magic, kind in MAGIC:
        if data.startswith(magic):
            return kind
    if data[:2] in (b"\xff\xfe", b"\xfe\xff") or b"\x00" not in data[:8192]:
        return "text"
    return "binary"


def hit(label, advice, rule, weight=0, *tags):
    return Finding(0, label, advice, rule, tags, weight)


def check_name(path, kind):
    """Problems with the file name compared with what is inside."""
    name = Path(path).name
    ext = Path(name).suffix.lower()
    hits = []
    if DOUBLE_NAME.search(name):
        hits.append(hit("SUSPICIOUS", "Program disguised with a double extension", "file.double-extension", 45, "T1036.007"))
    if any(c in name for c in HIDING_CHARACTERS):
        hits.append(hit("SUSPICIOUS", "Name contains a hidden right-to-left character that fakes the file type",
                        "file.rtlo", 50, "T1036.002"))
    if kind == "pe" and ext not in PROGRAMS:
        hits.append(hit("SUSPICIOUS", f"Windows program disguised as a {ext or 'file with no extension'}",
                        "file.disguised-program", 45, "T1036.008"))
    elif kind in RUNNABLE and ext in DOCUMENTS:
        hits.append(hit("SUSPICIOUS", f"Program disguised as a {ext} document", "file.disguised-program", 45, "T1036.008"))
    return hits


def check_ole(data):
    if all(marker in data for marker in VBA_MARKERS):
        return [hit("SUSPICIOUS", "Office document contains macros (code that can run when it opens)",
                    "office.macros", 20, "T1059.005", "T1204.002")]
    return []


def zip_name_problems(info):
    name = info.filename
    shown = printable(name)
    hits = []
    if DOUBLE_NAME.search(name):
        hits.append(hit("SUSPICIOUS", f"In zip, {shown}: program disguised with a double extension", "file.double-extension", 45, "T1036.007"))
    if any(c in name for c in HIDING_CHARACTERS):
        hits.append(hit("SUSPICIOUS", f"In zip, {shown}: name hides its real type with a right-to-left character", "file.rtlo", 50, "T1036.002"))
    if name.startswith(("/", "\\")) or re.match(r"[A-Za-z]:", name) or ".." in re.split(r"[\\/]", name):
        hits.append(hit("SUSPICIOUS", f"In zip, {shown}: path leads outside the folder it is unpacked into (zip-slip)", "zip.slip", 30, "CWE-22"))
    return hits


def read_zip(data):
    """Return (members, problems). members: [(name, content or None, [Findings about that member])].
    Reads in memory only; nothing is written to disk. Sizes are checked before anything is unpacked.
    shortcut: 7z, rar and tar are not opened (no standard-library reader); add readers one by one."""
    members, problems, unpacked = [], [], 0
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            infos = archive.infolist()
            if len(infos) > MAX_MEMBERS:
                problems.append(hit("SUSPICIOUS", f"Zip has {len(infos)} files; only the first {MAX_MEMBERS} were checked", "zip.many-files", 5))
            for info in infos[:MAX_MEMBERS]:
                shown = printable(info.filename)
                notes = zip_name_problems(info)
                content = None
                if info.is_dir():
                    continue
                if info.flag_bits & 1:
                    notes.append(hit("SUSPICIOUS", f"In zip, {shown}: password protected, contents not checked", "zip.encrypted", 20, "T1027.013"))
                elif info.file_size > 10_000_000 and info.file_size > BOMB_RATIO * max(info.compress_size, 1):
                    notes.append(hit("SUSPICIOUS", f"In zip, {shown}: shrinks {info.file_size // max(info.compress_size, 1)} times, a zip bomb pattern", "zip.bomb", 30, "T1499"))
                elif info.file_size > MAX_MEMBER_BYTES or unpacked + info.file_size > MAX_UNPACKED_BYTES:
                    notes.append(hit("SUSPICIOUS", f"In zip, {shown}: too large to check", "zip.too-large", 5))
                else:
                    unpacked += info.file_size
                    try:
                        with archive.open(info) as stream:
                            content = stream.read(MAX_MEMBER_BYTES + 1)[:MAX_MEMBER_BYTES]
                    except (zipfile.BadZipFile, zlib.error, lzma.LZMAError, NotImplementedError, RuntimeError, OSError, EOFError, ValueError):
                        notes.append(hit("SUSPICIOUS", f"In zip, {shown}: damaged, contents not checked", "zip.damaged", 10))
                members.append((info.filename, content, notes))
    except (zipfile.BadZipFile, NotImplementedError, ValueError, OSError, EOFError):
        problems.append(hit("SUSPICIOUS", "Damaged zip, contents not checked", "zip.damaged", 10))
    return members, problems
