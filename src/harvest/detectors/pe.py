"""Reads a Windows program (PE file): sections, imports, entry point. Reads bytes only; runs nothing."""
import hashlib
import struct
import time
from dataclasses import dataclass, field

from harvest.detectors.util import entropy, printable
from harvest.model import Finding

MAX_SECTIONS, MAX_DLLS, MAX_IMPORTS_PER_DLL, MAX_NAME = 96, 256, 4096, 256
MAX_SHOWN_IMPORTS = 400
CODE, EXECUTE, WRITE = 0x20, 0x20000000, 0x80000000
PACKER_SECTIONS = {k.lower(): v for k, v in {b"UPX0": "UPX", b"UPX1": "UPX", b"UPX2": "UPX", b".aspack": "ASPack", b".adata": "ASPack",
                   b".themida": "Themida", b".vmp0": "VMProtect", b".vmp1": "VMProtect", b".vmp2": "VMProtect",
                   b".mpress1": "MPRESS", b".mpress2": "MPRESS", b".petite": "Petite", b".enigma1": "Enigma",
                   b".enigma2": "Enigma", b".nsp0": "NsPack", b".nsp1": "NsPack", b".nsp2": "NsPack", b"pec1": "PECompact",
                   b"pec2": "PECompact"}.items()}
WINDOWS_MACHINES = {0x14C: "32-bit", 0x8664: "64-bit", 0x1C0: "ARM", 0xAA64: "ARM64"}


@dataclass
class Section:
    name: bytes
    vsize: int
    vaddr: int
    rawsize: int
    rawptr: int
    flags: int
    entropy: float = 0.0

    @property
    def executable(self):
        return bool(self.flags & (EXECUTE | CODE))

    @property
    def writable(self):
        return bool(self.flags & WRITE)

    @property
    def label(self):
        return printable(self.name.rstrip(b"\0").decode("latin-1"), 16)


@dataclass
class Pe:
    machine: int = 0
    is_dll: bool = False
    stamp: int = 0
    entry: int = 0
    sections: list = field(default_factory=list)
    imports: dict = field(default_factory=dict)     # dll name -> [function names]
    overlay: tuple = (0, 0)                         # (offset, size) of data after the last section
    signature_size: int = 0
    damaged: str = ""
    managed: bool = False                           # .NET: the real code is not in the import table
    clr: tuple = (0, 0)                             # .NET header (rva, size)

    @property
    def names(self):
        return [name for funcs in self.imports.values() for name in funcs]

    @property
    def imphash(self):
        """MD5 of the ordered import list. Programs built from the same code usually share it.
        Same recipe as the pefile library, except numbered imports from ws2_32, wsock32 and oleaut32
        are written ord<N> instead of by name."""
        parts = []
        for dll, funcs in self.imports.items():
            name = dll.lower()
            name = name.rsplit(".", 1)[0] if name.rsplit(".", 1)[-1] in ("dll", "ocx", "sys") else name
            parts += [f"{name}.{func.lower()}" for func in funcs]
        return hashlib.md5(",".join(parts).encode("latin-1", "replace")).hexdigest() if parts else ""  # noqa: S324 (identifier, not security)

    def section_at(self, rva):
        for s in self.sections:
            if s.vaddr <= rva < s.vaddr + max(s.vsize, s.rawsize):
                return s
        return None


def cstring(data, at):
    if not 0 <= at < len(data):
        return ""
    end = data.find(b"\0", at, at + MAX_NAME)
    return data[at:end if end != -1 else at + MAX_NAME].decode("latin-1")


def parse(data):
    """Return a Pe, or None if this is not a Windows program."""
    if len(data) < 0x40 or data[:2] != b"MZ":
        return None
    start = struct.unpack_from("<I", data, 0x3C)[0]
    if start + 24 > len(data) or data[start:start + 4] != b"PE\0\0":
        return None
    pe = Pe()
    try:
        _parse(data, start, pe)
    except (struct.error, ValueError, IndexError, OverflowError) as error:
        pe.damaged = pe.damaged or type(error).__name__
    return pe


def _parse(data, start, pe):
    pe.machine, count, pe.stamp, _, _, opt_size, flags = struct.unpack_from("<HHIIIHH", data, start + 4)
    pe.is_dll = bool(flags & 0x2000)
    opt = start + 24
    magic = struct.unpack_from("<H", data, opt)[0]
    if magic not in (0x10B, 0x20B):
        raise ValueError("optional header")
    is64 = magic == 0x20B
    pe.entry = struct.unpack_from("<I", data, opt + 16)[0]
    dirs_at = opt + (112 if is64 else 96)
    wanted = min(struct.unpack_from("<I", data, dirs_at - 4)[0], 16)
    directories = [struct.unpack_from("<II", data, dirs_at + 8 * i) if dirs_at + 8 * i + 8 <= opt + opt_size else (0, 0)
                   for i in range(wanted)]
    table = opt + opt_size
    for i in range(min(count, MAX_SECTIONS)):
        name, vsize, vaddr, rawsize, rawptr, _, _, _, _, section_flags = struct.unpack_from("<8sIIIIIIHHI", data, table + i * 40)
        section = Section(name, vsize, vaddr, rawsize, rawptr, section_flags)
        if rawsize and rawptr < len(data):
            section.entropy = entropy(data[rawptr:rawptr + min(rawsize, 1_000_000)])
        pe.sections.append(section)
    covered = max((s.rawptr + s.rawsize for s in pe.sections if s.rawsize), default=0)
    if covered > len(data):
        pe.damaged = "a section runs past the end of the file"
    if 0 < covered < len(data):
        pe.overlay = (covered, len(data) - covered)
    if len(directories) > 4 and directories[4][1]:
        pe.signature_size = directories[4][1]
    if len(directories) > 1 and directories[1][0]:
        _imports(data, pe, directories[1][0], is64)
    pe.managed = "mscoree.dll" in {d.lower() for d in pe.imports}
    if len(directories) > 14 and directories[14][0]:
        pe.clr = directories[14]


def rva_to_offset(pe, rva):
    section = pe.section_at(rva)
    if section:
        return section.rawptr + (rva - section.vaddr)
    return rva if rva < min((s.vaddr for s in pe.sections), default=0) else -1


def _imports(data, pe, rva, is64):
    base = rva_to_offset(pe, rva)
    if base < 0:
        pe.damaged = pe.damaged or "import table outside the file"
        return
    width = 8 if is64 else 4
    for i in range(MAX_DLLS):
        original, _, _, name_rva, first = struct.unpack_from("<IIIII", data, base + 20 * i)
        if not (original or name_rva or first):
            break
        dll = cstring(data, rva_to_offset(pe, name_rva)) or "?"
        thunk = rva_to_offset(pe, original or first)
        funcs = []
        for j in range(MAX_IMPORTS_PER_DLL):
            raw = data[thunk + j * width: thunk + (j + 1) * width] if thunk >= 0 else b""
            if len(raw) < width:
                break
            value = int.from_bytes(raw, "little")
            if value == 0:
                break
            if value >> (width * 8 - 1):
                funcs.append(f"ord{value & 0xFFFF}")
            else:
                funcs.append(cstring(data, rva_to_offset(pe, value & 0x7FFFFFFF) + 2) or "?")
        pe.imports.setdefault(dll, []).extend(funcs)


def describe(pe, size):
    """Lines of text for the window, and the line number each fact is on."""
    lines, where = [], {}

    def add(text, key=None):
        lines.append(text)
        if key:
            where.setdefault(key, len(lines))

    kind = "DLL" if pe.is_dll else "program"
    machine = WINDOWS_MACHINES.get(pe.machine, f"type 0x{pe.machine:X}")
    add(f"FILE       Windows {kind}, {machine}{' (.NET)' if pe.managed else ''}, {size:,} bytes", "file")
    section = pe.section_at(pe.entry)
    add(f"ENTRY      0x{pe.entry:08X} in {section.label if section else 'no section'}", "entry")
    built = time.strftime("%Y-%m-%d %H:%M", time.gmtime(pe.stamp)) if 0 < pe.stamp < 2**31 else "not set"
    add(f"BUILT      {built} (the builder writes this; it can be faked)")
    count = len(pe.names)
    add(f"IMPHASH    {pe.imphash or 'none'}  ({count} imports from {len(pe.imports)} libraries)", "imphash")
    if pe.overlay[1]:
        add(f"OVERLAY    {pe.overlay[1]:,} bytes after the last section", "overlay")
    if pe.signature_size:
        add("SIGNATURE  a certificate is attached (Harvest does NOT check that it is valid)")
    add("")
    add("SECTIONS   name        size  entropy  can", "sections")
    for s in pe.sections:
        rights = ("run " if s.executable else "") + ("change " if s.writable else "")
        add(f"  {s.label:<10}{s.rawsize:>9,}  {s.entropy:>6.2f}  {rights.strip() or 'read'}", f"section:{s.name}")
    add("")
    add("IMPORTS    functions the program asks Windows for", "imports")
    shown = 0
    for dll, funcs in pe.imports.items():
        add(f"  {printable(dll, 40)}")
        for func in funcs:
            if shown >= MAX_SHOWN_IMPORTS:
                break
            add(f"    {printable(func, 60)}", f"import:{func}")
            shown += 1
    if count > shown:
        add(f"    ... {count - shown} more not shown")
    add("")
    add("MATCHES    text found inside the file", "matches")
    return lines, where


def check(pe, where, data):
    """Findings about how the program is built. `line` is a line of describe()'s text."""
    hits = []

    def hit(key, label, advice, rule, weight, *tags):
        hits.append(Finding(where.get(key, where["file"]), label, advice, rule, tags, weight))

    if pe.damaged:
        hit("file", "SUSPICIOUS", f"Damaged or deliberately malformed Windows program ({pe.damaged})", "pe.malformed", 15)
    for s in pe.sections:
        packer = PACKER_SECTIONS.get(s.name.rstrip(b"\0").lower())
        if packer:
            hit(f"section:{s.name}", "SUSPICIOUS", f"Packed with {packer}, which hides the real code", "pe.packer", 25, "T1027.002")
        if s.executable and s.writable:
            hit(f"section:{s.name}", "SUSPICIOUS", "Has code that can rewrite itself", "pe.rwx", 10, "T1027")
        if s.executable and s.rawsize > 512 and s.entropy > 7.2:
            hit(f"section:{s.name}", "SUSPICIOUS", "Code looks packed or encrypted, so it cannot be inspected", "pe.packed-code", 25, "T1027.002")
        if (s.executable or s.writable) and s.rawsize == 0 and s.vsize > 0x10000:
            hit(f"section:{s.name}", "SUSPICIOUS", "Empty on disk but large in memory: room for code that unpacks itself", "pe.empty-section", 15, "T1027.002")
        if s.name and any(b < 0x20 or b > 0x7E for b in s.name.rstrip(b"\0")):
            hit(f"section:{s.name}", "SUSPICIOUS", "Section name contains unprintable bytes", "pe.odd-section-name", 10)

    entry_section = pe.section_at(pe.entry)
    if pe.entry and not entry_section:
        hit("entry", "SUSPICIOUS", "Starts running outside every section of the file", "pe.entry-outside", 25, "T1027")
    elif entry_section and not entry_section.executable:
        hit("entry", "SUSPICIOUS", "Starts running in a section that is not marked as code", "pe.entry-data-section", 25, "T1027")
    elif entry_section and len(pe.sections) >= 3 and entry_section is pe.sections[-1] and entry_section.writable:
        hit("entry", "SUSPICIOUS", "Starts running in its last section, which packers and file infectors do", "pe.entry-last-section", 15, "T1027.002")

    if (not pe.managed and 0 < len(pe.names) <= 6 and "GetProcAddress" in pe.names and len(data) > 4096):
        hit("imports", "SUSPICIOUS", "Almost no imports; it probably looks up its functions at run time to hide them",
            "pe.few-imports", 15, "T1027.007")

    start, size = pe.overlay
    inside = max(size - ((pe.signature_size + 7) & ~7), 0)
    if inside >= 100_000 and entropy(data[start:start + 1_000_000]) > 7.5:
        hit("overlay", "SUSPICIOUS", "Large encrypted-looking data is attached after the program", "pe.overlay-encrypted", 10, "T1027")
    return hits
