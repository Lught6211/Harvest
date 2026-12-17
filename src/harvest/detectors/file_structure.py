"""Looks at how a file is built: disguises, Windows program structure, and zip contents."""
import io
import lzma
import math
import re
import struct
import zipfile
import zlib
from collections import Counter
from pathlib import Path

from harvest.detectors.malware import find_malware

PROGRAMS = {".exe", ".dll", ".sys", ".scr", ".com", ".ocx", ".cpl", ".pyd", ".efi", ".drv", ".mui", ".node", ".bin"}
DOUBLE_NAME = re.compile(r"\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|gif|txt|mp[34])\s*\.(exe|scr|com|bat|cmd|js|vbs|ps1|lnk)$", re.I)
MAX_MEMBERS = 200
MAX_MEMBER_BYTES = 20_000_000
MAX_UNPACKED_BYTES = 100_000_000


def warn(advice):
    return (0, "SUSPICIOUS", advice)


def entropy(data):
    """Randomness from 0 to 8 bits per byte. Packed or encrypted data is close to 8."""
    return -sum(n / len(data) * math.log2(n / len(data)) for n in Counter(data).values()) if data else 0.0


def check_program(data):
    """Read the section table of a Windows program."""
    if len(data) < 0x40:  # too short to be a real program
        return []
    try:
        start = struct.unpack_from("<I", data, 0x3C)[0]
        if data[start:start + 4] != b"PE\0\0":
            return []
        count = struct.unpack_from("<H", data, start + 6)[0]
        table = start + 24 + struct.unpack_from("<H", data, start + 20)[0]
        hits = set()
        for i in range(min(count, 96)):
            name, _, _, size, offset, _, _, _, _, flags = struct.unpack_from("<8sIIIIIIHHI", data, table + i * 40)
            executable, writable = flags & 0x20000000, flags & 0x80000000
            if name.startswith(b"UPX"):
                hits.add("Packed with UPX, which hides the real code")
            if executable and writable:
                hits.add("Has code that can rewrite itself")
            if executable and size > 512 and entropy(data[offset:offset + min(size, 2_000_000)]) > 7.2:
                hits.add("Code looks packed or encrypted, so it cannot be inspected")
        return [warn(advice) for advice in sorted(hits)]
    except struct.error:
        return [warn("Damaged or deliberately malformed Windows program")]


def check_zip(data):
    """Look inside a zip without writing anything to disk."""
    hits = []
    unpacked = 0
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            members = archive.infolist()
            if len(members) > MAX_MEMBERS:
                hits.append(warn(f"Zip has {len(members)} files; only the first {MAX_MEMBERS} were checked"))
            # shortcut: zips inside zips are not opened, add a depth limit before doing so
            for member in members[:MAX_MEMBERS]:
                name = "".join(c if c.isprintable() else "?" for c in member.filename)[-60:]
                if DOUBLE_NAME.search(member.filename):
                    hits.append(warn(f"In zip, {name}: program disguised with a double extension"))
                if member.flag_bits & 1:
                    hits.append(warn(f"In zip, {name}: password protected, cannot be checked"))
                    continue
                unpacked += member.file_size
                if member.file_size > MAX_MEMBER_BYTES or unpacked > MAX_UNPACKED_BYTES:
                    hits.append(warn(f"In zip, {name}: too large to check"))
                    continue
                try:
                    content = archive.read(member)
                except (zipfile.BadZipFile, zlib.error, lzma.LZMAError, NotImplementedError, OSError, EOFError):
                    hits.append(warn(f"In zip, {name}: damaged, cannot be checked"))
                    continue
                inside = find_malware(content) + (check_program(content) if content[:2] == b"MZ" else [])
                hits += [(0, label, f"In zip, {name}: {advice}") for _, label, advice in inside]
    except (zipfile.BadZipFile, NotImplementedError, ValueError):
        hits.append(warn("Damaged zip, contents not checked"))
    return hits


def check_file(path, data):
    """Return (position, label, advice) for problems with the file itself."""
    path = Path(path)
    hits = []
    if DOUBLE_NAME.search(path.name):
        hits.append(warn("Program disguised with a double extension"))
    if data[:2] == b"MZ":
        if path.suffix.lower() not in PROGRAMS:
            hits.append(warn(f"Windows program disguised as a {path.suffix or 'file with no extension'}"))
        hits += check_program(data)
    elif data[:4] == b"PK\x03\x04":
        hits += check_zip(data)
    return hits
