"""Names and text inside a .NET program, read from its metadata. Nothing is run and the code is not decompiled.
A .NET program keeps every class, method and text constant it uses in two tables (#Strings and #US)."""
import struct

from harvest.detectors.pe import rva_to_offset

MAX_HEAP = 8_000_000
MAX_NAMES = 50_000
MAX_TEXTS = 20_000


def heaps(pe, data):
    """{stream name: bytes} of the .NET metadata, or {} when it cannot be read."""
    if not pe.clr[0]:
        return {}
    try:
        header = rva_to_offset(pe, pe.clr[0])
        md_rva = struct.unpack_from("<I", data, header + 8)[0]
        root = rva_to_offset(pe, md_rva)
        if root < 0 or data[root:root + 4] != b"BSJB":
            return {}
        at = root + 16 + struct.unpack_from("<I", data, root + 12)[0]
        count = struct.unpack_from("<H", data, at + 2)[0]
        at += 4
        found = {}
        for _ in range(min(count, 16)):
            offset, size = struct.unpack_from("<II", data, at)
            end = data.index(b"\0", at + 8)
            name = data[at + 8:end].decode("latin-1")
            at = end + 1 + (-(end + 1 - (at + 8)) % 4)
            if size <= MAX_HEAP and root + offset + size <= len(data):
                found[name] = data[root + offset:root + offset + size]
        return found
    except (struct.error, ValueError, IndexError, OverflowError):
        return {}


def names(heap):
    """Class, method and field names (the #Strings heap), each once."""
    seen = dict.fromkeys(heap.split(b"\0")[:MAX_NAMES * 2])
    return [n.decode("utf-8", "replace") for n in seen if n][:MAX_NAMES]


def texts(heap):
    """Text constants written in the code (the #US heap), as (heap offset, text)."""
    out, at = [], 1
    while at < len(heap) and len(out) < MAX_TEXTS:
        first = heap[at]
        if first < 0x80:
            size, skip = first, 1
        elif first < 0xC0 and at + 1 < len(heap):
            size, skip = ((first & 0x3F) << 8) | heap[at + 1], 2
        elif at + 3 < len(heap):
            size, skip = ((first & 0x1F) << 24) | (heap[at + 1] << 16) | (heap[at + 2] << 8) | heap[at + 3], 4
        else:
            break
        body = heap[at + skip:at + skip + max(size - 1, 0)]
        if body:
            out.append((at, body.decode("utf-16-le", "replace")))
        at += skip + size if size else skip
    return out


def odd_name_share(found):
    """Share of names with unprintable or non-ASCII characters. Obfuscators rename everything to such names."""
    if len(found) < 40:
        return 0.0
    return sum(any(not 0x20 <= ord(c) < 0x7F for c in n) for n in found) / len(found)
