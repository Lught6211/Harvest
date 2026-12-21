"""Small helpers shared by the detectors."""
import math
import re
from bisect import bisect_right
from collections import Counter

ASCII_RUN = re.compile(rb"[\x20-\x7e]{5,}")
WIDE_RUN = re.compile(rb"(?:[\x20-\x7e]\x00){5,}")
MAX_STRINGS_BYTES = 24_000_000


def entropy(data):
    """Randomness from 0 to 8 bits per byte. Packed or encrypted data is close to 8."""
    if not data:
        return 0.0
    total = len(data)
    return -sum(n / total * math.log2(n / total) for n in Counter(data).values())


def printable(text, limit=60):
    """Names from inside a file can hold control characters; show them as text instead."""
    text = str(text)[-limit:] if limit else str(text)
    return "".join(c if c.isprintable() and c not in "\u202e\u202d\u2066\u2067" else repr(c)[1:-1] for c in text)


class Strings:
    """Readable text found inside a binary file, with where each piece came from.
    Rules run on `blob`, which is far smaller than the file, so scanning stays fast."""

    def __init__(self, data):
        # plain strings first, then two-byte (UTF-16) strings, each in file order and each with its own size limit,
        # so a file of hundreds of MB never builds a list of millions of pieces
        self.starts, self.offsets, parts, at = [], [], [], 0
        self.truncated = False
        for run, limit, wide in ((ASCII_RUN, MAX_STRINGS_BYTES * 2 // 3, False), (WIDE_RUN, MAX_STRINGS_BYTES // 3, True)):
            end = at + limit
            for m in run.finditer(data):
                if at > end:
                    self.truncated = True
                    break
                text = m.group().replace(b"\x00", b"") if wide else m.group()
                self.starts.append(at)
                self.offsets.append(m.start())
                parts.append(text)
                at += len(text) + 1
        self.blob = b"\n".join(parts)
        self.parts = parts

    def piece(self, position):
        """(offset in the file, text) of the string that holds this position of the blob."""
        index = max(bisect_right(self.starts, position) - 1, 0)
        if not self.parts:
            return 0, b""
        return self.offsets[index], self.parts[index]


def snippet(raw, limit=90):
    """The start of a piece of bytes as safe, printable text."""
    text = raw.decode("latin-1")[:limit]
    return "".join(c if c.isprintable() and ord(c) < 127 else "." for c in text)
