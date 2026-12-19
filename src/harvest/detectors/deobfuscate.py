"""Finds things hidden inside a file: a Windows program stored plainly, scrambled with a one-byte XOR key,
or written out as base64 or hex text. Nothing is run; each piece is only decoded in memory."""
import base64
import binascii
import re
from typing import NamedTuple

STUB = b"This program cannot be run in DOS mode"
STUB_AT = 0x4E          # where that sentence sits in an ordinary program header
B64 = re.compile(rb"[A-Za-z0-9+/]{120,}={0,2}")
# One-character repeat on purpose: a repeated group like (?:[0-9a-f]{2}){60,} makes Python keep state for every pair,
# which used 1.3 GB on a 20 MB run of hex digits. Odd lengths are trimmed in decode_text_runs.
HEX = re.compile(rb"[0-9A-Fa-f]{120,}")
MAX_XOR_SCAN = 16_000_000
MAX_PIECES = 6
MAX_PAYLOAD = 5_000_000
MAX_RUN = {"hex": MAX_PAYLOAD * 2, "base64": MAX_PAYLOAD // 3 * 4}  # no need to decode more than the part that is kept
MAX_DECODED_TOTAL = 8_000_000


class Hidden(NamedTuple):
    offset: int       # where it starts in the outer data
    how: str          # plain, xor 0x5A, base64, hex
    payload: bytes    # the decoded bytes
    is_program: bool  # a Windows program (otherwise decoded text)


def looks_like_program(data):
    if len(data) < 0x40 or data[:2] != b"MZ":
        return False
    start = int.from_bytes(data[0x3C:0x40], "little")
    return 0 < start <= len(data) - 4 and data[start:start + 4] == b"PE\0\0"


def as_text(data):
    """Bytes as UTF-8 text. PowerShell stores its encoded commands as two-byte (UTF-16) text."""
    if len(data) >= 4 and len(data) % 2 == 0 and data[1::2].count(0) > len(data) // 2 * 0.8:
        return data.decode("utf-16-le", "replace").encode("utf-8", "replace")
    return data


def mostly_text(data):
    sample = as_text(data)[:4096]
    return bool(sample) and sum(32 <= b < 127 or b in (9, 10, 13) for b in sample) / len(sample) > 0.85


def xor_with(data, key):
    return (int.from_bytes(data, "big") ^ int.from_bytes(bytes([key]) * len(data), "big")).to_bytes(len(data), "big")


def xor_programs(data):
    """Find the DOS sentence hidden by any one-byte XOR key. XORing neighbours cancels the key, so
    one search of the neighbour-difference text finds all 255 keys at once.
    shortcut: keys longer than one byte are not found; a rolling-key search would be needed."""
    data = data[:MAX_XOR_SCAN]
    if len(data) < len(STUB) + 2:
        return []
    value = int.from_bytes(data, "big")
    difference = (value ^ (value >> 8)).to_bytes(len(data), "big")  # byte i = data[i] ^ data[i-1]
    needle = bytes(STUB[k] ^ STUB[k - 1] for k in range(1, len(STUB)))
    found, at = [], difference.find(needle, 1)
    while at != -1 and len(found) < MAX_PIECES:
        start = at - 1
        key = data[start] ^ STUB[0]
        window = bytes(b ^ key for b in data[start:start + len(STUB)])
        header = start - STUB_AT
        if key and window == STUB and header >= 0 and data[header:header + 2] == bytes([0x4D ^ key, 0x5A ^ key]):
            payload = xor_with(data[header:header + MAX_PAYLOAD], key)
            found.append(Hidden(header, f"xor 0x{key:02X}", payload, looks_like_program(payload)))
        at = difference.find(needle, at + 1)
    return found


def decode_text_runs(data, budget):
    found = []
    for pattern, how in ((B64, "base64"), (HEX, "hex")):
        for count, m in enumerate(pattern.finditer(data)):
            if count >= MAX_PIECES or budget <= 0:
                break
            run = data[m.start():min(m.end(), m.start() + MAX_RUN[how])]
            try:
                if how == "hex":
                    payload = binascii.unhexlify(run[:len(run) // 2 * 2])
                else:
                    payload = None
                    for trim in (0, 1, 2, 3):  # a run can end in the middle of a group of four
                        cut = run[:len(run) - trim].rstrip(b"=")
                        try:
                            payload = binascii.a2b_base64(cut + b"=" * (-len(cut) % 4))
                            break
                        except binascii.Error:
                            continue
            except (binascii.Error, ValueError):
                payload = None
            if not payload:
                continue
            budget -= len(payload)
            program = looks_like_program(payload)
            if program or mostly_text(payload):
                found.append(Hidden(m.start(), how, payload[:MAX_PAYLOAD], program))
    return found


def find_hidden(data):
    """Programs and text hidden in the data. The data's own program header at position 0 is not counted."""
    found = []
    at = data.find(STUB)
    while at != -1 and len(found) < MAX_PIECES:
        start = at - STUB_AT
        if start > 0 and data[start:start + 2] == b"MZ":
            payload = data[start:start + MAX_PAYLOAD]
            found.append(Hidden(start, "plain", payload, looks_like_program(payload)))
        at = data.find(STUB, at + 1)
    found += xor_programs(data)
    found += decode_text_runs(data, MAX_DECODED_TOTAL)
    return found[:MAX_PIECES * 2]
