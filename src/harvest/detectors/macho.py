"""Minimal macOS Mach-O reader: header + load commands only, no symbol table.
shortcut: only the modern 64-bit little-endian format (magic bytes CF FA ED FE, every current Intel/ARM Mac
binary) is read. The old big-endian and 32-bit forms (magic FE ED FA CE/CF, CE FA ED FE) are left unparsed
rather than guessed at — verified against hand-built fixtures (tests/test_macho.py), not a real macOS binary,
since this project has none to test on. Fat/universal binaries (magic 0xCAFEBABE) are not unwrapped either."""
import struct

from harvest.model import Finding

MAGIC_64_LE = b"\xcf\xfa\xed\xfe"
MH_EXECUTE, MH_DYLIB, MH_BUNDLE = 2, 6, 8
MH_PIE = 0x00200000
LC_SEGMENT_64, LC_LOAD_DYLIB, LC_CODE_SIGNATURE, LC_ENCRYPTION_INFO_64 = 0x19, 0xC, 0x1D, 0x2C
MAX_COMMANDS = 10_000


def check(data):
    try:
        return _check(data)
    except (struct.error, IndexError):
        return []


def _check(data):
    if len(data) < 32 or data[:4] != MAGIC_64_LE:
        return []
    _, _, filetype, ncmds, sizeofcmds, flags, _ = struct.unpack_from("<iiIIIII", data, 4)
    if ncmds > MAX_COMMANDS or sizeofcmds > len(data):
        return []
    signed, encrypted, at = False, False, 32
    for _ in range(ncmds):
        if at + 8 > len(data):
            break
        cmd, cmdsize = struct.unpack_from("<II", data, at)
        if cmdsize < 8 or at + cmdsize > len(data):
            break
        if cmd == LC_CODE_SIGNATURE:
            signed = True
        elif cmd == LC_ENCRYPTION_INFO_64 and at + 20 <= len(data):
            cryptid = struct.unpack_from("<I", data, at + 16)[0]
            encrypted = encrypted or cryptid != 0
        at += cmdsize

    hits = []
    if filetype == MH_EXECUTE and not flags & MH_PIE:
        hits.append(Finding(1, "WEAK NOW", "Built without PIE (position-independent executable); its code always loads "
                            "at the same address, which helps an attacker's exploit", "macho.no-pie", ("CWE-1232",), 0))
    if filetype in (MH_EXECUTE, MH_DYLIB) and not signed:
        hits.append(Finding(1, "WEAK NOW", "Not code-signed; macOS Gatekeeper may block or warn before running it",
                            "macho.unsigned", (), 0))
    if encrypted:
        hits.append(Finding(1, "SUSPICIOUS", "Marked as encrypted (normally used for App Store copy protection); "
                            "a packer can abuse the same flag to hide its real code", "macho.encrypted-segment",
                            ("T1027.002",), 20))
    return hits
