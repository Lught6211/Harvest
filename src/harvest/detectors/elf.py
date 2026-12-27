"""Reads a Linux program (ELF file): header, program headers, and whether it was built with the usual exploit
mitigations. Reads bytes only; runs nothing. Not a full ELF reader: only what hardening and packer checks need."""
import struct

from harvest.model import Finding

PT_INTERP, PT_DYNAMIC, PT_GNU_STACK, PT_GNU_RELRO = 3, 2, 0x6474E551, 0x6474E552
ET_EXEC, ET_DYN = 2, 3
PF_X = 1
MAX_HEADERS = 128
PACKER_MARKERS = (b"UPX!", b"\x00MEW\x00", b"ELFCrypt")


def check(data):
    """Findings about how the program was built: NX, RELRO, PIE and a stack canary, and known packers.
    All findings are WEAK NOW (a build-time weakness) except the packer note, which is SUSPICIOUS."""
    hits = []
    for marker in PACKER_MARKERS:
        if marker in data[:65536]:
            hits.append(Finding(1, "SUSPICIOUS", "Packed with UPX or a similar packer, which hides the real code", "elf.packed", ("T1027.002",), 25))
            break
    try:
        hits += _hardening(data)
    except (struct.error, IndexError):
        pass  # a damaged or unusual ELF file; the header checks are skipped, nothing else is affected
    return hits


def _hardening(data):
    if len(data) < 20 or data[:4] != b"\x7fELF":
        return []
    is64 = data[4] == 2
    if data[5] != 1:               # 1 = little-endian; big-endian ELF is rare and not worth the extra code paths here
        return []
    if is64:
        e_type, phoff, phentsize, phnum = struct.unpack_from("<H14xQ14xHH", data, 16)
    else:
        e_type, phoff, phentsize, phnum = struct.unpack_from("<H10xI10xHH", data, 16)
    if e_type not in (ET_EXEC, ET_DYN) or phnum > MAX_HEADERS:
        return []
    types, flags_by_type = set(), {}
    for i in range(phnum):
        at = phoff + i * phentsize
        if at + phentsize > len(data):
            break
        if is64:
            p_type, p_flags = struct.unpack_from("<II", data, at)
        else:
            p_type = struct.unpack_from("<I", data, at)[0]
            p_flags = struct.unpack_from("<I", data, at + 24)[0]
        types.add(p_type)
        flags_by_type[p_type] = p_flags

    hits = []
    if PT_GNU_STACK not in types or flags_by_type.get(PT_GNU_STACK, PF_X) & PF_X:
        hits.append(Finding(1, "WEAK NOW", "Built with an executable stack (no NX); a stack overflow can run attacker code there",
                            "elf.no-nx", ("CWE-119",), 0))
    if PT_GNU_RELRO not in types:
        hits.append(Finding(1, "WEAK NOW", "Built without RELRO; a memory-corruption bug can more easily overwrite function pointers",
                            "elf.no-relro", ("CWE-119",), 0))
    if e_type == ET_EXEC:
        hits.append(Finding(1, "WEAK NOW", "Built without PIE (position-independent executable); its code always loads at the same address, "
                            "which helps an attacker's exploit", "elf.no-pie", ("CWE-1232",), 0))
    if PT_INTERP in types and b"__stack_chk_fail" not in data:
        hits.append(Finding(1, "WEAK NOW", "No stack-protector symbol found; a buffer overflow may not be caught before it is exploited. "
                            "Some languages and static binaries do not use this symbol even when they are otherwise safe",
                            "elf.no-canary", ("CWE-121",), 0))
    return hits
