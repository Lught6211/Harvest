"""Builds small Windows program files (PE) for tests. The result has valid headers and import tables
but SizeOfImage is 0, so Windows refuses to load it, and the code is a single 'return'. It cannot run."""
import struct

CODE, DATA = 0x60000020, 0xC0000040
RWX = 0xE0000020


def build_idata(imports, base_rva, is64):
    width = 8 if is64 else 4
    out = bytearray(20 * (len(imports) + 1))
    descriptors = []
    for dll, funcs in imports.items():
        entries = []
        for func in funcs:
            if func.startswith("ord") and func[3:].isdigit():
                entries.append((1 << (width * 8 - 1)) | int(func[3:]))
            else:
                at = len(out)
                out += struct.pack("<H", 0) + func.encode() + b"\0"
                if len(out) % 2:
                    out += b"\0"
                entries.append(base_rva + at)
        thunks = b"".join(v.to_bytes(width, "little") for v in entries) + bytes(width)
        ilt = len(out)
        out += thunks
        iat = len(out)
        out += thunks
        name = len(out)
        out += dll.encode() + b"\0"
        descriptors.append((base_rva + ilt, base_rva + name, base_rva + iat))
    for i, (ilt, name, iat) in enumerate(descriptors):
        struct.pack_into("<IIIII", out, 20 * i, ilt, 0, 0, name, iat)
    return bytes(out)


def align(value, to):
    return (value + to - 1) // to * to


def build_pe(imports=None, code=b"\x90" * 32 + b"\xc3", extra=(), is_dll=False, is64=True, overlay=b"",
             entry_section=0, entry_offset=0, entry_rva=None, signature=b"", stamp=0x60000000, clr=None):
    """imports: {"kernel32.dll": ["CreateFileA", ...]}. extra: [(name, data, flags[, virtual size])]."""
    sections = [[".text", code, CODE, None]]
    if imports:
        sections.append([".idata", b"", DATA, None])
    sections += [[*item, None][:4] for item in extra]
    sections = [[n.encode() if isinstance(n, str) else n, d, f, v] for n, d, f, v in sections]
    raw_ptr, vaddr = 0x400, 0x1000
    layout = []
    for name, data, flags, vsize in sections:
        layout.append((name, data, flags, vsize, raw_ptr if data else 0, vaddr))
        raw_ptr += align(len(data), 0x200)
        vaddr += align(max(len(data), vsize or 0, 1), 0x1000)
    if imports:
        index = 1
        base = layout[index][5]
        sizing = build_idata(imports, base, is64)
        layout[index] = (layout[index][0], sizing, layout[index][2], None, layout[index][4] or 0x400, base)
        # re-flow raw pointers now that .idata has a size
        raw_ptr, fixed = 0x400, []
        for name, data, flags, vsize, _, va in layout:
            fixed.append((name, data, flags, vsize, raw_ptr if data else 0, va))
            raw_ptr += align(len(data), 0x200)
        layout = fixed
    magic, opt_size, width = (0x20B, 240, 8) if is64 else (0x10B, 224, 4)
    text_va = layout[0][5]
    ep = entry_rva if entry_rva is not None else layout[entry_section][5] + entry_offset
    standard = struct.pack("<HBBIIIII", magic, 14, 0, len(code), 0, 0, ep, text_va)
    if is64:
        windows = struct.pack("<QIIHHHHHHIIIIHHQQQQII", 0x140000000, 0x1000, 0x200, 6, 0, 0, 0, 6, 0, 0, 0, 0x400, 0, 3, 0,
                              0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
    else:
        standard += struct.pack("<I", 0)
        windows = struct.pack("<IIIHHHHHHIIIIHHIIIIII", 0x400000, 0x1000, 0x200, 6, 0, 0, 0, 6, 0, 0, 0, 0x400, 0, 3, 0,
                               0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
    directories = [(0, 0)] * 16
    if imports:
        directories[1] = (layout[1][5], len(layout[1][1]))
    if clr:
        directories[14] = clr  # (rva, size) of the .NET header
    body_end = max((ptr + align(len(data), 0x200) for _, data, _, _, ptr, _ in layout if data), default=0x400)
    if signature:
        directories[4] = (body_end + len(overlay), len(signature))
    optional = standard + windows + b"".join(struct.pack("<II", *d) for d in directories)
    assert len(optional) == opt_size, (len(optional), opt_size)
    coff = struct.pack("<HHIIIHH", 0x8664 if is64 else 0x14C, len(layout), stamp, 0, 0, opt_size, 0x22 | (0x2000 if is_dll else 0))
    table = b"".join(struct.pack("<8sIIIIIIHHI", name, max(len(data), vsize or 0), va, align(len(data), 0x200) if data else 0,
                                 ptr, 0, 0, 0, 0, flags) for name, data, flags, vsize, ptr, va in layout)
    header = b"MZ" + bytes(0x3A) + struct.pack("<I", 0x80) + bytes(0x40) + b"PE\0\0" + coff + optional + table
    image = bytearray(header.ljust(0x400, b"\0"))
    for _, data, _, _, ptr, _ in layout:
        if data:
            image[ptr:ptr + len(data)] = data
            image += bytes(align(len(data), 0x200) - len(data)) if len(image) < ptr + align(len(data), 0x200) else b""
    del image[body_end:]
    image += bytes(max(0, body_end - len(image)))
    return bytes(image) + overlay + signature
