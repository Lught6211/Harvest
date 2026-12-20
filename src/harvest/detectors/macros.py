"""Reads the macro code (VBA) out of old Office files and vbaProject.bin. Nothing is run; the code is only read.

An old Office file is a small file system (a compound file) holding streams. The macro source sits in streams
under a storage named VBA, stored compressed (MS-OVBA). This reads that format with limits on every size and loop,
so a damaged or hostile file raises ValueError at worst."""
import struct

MAX_STREAM = 10_000_000
MAX_ENTRIES = 5000
MAX_MODULES = 100
MAX_SOURCE = 2_000_000
SIGNATURE = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
ENDMARK, FREE = 0xFFFFFFFE, 0xFFFFFFFF


class Compound:
    def __init__(self, data):
        if len(data) < 512 or data[:8] != SIGNATURE:
            raise ValueError("not a compound file")
        self.data = data
        shift, mini_shift = struct.unpack_from("<HH", data, 30)
        if shift not in (9, 12) or mini_shift != 6:
            raise ValueError("odd sector size")
        self.size, self.mini_size = 1 << shift, 1 << mini_shift
        (fat_count, self.dir_start, _, self.cutoff, mini_start, _, difat_start, difat_count) = struct.unpack_from("<IIIIIIII", data, 44)
        self.limit = len(data) // self.size + 2
        fat_ids = list(struct.unpack_from("<109I", data, 76))
        sector = difat_start
        for _ in range(min(difat_count, self.limit)):
            if sector >= ENDMARK:
                break
            fat_ids += struct.unpack_from(f"<{self.size // 4 - 1}I", self.sector(sector))
            sector = struct.unpack_from("<I", self.sector(sector), self.size - 4)[0]
        self.fat = []
        for sid in fat_ids[:min(fat_count, self.limit)]:
            if sid < ENDMARK:
                self.fat += struct.unpack(f"<{self.size // 4}I", self.sector(sid))
        self.mini_fat = []
        for sid in self.chain(mini_start):
            self.mini_fat += struct.unpack(f"<{self.size // 4}I", self.sector(sid))
        self.entries = self.read_directory()
        root = self.entries[0]
        self.ministream = self.read_chain(root["start"], root["size"]) if root["size"] else b""

    def sector(self, number):
        at = (number + 1) * self.size
        if number >= ENDMARK or at + self.size > len(self.data):
            raise ValueError("sector outside the file")
        return self.data[at:at + self.size]

    def chain(self, start):
        out, seen = [], set()
        while start < ENDMARK:
            if start in seen or start >= len(self.fat) or len(out) > self.limit:
                raise ValueError("broken sector chain")
            seen.add(start)
            out.append(start)
            start = self.fat[start]
        return out

    def read_chain(self, start, size):
        if size > MAX_STREAM:
            raise ValueError("stream too large")
        return b"".join(self.sector(s) for s in self.chain(start))[:size]

    def read_directory(self):
        raw = b"".join(self.sector(s) for s in self.chain(self.dir_start)[:MAX_ENTRIES * 128 // self.size + 1])
        entries = []
        for i in range(min(len(raw) // 128, MAX_ENTRIES)):
            item = raw[i * 128:(i + 1) * 128]
            length = min(struct.unpack_from("<H", item, 64)[0], 64)
            kind, = struct.unpack_from("<B", item, 66)
            left, right, child = struct.unpack_from("<III", item, 68)
            start, size = struct.unpack_from("<IQ", item, 116)
            entries.append({"name": item[:max(length - 2, 0)].decode("utf-16-le", "replace"), "type": kind,
                            "left": left, "right": right, "child": child, "start": start, "size": size, "path": ""})
        if not entries:
            raise ValueError("no directory")
        self.name_paths(entries)
        return entries

    @staticmethod
    def name_paths(entries):
        """Give every entry its full path (Root/Macros/VBA/dir), walking the child trees with loop guards."""
        seen = {0}
        stack = [(0, "")]
        while stack:
            index, prefix = stack.pop()
            entry = entries[index]
            path = prefix if index == 0 else f"{prefix}/{entry['name']}" if prefix else entry["name"]
            entry["path"] = path
            for nxt, base in ((entry["left"], prefix), (entry["right"], prefix), (entry["child"], path)):
                if nxt < len(entries) and nxt not in seen:
                    seen.add(nxt)
                    stack.append((nxt, base))

    def read(self, entry):
        size = entry["size"]
        if size > MAX_STREAM:
            raise ValueError("stream too large")
        if size < self.cutoff:
            out = b""
            sid, seen = entry["start"], set()
            while sid < ENDMARK and len(out) < size:
                if sid in seen or sid >= len(self.mini_fat):
                    raise ValueError("broken mini chain")
                seen.add(sid)
                out += self.ministream[sid * self.mini_size:(sid + 1) * self.mini_size]
                sid = self.mini_fat[sid]
            return out[:size]
        return self.read_chain(entry["start"], size)


def decompress(data, limit=MAX_SOURCE):
    """MS-OVBA decompression. Raises ValueError for data that is not a compressed container."""
    if not data or data[0] != 1:
        raise ValueError("not compressed VBA")
    out, at = bytearray(), 1
    while at + 2 <= len(data) and len(out) < limit:
        header, = struct.unpack_from("<H", data, at)
        size, packed = (header & 0x0FFF) + 3, header & 0x8000
        chunk, at = data[at + 2:at + size], at + size
        base = len(out)
        if not packed:
            out += chunk[:4096]
            continue
        i = 0
        while i < len(chunk):
            flags, i = chunk[i], i + 1
            for bit in range(8):
                if i >= len(chunk):
                    break
                if not flags >> bit & 1:
                    out.append(chunk[i])
                    i += 1
                    continue
                if i + 2 > len(chunk):
                    raise ValueError("cut-off copy token")
                token, = struct.unpack_from("<H", chunk, i)
                i += 2
                position = len(out) - base
                bits = max((position - 1).bit_length(), 4)
                length = (token & (0xFFFF >> bits)) + 3
                offset = (token >> (16 - bits)) + 1
                if offset > position:
                    raise ValueError("copy before start")
                for _ in range(length):
                    out.append(out[-offset])
    return bytes(out[:limit])


def parse_dir(raw):
    """[(module name, stream name, text offset)] and the code page, from the decompressed `dir` stream."""
    at, modules, name, stream, codepage = 0, [], None, None, 1252
    while at + 6 <= len(raw):
        record, size = struct.unpack_from("<HI", raw, at)
        at += 6
        if record == 0x0009:
            size = 6                      # the one record whose size field is shorter than its data
        body = raw[at:at + size]
        at += size
        if record == 0x0003 and len(body) == 2:
            codepage = struct.unpack("<H", body)[0]
        elif record == 0x0019:
            name = body.decode("latin-1")
        elif record == 0x001A:
            stream = body.decode("latin-1")
        elif record == 0x0031 and len(body) == 4 and name is not None:
            modules.append((name, stream or name, struct.unpack("<I", body)[0]))
            name = stream = None
        if len(modules) >= MAX_MODULES:
            break
    return modules, codepage


def extract(data):
    """[(module name, source text)] from an old Office file or vbaProject.bin. Empty when there are no macros.
    Raises ValueError when the file is damaged."""
    cfb = Compound(data)
    vba = {e["path"].split("/")[-1].lower(): e for e in cfb.entries if e["type"] == 2 and e["path"].lower().split("/")[-2:-1] == ["vba"]}
    if "dir" not in vba:
        return []
    modules, codepage = parse_dir(decompress(cfb.read(vba["dir"])))
    encoding = f"cp{codepage}"
    try:
        "".encode(encoding)
    except LookupError:
        encoding = "cp1252"
    found, used = [], 0
    for name, stream, offset in modules:
        entry = vba.get(stream.lower())
        if entry is None:
            continue
        try:
            source = decompress(cfb.read(entry)[offset:], MAX_SOURCE - used)
        except ValueError:
            continue
        used += len(source)
        found.append((name, source.decode(encoding, "replace").replace("\r\n", "\n").replace("\r", "\n")))
    return found
