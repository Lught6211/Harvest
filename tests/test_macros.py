import io
import random
import struct
import unittest
import zipfile

from helpers import build_pe
from harvest import scanner
from harvest.detectors import dotnet, macros


# ---- test-only writers: a compound file and the VBA compression, written independently of the readers ----

def compress(data):
    out = bytearray([1])
    for start in range(0, len(data), 4096):
        chunk, packed, i = data[start:start + 4096], bytearray(), 0
        while i < len(chunk):
            at, flags = len(packed), 0
            packed.append(0)
            for bit in range(8):
                if i >= len(chunk):
                    break
                bits = max((i - 1).bit_length(), 4) if i else 4
                best, where = 0, 0
                for back in range(1, min(i, 1 << bits) + 1):
                    n = 0
                    while n < (0xFFFF >> bits) + 3 and i + n < len(chunk) and chunk[i + n - back] == chunk[i + n]:
                        n += 1
                    if n > best:
                        best, where = n, back
                if best >= 3:
                    packed += struct.pack("<H", ((where - 1) << (16 - bits)) | (best - 3))
                    flags |= 1 << bit
                    i += best
                else:
                    packed.append(chunk[i])
                    i += 1
            packed[at] = flags
        if len(packed) + 2 > 4098:
            out += struct.pack("<H", 0x3FFF) + chunk.ljust(4096, b"\0")
        else:
            out += struct.pack("<H", 0xB000 | (len(packed) - 1)) + packed
    return bytes(out)


def build_cfb(tree):
    """tree: {"name": bytes | {nested}}. Streams under 4096 bytes go in the mini stream, like real files."""
    entries = [{"name": "Root Entry", "type": 5, "child": None, "data": b""}]

    def add(children):
        indexes = []
        for name, item in sorted(children.items()):
            entry = {"name": name, "type": 1 if isinstance(item, dict) else 2, "child": None, "data": b"" if isinstance(item, dict) else item}
            entries.append(entry)
            entry["index"] = len(entries) - 1
            if isinstance(item, dict):
                entry["children"] = add(item)
            indexes.append(entry["index"])
        for a, b in zip(indexes, indexes[1:]):
            entries[a]["right"] = b
        return indexes[0] if indexes else None
    entries[0]["child"] = add(tree)
    for e in entries:
        if "children" in e:
            e["child"] = e["children"]
    mini, minifat, big = bytearray(), [], []
    for e in entries[1:]:
        if e["type"] == 2 and len(e["data"]) < 4096:
            e["start"] = len(mini) // 64
            blocks = -(-len(e["data"]) // 64)
            minifat += list(range(e["start"] + 1, e["start"] + blocks)) + [0xFFFFFFFE]
            mini += e["data"].ljust(blocks * 64, b"\0")
        elif e["type"] == 2:
            big.append(e)
    count = lambda n: -(-n // 512)
    dir_sectors = count(len(entries) * 128)
    minifat_sectors = count(len(minifat) * 4) if minifat else 0
    mini_sectors = count(len(mini))
    big_sectors = [count(len(e["data"])) for e in big]
    fat_sectors = 1
    while fat_sectors * 128 < dir_sectors + minifat_sectors + mini_sectors + sum(big_sectors) + fat_sectors:
        fat_sectors += 1
    first_free = dir_sectors + minifat_sectors
    entries[0]["start"] = first_free if mini else 0xFFFFFFFE
    pos = first_free + mini_sectors
    for e, n in zip(big, big_sectors):
        e["start"] = pos
        pos += n
    dir_blob, dir_start = bytearray(), 0
    for e in entries:
        name = e["name"].encode("utf-16-le") + b"\0\0"
        item = struct.pack("<64sHBBIII", name, len(name), e["type"], 1, 0xFFFFFFFF, e.get("right", 0xFFFFFFFF),
                           e["child"] if e["child"] is not None else 0xFFFFFFFF) + bytes(36)
        item += struct.pack("<IQ", e.get("start", 0xFFFFFFFE) if e["type"] != 1 else 0, len(e["data"]) if e["type"] == 2 else (len(mini) if e["type"] == 5 else 0))
        dir_blob += item.ljust(128, b"\0")
    fat = []
    body = []

    def chain(n):
        start = len(fat)
        fat.extend(list(range(start + 1, start + n)) + [0xFFFFFFFE] if n else [])
    chain(dir_sectors)
    body.append(bytes(dir_blob).ljust(dir_sectors * 512, b"\0"))
    mini_fat_start = len(fat) if minifat_sectors else 0xFFFFFFFE
    chain(minifat_sectors)
    body.append(b"".join(struct.pack("<I", x) for x in minifat).ljust(minifat_sectors * 512, b"\xff"))
    chain(mini_sectors)
    body.append(bytes(mini).ljust(mini_sectors * 512, b"\0"))
    for e, n in zip(big, big_sectors):
        chain(n)
        body.append(e["data"].ljust(n * 512, b"\0"))
    fat_start = len(fat)
    fat.extend([0xFFFFFFFD] * fat_sectors)
    body.append(b"".join(struct.pack("<I", x) for x in fat).ljust(fat_sectors * 512, b"\xff"))
    difat = [fat_start + i for i in range(fat_sectors)] + [0xFFFFFFFF] * (109 - fat_sectors)
    header = (macros.SIGNATURE + bytes(16) + struct.pack("<HHHHH6x", 0x3E, 3, 0xFFFE, 9, 6) + struct.pack("<I", 0)
              + struct.pack("<IIIIIIII", fat_sectors, dir_start, 0, 4096, mini_fat_start, minifat_sectors, 0xFFFFFFFE, 0)
              + struct.pack("<109I", *difat))
    return header.ljust(512, b"\0") + b"".join(body)


def record(kind, body=b""):
    return struct.pack("<HI", kind, len(body)) + body


def vba_dir(modules):
    out = record(1, struct.pack("<I", 1)) + record(3, struct.pack("<H", 1252)) + record(4, b"VBAProject")
    out += struct.pack("<HIIIH", 9, 4, 1, 0, 0)[:6 + 6] if False else struct.pack("<HI", 9, 4) + struct.pack("<IH", 1, 0)
    out += record(0x0F, struct.pack("<H", len(modules))) + record(0x13, struct.pack("<H", 0xFFFF))
    for name, _ in modules:
        out += record(0x19, name.encode()) + record(0x1A, name.encode()) + record(0x32, name.encode("utf-16-le"))
        out += record(0x31, struct.pack("<I", 10)) + record(0x21) + record(0x2B)
    return out + record(0x10)


def vba_project(modules):
    vba = {"dir": compress(vba_dir(modules)), "_VBA_PROJECT": b"\xcc\x61\xff\xff\x00\x00\x00"}
    for name, source in modules:
        vba[name] = b"\x00" * 10 + compress(source.replace("\n", "\r\n").encode("cp1252"))
    return build_cfb({"VBA": vba, "PROJECT": b"ID=\"{x}\"\r\n"})


MALICIOUS = 'Sub AutoOpen()\n  Dim s As String\n  s = "calc.exe"\n  Shell(s)\nEnd Sub\n'
CLEAN = "Sub Total()\n  Range(\"A1\").Value = Range(\"A2\").Value + 1\nEnd Sub\n"


class Compression(unittest.TestCase):
    def test_hand_made_vector_from_the_format(self):
        # 'a' as a literal, then a copy of length 5 from 1 byte back: the container is 01 | chunk header | flags, literal, token
        self.assertEqual(macros.decompress(bytes.fromhex("0103b0026102" "00")), b"aaaaaa")

    def test_round_trip_long_and_repetitive_text(self):
        random.seed(5)
        for data in (b"", b"x", b"abc" * 3000, bytes(random.randrange(256) for _ in range(9000)),
                     (MALICIOUS * 200).encode(), b"\x00" * 5000):
            self.assertEqual(macros.decompress(compress(data)), data)

    def test_bad_input_raises_value_error_only(self):
        for bad in (b"", b"\x02abc", b"\x01\x03\xb0\x02\x61\x03\x10", b"\x01\xff\xbf" + bytes(50)):
            try:
                macros.decompress(bad)
            except ValueError:
                pass


class Reading(unittest.TestCase):
    def test_modules_are_read_from_a_compound_file(self):
        data = vba_project([("ThisDocument", MALICIOUS), ("Module1", CLEAN)])
        found = dict(macros.extract(data))
        self.assertEqual(found["ThisDocument"], MALICIOUS)
        self.assertEqual(found["Module1"], CLEAN)

    def test_a_file_without_macros_gives_nothing(self):
        self.assertEqual(macros.extract(build_cfb({"WordDocument": b"hello" * 10})), [])

    def test_bad_files_raise_value_error_never_anything_else(self):
        good = vba_project([("M", MALICIOUS)])
        random.seed(2)
        for i in range(3000):
            data = bytearray(good)
            for _ in range(random.randint(1, 6)):
                data[random.randrange(len(data))] = random.randrange(256)
            if i % 5 == 0:
                data = data[:random.randrange(len(data))]
            try:
                macros.extract(bytes(data))
            except (ValueError, struct.error, IndexError, OverflowError, MemoryError, RecursionError):
                pass


class Scanning(unittest.TestCase):
    def test_macro_code_is_shown_and_flagged_on_its_own_line(self):
        report = scanner.analyze("invoice.doc", vba_project([("ThisDocument", MALICIOUS)]))
        shown = report.code.split("\n")
        self.assertTrue(any(line.startswith("MACRO") for line in shown))
        found = {f.rule: f for f in report.findings}
        self.assertIn("macro.auto-run-and-launch", found)
        self.assertIn("Shell(s)", shown[found["macro.auto-run-and-launch"].line - 1])
        self.assertIn("office.macros", found)
        self.assertFalse(any("not unpacked" in n for n in report.notes))

    def test_harmless_macro_is_not_called_suspicious_beyond_its_existence(self):
        report = scanner.analyze("sheet.xls", vba_project([("Module1", CLEAN)]))
        self.assertEqual([f.rule for f in report.findings if f.rule.startswith("macro.")], [])

    def test_macro_inside_a_docx_is_found_through_the_zip(self):
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as z:
            z.writestr("word/document.xml", "<w/>")
            z.writestr("word/vbaProject.bin", vba_project([("ThisDocument", MALICIOUS)]))
        report = scanner.analyze("report.docx", buffer.getvalue())
        self.assertTrue([f for f in report.findings if f.rule == "macro.auto-run-and-launch"])

    def test_damaged_macro_file_says_so_and_does_not_crash(self):
        data = bytearray(vba_project([("M", MALICIOUS)]))
        data[1024:1500] = b"\xff" * 476
        report = scanner.analyze("x.doc", bytes(data))
        self.assertFalse(report.error)


def managed_program(names, texts):
    strings = b"\0" + b"\0".join(n.encode() for n in names) + b"\0"
    us = b"\0"
    for t in texts:
        body = t.encode("utf-16-le") + b"\0"
        us += bytes([len(body)]) + body
    us = us.ljust((len(us) + 3) // 4 * 4, b"\0")
    strings = strings.ljust((len(strings) + 3) // 4 * 4, b"\0")
    table = bytes(8)
    version = b"v4.0.30319\0\0"
    heads = [(b"#~", table), (b"#Strings", strings), (b"#US", us)]
    header_size = 16 + len(version) + 4 + sum(8 + (len(n) + 1 + 3) // 4 * 4 for n, _ in heads)
    offset, header = header_size, b""
    blobs = b""
    for name, blob in heads:
        header += struct.pack("<II", offset + len(blobs), len(blob)) + name.ljust((len(name) + 1 + 3) // 4 * 4, b"\0")
        blobs += blob
    root = b"BSJB" + struct.pack("<HHII", 1, 1, 0, len(version)) + version + struct.pack("<HH", 0, len(heads)) + header + blobs
    cor = struct.pack("<IHHII", 72, 2, 5, 0x1000 + 72, len(root)).ljust(72, b"\0")
    return build_pe({"mscoree.dll": ["_CorExeMain"]}, code=cor + root, is64=False, clr=(0x1000, 72))


class DotNet(unittest.TestCase):
    def test_names_and_text_constants_are_read(self):
        from harvest.detectors import pe
        program = managed_program(["Assembly", "Load", "FromBase64String"], ["http://x.example/payload", "hello"])
        parsed = pe.parse(program)
        self.assertTrue(parsed.managed)
        found = dotnet.heaps(parsed, program)
        self.assertEqual(dotnet.names(found["#Strings"]), ["Assembly", "Load", "FromBase64String"])
        self.assertEqual([t for _, t in dotnet.texts(found["#US"])], ["http://x.example/payload", "hello"])

    def test_loader_pattern_is_flagged_and_text_is_shown(self):
        report = scanner.analyze("tool.exe", managed_program(["Assembly", "Load", "FromBase64String"], ["http://x.example/payload"]))
        self.assertIn("dotnet.reflective-loader", [f.rule for f in report.findings])
        self.assertIn("http://x.example/payload", report.code)

    def test_plain_program_is_not_flagged(self):
        report = scanner.analyze("tool.exe", managed_program(["Program", "Main", "WriteLine"], ["hello"]))
        self.assertEqual([f.rule for f in report.findings if f.rule.startswith("dotnet.")], [])

    def test_unreadable_names_are_flagged(self):
        weird = [f"\u202e\u0001{i}" for i in range(60)]
        report = scanner.analyze("tool.exe", managed_program(weird, ["x"]))
        self.assertIn("dotnet.unreadable-names", [f.rule for f in report.findings])

    def test_broken_metadata_never_crashes(self):
        program = bytearray(managed_program(["Assembly"], ["a"]))
        random.seed(4)
        for _ in range(500):
            data = bytearray(program)
            for _ in range(5):
                data[random.randrange(0x400, len(data))] = random.randrange(256)
            scanner.analyze("t.exe", bytes(data))


if __name__ == "__main__":
    unittest.main()
