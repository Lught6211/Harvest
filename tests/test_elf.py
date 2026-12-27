"""Build a minimal real ELF header + program headers by hand (stdlib only) to check the hardening findings."""
import struct
import unittest

from harvest.detectors import elf


def build_elf(e_type=2, headers=(), is64=True, extra=b""):
    """e_type: 2=ET_EXEC, 3=ET_DYN. headers: [(p_type, p_flags)], placed right after a 64-byte (64-bit) header."""
    phentsize = 56 if is64 else 32
    phoff = 64 if is64 else 52
    ident = b"\x7fELF" + bytes([2 if is64 else 1, 1, 1]) + b"\x00" * 9
    if is64:
        rest = struct.pack("<HHIQQQIHHHHHH", e_type, 0x3E, 1, 0, phoff, 0, 0, 64, phentsize, len(headers), 0, 0, 0)
    else:
        rest = struct.pack("<HHIIIIIHHHHHH", e_type, 0x03, 1, 0, phoff, 0, 0, 52, phentsize, len(headers), 0, 0, 0)
    body = b""
    for p_type, p_flags in headers:
        if is64:
            body += struct.pack("<IIQQQQQQ", p_type, p_flags, 0, 0, 0, 0, 0, 0)
        else:
            body += struct.pack("<IIIIIIII", p_type, 0, 0, 0, 0, 0, p_flags, 0)
    return ident + rest + body + extra


PT_INTERP, PT_GNU_STACK, PT_GNU_RELRO = 3, 0x6474E551, 0x6474E552


class ElfHardening(unittest.TestCase):
    def test_hardened_executable_is_quiet(self):
        data = build_elf(3, [(PT_INTERP, 5), (PT_GNU_STACK, 6), (PT_GNU_RELRO, 4)], extra=b"...__stack_chk_fail...")
        self.assertEqual(elf.check(data), [])

    def test_executable_stack_is_flagged(self):
        data = build_elf(2, [(PT_GNU_STACK, 7)])  # PF_X (1) set: executable stack
        self.assertIn("elf.no-nx", {f.rule for f in elf.check(data)})

    def test_missing_gnu_stack_is_flagged(self):
        data = build_elf(2, [])
        self.assertIn("elf.no-nx", {f.rule for f in elf.check(data)})

    def test_missing_relro_is_flagged(self):
        data = build_elf(2, [(PT_GNU_STACK, 6)])
        self.assertIn("elf.no-relro", {f.rule for f in elf.check(data)})

    def test_non_pie_executable_is_flagged(self):
        data = build_elf(2, [(PT_GNU_STACK, 6), (PT_GNU_RELRO, 4)])
        self.assertIn("elf.no-pie", {f.rule for f in elf.check(data)})

    def test_pie_executable_is_not_flagged_for_pie(self):
        data = build_elf(3, [(PT_INTERP, 5), (PT_GNU_STACK, 6), (PT_GNU_RELRO, 4)])
        self.assertNotIn("elf.no-pie", {f.rule for f in elf.check(data)})

    def test_shared_library_is_not_checked_for_pie(self):
        data = build_elf(3, [(PT_GNU_STACK, 6), (PT_GNU_RELRO, 4)])   # ET_DYN, no PT_INTERP: a plain .so
        self.assertNotIn("elf.no-pie", {f.rule for f in elf.check(data)})

    def test_missing_stack_canary_symbol_is_flagged_for_an_executable(self):
        data = build_elf(2, [(PT_INTERP, 5), (PT_GNU_STACK, 6), (PT_GNU_RELRO, 4)])
        self.assertIn("elf.no-canary", {f.rule for f in elf.check(data)})

    def test_32_bit_elf_is_read_too(self):
        data = build_elf(3, [(PT_INTERP, 5), (PT_GNU_STACK, 6), (PT_GNU_RELRO, 4)], is64=False, extra=b"__stack_chk_fail")
        self.assertEqual(elf.check(data), [])

    def test_packer_marker_is_flagged(self):
        self.assertEqual({f.rule for f in elf.check(b"\x7fELF" + b"\x00" * 20 + b"UPX!")}, {"elf.packed"})

    def test_damaged_header_is_survived(self):
        self.assertEqual(elf.check(b"\x7fELF\x02\x01\x01" + b"\x00" * 2), [])
        self.assertEqual(elf.check(b"not an elf file at all"), [])


if __name__ == "__main__":
    unittest.main()
