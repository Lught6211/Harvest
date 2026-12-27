"""Minimal Mach-O64 header + load-command reader (detectors/macho.py)."""
import struct
import unittest

from harvest.detectors.macho import MH_EXECUTE, MH_PIE, check


def build_macho(filetype=MH_EXECUTE, flags=0, commands=b"", ncmds=None, extra=b""):
    ncmds = ncmds if ncmds is not None else _count(commands)
    header = b"\xcf\xfa\xed\xfe" + struct.pack("<iiIIIII", 0x01000007, 0, filetype, ncmds, len(commands), flags, 0)
    return header + commands + extra


def _count(commands):
    n, at = 0, 0
    while at < len(commands):
        _, size = struct.unpack_from("<II", commands, at)
        at += size
        n += 1
    return n


def load_command(cmd, body=b""):
    return struct.pack("<II", cmd, 8 + len(body)) + body


class MachoHardening(unittest.TestCase):
    def test_executable_without_pie_is_flagged(self):
        data = build_macho(filetype=MH_EXECUTE, flags=0)
        self.assertIn("macho.no-pie", [f.rule for f in check(data)])

    def test_executable_with_pie_is_not_flagged_for_pie(self):
        data = build_macho(filetype=MH_EXECUTE, flags=MH_PIE, commands=load_command(0x1D))  # signed too
        self.assertNotIn("macho.no-pie", [f.rule for f in check(data)])

    def test_unsigned_executable_is_flagged(self):
        data = build_macho(filetype=MH_EXECUTE, flags=MH_PIE)
        self.assertIn("macho.unsigned", [f.rule for f in check(data)])

    def test_code_signature_command_clears_unsigned(self):
        data = build_macho(filetype=MH_EXECUTE, flags=MH_PIE, commands=load_command(0x1D))
        self.assertNotIn("macho.unsigned", [f.rule for f in check(data)])

    def test_encrypted_segment_is_flagged(self):
        body = struct.pack("<IIII", 0x1000, 0x2000, 1, 0)  # cryptid = 1
        data = build_macho(filetype=MH_EXECUTE, flags=MH_PIE, commands=load_command(0x1D) + load_command(0x2C, body))
        self.assertIn("macho.encrypted-segment", [f.rule for f in check(data)])

    def test_cryptid_zero_is_not_flagged(self):
        body = struct.pack("<IIII", 0x1000, 0x2000, 0, 0)  # cryptid = 0: not actually encrypted
        data = build_macho(filetype=MH_EXECUTE, flags=MH_PIE, commands=load_command(0x1D) + load_command(0x2C, body))
        self.assertNotIn("macho.encrypted-segment", [f.rule for f in check(data)])

    def test_old_32_bit_magic_is_left_unparsed(self):
        self.assertEqual(check(b"\xfe\xed\xfa\xce" + bytes(60)), [])

    def test_damaged_input_is_survived(self):
        self.assertEqual(check(b"\xcf\xfa\xed\xfe" + bytes(4)), [])
        self.assertEqual(check(b""), [])


if __name__ == "__main__":
    unittest.main()
