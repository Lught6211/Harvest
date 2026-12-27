"""The TLS-callback check in detectors/pe.py: code that runs before main() is a packer/anti-debug signal."""
import struct
import unittest

from harvest.detectors.pe import Finding, Pe, Section, _has_tls_callback, check


class TlsCallback(unittest.TestCase):
    def section(self):
        return Section(name=b".tls", vsize=0x100, vaddr=0x1000, rawsize=0x100, rawptr=0x40, flags=0)

    def data_with_callback(self, callback_va):
        image_base = 0x140000000
        data = bytearray(200)
        struct.pack_into("<Q", data, 24, image_base)                 # opt=0, is64: image base lives at opt+24
        callbacks_ptr_va = image_base + 0x1000 + 32                   # the callback array sits right after the struct
        struct.pack_into("<QQQQ", data, 0x40, 0, 0, 0, callbacks_ptr_va)
        struct.pack_into("<Q", data, 0x60, callback_va)
        return bytes(data)

    def test_a_real_callback_pointer_is_detected(self):
        pe = Pe()
        pe.sections = [self.section()]
        self.assertTrue(_has_tls_callback(self.data_with_callback(0x140001000), pe, 0, True, 0x1000))

    def test_a_null_terminated_empty_array_is_not_a_callback(self):
        pe = Pe()
        pe.sections = [self.section()]
        self.assertFalse(_has_tls_callback(self.data_with_callback(0), pe, 0, True, 0x1000))

    def test_damaged_tls_directory_is_survived(self):
        pe = Pe()
        pe.sections = [self.section()]
        self.assertFalse(_has_tls_callback(b"\x00" * 10, pe, 0, True, 0x1000))

    def test_finding_appears_when_the_flag_is_set(self):
        pe = Pe()
        pe.tls_callback = True
        self.assertIn("pe.tls-callback", {f.rule for f in check(pe, {"file": 1}, b"")})

    def test_no_finding_when_the_flag_is_not_set(self):
        pe = Pe()
        self.assertNotIn("pe.tls-callback", {f.rule for f in check(pe, {"file": 1}, b"")})


if __name__ == "__main__":
    unittest.main()
