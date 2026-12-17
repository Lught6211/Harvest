"""Run with: python -m unittest discover -s tests"""
import contextlib
import hashlib
import io
import struct
import tempfile
import unittest
import zipfile
from unittest import mock
from pathlib import Path

from harvest.detectors import malware as malware_rules
from harvest.detectors.file_structure import check_file
from harvest.detectors.malware import add_fingerprints, find_malware
from harvest.scanner import main, read_file, recommend, safe, scan_source


def labels(source):
    return [label for _, label, _ in scan_source(source)]


def run(target):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        main(target)
    return out.getvalue()


class Rules(unittest.TestCase):
    def test_flagged(self):
        weak = [
            "import hashlib\nhashlib.md5(b'x')",
            "from hashlib import md5\nmd5(b'x')",
            "import hashlib as h\nh.sha1(b'x')",
            "import hashlib\nhashlib.new('SHA-1')",
            "from Crypto.Cipher import DES\nDES.new(k)",
            "from Crypto.Cipher import DES3\nDES3.new(k)",
            "rsa.generate_private_key(public_exponent=65537, key_size=1024)",
            "RSA.generate(1024)",
        ]
        quantum = [
            "rsa.generate_private_key(65537, 4096)",
            "from Crypto.PublicKey import ECC\nECC.generate(curve='P-256')",
            "ed25519.Ed25519PrivateKey.generate()",
            "x25519.X25519PrivateKey.generate()",
            "dh.generate_parameters(generator=2, key_size=2048)",
        ]
        for source in weak:
            self.assertEqual(labels(source), ["WEAK NOW"], source)
        for source in quantum:
            self.assertEqual(labels(source), ["QUANTUM RISK"], source)

    def test_secrets(self):
        for source in ['API_KEY: str = "a"', 'f(password="a")', 'd = {"password": "a"}',
                       'SECRET = b"a"', 'c["token"] = "a"', 'self.SECRET_KEY = "a"']:
            self.assertEqual(labels(source), ["WEAK NOW"], source)

    def test_not_flagged(self):
        for source in ['token_url = "https://x"', 'password_field = "password"', 'password = ""',
                       "import hashlib\nhashlib.md5(b'x', usedforsecurity=False)"]:
            self.assertEqual(labels(source), [], source)

    def test_strong(self):
        for source in ["import hashlib\nhashlib.sha256(b'x')", "import hashlib\nhashlib.new('sha512')",
                       "from cryptography.hazmat.primitives.ciphers.aead import AESGCM\nAESGCM(k)",
                       "from Crypto.Cipher import AES\nAES.new(k, AES.MODE_GCM)"]:
            self.assertEqual(labels(source), ["STRONG"], source)

    def test_malware(self):
        inject = b"VirtualAllocEx WriteProcessMemory CreateRemoteThread"
        self.assertEqual([h[1] for h in find_malware(inject)], ["SUSPICIOUS"])
        self.assertEqual(find_malware(b"CreateRemoteThread"), [])
        fingerprint = hashlib.sha256(b"harmless").hexdigest()
        self.assertEqual([h[1] for h in find_malware(b"harmless\r\n", {fingerprint})], ["KNOWN MALWARE"])

    def test_learns_fingerprints(self):
        fingerprint = hashlib.sha256(b"learn me").hexdigest()
        with tempfile.TemporaryDirectory() as folder:
            with mock.patch.object(malware_rules, "LIST", Path(folder, "bad.txt")):
                malware_rules.known_bad.cache_clear()
                self.assertEqual(add_fingerprints(f"name,{fingerprint.upper()},x"), 1)
                self.assertEqual(add_fingerprints(fingerprint), 0)
                self.assertEqual([h[1] for h in find_malware(b"learn me")], ["KNOWN MALWARE"])
        malware_rules.known_bad.cache_clear()

    def test_recommend_most_urgent_first(self):
        text = recommend([(1, "QUANTUM RISK", ""), (2, "SUSPICIOUS", "")])
        self.assertLess(text.index("SUSPICIOUS"), text.index("QUANTUM RISK"))
        self.assertIn("No action", recommend([(1, "STRONG", "")]))

    def test_broken_python_still_checked_for_malware(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder, "a.py")
            path.write_bytes(b"(\r\nvssadmin delete shadows")
            _, findings, status = read_file(path)
            self.assertEqual([(f[0], f[1]) for f in findings], [(2, "SUSPICIOUS")])
            self.assertIn("NOT SCANNED", status)

    def test_sample_file(self):
        sample = Path(__file__).parents[1] / "samples" / "weak_sample.py"
        self.assertEqual([f[0] for f in scan_source(sample.read_bytes())], [5, 6, 7, 8, 9, 10])


class Files(unittest.TestCase):
    def test_wrong_path_stops(self):
        with self.assertRaises(SystemExit):
            run("no-such-folder")

    def test_bad_file_and_library_folder(self):
        with tempfile.TemporaryDirectory() as folder:
            Path(folder, ".venv").mkdir()
            Path(folder, ".venv", "lib.py").write_text("password = 'a'")
            Path(folder, "deep.py").write_text("x=" + "-" * 100_000 + "1")
            Path(folder, "ok.py").write_text("password = 'a'")
            self.assertIn("1 finding(s) in 1 file(s), 1 skipped", run(folder))

    def test_read_file_for_app(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder, "a.py")
            path.write_bytes(b"x = 1\r\npassword = 'a'\r\n")
            self.assertEqual([f[0] for f in read_file(path)[1]], [2])
            path.write_bytes(b"\x00\x8f not python")
            self.assertIn("NOT SCANNED", read_file(path)[2])

    def test_other_file_types(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder, "a.dll")
            path.write_bytes(b"MZ\x00\x00..MD5CryptoServiceProvider\x00RSACryptoServiceProvider")
            code, findings, _ = read_file(path)
            self.assertEqual([f[1] for f in findings], ["WEAK NOW", "QUANTUM RISK"])
            self.assertIn("0x", code)
            path = Path(folder, "a.pem")
            path.write_bytes(b"x\r\n-----BEGIN RSA PRIVATE KEY-----\r\n")
            self.assertEqual([f[0] for f in read_file(path)[1]], [2])
            self.assertIn("1 finding(s) in 1 file(s)", run(str(path)))

    def test_disguised_and_packed_programs(self):
        section = struct.pack("<8sIIIIIIHHI", b"UPX0", 0, 0, 0, 0, 0, 0, 0, 0, 0xE0000000)
        header = b"MZ" + bytes(58) + struct.pack("<I", 64)
        program = header + b"PE\0\0" + struct.pack("<HHIIIHH", 0, 1, 0, 0, 0, 0, 0) + section
        advice = [hit[2] for hit in check_file("photo.jpg", program)]
        self.assertEqual(len(advice), 3, advice)  # disguised, UPX, rewrites itself
        self.assertEqual(check_file("app.exe", header), [])
        self.assertTrue(check_file("invoice.pdf.exe", b"x"))
        self.assertIn("malformed", check_file("a.exe", program[:-10])[0][2])

    def test_looks_inside_zip(self):
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("notes.txt", "vssadmin delete shadows")
        hits = check_file("a.zip", buffer.getvalue())
        self.assertEqual([h[1] for h in hits], ["SUSPICIOUS"])
        self.assertIn("notes.txt", hits[0][2])
        self.assertTrue(check_file("a.zip", b"PK\x03\x04broken"))

    def test_two_byte_text(self):
        self.assertTrue(find_malware("vssadmin delete shadows".encode("utf-16-le")))

    def test_control_characters(self):
        self.assertEqual(safe("a\x1b[2Jb"), "a\\x1b[2Jb")


if __name__ == "__main__":
    unittest.main()
