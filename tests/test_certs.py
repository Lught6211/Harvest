"""The certificate checks in detectors/certs.py, against hand-built minimal DER certificates (stdlib only,
no openssl needed): expiry, not-yet-valid, self-signed, and the existing algorithm checks still working."""
import base64
import unittest

from harvest.detectors import certs


def _der(tag, content):
    n = len(content)
    length = bytes([n]) if n < 128 else bytes([0x80 | ((n.bit_length() + 7) // 8)]) + n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag]) + length + content


def _name(cn):
    oid = _der(0x06, bytes([0x55, 0x04, 0x03]))                 # commonName, 2.5.4.3
    attr = _der(0x30, oid + _der(0x13, cn.encode()))             # PrintableString
    return _der(0x30, _der(0x31, attr))


def _time(text):
    return _der(0x18 if len(text) > 13 else 0x17, text.encode())   # GeneralizedTime (4-digit year) or UTCTime


def build_cert(cn="test", issuer_cn=None, not_before="250101000000Z", not_after="20300101000000Z", key_oid=b""):
    """A minimal DER certificate with just enough structure for tbs_fields() to read: version, serial,
    a signature algorithm, issuer, validity, subject. No real key or signature."""
    serial = _der(0x02, b"\x01")
    sig_alg = _der(0x30, _der(0x06, key_oid or b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b"))
    validity = _der(0x30, _time(not_before) + _time(not_after))
    tbs = serial + sig_alg + _name(issuer_cn if issuer_cn is not None else cn) + validity + _name(cn)
    der = _der(0x30, _der(0x30, tbs))
    return b"-----BEGIN CERTIFICATE-----\n" + base64.b64encode(der) + b"\n-----END CERTIFICATE-----\n"


class CertChecks(unittest.TestCase):
    def test_expired_certificate_is_flagged(self):
        rules = {f.rule for f in certs.check_certificate(build_cert(not_after="20200101000000Z"))}
        self.assertIn("cert.expired", rules)

    def test_not_yet_valid_certificate_is_flagged(self):
        rules = {f.rule for f in certs.check_certificate(build_cert(not_before="20990101000000Z"))}
        self.assertIn("cert.not-yet-valid", rules)

    def test_currently_valid_certificate_is_not_flagged(self):
        rules = {f.rule for f in certs.check_certificate(build_cert(not_before="250101000000Z", not_after="20991231000000Z"))}
        self.assertNotIn("cert.expired", rules)
        self.assertNotIn("cert.not-yet-valid", rules)

    def test_self_signed_is_flagged(self):
        rules = {f.rule for f in certs.check_certificate(build_cert(cn="same", issuer_cn="same"))}
        self.assertIn("cert.self-signed", rules)

    def test_issued_by_someone_else_is_not_flagged_as_self_signed(self):
        rules = {f.rule for f in certs.check_certificate(build_cert(cn="leaf", issuer_cn="a real CA"))}
        self.assertNotIn("cert.self-signed", rules)

    def test_rsa_key_oid_still_detected(self):
        rules = {f.rule for f in certs.check_certificate(build_cert(key_oid=b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01"))}
        self.assertIn("cert.rsa-key", rules)

    def test_damaged_bytes_read_nothing_instead_of_crashing(self):
        self.assertEqual(certs.check_certificate(b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"), [])


if __name__ == "__main__":
    unittest.main()
