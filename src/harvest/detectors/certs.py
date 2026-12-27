"""Reads the signature and key type of X.509 certificates, for the quantum-risk inventory.
Looks for the standard algorithm identifiers (OIDs) inside the certificate bytes."""
import base64
import binascii
import re
import struct
from datetime import datetime, timezone

from harvest.model import Finding

PEM = re.compile(rb"-----BEGIN CERTIFICATE-----([A-Za-z0-9+/=\s]{1,100000}?)-----END CERTIFICATE-----")
MAX_CERTS = 20
RSA_PREFIX = bytes.fromhex("06092a864886f70d0101")
OIDS = {
    "md5-rsa": (RSA_PREFIX + b"\x04", "WEAK NOW", "Certificate is signed with MD5, which is broken; reissue it with SHA-256"),
    "sha1-rsa": (RSA_PREFIX + b"\x05", "WEAK NOW", "Certificate is signed with SHA-1, which is broken; reissue it with SHA-256"),
    "ecdsa-sha1": (bytes.fromhex("06072a8648ce3d0401"), "WEAK NOW", "Certificate is signed with SHA-1, which is broken; reissue it with SHA-256"),
    "rsa-key": (RSA_PREFIX + b"\x01", "QUANTUM RISK", "Certificate uses an RSA key; plan a move to ML-DSA"),
    "ec-key": (bytes.fromhex("06072a8648ce3d0201"), "QUANTUM RISK", "Certificate uses an elliptic-curve key; plan a move to ML-DSA"),
    "ed25519": (bytes.fromhex("06032b6570"), "QUANTUM RISK", "Certificate uses an Ed25519 key; plan a move to ML-DSA"),
    "ml-dsa": (bytes.fromhex("0609608648016503040311"), "STRONG", "Certificate uses ML-DSA (post-quantum, good)"),
}
ML_DSA_OTHER = (bytes.fromhex("0609608648016503040312"), bytes.fromhex("0609608648016503040313"))


def der_certificates(data):
    found = []
    for m in PEM.finditer(data):
        try:
            found.append(base64.b64decode(re.sub(rb"\s", b"", m.group(1)), validate=True))
        except (binascii.Error, ValueError):
            continue
        if len(found) >= MAX_CERTS:
            break
    if not found and data[:2] == b"0\x82" and len(data) < 100_000:
        found.append(data)
    return found


def _tlv(data, pos):
    """One DER tag-length-value at `pos`: (tag, content_start, content_end), or None. Definite lengths only."""
    if pos + 2 > len(data):
        return None
    tag, first = data[pos], data[pos + 1]
    if first & 0x80:
        n = first & 0x7F
        if n == 0 or pos + 2 + n > len(data):
            return None
        length, start = int.from_bytes(data[pos + 2:pos + 2 + n], "big"), pos + 2 + n
    else:
        length, start = first, pos + 2
    end = start + length
    return (tag, start, end) if end <= len(data) else None


def _time(tag, value):
    try:
        text = value.decode("ascii")
        if tag == 0x17 and len(text) >= 13:                       # UTCTime: YYMMDDHHMMSSZ
            yy = int(text[0:2])
            year, rest = (2000 + yy if yy < 50 else 1900 + yy), text[2:12]
        elif tag == 0x18 and len(text) >= 15:                     # GeneralizedTime: YYYYMMDDHHMMSSZ
            year, rest = int(text[0:4]), text[4:14]
        else:
            return None
        return datetime(year, int(rest[0:2]), int(rest[2:4]), int(rest[4:6]), int(rest[6:8]), int(rest[8:10]), tzinfo=timezone.utc)
    except (ValueError, UnicodeDecodeError):
        return None


def tbs_fields(cert):
    """(issuer_bytes, subject_bytes, not_before, not_after) read straight through the fixed field order of a
    DER X.509 TBSCertificate, or None if anything about it is not what that order expects.
    shortcut: a certificate using an unusual encoding (BER, indefinite length) or missing a field just reads
    as None here; that is safe, since no finding is better than a wrong one."""
    try:
        outer = _tlv(cert, 0)
        if not outer or outer[0] != 0x30:
            return None
        tbs = _tlv(cert, outer[1])
        if not tbs or tbs[0] != 0x30:
            return None
        first = _tlv(cert, tbs[1])
        serial = _tlv(cert, first[2]) if first and first[0] == 0xA0 else first   # version field is optional
        sig_alg = _tlv(cert, serial[2]) if serial else None
        issuer = _tlv(cert, sig_alg[2]) if sig_alg else None
        validity = _tlv(cert, issuer[2]) if issuer and issuer[0] == 0x30 else None
        not_before = _tlv(cert, validity[1]) if validity and validity[0] == 0x30 else None
        not_after = _tlv(cert, not_before[2]) if not_before else None
        subject = _tlv(cert, not_after[2]) if not_after else None
        if not subject or subject[0] != 0x30:
            return None
        return (cert[issuer[1]:issuer[2]], cert[subject[1]:subject[2]],
                _time(not_before[0], cert[not_before[1]:not_before[2]]), _time(not_after[0], cert[not_after[1]:not_after[2]]))
    except (struct.error, IndexError, TypeError):
        return None


def check_certificate(data):
    hits = []
    for cert in der_certificates(data):
        for name, (oid, label, advice) in OIDS.items():
            if oid in cert or (name == "ml-dsa" and any(other in cert for other in ML_DSA_OTHER)):
                hits.append(Finding(0, label, advice, f"cert.{name}", ("CWE-327",) if label == "WEAK NOW" else (), 0))
        fields = tbs_fields(cert)
        if not fields:
            continue
        issuer, subject, not_before, not_after = fields
        now = datetime.now(timezone.utc)
        if not_after and not_after < now:
            hits.append(Finding(0, "WEAK NOW", f"Certificate expired on {not_after.date()}; renew it", "cert.expired", ("CWE-298",), 0))
        if not_before and not_before > now:
            hits.append(Finding(0, "WEAK NOW", f"Certificate is not valid until {not_before.date()}", "cert.not-yet-valid", ("CWE-298",), 0))
        if issuer == subject:
            hits.append(Finding(0, "WEAK NOW", "Self-signed certificate (issuer and subject are the same). Normal for internal or test use; "
                                "a program meant for the public should be signed by a real certificate authority instead", "cert.self-signed", (), 0))
    return hits
