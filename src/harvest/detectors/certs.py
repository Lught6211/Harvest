"""Reads the signature and key type of X.509 certificates, for the quantum-risk inventory.
Looks for the standard algorithm identifiers (OIDs) inside the certificate bytes."""
import base64
import binascii
import re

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


def check_certificate(data):
    hits = []
    for cert in der_certificates(data):
        for name, (oid, label, advice) in OIDS.items():
            if oid in cert or (name == "ml-dsa" and any(other in cert for other in ML_DSA_OTHER)):
                hits.append(Finding(0, label, advice, f"cert.{name}", ("CWE-327",) if label == "WEAK NOW" else (), 0))
    return hits
