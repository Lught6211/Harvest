"""Finds strong, weak and quantum-risk cryptography in a parsed Python file."""
import ast

MD5 = ("WEAK NOW", "MD5 is broken; use SHA-256 (passwords: scrypt or Argon2)")
SHA1 = ("WEAK NOW", "SHA-1 is broken; use SHA-256")
RSA = ("QUANTUM RISK", "RSA; plan a move to ML-KEM or ML-DSA")
SIGNATURE = ("QUANTUM RISK", "Elliptic-curve or DSA signature; plan a move to ML-DSA")
EXCHANGE = ("QUANTUM RISK", "Diffie-Hellman key exchange; plan a move to ML-KEM")
SHORT_RSA = ("WEAK NOW", "RSA key under 2048 bits; use 2048 or more now, then plan a move to ML-KEM or ML-DSA")

STRONG_HASH = ("STRONG", "Strong hash (for passwords use scrypt or Argon2, not a plain hash)")
STRONG_CIPHER = ("STRONG", "Strong authenticated encryption")

# full call name ending -> (label, advice)
CALLS = {
    "hashlib.md5": MD5,
    "hashlib.sha1": SHA1,
    "DES.new": ("WEAK NOW", "DES is obsolete; use AES-GCM"),
    "DES3.new": ("WEAK NOW", "3DES is obsolete; use AES-GCM"),
    "rsa.generate_private_key": RSA,
    "RSA.generate": RSA,
    "ec.generate_private_key": ("QUANTUM RISK", "Elliptic curve; plan a move to ML-KEM or ML-DSA"),
    "ECC.generate": ("QUANTUM RISK", "Elliptic curve; plan a move to ML-KEM or ML-DSA"),
    "dsa.generate_private_key": SIGNATURE,
    "DSA.generate": SIGNATURE,
    "Ed25519PrivateKey.generate": SIGNATURE,
    "Ed448PrivateKey.generate": SIGNATURE,
    "X25519PrivateKey.generate": EXCHANGE,
    "X448PrivateKey.generate": EXCHANGE,
    "dh.generate_parameters": EXCHANGE,
    **{f"hashlib.{h}": STRONG_HASH for h in ("sha256", "sha384", "sha512", "sha3_256", "sha3_512", "blake2b", "blake2s")},
    "hashlib.scrypt": ("STRONG", "Strong password hashing"),
    "AESGCM": STRONG_CIPHER,
    "ChaCha20Poly1305": STRONG_CIPHER,
}


def dotted(node):
    """Turn a.b.c into the string 'a.b.c'."""
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    return ".".join(reversed(parts))


def import_names(tree):
    """Map each short name made by an import to its full name."""
    names = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update({a.asname: a.name for a in node.names if a.asname})
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            names.update({a.asname or a.name: f"{node.module}.{a.name}" for a in node.names})
    return names


def argument(call, keyword, position=None):
    """Return a literal argument of a call, or None if it is not written out."""
    for item in call.keywords:
        if item.arg == keyword and isinstance(item.value, ast.Constant):
            return item.value.value
    if position is not None and len(call.args) > position:
        if isinstance(call.args[position], ast.Constant):
            return call.args[position].value
    return None


def check_call(call, names):
    first, dot, rest = dotted(call.func).partition(".")
    name = names.get(first, first) + dot + rest

    # shortcut: a name that is assigned (f = hashlib.md5; f()) is missed, needs data-flow tracking
    if name == "hashlib.new":
        algorithm = argument(call, "name", 0)
        if isinstance(algorithm, str):
            name = "hashlib." + algorithm.lower().replace("-", "")

    if name.endswith("AES.new") and len(call.args) > 1 and dotted(call.args[1]).endswith("MODE_GCM"):
        return STRONG_CIPHER

    for key, result in CALLS.items():
        if name == key or name.endswith("." + key):
            if result in (MD5, SHA1) and argument(call, "usedforsecurity") is False:
                return None
            if result is RSA:
                size = argument(call, "key_size", 1) if key.startswith("rsa.") else argument(call, "bits", 0)
                if isinstance(size, int) and size < 2048:
                    return SHORT_RSA
            return result
    return None


def find_crypto(tree):
    names = import_names(tree)
    findings = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            result = check_call(node, names)
            if result:
                findings.append((node.lineno, *result))
    return findings
