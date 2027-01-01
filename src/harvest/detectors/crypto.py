"""Finds strong, weak and quantum-risk cryptography in a parsed Python file."""
import ast

from harvest.detectors.pyast import Names, argument, dotted, mentions

WEAK, QUANTUM, STRONG = "WEAK NOW", "QUANTUM RISK", "STRONG"
PASSWORD_WORDS = ("password", "passwd", "passphrase", "pwd")
MIN_ITERATIONS = 100_000
PQ_MODULES = {"oqs", "pqcrypto", "kyber_py", "dilithium_py", "liboqs"}


def spec(rule, label, advice, *tags):
    return label, advice, rule, tags


MD5 = spec("py.md5", WEAK, "MD5 is broken; use SHA-256 (passwords: scrypt or Argon2)", "CWE-328")
SHA1 = spec("py.sha1", WEAK, "SHA-1 is broken; use SHA-256", "CWE-328")
DES = spec("py.des", WEAK, "DES is obsolete; use AES-GCM", "CWE-327")
DES3 = spec("py.3des", WEAK, "3DES is obsolete; use AES-GCM", "CWE-327")
OLD_CIPHER = spec("py.old-cipher", WEAK, "RC4, RC2, Blowfish, CAST and IDEA are obsolete; use AES-GCM", "CWE-327")
ECB = spec("py.ecb", WEAK, "ECB mode shows patterns in the data; use AES-GCM", "CWE-327")
FIXED_IV = spec("py.fixed-iv", WEAK, "Fixed IV or nonce; it must be new and random for every message", "CWE-329")
FIXED_SALT = spec("py.fixed-salt", WEAK, "Fixed salt; make a new random salt for every password (os.urandom(16))", "CWE-760")
FEW_ITERATIONS = spec("py.few-iterations", WEAK, f"Under {MIN_ITERATIONS:,} iterations is too fast to resist guessing; use scrypt or Argon2", "CWE-916")
FAST_PASSWORD_HASH = spec("py.fast-password-hash", WEAK, "A plain fast hash is not safe for passwords; use scrypt, Argon2 or bcrypt", "CWE-916")
HMAC_MD5 = spec("py.hmac-md5", WEAK, "HMAC with MD5; use SHA-256", "CWE-328")
RSA = spec("py.rsa", QUANTUM, "RSA; plan a move to ML-KEM or ML-DSA", "CWE-327")
SHORT_KEY = spec("py.short-key", WEAK, "Key under 2048 bits can be broken now; use 3072 or more, then plan a move to ML-KEM or ML-DSA", "CWE-326")
EC = spec("py.ec", QUANTUM, "Elliptic curve; plan a move to ML-KEM or ML-DSA")
SIGNATURE = spec("py.dsa", QUANTUM, "Elliptic-curve or DSA signature; plan a move to ML-DSA")
EXCHANGE = spec("py.dh", QUANTUM, "Diffie-Hellman key exchange; plan a move to ML-KEM")
STRONG_HASH = spec("py.sha2", STRONG, "Strong hash (for passwords use scrypt or Argon2, not a plain hash)")
STRONG_CIPHER = spec("py.aead", STRONG, "Strong authenticated encryption")
STRONG_KDF = spec("py.kdf", STRONG, "Strong password hashing")
POST_QUANTUM = spec("py.post-quantum", STRONG, "Post-quantum algorithm (good: it resists quantum computers)")

# full call name ending -> result
CALLS = {
    "hashlib.md5": MD5, "hashlib.sha1": SHA1,
    "DES.new": DES, "DES3.new": DES3, "algorithms.TripleDES": DES3,
    "ARC4.new": OLD_CIPHER, "ARC2.new": OLD_CIPHER, "Blowfish.new": OLD_CIPHER, "CAST.new": OLD_CIPHER,
    "algorithms.ARC4": OLD_CIPHER, "algorithms.Blowfish": OLD_CIPHER, "algorithms.CAST5": OLD_CIPHER,
    "algorithms.IDEA": OLD_CIPHER, "algorithms.SEED": OLD_CIPHER,
    "modes.ECB": ECB,
    "rsa.generate_private_key": RSA, "RSA.generate": RSA, "rsa.newkeys": RSA, "RSAKey.generate": RSA,
    "ec.generate_private_key": EC, "ECC.generate": EC,
    "dsa.generate_private_key": SIGNATURE, "DSA.generate": SIGNATURE,
    "Ed25519PrivateKey.generate": SIGNATURE, "Ed448PrivateKey.generate": SIGNATURE,
    "X25519PrivateKey.generate": EXCHANGE, "X448PrivateKey.generate": EXCHANGE,
    "dh.generate_parameters": EXCHANGE,
    **{f"hashlib.{h}": STRONG_HASH for h in ("sha224", "sha256", "sha384", "sha512", "sha3_256", "sha3_384", "sha3_512", "blake2b", "blake2s")},
    "hashlib.scrypt": STRONG_KDF, "Scrypt": STRONG_KDF, "bcrypt.hashpw": STRONG_KDF, "bcrypt.gensalt": STRONG_KDF,
    "argon2.PasswordHasher": STRONG_KDF, "argon2.low_level.hash_secret": STRONG_KDF,
    "AESGCM": STRONG_CIPHER, "AESCCM": STRONG_CIPHER, "ChaCha20Poly1305": STRONG_CIPHER, "Fernet": STRONG_CIPHER,
    "SecretBox": STRONG_CIPHER, "oqs.KeyEncapsulation": POST_QUANTUM, "oqs.Signature": POST_QUANTUM,
}
STRONG_DIGESTS = {"sha224", "sha256", "sha384", "sha512", "sha3_256", "sha3_384", "sha3_512", "blake2b", "blake2s"}
FAST_HASHES = {"hashlib.sha224", "hashlib.sha256", "hashlib.sha384", "hashlib.sha512", "hashlib.sha3_256",
               "hashlib.sha3_384", "hashlib.sha3_512", "hashlib.md5", "hashlib.sha1"}
AUTHENTICATED_MODES = ("MODE_GCM", "MODE_EAX", "MODE_CCM", "MODE_SIV", "MODE_OCB")
KEY_SIZE_ARGUMENT = {"rsa.generate_private_key": ("key_size", 1), "dsa.generate_private_key": ("key_size", 0),
                     "dh.generate_parameters": ("key_size", 1), "RSA.generate": ("bits", 0), "DSA.generate": ("bits", 0),
                     "rsa.newkeys": ("nbits", 0), "RSAKey.generate": ("bits", 0)}
CURVE_BITS = {"secp192r1": 192, "secp224r1": 224, "secp256r1": 256, "secp256k1": 256, "secp384r1": 384,
              "secp521r1": 521, "p192": 192, "p224": 224, "p256": 256, "p384": 384, "p521": 521}


def _with_bits(result, bits):
    """Attach the key/curve size as a tag, for the quantum report to rank and display. Approximate
    classical-security-level numbers, not a cryptographic guarantee -- good enough to rank urgency."""
    label, advice, rule, tags = result
    return label, advice, rule, tags + (f"bits:{bits}",)


def matches(name, key):
    return name == key or name.endswith("." + key)


def check_call(call, names):
    """Return a list of (label, advice, rule, tags) for one call."""
    name = names.full(call.func)
    if not name:
        return []
    results = []

    if name == "hashlib.new":
        algorithm = names.value(argument(call, "name", 0))
        if isinstance(algorithm, str):
            name = "hashlib." + algorithm.lower().replace("-", "")

    if matches(name, "AES.new"):
        mode_node = argument(call, "mode", 1)
        mode = names.full(mode_node) if mode_node is not None else ""
        if mode.endswith("MODE_ECB"):
            results.append(ECB)
        elif mode.endswith(AUTHENTICATED_MODES):
            results.append(STRONG_CIPHER)
        nonce = argument(call, "iv", 2)
        nonce = nonce if nonce is not None else argument(call, "nonce")
        if nonce is not None and isinstance(names.value(nonce), (bytes, str)) and not mode.endswith("MODE_ECB"):
            results.append(FIXED_IV)
        return results

    if any(matches(name, mode) for mode in ("modes.CBC", "modes.CFB", "modes.OFB", "modes.CTR", "modes.GCM")):
        first = call.args[0] if call.args else None
        if first is not None and isinstance(names.value(first), (bytes, str)):
            results.append(FIXED_IV)
        return results

    if matches(name, "hmac.new") or matches(name, "hmac.digest"):
        digest = argument(call, "digestmod" if matches(name, "hmac.new") else "digest", 2)
        text = (names.full(digest) if digest is not None else "") or str(names.value(digest) or "")
        algorithm = text.lower().replace("-", "").removeprefix("hashlib.")
        if algorithm == "md5":
            return [HMAC_MD5]
        return [STRONG_HASH] if algorithm in STRONG_DIGESTS else []

    if matches(name, "hashlib.pbkdf2_hmac") or matches(name, "PBKDF2HMAC"):
        salt, iterations = argument(call, "salt", 2), names.value(argument(call, "iterations", 3))
        if salt is not None and isinstance(names.value(salt), (bytes, str)):
            results.append(FIXED_SALT)
        if isinstance(iterations, int):
            results.append(FEW_ITERATIONS if iterations < MIN_ITERATIONS else STRONG_KDF)
        return results

    for key, result in CALLS.items():
        if not matches(name, key):
            continue
        if result in (MD5, SHA1) and argument(call, "usedforsecurity") is not None \
                and names.value(argument(call, "usedforsecurity")) is False:
            return []
        if result is STRONG_HASH and name in FAST_HASHES and call.args and mentions(call.args[0], PASSWORD_WORDS):
            result = FAST_PASSWORD_HASH
        if result in (MD5, SHA1) and call.args and mentions(call.args[0], PASSWORD_WORDS):
            result = FAST_PASSWORD_HASH
        if key in KEY_SIZE_ARGUMENT:
            keyword, position = KEY_SIZE_ARGUMENT[key]
            size = names.value(argument(call, keyword, position))
            if isinstance(size, int) and size < 2048:
                result = SHORT_KEY
            if isinstance(size, int):
                result = _with_bits(result, size)
        elif key in ("ec.generate_private_key", "ECC.generate"):
            curve_arg = argument(call, "curve", 0)
            curve_name = dotted(curve_arg.func).rsplit(".", 1)[-1].lower() if isinstance(curve_arg, ast.Call) else None
            if curve_name is None and isinstance(names.value(curve_arg), str):
                curve_name = names.value(curve_arg).lower().replace("-", "")
            if curve_name in CURVE_BITS:
                result = _with_bits(result, CURVE_BITS[curve_name])
        results.append(result)
        return results
    return results


def find_crypto(tree, names=None):
    names = names or Names(tree)
    findings = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            findings += [(node.lineno, *result) for result in check_call(node, names)]
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            modules = [a.name for a in node.names] if isinstance(node, ast.Import) else [node.module or ""]
            if any(m.split(".")[0] in PQ_MODULES for m in modules) and not getattr(node, "level", 0):
                findings.append((node.lineno, *POST_QUANTUM))
    return findings
