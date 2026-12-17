"""Searches non-Python files for known crypto names. A name is a hint, not proof of use."""
import re

MAX_FINDINGS = 500

SIGNATURES = [
    (rb"MD5CryptoServiceProvider|EVP_md5|MD5_Init|MD5\.Create\b|createHash\(['\"]md5|getInstance\(\"MD5",
     "WEAK NOW", "Possible MD5 use"),
    (rb"SHA1CryptoServiceProvider|SHA1Managed|EVP_sha1|SHA1_Init|SHA1\.Create\b|createHash\(['\"]sha1|getInstance\(\"SHA-?1\"",
     "WEAK NOW", "Possible SHA-1 use"),
    (rb"TripleDESCryptoServiceProvider|DESCryptoServiceProvider|EVP_des_|getInstance\(\"DES",
     "WEAK NOW", "Possible DES or 3DES use"),
    (rb"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----",
     "WEAK NOW", "Private key stored in the file"),
    (rb"RSACryptoServiceProvider|RSA_generate_key|EVP_PKEY_RSA|RSA\.Create\b",
     "QUANTUM RISK", "Possible RSA use"),
    (rb"ECDsaCng|ECDiffieHellman|EC_KEY_generate_key|ECDSA_sign|ECDH_compute_key",
     "QUANTUM RISK", "Possible elliptic-curve use"),
    (rb"EVP_sha(?:256|384|512)|SHA(?:256|384|512)(?:CryptoServiceProvider|Managed|\.Create\b)|createHash\(['\"]sha(?:256|384|512)",
     "STRONG", "Possible SHA-2 use"),
    (rb"EVP_aes_(?:128|192|256)_gcm|EVP_chacha20_poly1305|AesGcm\b|createCipheriv\(['\"](?:aes-(?:128|192|256)-gcm|chacha20-poly1305)",
     "STRONG", "Possible strong encryption use"),
]


def read_signatures(data, extra=()):
    """Return (text to show, findings). A finding's line number points into that text."""
    is_text = b"\x00" not in data[:8192]
    if is_text:
        data = data.replace(b"\r\n", b"\n")
    found = [(m.start(), label, advice)
             for pattern, label, advice in SIGNATURES
             for m in re.finditer(pattern, data)]
    # malware hits go in first so the limit can never drop them
    hits = sorted([*extra, *sorted(found)][:MAX_FINDINGS])
    if is_text:
        return (data.decode("utf-8", "replace"),
                [(data.count(b"\n", 0, at) + 1, label, advice) for at, label, advice in hits])
    lines, findings = [], []
    for number, (at, label, advice) in enumerate(hits, 1):
        near = data[max(at - 16, 0):at + 48]
        lines.append(f"0x{at:08X}  " + "".join(chr(b) if 32 <= b < 127 else "." for b in near))
        findings.append((number, label, advice))
    return "\n".join(lines), findings
