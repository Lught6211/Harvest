"""Creates harmless test files in samples. The .exe and .dll have a valid header but no real code (one `ret`), and only hold names as text."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from pebuilder import DATA, build_pe  # noqa: E402

samples = Path(__file__).parents[1] / "samples"
samples.mkdir(exist_ok=True)
(samples / "weak_sample.dll").write_bytes(build_pe(is_dll=True, extra=[(".rdata", b"MD5CryptoServiceProvider\x00ECDsaCng\x00", DATA)]))
(samples / "weak_sample.exe").write_bytes(build_pe(extra=[(".rdata", b"EVP_sha1\x00EVP_des_ede3_cbc\x00RSA_generate_key\x00", DATA)]))
(samples / "weak_sample.js").write_text("crypto.createHash('md5')\n")
(samples / "weak_sample.pem").write_text("-----BEGIN RSA PRIVATE KEY-----\nfake, not a key\n")
# only the names, as plain text: nothing here can run
(samples / "suspicious_sample.txt").write_text("VirtualAllocEx WriteProcessMemory CreateRemoteThread\n")
python_sample = samples / "weak_sample.py"
if not python_sample.exists():  # never overwrite your own edits
    python_sample.write_text("""# Deliberately weak code for testing the scanner. Never use it for real.
import hashlib
from cryptography.hazmat.primitives.asymmetric import ec, rsa

db_password = "not-a-real-password"
digest = hashlib.md5(b"data").hexdigest()
checksum = hashlib.sha1(b"data").hexdigest()
rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
ec_key = ec.generate_private_key(ec.SECP256R1())
safe = hashlib.sha256(b"data").hexdigest()
""")
print("Samples created")
