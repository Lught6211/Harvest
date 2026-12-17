# Deliberately weak code for testing the scanner. Never use it for real.
import hashlib
from cryptography.hazmat.primitives.asymmetric import ec, rsa

db_password = "not-a-real-password"
digest = hashlib.md5(b"data").hexdigest()
checksum = hashlib.sha1(b"data").hexdigest()
rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
ec_key = ec.generate_private_key(ec.SECP256R1())
safe = hashlib.sha256(b"data").hexdigest()
