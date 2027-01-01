import ast
import unittest

from harvest.detectors.crypto import find_crypto
from harvest.detectors.hardcoded_secrets import find_secrets
from harvest.detectors.python_risks import find_risks
from harvest.detectors.pyast import Names


def rules(source):
    tree = ast.parse(source)
    names = Names(tree)
    return sorted(item[3] for item in find_crypto(tree, names) + find_risks(tree, names) + find_secrets(tree))


class Crypto(unittest.TestCase):
    def test_flagged(self):
        cases = {
            "import hashlib\nhashlib.md5(b'x')": "py.md5",
            "from hashlib import md5\nmd5(b'x')": "py.md5",
            "import hashlib as h\nh.sha1(b'x')": "py.sha1",
            "import hashlib\nhashlib.new('SHA-1')": "py.sha1",
            "import hashlib\npick = hashlib.sha1\npick(b'x')": "py.sha1",               # assigned name
            "import hashlib\ngetattr(hashlib, 'md5')(b'x')": "py.md5",                 # getattr
            "from Crypto.Cipher import DES\nDES.new(k)": "py.des",
            "from Crypto.Cipher import DES3\nDES3.new(k)": "py.3des",
            "from cryptography.hazmat.primitives.ciphers import algorithms\nalgorithms.TripleDES(k)": "py.3des",
            "from Crypto.Cipher import ARC4\nARC4.new(k)": "py.old-cipher",
            "from Crypto.Cipher import AES\nAES.new(k, AES.MODE_ECB)": "py.ecb",
            "from cryptography.hazmat.primitives.ciphers import modes\nmodes.ECB()": "py.ecb",
            "from cryptography.hazmat.primitives.ciphers import modes\nmodes.CBC(b'0000000000000000')": "py.fixed-iv",
            "rsa.generate_private_key(public_exponent=65537, key_size=1024)": "py.short-key",
            "BITS = 1024\nrsa.generate_private_key(65537, BITS)": "py.short-key",        # size kept in a variable
            "RSA.generate(1024)": "py.short-key",
            "dsa.generate_private_key(key_size=1024)": "py.short-key",
            "import hmac\nhmac.new(k, m, 'md5')": "py.hmac-md5",
            "import hashlib\nhashlib.sha256(password.encode())": "py.fast-password-hash",
            "import hashlib\nhashlib.md5(user.password)": "py.fast-password-hash",
            "import hashlib\nhashlib.pbkdf2_hmac('sha256', pw, os.urandom(16), 1000)": "py.few-iterations",
        }
        for source, rule in cases.items():
            self.assertEqual(rules(source), [rule], source)
        self.assertEqual(rules("import hashlib\nhashlib.pbkdf2_hmac('sha256', pw, b'salt', 1000)"), ["py.few-iterations", "py.fixed-salt"])

    def test_quantum(self):
        cases = {"rsa.generate_private_key(65537, 4096)": "py.rsa", "from Crypto.Cipher import AES\nRSA.generate(2048)": "py.rsa",
                 "from Crypto.PublicKey import ECC\nECC.generate(curve='P-256')": "py.ec",
                 "ed25519.Ed25519PrivateKey.generate()": "py.dsa", "x25519.X25519PrivateKey.generate()": "py.dh",
                 "dh.generate_parameters(generator=2, key_size=2048)": "py.dh"}
        for source, rule in cases.items():
            self.assertEqual(rules(source), [rule], source)

    def test_quantum_key_size_tag(self):
        """The quantum-risk migration report (report.py) ranks by this "bits:N" tag -- see crypto.py's _with_bits."""
        tree = ast.parse("rsa.generate_private_key(65537, 4096)")
        tags = [item[4] for item in find_crypto(tree, Names(tree)) if item[3] == "py.rsa"]
        self.assertEqual(tags, [("CWE-327", "bits:4096")])

        tree = ast.parse("from cryptography.hazmat.primitives.asymmetric import ec\nec.generate_private_key(ec.SECP384R1())")
        tags = [item[4] for item in find_crypto(tree, Names(tree)) if item[3] == "py.ec"]
        self.assertEqual(tags, [("bits:384",)])

        tree = ast.parse("ed25519.Ed25519PrivateKey.generate()")
        tags = [item[4] for item in find_crypto(tree, Names(tree)) if item[3] == "py.dsa"]
        self.assertEqual(tags, [()])  # no size argument to read -- no tag, not a wrong one

    def test_strong(self):
        cases = {"import hashlib\nhashlib.sha256(b'x')": ["py.sha2"], "import hashlib\nhashlib.new('sha512')": ["py.sha2"],
                 "from cryptography.hazmat.primitives.ciphers.aead import AESGCM\nAESGCM(k)": ["py.aead"],
                 "from Crypto.Cipher import AES\nAES.new(k, AES.MODE_GCM)": ["py.aead"],
                 "import hmac, hashlib\nhmac.new(k, m, hashlib.sha256)": ["py.sha2"],
                 "from cryptography.fernet import Fernet\nFernet(k)": ["py.aead"],
                 "import hashlib, os\nhashlib.pbkdf2_hmac('sha256', pw, os.urandom(16), 600000)": ["py.kdf"],
                 "import oqs\nx = oqs.KeyEncapsulation('ML-KEM-768')": ["py.post-quantum", "py.post-quantum"]}
        for source, expected in cases.items():
            self.assertEqual(rules(source), expected, source)

    def test_not_flagged(self):
        for source in ["import hashlib\nhashlib.md5(b'x', usedforsecurity=False)", "import hmac, hashlib\nhmac.new(k, m, hashlib.sha1)",
                       "hashlib = None", "def f(md5):\n    return md5(b'x')",  # a parameter called md5 is not hashlib.md5
                       "token_url = 'https://x'", "password_field = 'password'", "password = ''",
                       "import secrets\ntoken = secrets.token_hex(16)", "import random\nx = random.random()"]:
            self.assertEqual(rules(source), [], source)

    def test_name_assigned_twice_is_not_guessed(self):
        self.assertEqual(rules("import hashlib\npick = hashlib.md5\npick = hashlib.sha256\npick(b'x')"), [])


class Risks(unittest.TestCase):
    def test_flagged(self):
        cases = {
            "eval(x)": "py.eval", "exec(code)": "py.eval", "import os\nos.system('ls ' + d)": "py.shell",
            "import subprocess\nsubprocess.run(cmd, shell=True)": "py.shell",
            "import pickle\npickle.loads(d)": "py.deserialize", "import yaml\nyaml.load(s)": "py.yaml-load",
            "import yaml\nyaml.load(s, Loader=yaml.Loader)": "py.yaml-load",
            "cur.execute(f'SELECT * FROM t WHERE id={i}')": "py.sql-injection",
            "cur.execute('select * from t where a=' + a)": "py.sql-injection",
            "cur.execute('select * from t where a=%s' % a)": "py.sql-injection",
            "import tempfile\ntempfile.mktemp()": "py.mktemp", "app.run(debug=True)": "py.debug", "DEBUG = True": "py.debug",
            "import requests\nrequests.get(u, verify=False)": "py.tls-verify-off", "import ssl\nssl._create_unverified_context()": "py.tls-verify-off",
            "import ssl\nc.verify_mode = ssl.CERT_NONE": "py.tls-verify-off", "c.check_hostname = False": "py.tls-verify-off",
            "import ssl\nssl.PROTOCOL_TLSv1": "py.old-tls", "import os\nos.chmod(p, 0o777)": "py.chmod",
            "import jwt\njwt.decode(t, options={'verify_signature': False})": "py.jwt-unverified",
            "import random\ntoken = ''.join(random.choice('abc') for _ in range(8))": "py.weak-random",
        }
        for source, rule in cases.items():
            self.assertEqual(rules(source), [rule], source)

    def test_not_flagged(self):
        for source in ["eval('1+1')", "import os\nos.system('ls')", "import subprocess\nsubprocess.run(['ls', d])",
                       "import subprocess\nsubprocess.run('ls', shell=True)", "import yaml\nyaml.safe_load(s)",
                       "import yaml\nyaml.load(s, Loader=yaml.SafeLoader)", "cur.execute('select * from t where a=%s', (a,))",
                       "ex.execute(f'task {x}')", "import os\nos.chmod(p, 0o600)", "import jwt\njwt.decode(t, k, algorithms=['HS256'])"]:
            self.assertEqual(rules(source), [], source)


class Secrets(unittest.TestCase):
    def test_flagged(self):
        for source in ['API_KEY: str = "a"', 'f(password="a")', 'd = {"password": "a"}', 'SECRET = b"a"', 'c["token"] = "a"',
                       'self.SECRET_KEY = "a"', 'db_pwd = "a"', 'access_key = "a"']:
            self.assertEqual(rules(source), ["py.secret"], source)


if __name__ == "__main__":
    unittest.main()
