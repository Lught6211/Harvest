"""Hard test files with an answer key. Run: python tools/challenge.py
A !tag marks a line that SHOULD be flagged. Untagged lines should not be.
The files are inert: the "suspicious" ones are plain text lists of names."""
import re
from pathlib import Path

from harvest.scanner import analyze

LABELS = {"weak": "WEAK NOW", "quantum": "QUANTUM RISK", "strong": "STRONG", "suspicious": "SUSPICIOUS"}

FILES = {
"payment_service.py": '''"""Payment backend. Old notes mention hashlib.md5 and RSA.generate(1024)."""
import hashlib, hmac, os
import hashlib as hl
from hashlib import sha1 as quick_digest
from Crypto.Cipher import AES
from cryptography.hazmat.primitives.asymmetric import rsa, ec, x25519
from cryptography.hazmat.primitives.ciphers import algorithms
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

TOKEN_URL = "https://pay.example.com/oauth/token"
API_KEY = os.environ.get("API_KEY")
AWS_SECRET_ACCESS_KEY = "fake-value-for-testing"  # !weak
DEFAULTS = {"timeout": 30, "password": "changeme-fake"}  # !weak
LEGACY_BITS = 1024


class Payments:
    def __init__(self, client):
        client.login(user="svc", password="fake-hunter2")  # !weak
        self.signing = rsa.generate_private_key(65537, 4096)  # !quantum
        self.old = rsa.generate_private_key(65537, LEGACY_BITS)  # !weak
        self.curve = ec.generate_private_key(ec.SECP384R1())  # !quantum
        self.session = x25519.X25519PrivateKey.generate()  # !quantum

    def cache_key(self, data):
        return hashlib.md5(data, usedforsecurity=False).hexdigest()

    def receipt(self, data):
        return quick_digest(data).hexdigest()  # !weak

    def legacy(self, data):
        pick = hashlib.sha1
        first = pick(data)  # !weak
        second = getattr(hashlib, "md5")(data)  # !weak
        return first, second, hl.new(name="MD5", data=data)  # !weak

    def webhook(self, key, body):
        return hmac.new(key, body, hashlib.sha256).hexdigest()  # !strong

    def seal(self, key, nonce, card):
        return AESGCM(key).encrypt(nonce, card, None)  # !strong

    def archive(self, key):
        return AES.new(key, AES.MODE_ECB)  # !weak

    def mainframe(self, key):
        return algorithms.TripleDES(key)  # !weak
''',
"LegacyAuth.java": '''class LegacyAuth {
  void run() throws Exception {
    MessageDigest.getInstance("MD5");                  // !weak
    MessageDigest.getInstance("SHA-1");                // !weak
    MessageDigest.getInstance("SHA-256");              // !strong
    Cipher.getInstance("DESede/CBC/PKCS5Padding");     // !weak
    KeyPairGenerator.getInstance("RSA");               // !quantum
    KeyPairGenerator.getInstance("EC");                // !quantum
  }
}
''',
"server.js": '''// We removed createHash('md5') in version 2.
const etag = crypto.createHash("sha256").update(body);      // !strong
const sig = crypto.createHash('sha1').update(body);         // !weak
const box = crypto.createCipheriv("aes-256-gcm", key, iv);  // !strong
const pair = crypto.generateKeyPairSync("rsa", opts);       // !quantum
''',
"strings_dump.txt": '''kernel32.dll VirtualAllocEx WriteProcessMemory CreateRemoteThread  !suspicious
user32.dll GetAsyncKeyState wininet.dll HttpSendRequest  !suspicious
urlmon.dll URLDownloadToFile shell32.dll ShellExecute  !suspicious
cmd.exe /c vssadmin delete shadows /all  !suspicious
''',
"hidden_command.txt": '''"vss" & "admin del" & "ete shad" & "ows"  !suspicious
''',
"debugging_textbook.txt": '''Chapter 9. Debuggers call VirtualAllocEx, then WriteProcessMemory, then CreateRemoteThread.
''',
}


def main():
    folder = Path(__file__).parents[1] / "samples" / "challenge"
    folder.mkdir(parents=True, exist_ok=True)
    found_total = expected_total = false_total = 0
    for name, text in FILES.items():
        path = folder / name
        path.write_text(text)
        lines = text.split("\n")
        expected = {(number, LABELS[tag]) for number, line in enumerate(lines, 1)
                    for tag in re.findall(r"!(weak|quantum|strong|suspicious)\b", line)}
        got = {(f.line, f.label) for f in analyze(path, path.read_bytes()).findings}
        for number, label in sorted(expected - got):
            print(f"MISSED       {name}:{number}  {label}  {lines[number - 1].strip()[:60]}")
        for number, label in sorted(got - expected):
            print(f"FALSE ALARM  {name}:{number}  {label}  {lines[number - 1].strip()[:60]}")
        found_total += len(expected & got)
        expected_total += len(expected)
        false_total += len(got - expected)
    print(f"\nScore: found {found_total} of {expected_total}, {false_total} false alarm(s)")
    return found_total, expected_total, false_total


if __name__ == "__main__":
    main()
