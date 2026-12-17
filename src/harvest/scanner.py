"""Crypto health check, v0.2. Reads Python source; never runs it."""
import ast
import os
import sys
from pathlib import Path

from harvest.detectors.crypto import find_crypto
from harvest.detectors.file_structure import check_file
from harvest.detectors.malware import find_malware
from harvest.detectors.hardcoded_secrets import find_secrets
from harvest.detectors.signatures import read_signatures

MAX_BYTES = 1_000_000
MAX_OTHER_BYTES = 20_000_000
SKIP_FOLDERS = {".venv", "venv", ".git", "site-packages"}


def scan_source(source):
    tree = ast.parse(source)
    return sorted(find_crypto(tree) + find_secrets(tree))


def is_python(path):
    return Path(path).suffix.lower() in (".py", ".pyw")


def size_limit(path):
    return MAX_BYTES if is_python(path) else MAX_OTHER_BYTES


def analyze(path, data):
    """Return (code to show, findings, whether the crypto check could read it)."""
    # malware positions are counted in the same line endings as the text that is shown
    original = data
    if b"\x00" not in data[:8192]:
        data = data.replace(b"\r\n", b"\n")
    bad = check_file(path, original) + find_malware(data)
    if original != data:
        bad += [hit for hit in find_malware(original) if hit[1] == "KNOWN MALWARE" and hit not in bad]
    if not is_python(path):
        code, findings = read_signatures(data, bad)
        return code, findings, True
    code = data.decode("utf-8-sig", "replace").replace("\r", "\n")
    findings = [(data.count(b"\n", 0, at) + 1, label, advice) for at, label, advice in bad]
    try:
        return code, sorted(findings + scan_source(data)), True
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return code, findings, False


def problems(findings):
    return sum(label != "STRONG" for _, label, _ in findings)


# most urgent first
ACTIONS = {
    "KNOWN MALWARE": "Do not open it. Delete it and run a full antivirus scan. If you already ran it, "
                     "disconnect from the internet and change your passwords from another device.",
    "SUSPICIOUS": "Do not run it until you know where it came from. Search its SHA-256 on virustotal.com.",
    "WEAK NOW": "Fix these first (see Advice). Change any password or key that is written in the file.",
    "QUANTUM RISK": "Not an emergency. Plan the replacement, starting with data that must stay secret for years.",
}


def recommend(findings):
    found = {label for _, label, _ in findings}
    steps = [f"{label}: {action}" for label, action in ACTIONS.items() if label in found]
    return "\n".join(steps) or "No action found. This does not prove the file is safe."


def read_file(path):
    """Return (code, findings, status) for one file."""
    try:
        if not Path(path).is_file():
            return "", [], "Not a file. Choose one file."
        if Path(path).stat().st_size > size_limit(path):
            return "", [], "Not scanned: file is too large."
        data = Path(path).read_bytes()
        code, findings, readable = analyze(path, data)
    except (OSError, MemoryError) as error:
        return "", [], f"Not scanned: {type(error).__name__}"
    status = f"{problems(findings)} problem(s), {len(findings) - problems(findings)} good. "
    if not readable:
        status += "Crypto NOT SCANNED: not readable Python."
    elif not is_python(path):
        status += "Name search only; packed or encrypted content is not checked."
    else:
        status += "No problems does not prove the file is safe."
    return code, findings, status


def safe(text):
    """Show control characters as text, so a file name cannot drive the terminal."""
    return "".join(c if c.isprintable() else repr(c)[1:-1] for c in str(text))


def python_files(root, on_error):
    if not root.is_dir():
        yield root
        return
    for folder, subfolders, files in os.walk(root, onerror=on_error):
        subfolders[:] = sorted(f for f in subfolders if f not in SKIP_FOLDERS)
        for name in sorted(files):
            if name.lower().endswith(".py"):
                yield Path(folder, name)


def main(target):
    root = Path(target)
    if not root.exists():
        sys.exit(f"Path not found: {safe(target)}")
    total = scanned = skipped = 0

    def skip(path, reason):
        nonlocal skipped
        skipped += 1
        print(f"SKIPPED {safe(path)}: {reason}")

    for path in python_files(root, lambda error: skip(error.filename, type(error).__name__)):
        try:
            if not path.is_file():
                skip(path, "not a normal file")
                continue
            if path.stat().st_size > size_limit(path):
                skip(path, "too large")
                continue
            _, findings, readable = analyze(path, path.read_bytes())
        except (OSError, MemoryError) as error:
            skip(path, type(error).__name__)
            continue
        if readable:
            scanned += 1
        else:
            skip(path, "crypto not checked, not readable Python")
        total += problems(findings)
        for line, label, advice in findings:
            print(f"{safe(path)}:{line}  [{label}]  {advice}")
    print(f"{total} finding(s) in {scanned} file(s), {skipped} skipped")


def cli():
    main(sys.argv[1] if len(sys.argv) > 1 else ".")


if __name__ == "__main__":
    cli()
