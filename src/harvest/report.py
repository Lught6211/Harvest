"""Machine-readable results: JSON, and SARIF 2.1.0 (the format GitHub code scanning reads)."""
import json
import os
import re

from harvest import __version__
from harvest.model import LEVELS

SARIF_LEVEL = {"KNOWN MALWARE": "error", "WEAK NOW": "error", "SUSPICIOUS": "warning", "QUANTUM RISK": "note"}
SEVERITY = {"KNOWN MALWARE": "9.5", "WEAK NOW": "7.5", "SUSPICIOUS": "5.5", "QUANTUM RISK": "3.0"}
LINE_KINDS = {"text"}  # for other kinds a "line" is a line of Harvest's own summary view, not of the file


def relative(path, root):
    base = root if os.path.isdir(root) else os.path.dirname(root) or "."
    try:
        return os.path.relpath(path, base).replace(os.sep, "/")
    except ValueError:  # another drive on Windows
        return str(path).replace(os.sep, "/")


def uri(path, root):
    """The path as a URI reference. SARIF wants a real URI: everything but A-Z a-z 0-9 - . _ ~ / becomes %XX."""
    return re.sub(rb"[^A-Za-z0-9._~/-]", lambda m: b"%%%02X" % m.group()[0], relative(path, root).encode("utf-8", "surrogatepass")).decode("ascii")


def summary(reports):
    counts = {label: 0 for label in LEVELS}
    for r in reports:
        for f in r.findings:
            counts[f.label] += 1
    worst = max(reports, key=lambda r: r.score, default=None)
    return {"files": len(reports), "problems": sum(n for label, n in counts.items() if label != "STRONG"),
            "by_level": counts, "highest_risk": worst.score if worst else 0}


def to_json(reports, root="."):
    files = []
    for r in reports:
        if not (r.findings or r.error):
            continue
        files.append({"path": relative(r.path, root), "kind": r.kind, "size": r.size, "sha256": r.sha256,
                      "imphash": r.imphash, "marked_safe_by_user": r.safe, "risk_score": r.score, "verdict": r.verdict, "notes": r.notes,
                      "findings": [{"line": f.line, "level": f.label, "rule": f.rule, "message": f.advice,
                                    "tags": list(f.tags), "weight": f.weight} for f in r.findings]})
    return json.dumps({"tool": "Harvest", "version": __version__, "summary": summary(reports), "files": files}, indent=2)


QUANTUM_FAMILY = {"py.rsa": "RSA", "crypto.rsa": "RSA", "cert.rsa-key": "RSA",
                  "py.ec": "Elliptic curve (ECDH/ECDSA)", "crypto.ec": "Elliptic curve (ECDH/ECDSA)", "cert.ec-key": "Elliptic curve (ECDH/ECDSA)",
                  "py.dsa": "DSA/ECDSA signature",
                  "py.dh": "Diffie-Hellman", "crypto.dh": "Diffie-Hellman",
                  "cert.ed25519": "Ed25519 signature"}
QUANTUM_REPLACEMENT = {"RSA": "ML-KEM (key exchange) or ML-DSA (signatures)",
                       "Elliptic curve (ECDH/ECDSA)": "ML-KEM (key exchange) or ML-DSA (signatures)",
                       "DSA/ECDSA signature": "ML-DSA", "Diffie-Hellman": "ML-KEM", "Ed25519 signature": "ML-DSA"}
MAX_SPOTS_SHOWN = 20


def to_quantum_report(reports, root="."):
    """A standalone migration checklist: every quantum-risk algorithm found, grouped by family, with where it is
    and what NIST-standardised post-quantum algorithm to move to. Separate from the malware score on purpose --
    this is safe today, not an emergency, and is planning material rather than a finding to fix now."""
    by_family = {}
    for r in reports:
        for f in r.findings:
            if f.label == "QUANTUM RISK":
                by_family.setdefault(QUANTUM_FAMILY.get(f.rule, f.rule or "Other"), []).append((relative(r.path, root), f.line))
    total = sum(len(spots) for spots in by_family.values())
    lines = ["QUANTUM-RISK MIGRATION REPORT", "",
             "Every algorithm here is safe against today's computers; a future quantum computer could break it.",
             "Not an emergency -- plan the replacement, starting with anything that must stay secret for years.", ""]
    if not total:
        lines.append("No quantum-risk cryptography found.")
        return "\n".join(lines)
    for family in sorted(by_family, key=lambda name: -len(by_family[name])):
        spots = sorted(by_family[family])
        files = {path for path, _ in spots}
        lines.append(f"{family} -- {len(spots)} spot(s) in {len(files)} file(s)")
        lines.append(f"  replace with: {QUANTUM_REPLACEMENT.get(family, 'a post-quantum algorithm')}")
        for path, line in spots[:MAX_SPOTS_SHOWN]:
            lines.append(f"    {path}:{line}")
        if len(spots) > MAX_SPOTS_SHOWN:
            lines.append(f"    ... and {len(spots) - MAX_SPOTS_SHOWN} more")
        lines.append("")
    all_files = {path for spots in by_family.values() for path, _ in spots}
    lines.append(f"TOTAL: {total} spot(s) across {len(all_files)} file(s), {len(by_family)} algorithm famil{'y' if len(by_family) == 1 else 'ies'}")
    return "\n".join(lines)


def to_sarif(reports, root="."):
    rules, results = {}, []
    for r in reports:
        for f in r.findings:
            if f.label == "STRONG":
                continue
            rule_id = f.rule or "harvest.finding"
            rules.setdefault(rule_id, {
                "id": rule_id, "shortDescription": {"text": f.advice},
                "defaultConfiguration": {"level": SARIF_LEVEL[f.label]},
                "properties": {"tags": ["security", *f.tags], "security-severity": SEVERITY[f.label]}})
            line = f.line if r.kind in LINE_KINDS else 1
            results.append({"ruleId": rule_id, "level": SARIF_LEVEL[f.label], "message": {"text": f.advice},
                            "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri(r.path, root)},
                                                                "region": {"startLine": max(line, 1)}}}]})
    run = {"tool": {"driver": {"name": "Harvest", "version": __version__,
                               "informationUri": "https://github.com/Lught6211/Harvest", "rules": list(rules.values())}},
           "results": results}
    return json.dumps({"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0", "runs": [run]}, indent=2)
