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
# NIST's draft transition timeline (SP 800-131A Rev.3 / CNSA 2.0): these algorithms are slated to be
# deprioritized after 2030 and disallowed after 2035. Not yet final -- a hedge, not a guarantee.
NIST_DEADLINE = {family: "NIST draft guidance: deprioritize after 2030, disallow after 2035 (SP 800-131A Rev.3 / CNSA 2.0)"
                 for family in ("RSA", "Elliptic curve (ECDH/ECDSA)", "DSA/ECDSA signature", "Diffie-Hellman")}
SENSITIVE_MARKERS = ("cert", "key", "pem", "pfx", "p12", "secret", "credential", "id_rsa", "signing", "prod")
MAX_SPOTS_SHOWN = 20


def _bits(tags):
    """The key/curve size carried in a finding's tags as "bits:N" (see detectors/crypto.py), or None if unknown."""
    return next((int(t[5:]) for t in tags if t.startswith("bits:")), None)


def _sensitive(path):
    """shortcut: filename/path keyword heuristic, not real data-flow -- flags likely long-lived-secret material
    (certs, keys, prod config) so it's triaged first; a false negative just loses the priority boost, not the finding."""
    lower = path.lower()
    return any(marker in lower for marker in SENSITIVE_MARKERS)


def to_quantum_report(reports, root="."):
    """A standalone migration checklist: every quantum-risk algorithm found, grouped by family, with where it is
    and what NIST-standardised post-quantum algorithm to move to. Separate from the malware score on purpose --
    this is safe today, not an emergency, and is planning material rather than a finding to fix now.
    Within each family, spots touching likely long-lived secrets are listed first, then by key/curve size
    (smaller breaks sooner), where either is known."""
    by_family = {}
    for r in reports:
        for f in r.findings:
            if f.label == "QUANTUM RISK":
                path = relative(r.path, root)
                family = QUANTUM_FAMILY.get(f.rule, f.rule or "Other")
                by_family.setdefault(family, []).append((path, f.line, _bits(f.tags), _sensitive(path)))
    total = sum(len(spots) for spots in by_family.values())
    lines = ["QUANTUM-RISK MIGRATION REPORT", "",
             "Every algorithm here is safe against today's computers; a future quantum computer could break it.",
             "Not an emergency -- plan the replacement, starting with anything that must stay secret for years.", ""]
    if not total:
        lines.append("No quantum-risk cryptography found.")
        return "\n".join(lines)
    for family in sorted(by_family, key=lambda name: -len(by_family[name])):
        spots = sorted(by_family[family], key=lambda s: (not s[3], s[2] if s[2] is not None else 1 << 30, s[0], s[1]))
        files = {path for path, *_ in spots}
        lines.append(f"{family} -- {len(spots)} spot(s) in {len(files)} file(s)")
        lines.append(f"  replace with: {QUANTUM_REPLACEMENT.get(family, 'a post-quantum algorithm')}")
        if family in NIST_DEADLINE:
            lines.append(f"  timeline: {NIST_DEADLINE[family]}")
        for path, line, bits, sensitive in spots[:MAX_SPOTS_SHOWN]:
            marks = [m for m in (f"{bits}-bit" if bits else "", "sensitive path" if sensitive else "") if m]
            lines.append(f"    {path}:{line}" + (f"  ({', '.join(marks)})" if marks else ""))
        if len(spots) > MAX_SPOTS_SHOWN:
            lines.append(f"    ... and {len(spots) - MAX_SPOTS_SHOWN} more")
        lines.append("")
    all_files = {path for spots in by_family.values() for path, *_ in spots}
    lines.append(f"TOTAL: {total} spot(s) across {len(all_files)} file(s), {len(by_family)} algorithm famil{'y' if len(by_family) == 1 else 'ies'}")
    return "\n".join(lines)


def to_quantum_sbom(reports, root="."):
    """A CycloneDX-shaped cryptographic bill of materials: one cryptographic-asset component per quantum-risk
    finding, in CycloneDX's crypto-asset shape (bomFormat/cryptoProperties). Hand-written from the public spec,
    not checked against CycloneDX's schema validator -- run it through one before feeding a strict consumer."""
    components = []
    for r in reports:
        for f in r.findings:
            if f.label != "QUANTUM RISK":
                continue
            bits = _bits(f.tags)
            components.append({
                "type": "cryptographic-asset",
                "name": QUANTUM_FAMILY.get(f.rule, f.rule or "Other"),
                "cryptoProperties": {"assetType": "algorithm",
                                     "algorithmProperties": {"primitive": "unknown", "nistQuantumSecurityLevel": 0,
                                                             **({"parameterSetIdentifier": str(bits)} if bits else {})}},
                "evidence": {"occurrences": [{"location": f"{relative(r.path, root)}:{f.line}"}]},
            })
    return json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "components": components}, indent=2)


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
