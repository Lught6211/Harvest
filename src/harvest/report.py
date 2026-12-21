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
