"""Command line: harvest <file or folder> [--format text|json|sarif] [--fail-on weak] [--top 30]"""
import argparse
import os
import sys
import time
from pathlib import Path

from harvest import __version__, cache, scanner
from harvest.detectors.util import printable
from harvest.report import summary, to_json, to_quantum_report, to_quantum_sbom, to_sarif
from harvest.scanner import scan_all, walk

FAIL_LEVELS = {"malware": ("KNOWN MALWARE",), "weak": ("KNOWN MALWARE", "WEAK NOW"),
               "quantum": ("KNOWN MALWARE", "WEAK NOW", "QUANTUM RISK")}
MALWARE_RISK = 50  # a risk score at or above this counts as malware for --fail-on


def scan(root, skip):
    reports = []
    for path, report in scan_all(walk(root, skip), cache.stamp()):
        if len(reports) % 100 == 99 and sys.stderr.isatty():
            print(f"\r{len(reports) + 1:,} files done, now at {printable(path, 0)[-60:]:<60}", end="", file=sys.stderr, flush=True)
        if report.error:
            skip(path, report.error)
        else:
            reports.append(report)
    return sorted(reports, key=lambda r: r.path)


def render_text(reports, skipped):
    lines = []
    for r in reports:
        for f in r.findings:
            if f.label != "STRONG":
                extra = f"  ({', '.join(filter(None, (f.rule, *f.tags)))})" if f.rule else ""
                lines.append(f"{printable(r.path, 0)}:{f.line}  [{f.label}]  {f.advice}{extra}")
    info = summary(reports)
    lines += [f"SKIPPED {printable(path, 0)}: {reason}" for path, reason in skipped]
    strong = info["by_level"]["STRONG"]
    lines.append(f"{info['problems']} finding(s) in {info['files']} file(s), {len(skipped)} skipped")
    lines.append(f"crypto: {info['by_level']['WEAK NOW']} weak now, {info['by_level']['QUANTUM RISK']} quantum risk, "
                 f"{strong} good. highest malware risk: {info['highest_risk']}/100")
    return "\n".join(lines)


def render_top(reports, skipped, count):
    """The files with the highest malware risk, with the rules that fired. For checking a big clean folder for false alarms."""
    ranked = sorted((r for r in reports if r.score), key=lambda r: (-r.score, r.path))[:count]
    lines = []
    for r in ranked:
        rules = sorted({f.rule for f in r.findings if f.label in ("SUSPICIOUS", "KNOWN MALWARE") and f.rule})
        lines.append(f"{r.score:3d}  {printable(r.path, 0)}  {r.kind}  {', '.join(rules)}")
    lines.append(f"{len(ranked)} of {len(reports)} scanned file(s) shown, {sum(bool(r.score) for r in reports)} with a malware risk above 0, "
                 f"{len(skipped)} skipped")
    return "\n".join(lines)


def render_slowest(reports, count):
    """The files that took longest, to find what makes a scan slow."""
    lines = [f"{r.seconds:7.2f} s  {r.size / 1e6:8.1f} MB  {r.kind:8}  {printable(r.path, 0)}"
             for r in sorted(reports, key=lambda r: -r.seconds)[:count]]
    total = sum(r.seconds for r in reports)
    return "\n".join(lines + [f"{len(reports)} file(s), {total:.1f} s of work in total"])


def should_fail(reports, level):
    if level == "never":
        return False
    wanted = FAIL_LEVELS[level]
    return any(f.label in wanted for r in reports for f in r.findings) or any(r.score >= MALWARE_RISK for r in reports)


def main(argv=None):
    parser = argparse.ArgumentParser(prog="harvest", description="Check files for weak cryptography, insecure code and malware. "
                                     "Reads files; never runs them.")
    parser.add_argument("path", nargs="?", default=".", help="file or folder (default: current folder)")
    parser.add_argument("--format", choices=("text", "json", "sarif", "quantum", "quantum-sbom"), default="text",
                        help="'quantum' is a standalone migration checklist for quantum-risk cryptography, grouped by algorithm; "
                        "'quantum-sbom' is the same data as a CycloneDX-shaped cryptographic bill of materials")
    parser.add_argument("-o", "--output", help="write the result to this file instead of the screen")
    parser.add_argument("--fail-on", choices=("never", *FAIL_LEVELS), default="never",
                        help="exit with 1 when something at this level or worse is found (for CI)")
    parser.add_argument("--top", type=int, metavar="N", help="list only the N files with the highest malware risk, with rule names")
    parser.add_argument("--slowest", type=int, metavar="N", help="list the N files that took longest to check, then exit")
    parser.add_argument("--no-yara", action="store_true", help="skip the YARA rules (much faster on big folders)")
    parser.add_argument("--version", action="version", version=f"harvest {__version__}")
    args = parser.parse_args(argv)

    if args.no_yara:
        os.environ["HARVEST_NO_YARA"] = "1"  # worker processes inherit it
    root = Path(args.path)
    if not root.exists():
        print(f"Path not found: {printable(args.path, 0)}", file=sys.stderr)
        return 2
    skipped, began = [], time.perf_counter()
    try:
        reports = scan(root, lambda path, reason: skipped.append((path, reason)))
    except KeyboardInterrupt:
        print("\nStopped.", file=sys.stderr)
        return 130
    if sys.stderr.isatty():
        spent = time.perf_counter() - began
        print(f"{len(reports)} file(s) in {spent:.0f} s ({len(reports) / max(spent, 0.001):.1f} files/s), "
              f"up to {scanner.default_workers()} worker process(es), YARA {'off' if os.environ.get('HARVEST_NO_YARA') else 'on'}", file=sys.stderr)
    if scanner.fell_back:
        print(f"Note: {scanner.fell_back}.", file=sys.stderr)
    if sys.stderr.isatty():
        print(file=sys.stderr)
    text = {"text": lambda: render_top(reports, skipped, args.top) if args.top else render_slowest(reports, args.slowest) if args.slowest else render_text(reports, skipped), "json": lambda: to_json(reports, root),
            "sarif": lambda: to_sarif(reports, root), "quantum": lambda: to_quantum_report(reports, root),
            "quantum-sbom": lambda: to_quantum_sbom(reports, root)}[args.format]()
    if args.output:
        try:
            Path(args.output).write_text(text + "\n", encoding="utf-8")
        except OSError as error:
            print(f"Could not write {printable(args.output, 0)}: {type(error).__name__}", file=sys.stderr)
            return 2
    else:
        print(text)
    return 1 if should_fail(reports, args.fail_on) else 0


if __name__ == "__main__":
    sys.exit(main())
