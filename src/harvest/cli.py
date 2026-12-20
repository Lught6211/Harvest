"""Command line: harvest <file or folder> [--format text|json|sarif] [--fail-on weak]"""
import argparse
import sys
from pathlib import Path

from harvest import __version__, cache
from harvest.detectors.util import printable
from harvest.report import summary, to_json, to_sarif
from harvest.scanner import read_file, walk

FAIL_LEVELS = {"malware": ("KNOWN MALWARE",), "weak": ("KNOWN MALWARE", "WEAK NOW"),
               "quantum": ("KNOWN MALWARE", "WEAK NOW", "QUANTUM RISK")}
MALWARE_RISK = 50  # a risk score at or above this counts as malware for --fail-on


def scan(root, skip):
    reports, stamp = [], cache.stamp()
    for path in walk(root, skip):
        report = read_file(path, stamp)
        if report.error:
            skip(path, report.error)
        else:
            reports.append(report)
    return reports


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


def should_fail(reports, level):
    if level == "never":
        return False
    wanted = FAIL_LEVELS[level]
    return any(f.label in wanted for r in reports for f in r.findings) or any(r.score >= MALWARE_RISK for r in reports)


def main(argv=None):
    parser = argparse.ArgumentParser(prog="harvest", description="Check files for weak cryptography, insecure code and malware. "
                                     "Reads files; never runs them.")
    parser.add_argument("path", nargs="?", default=".", help="file or folder (default: current folder)")
    parser.add_argument("--format", choices=("text", "json", "sarif"), default="text")
    parser.add_argument("-o", "--output", help="write the result to this file instead of the screen")
    parser.add_argument("--fail-on", choices=("never", *FAIL_LEVELS), default="never",
                        help="exit with 1 when something at this level or worse is found (for CI)")
    parser.add_argument("--version", action="version", version=f"harvest {__version__}")
    args = parser.parse_args(argv)

    root = Path(args.path)
    if not root.exists():
        print(f"Path not found: {printable(args.path, 0)}", file=sys.stderr)
        return 2
    skipped = []
    reports = scan(root, lambda path, reason: skipped.append((path, reason)))
    text = {"text": lambda: render_text(reports, skipped), "json": lambda: to_json(reports, root),
            "sarif": lambda: to_sarif(reports, root)}[args.format]()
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
