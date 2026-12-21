"""Result types shared by every detector, the scanner, the reports and the window."""
from dataclasses import dataclass, field
from typing import NamedTuple

# most urgent first
LEVELS = ("KNOWN MALWARE", "SUSPICIOUS", "WEAK NOW", "QUANTUM RISK", "STRONG")


class Finding(NamedTuple):
    # While a detector is working, `line` is a byte position in the file.
    # The scanner turns it into a line of the text that is shown.
    line: int
    label: str
    advice: str
    rule: str = ""      # stable id, for example "malware.inject"
    tags: tuple = ()    # MITRE ATT&CK (T....) or CWE-... ids
    weight: int = 0     # malware risk points, only used by SUSPICIOUS findings


VERDICTS = ((75, "likely malicious"), (50, "high risk"), (25, "worth a close look"),
            (1, "low risk"), (0, "nothing found"))


def malware_score(findings):
    """0 to 100. Independent weak signs add up (noisy-OR) and can never pass 100.
    shortcut: weights are hand-set estimates, not measured; calibrate them on a real sample set."""
    if any(f.label == "KNOWN MALWARE" for f in findings):
        return 100
    strongest = {}
    for f in findings:
        if f.label == "SUSPICIOUS" and f.weight:
            key = f.rule or id(f)  # the same rule firing ten times counts once
            strongest[key] = max(strongest.get(key, 0), f.weight)
    clear = 1.0
    for weight in strongest.values():
        clear *= 1 - min(weight, 95) / 100
    return round(100 * (1 - clear))


def verdict(score):
    return next(word for floor, word in VERDICTS if score >= floor)


@dataclass
class Report:
    path: str
    code: str = ""                                    # what the window shows
    findings: list = field(default_factory=list)      # sorted Finding list, line = line of `code`
    notes: list = field(default_factory=list)         # what was NOT checked
    kind: str = "file"                                # pe, elf, zip, pdf, ole, script, text, binary...
    size: int = 0
    sha256: str = ""
    imphash: str = ""
    error: str = ""
    seconds: float = 0.0                              # how long reading and checking took, for finding what is slow
    safe: bool = False                                # the person marked this fingerprint as safe; findings are still kept

    @property
    def score(self):
        return malware_score(self.findings)

    @property
    def verdict(self):
        return verdict(self.score)

    @property
    def problems(self):
        return sum(f.label != "STRONG" for f in self.findings)

    def counts(self):
        return {label: sum(f.label == label for f in self.findings) for label in LEVELS}
