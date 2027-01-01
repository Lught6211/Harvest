"""report.to_quantum_report: the standalone quantum-risk migration checklist."""
import unittest

from harvest.model import Finding, Report
from harvest.report import to_quantum_report


def quantum(rule, line=1):
    return Finding(line, "QUANTUM RISK", "...", rule, (), 0)


class QuantumReport(unittest.TestCase):
    def test_nothing_found(self):
        report = to_quantum_report([Report(path="a.py", findings=[Finding(1, "STRONG", "fine", "py.sha2")])])
        self.assertIn("No quantum-risk cryptography found.", report)

    def test_groups_by_algorithm_family_and_suggests_a_replacement(self):
        reports = [
            Report(path="a.py", findings=[quantum("py.rsa", 3), quantum("py.ec", 7)]),
            Report(path="b.py", findings=[quantum("py.rsa", 1)]),
            Report(path="cert.pem", findings=[quantum("cert.rsa-key")]),
        ]
        text = to_quantum_report(reports, root=".")
        self.assertIn("RSA -- 3 spot(s) in 3 file(s)", text)
        self.assertIn("replace with: ML-KEM (key exchange) or ML-DSA (signatures)", text)
        self.assertIn("a.py:3", text)
        self.assertIn("b.py:1", text)
        self.assertIn("Elliptic curve (ECDH/ECDSA) -- 1 spot(s) in 1 file(s)", text)
        self.assertIn("TOTAL: 4 spot(s) across 3 file(s), 2 algorithm families", text)

    def test_other_labels_are_not_counted(self):
        reports = [Report(path="a.py", findings=[Finding(1, "WEAK NOW", "...", "py.md5"),
                                                  Finding(1, "SUSPICIOUS", "...", "malware.inject", (), 40)])]
        self.assertIn("No quantum-risk cryptography found.", to_quantum_report(reports))

    def test_an_unmapped_rule_falls_back_to_its_own_name(self):
        reports = [Report(path="a.java", findings=[quantum("java.some-future-rule")])]
        text = to_quantum_report(reports)
        self.assertIn("java.some-future-rule -- 1 spot(s) in 1 file(s)", text)
        self.assertIn("replace with: a post-quantum algorithm", text)

    def test_a_huge_number_of_spots_is_truncated(self):
        findings = [quantum("py.rsa", i) for i in range(1, 31)]
        text = to_quantum_report([Report(path="a.py", findings=findings)])
        self.assertIn("... and 10 more", text)
        self.assertNotIn("a.py:30", text)


if __name__ == "__main__":
    unittest.main()
