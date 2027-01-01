"""report.to_quantum_report: the standalone quantum-risk migration checklist."""
import json
import unittest

from harvest.model import Finding, Report
from harvest.report import to_quantum_report, to_quantum_sbom


def quantum(rule, line=1, tags=()):
    return Finding(line, "QUANTUM RISK", "...", rule, tags, 0)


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

    def test_nist_timeline_shown_for_mapped_families_only(self):
        text = to_quantum_report([Report(path="a.py", findings=[quantum("py.rsa"), quantum("java.some-future-rule", 2)])])
        self.assertIn("timeline: NIST draft guidance", text)
        self.assertEqual(text.count("timeline:"), 1)  # the unmapped family gets no timeline claim

    def test_key_size_and_sensitive_path_are_shown_and_sorted_first(self):
        reports = [Report(path="src/a.py", findings=[quantum("py.rsa", 1, ("bits:4096",)), quantum("py.rsa", 2, ("bits:1024",))]),
                   Report(path="config/id_rsa.pem", findings=[quantum("py.rsa", 3)])]
        text = to_quantum_report(reports)
        lines = [l for l in text.splitlines() if ":" in l and ("a.py" in l or "id_rsa" in l)]
        self.assertTrue(lines[0].startswith("    config/id_rsa.pem:3"))  # sensitive path first, even though size unknown
        self.assertIn("(sensitive path)", lines[0])
        self.assertIn("a.py:2  (1024-bit)", lines[1])  # smaller key before larger, once sensitivity ties
        self.assertIn("a.py:1  (4096-bit)", lines[2])

    def test_sbom_is_cyclonedx_shaped(self):
        reports = [Report(path="a.py", findings=[quantum("py.rsa", 3, ("bits:2048",))])]
        doc = json.loads(to_quantum_sbom(reports))
        self.assertEqual(doc["bomFormat"], "CycloneDX")
        component = doc["components"][0]
        self.assertEqual(component["type"], "cryptographic-asset")
        self.assertEqual(component["name"], "RSA")
        self.assertEqual(component["cryptoProperties"]["algorithmProperties"]["parameterSetIdentifier"], "2048")
        self.assertEqual(component["evidence"]["occurrences"][0]["location"], "a.py:3")

    def test_sbom_finds_nothing_quantum(self):
        doc = json.loads(to_quantum_sbom([Report(path="a.py", findings=[Finding(1, "STRONG", "fine", "py.sha2")])]))
        self.assertEqual(doc["components"], [])


if __name__ == "__main__":
    unittest.main()
