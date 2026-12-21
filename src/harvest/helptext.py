"""The words in the Help window. Kinds: h heading, p paragraph, b bullet, k (key, what it does), r (title, note, address)."""

AUTHOR = "Wan"

GUIDE = [
    ("h", "Getting started"),
    ("b", "Drop a file or a whole folder on the window, or use Open file / Open folder."),
    ("b", "The big number at the top right is the malware risk, 0 to 100. Coloured lines in the code are what was found."),
    ("b", "Click a finding in the table to jump to its line. The suggested fix is in the box beside the table."),
    ("b", "After a folder scan, the first row of the file list is the Scan summary: totals, the worst files and what to do next."),
    ("h", "What the levels mean"),
    ("k", ("known malware", "Matches a fingerprint you or a list taught it. Do not open the file.")),
    ("k", ("suspicious", "Behaves like malware, or is built like it. Check it before you trust it.")),
    ("k", ("weak now", "Broken or unsafe today. Fix this.")),
    ("k", ("quantum risk", "Safe today, but a future quantum computer breaks it. Plan to replace it.")),
    ("k", ("good", "Considered safe today. For quantum risk, good includes ML-KEM and ML-DSA.")),
    ("h", "The risk number"),
    ("p", "It adds up independent warning signs, so several weak signs together raise it. Under 25: low. 25 to 49: worth a close look. "
          "50 to 74: high. 75 and up: likely malicious. The weights are hand-set estimates: use the number to decide what to look at first, not as proof."),
    ("h", "False alarms and teaching it"),
    ("b", "Mark as safe: puts a tick on the file (and any copy with the same fingerprint). Nothing is hidden: every finding and the risk number stay visible, because you can be wrong. Press the button again to remove the mark, or delete its line in safe_hashes.txt. Known malware cannot be marked safe."),
    ("b", "Mark as malware: remembers the file's fingerprint (or only the selected lines) and the family fingerprint of its imports. Undo: delete the line in bad_hashes.txt."),
    ("b", "Import fingerprints: adds SHA-256 values from a text or CSV list."),
    ("b", "Files that are lists of detection rules (YARA, Sigma, Harvest's own rulebook) hold malware words on purpose. Their matches are shown but add no risk points."),
    ("h", "Sharing results"),
    ("b", "Export saves JSON, or SARIF for GitHub code scanning."),
    ("b", "Copy result copies names, fingerprint, risk and findings, never file contents."),
    ("b", "Copy for AI copies hashes, import names and short readable strings with passwords, tokens and URL logins removed. Read it before you paste it."),
    ("h", "What is checked"),
    ("p", "Python files are read by structure. Programs (.exe, .dll, .so) are checked for sections, imports and entry point. "
          "Hidden programs inside other files (plain, XOR, base64, hex) and inside zip files are unpacked in memory. "
          "Other languages, Dockerfiles, Terraform, Kubernetes and CI files get text-pattern checks, so a match is a hint, not proof. "
          "The notes under the file name say what was NOT checked."),
]

CONTROLS = [
    ("h", "Keyboard"),
    ("k", ("Ctrl+O", "Open a file")),
    ("k", ("Ctrl+Shift+O", "Open a folder")),
    ("k", ("Esc", "Stop a running scan, close Help, or clear the file filter")),
    ("k", ("Ctrl+B", "Show or hide the file list")),
    ("k", ("Ctrl+F", "Filter the file list by name")),
    ("k", ("F3 / Shift+F3", "Next / previous finding")),
    ("k", ("Ctrl + / Ctrl -", "Bigger / smaller code text (Ctrl+0 resets, Ctrl+mouse wheel works too)")),
    ("k", ("F1", "Open or close Help")),
    ("h", "Mouse"),
    ("k", ("Click a count", "Hide or show that level in the findings table")),
    ("k", ("Click a heading", "Sort the file list by name or by risk")),
    ("k", ("Right-click", "Copy a path or fingerprint, copy a finding, or open the folder of a file")),
    ("k", ("Drag a divider", "Resize the file list, the code area, and the suggested-fix box")),
    ("k", ("Hover a button", "Shows what it does")),
    ("h", "Remembered between runs"),
    ("p", "Window size, file list width, whether the list is shown, and the sort order. Stored in prefs.json beside the app. Nothing about your files is stored there."),
]

PURPOSE = [
    ("h", "What Harvest is for"),
    ("p", "Harvest is a desktop tool that reads files and tells you what could go wrong with them. Its main job is finding vulnerabilities and "
          "cryptography that is weak today, or that a future quantum computer will break. Its second job is spotting signs of malware."),
    ("h", "How it behaves"),
    ("b", "It only reads. It never runs a file, changes it, moves it, quarantines it or uploads it."),
    ("b", "The window and the scanner never use the network. Only the separate learning commands (update-advisories, --online) may."),
    ("b", "It recommends. Every finding comes with a suggested fix and a link to what it means."),
    ("h", "Know its limits"),
    ("b", "It is not an antivirus. Keep yours on."),
    ("b", "Python gets a deep structural check. Other languages get text patterns, so false alarms and misses are possible."),
    ("b", "Risk weights are hand-set estimates. A match is a reason to look closer, not proof."),
    ("b", "Test real malware only inside an isolated virtual machine: snapshot it, turn off the network, shared folders and clipboard, never open the samples, and revert afterwards."),
]

CREDITS = [
    ("h", "Credits"),
    ("p", f"Created and directed by {AUTHOR}: the idea, the design, what every feature should do, the testing on real Windows machines and virtual machines, "
          "and every decision about what ships."),
    ("h", "AI assistance"),
    ("p", "AI (Claude, made by Anthropic) was used as an assisting tool in this project. It wrote and reviewed the code, tests and documentation "
          f"to {AUTHOR}'s instructions. {AUTHOR} ran the results, reported what was wrong, and decided what to keep. "
          "The behaviour is checked by the test suite."),
    ("h", "References"),
    ("p", "The ideas, formats and standards Harvest builds on. Addresses are shown as text so you can copy them; Harvest never opens them."),
    ("r", ("MITRE ATT&CK", "technique ids (T1059 ...) on malware findings", "attack.mitre.org")),
    ("r", ("MITRE CWE", "weakness ids (CWE-327 ...) on vulnerability findings", "cwe.mitre.org")),
    ("r", ("NIST FIPS 203, 204, 205", "ML-KEM, ML-DSA and SLH-DSA, the post-quantum standards used for the \"good\" level", "csrc.nist.gov/pubs/fips/203/final")),
    ("r", ("NIST IR 8547 (draft)", "timeline for moving away from RSA and elliptic-curve cryptography", "csrc.nist.gov/pubs/ir/8547/ipd")),
    ("r", ("NSA CNSA 2.0", "quantum-resistant algorithm guidance for national security systems", "nsa.gov/Cybersecurity")),
    ("r", ("OSV", "open vulnerability database and format used for package advisories", "osv.dev")),
    ("r", ("YARA", "the rule language whose subset Harvest reads", "virustotal.github.io/yara")),
    ("r", ("SARIF 2.1.0", "the report format that Export writes for code-scanning tools", "docs.oasis-open.org/sarif/sarif/v2.1.0")),
    ("r", ("OWASP Top 10", "the web-application weaknesses behind many vulnerability rules", "owasp.org/Top10")),
    ("r", ("Microsoft PE format", "how Windows programs are laid out (sections, imports)", "learn.microsoft.com/windows/win32/debug/pe-format")),
    ("r", ("ECMA-335", ".NET metadata, read to check names inside .NET programs", "ecma-international.org/publications-and-standards/standards/ecma-335")),
    ("r", ("MS-CFB and MS-OVBA", "Office file and VBA macro formats, read to find auto-run macros", "learn.microsoft.com/openspecs/office_file_formats")),
    ("r", ("Trojan Source", "hidden text-direction characters in code (Boucher and Anderson, 2021)", "trojansource.codes")),
    ("r", ("Import hashing (imphash)", "grouping programs into families by their imports (Mandiant)", "cloud.google.com/blog/topics/threat-intelligence/tracking-malware-import-hashing")),
]

TABS = (("Guide", GUIDE), ("Controls", CONTROLS), ("Purpose", PURPOSE), ("Credits", CREDITS))
