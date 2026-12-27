# Harvest

Checks files and folders for **weak or quantum-vulnerable cryptography**, **insecure code** and **malware**.
It reads files and never runs them. It never writes them to disk and never uses the network.

> Harvest is not an antivirus. It finds warning signs and says why. Keep your antivirus on, and treat
> "nothing found" as "nothing found", not as "safe".

## What it checks

| Area | How |
|---|---|
| Cryptography | Python is read by structure (aliases, constants, modes, key sizes, IVs, salts, iteration counts, post-quantum libraries). Other languages are checked by tested text rules. |
| Quantum risk | RSA, ECC, DH and similar are marked "quantum risk" (safe today, broken by a future quantum computer). ML-KEM and ML-DSA count as good. Certificates are read for their key and hash type, and also checked for expiry, not-yet-valid and self-signed. |
| Insecure code | Python: `eval`/`exec`, shell calls, `pickle`, `yaml.load`, SQL built from strings, TLS checks turned off, weak randomness for secrets, unsafe temp files and more. Other languages: injection, weak TLS, hard-coded secrets and more. |
| Hardcoded secrets | Python is read by structure (a value assigned to a password/key/token-shaped name). Every other language gets a text+entropy check: the same kind of name assigned a high-entropy quoted value, with placeholders like `changeme` or `your-api-key` ignored. |
| Input to danger | Python (inside one function) and JavaScript (inside one file): web request data, network data, typed input and command-line arguments are followed to shell commands, `eval`, SQL text, file paths, `pickle`, outgoing requests, templates and redirects. Values cleaned by `int()`, `shlex.quote`, `basename`, `escape` and similar are dropped. A value passed to another function is not followed. |
| Hidden characters | Text-direction tricks in source code ("Trojan Source") are flagged, and every hidden character is shown as ‹U+XXXX› in the window. |
| Programs (.exe, .dll) | Real PE parsing: sections, imports, import hash, entry point, packers, overlay, entropy, TLS callbacks (anti-debug). Windows API names count more when the program really imports them, including combinations such as process injection, credential dumping, keylogging and killing antivirus/EDR processes. |
| Linux / macOS programs (ELF, Mach-O) | Binary hardening flags: NX stack, RELRO, PIE, stack canary (ELF); PIE, code signature, encrypted segments (Mach-O, 64-bit only). Packer markers (UPX and similar) on ELF. |
| Server and system config | `sshd_config`: root login, password authentication and empty passwords allowed. Windows `.reg` files: a program added to the Run key (auto-start persistence). |
| Malware behaviour | 90+ rules and structural checks mapped to MITRE ATT&CK (injection, ransomware, credential theft, persistence, defence evasion, downloaders, fileless execution, LOLBins, shellcode stubs and more). A 0 to 100 risk score adds up independent signs. |
| Libraries with known flaws | Exact versions in `requirements.txt`, `package-lock.json`, `package.json`, `yarn.lock`, `Pipfile.lock`, `poetry.lock`, `Cargo.lock`, `go.mod`, `go.sum` and `Gemfile.lock` are looked up in an offline copy of the OSV database (PyPI, npm, Go, crates.io, RubyGems). Known-malicious packages show as known malware. Build the database once with `python -m harvest.learn update-advisories` (the only step that uses the network). |
| Office macros | The VBA code is read out of old Office files and `vbaProject.bin` (also inside .docx/.xlsm), shown in the window and checked: auto-run, launching programs, downloads, PowerShell, character-by-character obfuscation, shellcode APIs. |
| .NET programs | Names and text constants are read from the metadata and checked (loaders, download-and-run, AMSI bypass, obfuscators). The code itself is not decompiled. |
| Disguise | Double extensions, reversed-text file names, wrong extensions. Programs hidden inside other files (plain, XOR, base64, hex) and inside zip files are unpacked in memory and checked. |
| Known bad | SHA-256 and import-hash (family) fingerprints that you or a list taught it. The EICAR test file is recognised. |

## Use

    python -m pip install -e ".[dev]"      # once
    python -m harvest                       # the window: drop a file or folder on it
    python -m harvest.cli <path>            # command line (also: `harvest <path>` after installing)

Command line options: `--format text|json|sarif`, `-o file`, `--fail-on malware|weak|quantum` (exit code 1, for CI), `--top N` (only the N files with the highest malware risk, with rule names: a quick way to look for false alarms in a big clean folder), `--version`.

A scan of 64 or more files uses several worker processes (up to 6) that only read files and talk to the window through local pipes, never the network. Set `HARVEST_WORKERS=1` to use one. Window keys: `Ctrl+O` open file, `Ctrl+Shift+O` open folder, `Ctrl+B` show or hide the file list, `Esc` stop a running scan, `Ctrl+F` filter the file list, `F3` next finding, `Ctrl+plus/minus` text size, `F1` Help (guide, controls, purpose and references). "Mark as safe" remembers a file's fingerprint in `safe_hashes.txt` and puts a tick on it; every finding and the risk number stay visible, and pressing the button again removes the mark. Window size and sort order are kept in `prefs.json`. "Copy result" copies the file name, hash, rule names and notes (not the file) for a bug report.

### In GitHub (code scanning)

```yaml
name: Harvest
on: [push, pull_request]
jobs:
  scan:
    runs-on: ubuntu-latest
    permissions: { contents: read, security-events: write }
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with: { python-version: "3.12" }
      - run: pip install git+https://github.com/Lught6211/Harvest.git
      - run: harvest . --format sarif -o harvest.sarif --fail-on weak
      - uses: github/codeql-action/upload-sarif@v4
        if: always()
        with: { sarif_file: harvest.sarif }
```

(This example has not been run. Check it on a test repository first.)

## Teaching it

1. Open a file you are sure is malware and click **Mark as malware**. Harvest saves its SHA-256, its import
   family fingerprint (only when the program has at least 10 imports) and facts about it (never the file).
2. **Import fingerprints** adds a list of SHA-256 values from a text or CSV file.
3. **AI helper** (optional, a person stays in charge):

        python -m harvest.learn propose                # writes a prompt you can paste into any AI chat
        python -m harvest.learn import-reply answer.json
        python -m harvest.learn list
        python -m harvest.learn approve <id>

   `propose --online` sends the prompt to the Anthropic API itself (set `ANTHROPIC_API_KEY`; it asks first).
   What is sent: hashes, import names and a few short readable strings. User names, passwords, tokens and
   URL logins are removed first, but **read the prompt before you send it**.
   An AI answer is treated as untrusted data. Each proposed rule must match its own examples, must not match
   ordinary text, must not be slow, and must not fire on common system files. It is saved as *pending* and does
   nothing until you run `approve`. The window and the scanner never use the network.

## Test and build

    python -m unittest discover -s tests
    python tools/make_samples.py     # harmless sample files
    python tools/challenge.py        # score against harder samples
    scripts\build.bat                # tests, then dist\Harvest.exe (Windows)

## Layout

    src/harvest/
        app.py, view.py       window, and the window's logic without Tk
        cli.py, report.py     command line; JSON and SARIF output
        scanner.py            reads one file, runs every check, builds the report
        rules.py, rulebook.py rule engine, and the built-in rules (each has examples that tests check)
        learn.py              marking malware, AI helper, rule approval
        detectors/            crypto, python_risks, pe, elf, macho, deobfuscate, file_structure, certs, malware, hardcoded_secrets
    tests/  tools/  samples/  scripts/

To add a rule, add a `rule(...)` with a `hit` and a `miss` example in `rulebook.py` and run the tests.

4. **YARA rules** (the common malware rule format; thousands are free online):

        python -m harvest.learn import-yara rules.yar     # a file, or a folder of .yar / .yara files

   Harvest reads the rules itself and runs nothing. It understands text, hex and regex strings, `nocase`, `wide`,
   `ascii`, `fullword`, `and / or / not`, `filesize`, `uint16(0)`-style checks, `N of`, `any of`, `all of`, `#count`,
   `at` and `in`. Rules that need more (modules such as `pe`, `xor` / `base64` strings, `for` loops, private or global
   rules, regexes that could run slowly) are skipped and listed. Rules that match ordinary system files are dropped.
   A YARA match is reported as *suspicious* with a hand-set weight (the rule's `score`, kept between 15 and 60).
   Only use rule files you trust: they are matched, never run, but a badly written rule can still raise false alarms.

## Speed

Results are remembered by file content, name and a fingerprint of Harvest's code, rules, YARA files and advisory database, so scanning an unchanged folder again is fast. Any change to those throws every remembered result away. Turn it off with the environment variable `HARVEST_NO_CACHE=1`. The cache lives in the `cache` folder next to the other Harvest data.
Big YARA sets are the slow part: each rule is tried on each file, with a 3-second budget per file. `--no-yara` (command line) or `HARVEST_NO_YARA=1` switches YARA off.

## Limits

- Weights behind the risk score are hand-set estimates, not measured on a large set of real files.
  Use the number to decide what to look at first, not as proof.
- Not checked: .NET code (names and text constants only, no decompiling), macros in the newer encrypted or p-code-only form, multi-byte XOR keys,
  7z, rar and tar archives, delay-load imports. Languages other than Python get text rules only. YARA support is a subset (see above).
- Dependency checks need the offline database (`update-advisories`) and an exact version. Ranges such as `^1.2.0` are not read (the lockfile is, where Harvest has a reader for it). `pom.xml` is not read: Maven versions are often a `${property}` that needs the whole project (and its parent POMs) resolved to know the real value, which a single-file reader can't do correctly. The database download code has not been tried against the live server.
- Mach-O: only the current 64-bit little-endian format is read (every current Intel/ARM Mac binary). The old 32-bit and big-endian forms, and fat/universal binaries, are left unparsed rather than guessed at — this project has no Mac to test a real sample against, so the 64-bit reader itself was checked only against hand-built fixtures, not a real macOS binary.
- Not attempted: a full APK/AndroidManifest/DEX parser for Android malware, and unpacking NSIS/Inno Setup installers to scan what they contain — both are large projects of their own.
- Programs and libraries (.exe, .dll, ELF, Mach-O) up to 500 MB are scanned; only the first 24 MB of text inside is checked. Other files over 20 MB (2 MB for Python) are skipped and listed as skipped.
- The window was written without a screen to test on; the logic is tested, the look is not.

## Disclaimer

AI was used as an assisting tool in this project.

## License

MIT. See `LICENSE`.
