# Harvest

Finds weak and quantum-risk cryptography in code, with basic malware checks.
It reads files and never runs them. It is not an antivirus.

## Set up (once)

    python -m pip install -e ".[dev]"

## Use

    python -m harvest                      # window
    python -m harvest.scanner <path>       # command line

## Test and build

    python -m unittest discover -s tests
    python tools/make_samples.py                        # recreate sample files
    python tools/challenge.py                           # score against hard samples
    scripts\build.bat                                   # build dist\Harvest.exe

## Layout

    src/harvest/
        app.py          window
        scanner.py      reads files, combines results, command line
        detectors/      crypto, hardcoded_secrets, signatures, malware, file_structure
    tests/              automatic tests
    tools/              sample generator and challenge score
    samples/            harmless test files
    scripts/            build script

## Limits

- Python files are read by structure; other files are searched for known names.
- No finding does not prove a file is safe.
# Harvest
