"""Known-vulnerable libraries. Reads dependency lists (requirements.txt, package-lock.json, yarn.lock, Pipfile.lock,
poetry.lock, Cargo.lock, go.mod, go.sum, Gemfile.lock) and looks each pinned version up in an offline copy of the OSV advisory database.

Checking never uses the network: the database is a local file made by `harvest-learn update-advisories`.
No database, or no pinned version, means NOT CHECKED. It never means safe."""
import json
import re
import sqlite3
import tomllib
import zipfile
from pathlib import Path

from harvest.model import Finding
from harvest.rules import HOME

FOLDER = HOME / "advisories"
ECOSYSTEMS = ("PyPI", "npm", "Go", "crates.io", "RubyGems")
MAX_PACKAGES = 5000
MAX_PER_PACKAGE = 5          # advisories listed for one package; the rest are counted
MAX_FINDINGS = 300
MAX_MEMBER_BYTES = 5_000_000  # one advisory file inside the downloaded zip
MAX_MEMBERS = 2_000_000
FIRST = ((), (0, 0))         # sorts before every real version

LOCKS = {"package-lock.json": "npm", "package.json": "npm", "yarn.lock": "npm", "pipfile.lock": "PyPI", "poetry.lock": "PyPI",
         "cargo.lock": "crates.io", "go.mod": "Go", "go.sum": "Go", "gemfile.lock": "RubyGems"}


def ecosystem_of(name):
    name = name.lower()
    if re.fullmatch(r"requirements[\w.-]*\.txt", name):
        return "PyPI"
    return LOCKS.get(name)


# ---- reading dependency lists ----

def normal(eco, name):
    return re.sub(r"[-_.]+", "-", name).lower() if eco == "PyPI" else name


def read_requirements(text):
    found, skipped = [], 0
    for line in text.split("\n"):
        line = line.split(" #")[0].split(";")[0].strip()
        if not line or line.startswith(("-", "#")):
            continue
        m = re.match(r"([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*===?\s*([A-Za-z0-9][A-Za-z0-9.!+_-]*)\s*$", line)
        if m:
            found.append((m.group(1), m.group(2)))
        else:
            skipped += 1
    return found, skipped


def read_package_lock(text):
    data = json.loads(text)
    found = []
    for key, item in (data.get("packages") or {}).items():
        if key and isinstance(item, dict) and isinstance(item.get("version"), str):
            found.append((item.get("name") or key.rsplit("node_modules/", 1)[-1], item["version"]))
    stack = [data.get("dependencies") or {}]          # lockfile version 1
    while stack and len(found) < MAX_PACKAGES:
        for name, item in stack.pop().items():
            if isinstance(item, dict):
                if isinstance(item.get("version"), str):
                    found.append((name, item["version"]))
                if isinstance(item.get("dependencies"), dict):
                    stack.append(item["dependencies"])
    return found, 0


def read_package_json(text):
    data, found, skipped = json.loads(text), [], 0
    for section in ("dependencies", "devDependencies", "optionalDependencies"):
        for name, wanted in (data.get(section) or {}).items():
            if isinstance(wanted, str) and re.fullmatch(r"\d+\.\d+\.\d+(?:[-+][\w.+-]+)?", wanted):
                found.append((name, wanted))
            else:
                skipped += 1  # a range such as ^1.2.0 does not say which version is installed
    return found, skipped


def read_pipfile_lock(text):
    data, found = json.loads(text), []
    for section in ("default", "develop"):
        for name, item in (data.get(section) or {}).items():
            if isinstance(item, dict) and isinstance(item.get("version"), str):
                found.append((name, item["version"].lstrip("=")))
    return found, 0


def read_toml_lock(text):
    return [(p["name"], p["version"]) for p in tomllib.loads(text).get("package", [])
            if isinstance(p, dict) and isinstance(p.get("name"), str) and isinstance(p.get("version"), str)], 0


def read_yarn_lock(text):
    """Yarn's lock file: blocks of one or more quoted specs, then an indented `version "x.y.z"` line.
    shortcut: the package name comes from the block's first spec only; every spec in a block names the same package."""
    found = []
    for block in text.split("\n\n"):
        head = block.split("\n", 1)[0]
        name = re.match(r'"?(@[^/"]+/[^@"]+|[^@"]+)@', head)
        version = re.search(r'^\s+version\s+"([^"]+)"', block, re.M)
        if name and version:
            found.append((name.group(1), version.group(1)))
    return found, 0


def read_go_sum(text):
    found = []
    for line in text.split("\n"):
        parts = line.split()
        if len(parts) >= 3:
            found.append((parts[0], parts[1].removesuffix("/go.mod")))
    return found, 0


def read_gemfile_lock(text):
    """Bundler lists every resolved gem, direct and transitive, indented exactly 4 spaces under `specs:`."""
    return [(m.group(1), m.group(2)) for m in re.finditer(r"^ {4}([A-Za-z0-9_.-]+) \(([^)]+)\)$", text, re.M)], 0


def read_go_mod(text):
    found, inside = [], False
    for line in text.split("\n"):
        line = line.split("//")[0].strip()
        if line.startswith("require ("):
            inside = True
        elif inside and line == ")":
            inside = False
        else:
            m = re.match(r"(?:require\s+)?([\w.~/-]+\.[\w.~/-]+)\s+(v[\w.+-]+)$", line) if inside or line.startswith("require ") else None
            if m:
                found.append((m.group(1), m.group(2)))
    return found, 0


READERS = {"requirements": read_requirements, "package-lock.json": read_package_lock, "package.json": read_package_json,
           "yarn.lock": read_yarn_lock, "pipfile.lock": read_pipfile_lock, "poetry.lock": read_toml_lock,
           "cargo.lock": read_toml_lock, "go.mod": read_go_mod, "go.sum": read_go_sum, "gemfile.lock": read_gemfile_lock}


def packages(name, text):
    """([(package, version)], how many entries had no pinned version) for a dependency list."""
    lower = name.lower()
    reader = READERS["requirements" if lower not in READERS and ecosystem_of(lower) == "PyPI" else lower]
    found, skipped = reader(text)
    return found[:MAX_PACKAGES], skipped


# ---- versions ----

PHASES = {"dev": 0, "a": 1, "alpha": 1, "b": 2, "beta": 2, "c": 3, "rc": 3, "pre": 3, "preview": 3, "post": 6, "p": 6}


def version_key(version):
    """A sortable key for a version, or None if it cannot be read. Pre-releases sort before the release.
    shortcut: one simplified order for all ecosystems; odd version schemes fall back to exact-list matching."""
    if version == "0":
        return FIRST
    v = re.sub(r"^\d+!", "", version.strip().lstrip("vV").split("+")[0])
    m = re.match(r"(\d+(?:\.\d+)*)(.*)$", v)
    if not m:
        return None
    numbers = tuple(int(x) for x in m.group(1).split("."))
    while len(numbers) > 1 and numbers[-1] == 0:
        numbers = numbers[:-1]
    tail = m.group(2).lower().lstrip(".-_")
    if not tail:
        return numbers, (5, 0)
    word = re.match(r"(dev|alpha|a|beta|b|rc|c|pre|preview|post|p)\.?-?(\d*)", tail)
    return numbers, ((PHASES[word.group(1)], int(word.group(2) or 0)) if word else (2, 0))


def is_affected(version, listed, ranges):
    """True if the version is named in `listed` or falls inside one of the (introduced, fixed / last_affected) ranges."""
    if version in listed:
        return True
    key = version_key(version)
    if key is None:
        return False
    for events in ranges:
        steps = []
        for event in events:
            for kind in ("introduced", "fixed", "last_affected"):
                if isinstance(event, dict) and isinstance(event.get(kind), str):
                    steps.append((version_key(event[kind]), 0 if kind == "introduced" else 1, kind))
        steps = sorted((s for s in steps if s[0] is not None), key=lambda s: (s[0], s[1]))
        start = None
        for bound, _, kind in steps:
            if kind == "introduced":
                start = bound
            elif start is not None:
                if start <= key and (key < bound if kind == "fixed" else key <= bound):
                    return True
                start = None
        if start is not None and start <= key:
            return True
    return False


# ---- the offline database ----

def database():
    return FOLDER / "osv.sqlite"


def open_database(path=None):
    path = Path(path) if path else database()
    if not path.is_file():
        return None
    try:
        return sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True)
    except sqlite3.Error:
        return None


def first_fix(affected):
    for item in affected:
        for rng in item.get("ranges") or []:
            for event in rng.get("events") or []:
                if isinstance(event, dict) and isinstance(event.get("fixed"), str):
                    return event["fixed"]
    return ""


def rows_from_advisory(advisory, eco):
    """(eco, name, id, summary, severity, fixed, malicious, versions, ranges, aliases) per affected package."""
    if not isinstance(advisory, dict) or advisory.get("withdrawn") or not isinstance(advisory.get("id"), str):
        return []
    advisory_id = advisory["id"]
    malicious = advisory_id.startswith("MAL-")
    summary = str(advisory.get("summary") or advisory.get("details") or "").strip().split("\n")[0][:160]
    sev = str((advisory.get("database_specific") or {}).get("severity") or "").lower() if isinstance(advisory.get("database_specific"), dict) else ""
    aliases = [a for a in advisory.get("aliases") or [] if isinstance(a, str)][:10]
    rows = []
    for item in advisory.get("affected") or []:
        package = item.get("package") if isinstance(item, dict) else None
        if not isinstance(package, dict) or package.get("ecosystem", "").split(":")[0] != eco or not isinstance(package.get("name"), str):
            continue
        ranges = [[e for e in (r.get("events") or []) if isinstance(e, dict)] for r in item.get("ranges") or []
                  if isinstance(r, dict) and r.get("type") in ("SEMVER", "ECOSYSTEM")]
        listed = [v for v in item.get("versions") or [] if isinstance(v, str)]
        if malicious:
            listed, ranges = [], [[{"introduced": "0"}]]
        rows.append((eco, normal(eco, package["name"]), advisory_id, summary, sev, first_fix([item]), int(malicious),
                     json.dumps(listed[:3000]), json.dumps(ranges), json.dumps(aliases)))
    return rows


def build(archives, destination):
    """Make the database file from {ecosystem: path of an OSV all.zip}. Returns {ecosystem: advisory rows}."""
    destination = Path(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    temp = destination.with_suffix(".building")
    temp.unlink(missing_ok=True)
    counts = {}
    db = sqlite3.connect(temp)
    try:
        db.execute("CREATE TABLE adv (eco TEXT, name TEXT, id TEXT, summary TEXT, sev TEXT, fixed TEXT, malicious INT, versions TEXT, ranges TEXT, aliases TEXT)")
        for eco, archive in archives.items():
            counts[eco] = 0
            with zipfile.ZipFile(archive) as z:
                for count, info in enumerate(z.infolist()):
                    if count >= MAX_MEMBERS:
                        break
                    if not info.filename.endswith(".json") or info.file_size > MAX_MEMBER_BYTES:
                        continue
                    try:
                        with z.open(info) as member:     # the size in the zip header can lie, so read with a hard limit
                            raw = member.read(MAX_MEMBER_BYTES + 1)
                        advisory = json.loads(raw) if len(raw) <= MAX_MEMBER_BYTES else None
                    except (ValueError, RecursionError, zipfile.BadZipFile, EOFError):
                        continue
                    rows = rows_from_advisory(advisory, eco)
                    db.executemany("INSERT INTO adv VALUES (?,?,?,?,?,?,?,?,?,?)", rows)
                    counts[eco] += len(rows)
        db.execute("CREATE INDEX by_name ON adv (eco, name)")
        db.commit()
    finally:
        db.close()
    temp.replace(destination)
    return counts


# ---- checking a dependency list ----

def check(name, data, db=None):
    """(findings, notes) for one dependency list given as bytes."""
    eco = ecosystem_of(name)
    try:
        found, skipped = packages(name, data.decode("utf-8", "replace"))
    except (ValueError, TypeError, AttributeError, KeyError, tomllib.TOMLDecodeError, RecursionError):
        return [], ["Dependency list could not be read, so its libraries were NOT checked"]
    notes = []
    if skipped:
        notes.append(f"{skipped} library entries have no exact version and were NOT checked (pin versions, or use a lock file)")
    own = db is None
    db = db or open_database()
    if db is None:
        return [], ["Libraries were NOT checked for known flaws: no advisory database. Run: harvest-learn update-advisories"]
    try:
        text_lines = data.decode("utf-8", "replace").lower().split("\n")
        hits = []
        for package, version in dict.fromkeys(found):
            hits += check_package(db, eco, package, version, text_lines)
            if len(hits) >= MAX_FINDINGS:
                notes.append(f"Only the first {MAX_FINDINGS} dependency findings are listed")
                break
    except sqlite3.Error:
        return [], ["The advisory database could not be read, so libraries were NOT checked"]
    finally:
        if own:
            db.close()
    return hits[:MAX_FINDINGS], notes


def check_package(db, eco, package, version, text_lines):
    needle = package.lower()
    line = next((i for i, t in enumerate(text_lines, 1) if needle in t), 1)
    rows = db.execute("SELECT id, summary, sev, fixed, malicious, versions, ranges, aliases FROM adv WHERE eco=? AND name=?",
                      (eco, normal(eco, package))).fetchall()
    hits, seen = [], set()
    for advisory_id, summary, sev, fixed, malicious, listed, ranges, aliases in rows:
        try:
            names = {advisory_id, *json.loads(aliases)}
            if names & seen or not is_affected(version, json.loads(listed), json.loads(ranges)):
                continue
        except ValueError:
            continue
        seen |= names
        shown = next((a for a in sorted(names) if a.startswith("CVE-")), advisory_id)
        if malicious:
            hits.append(Finding(line, "KNOWN MALWARE", f"{package} {version} is listed as a malicious package ({advisory_id}). "
                                "Remove it, and treat any computer that installed it as compromised", "dep.malicious", ("T1195",), 100))
            continue
        fix = f"Upgrade to {fixed} or later." if fixed else "No fixed version is listed; look for an alternative."
        hits.append(Finding(line, "WEAK NOW", f"{package} {version} has a known flaw: {shown}{', ' + sev if sev else ''}. {summary} {fix}"[:300],
                            f"dep.{shown}"[:60], (), 0))
    if len(hits) > MAX_PER_PACKAGE:
        extra = len(hits) - MAX_PER_PACKAGE
        hits = hits[:MAX_PER_PACKAGE] + [Finding(line, "WEAK NOW", f"{package} {version} has {extra} more known flaws not listed here",
                                                  f"dep.more.{normal(eco, package)}"[:60], (), 0)]
    return hits
