import io
import json
import tempfile
import unittest
import urllib.error
import zipfile
from pathlib import Path
from unittest import mock

from harvest import advisories, learn, scanner


def advisory(id, name, eco="PyPI", events=None, versions=(), aliases=(), summary="bad thing", severity="HIGH", **extra):
    return {"id": id, "summary": summary, "aliases": list(aliases), "database_specific": {"severity": severity},
            "affected": [{"package": {"ecosystem": eco, "name": name},
                          "ranges": [{"type": "ECOSYSTEM", "events": events if events is not None else [{"introduced": "0"}, {"fixed": "2.0"}]}],
                          "versions": list(versions)}], **extra}


def make_zip(path, items):
    with zipfile.ZipFile(path, "w") as z:
        for name, body in items.items():
            z.writestr(name, body if isinstance(body, (bytes, str)) else json.dumps(body))
    return path


class Versions(unittest.TestCase):
    def test_order(self):
        order = ["0.9", "1.0rc1", "1.0", "1.0.post1", "1.0.1", "1.1", "1.10", "2.0.0-alpha", "2.0"]
        keys = [advisories.version_key(v) for v in order]
        self.assertEqual(keys, sorted(keys))
        self.assertEqual(advisories.version_key("1.0"), advisories.version_key("1.0.0"))
        self.assertEqual(advisories.version_key("v1.2.3+build5"), advisories.version_key("1.2.3"))
        self.assertIsNone(advisories.version_key("latest"))

    def test_affected_ranges(self):
        rng = [[{"introduced": "1.0"}, {"fixed": "1.5"}, {"introduced": "2.0"}, {"last_affected": "2.2"}]]
        yes = ["1.0", "1.4.9", "2.0", "2.2"]
        no = ["0.9", "1.5", "1.9", "2.2.1", "2.3"]
        self.assertTrue(all(advisories.is_affected(v, [], rng) for v in yes))
        self.assertFalse(any(advisories.is_affected(v, [], rng) for v in no))
        self.assertTrue(advisories.is_affected("3.0", [], [[{"introduced": "0"}]]))   # never fixed
        self.assertTrue(advisories.is_affected("odd-version", ["odd-version"], []))   # named in the list
        self.assertFalse(advisories.is_affected("odd-version", [], rng))
        self.assertTrue(advisories.is_affected("1.2", [], [[{"fixed": "1.5"}, {"introduced": "1.0"}]]))  # events out of order


class Reading(unittest.TestCase):
    def test_requirements(self):
        text = "requests==2.19.0  # old\nflask[async]===1.0\nnumpy>=1.0\n-r other.txt\nDjango==3.0 ; python_version > '3'\n\n"
        found, skipped = advisories.packages("requirements-dev.txt", text)
        self.assertEqual(found, [("requests", "2.19.0"), ("flask", "1.0"), ("Django", "3.0")])
        self.assertEqual(skipped, 1)

    def test_package_lock_v1_and_v3_and_package_json(self):
        v3 = json.dumps({"packages": {"": {"name": "app"}, "node_modules/lodash": {"version": "4.17.4"},
                                       "node_modules/a/node_modules/@s/b": {"version": "1.0.0"}}})
        self.assertEqual(advisories.packages("package-lock.json", v3)[0], [("lodash", "4.17.4"), ("@s/b", "1.0.0")])
        v1 = json.dumps({"dependencies": {"x": {"version": "1.0.0", "dependencies": {"y": {"version": "2.0.0"}}}}})
        self.assertEqual(sorted(advisories.packages("package-lock.json", v1)[0]), [("x", "1.0.0"), ("y", "2.0.0")])
        pj = json.dumps({"dependencies": {"a": "1.2.3", "b": "^1.0.0"}, "devDependencies": {"c": "2.0.0-beta.1"}})
        self.assertEqual(advisories.packages("package.json", pj), ([("a", "1.2.3"), ("c", "2.0.0-beta.1")], 1))

    def test_pipfile_poetry_cargo_gomod(self):
        self.assertEqual(advisories.packages("Pipfile.lock", json.dumps({"default": {"jinja2": {"version": "==2.10"}}}))[0], [("jinja2", "2.10")])
        toml = '[[package]]\nname = "pyyaml"\nversion = "5.1"\n\n[[package]]\nname = "local"\n'
        self.assertEqual(advisories.packages("poetry.lock", toml)[0], [("pyyaml", "5.1")])
        self.assertEqual(advisories.packages("Cargo.lock", toml.replace("pyyaml", "time"))[0], [("time", "5.1")])
        gomod = "module x\n\nrequire github.com/a/b v1.2.3\nrequire (\n\tgolang.org/x/text v0.3.0 // indirect\n)\nreplace a => b v1\n"
        self.assertEqual(advisories.packages("go.mod", gomod)[0], [("github.com/a/b", "v1.2.3"), ("golang.org/x/text", "v0.3.0")])

    def test_ecosystem_by_file_name(self):
        for name, eco in (("requirements.txt", "PyPI"), ("requirements-dev.txt", "PyPI"), ("Cargo.lock", "crates.io"), ("PACKAGE-LOCK.JSON", "npm")):
            self.assertEqual(advisories.ecosystem_of(name), eco)
        self.assertIsNone(advisories.ecosystem_of("notes.txt"))


class Database(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.root = Path(self.dir.name)
        pypi = make_zip(self.root / "pypi.zip", {
            "PYSEC-1.json": advisory("PYSEC-1", "Requests", aliases=["CVE-2018-1", "GHSA-aaaa"], events=[{"introduced": "0"}, {"fixed": "2.20.0"}]),
            "GHSA-aaaa.json": advisory("GHSA-aaaa", "requests", aliases=["CVE-2018-1", "PYSEC-1"], events=[{"introduced": "0"}, {"fixed": "2.20.0"}]),
            "old.json": advisory("OLD-1", "requests", events=[{"introduced": "0"}, {"fixed": "1.0"}]),
            "gone.json": advisory("GONE-1", "requests", withdrawn="2020-01-01T00:00:00Z"),
            "junk.json": "not json", "readme.txt": "x", "huge.json": b" " * (advisories.MAX_MEMBER_BYTES + 1),
        })
        npm = make_zip(self.root / "npm.zip", {
            "MAL-1.json": advisory("MAL-1", "evil-pkg", eco="npm", summary="Malicious code in evil-pkg"),
            "lod.json": advisory("GHSA-lod", "lodash", eco="npm", events=[{"introduced": "0"}, {"fixed": "4.17.12"}], summary="Prototype pollution"),
        })
        self.db_path = self.root / "osv.sqlite"
        self.counts = advisories.build({"PyPI": pypi, "npm": npm}, self.db_path)

    def test_build_counts_and_skips_junk_withdrawn_and_huge(self):
        self.assertEqual(self.counts, {"PyPI": 3, "npm": 2})

    def test_vulnerable_pinned_version_is_found_once_with_fix_and_line(self):
        db = advisories.open_database(self.db_path)
        found, notes = advisories.check("requirements.txt", b"flask==1.0\nrequests==2.19.0\n", db)
        self.assertEqual([(f.line, f.label) for f in found], [(2, "WEAK NOW")])   # PYSEC and GHSA are one flaw
        self.assertIn("CVE-2018-1", found[0].advice)
        self.assertIn("Upgrade to 2.20.0", found[0].advice)
        self.assertFalse(notes)
        self.assertEqual(advisories.check("requirements.txt", b"requests==2.20.0\n", db)[0], [])
        db.close()

    def test_malicious_package_is_known_malware(self):
        db = advisories.open_database(self.db_path)
        lock = json.dumps({"packages": {"node_modules/evil-pkg": {"version": "9.9.9"}, "node_modules/lodash": {"version": "4.17.4"}}}, indent=1)
        found, _ = advisories.check("package-lock.json", lock.encode(), db)
        self.assertEqual(sorted(f.label for f in found), ["KNOWN MALWARE", "WEAK NOW"])
        db.close()

    def test_missing_database_and_unreadable_lists_say_not_checked(self):
        with mock.patch.object(advisories, "FOLDER", self.root / "nowhere"):
            found, notes = advisories.check("requirements.txt", b"requests==2.19.0\n")
        self.assertEqual(found, [])
        self.assertIn("NOT checked", notes[0])
        for name, body in (("package-lock.json", b"{ not json"), ("Cargo.lock", b"= = ="), ("package-lock.json", b"[" * 100000)):
            found, notes = advisories.check(name, body)
            self.assertEqual(found, [])
            self.assertTrue(notes)

    def test_unpinned_entries_are_counted_not_ignored_silently(self):
        db = advisories.open_database(self.db_path)
        _, notes = advisories.check("requirements.txt", b"requests>=1\nflask\n", db)
        self.assertIn("2 library entries have no exact version", notes[0])
        db.close()

    def test_scanner_reports_it_and_a_broken_database_file_is_survivable(self):
        with mock.patch.object(advisories, "FOLDER", self.root):
            report = scanner.analyze("requirements.txt", b"requests==2.19.0\n")
            self.assertEqual([f.label for f in report.findings], ["WEAK NOW"])
            (self.root / "osv.sqlite").write_bytes(b"this is not a database")
            report = scanner.analyze("requirements.txt", b"requests==2.19.0\n")
            self.assertEqual(report.findings, [])
            self.assertTrue(any("NOT checked" in n for n in report.notes))

    def test_many_advisories_for_one_package_are_capped(self):
        many = {f"a{i}.json": advisory(f"X-{i}", "big", events=[{"introduced": "0"}]) for i in range(12)}
        path = self.root / "many.sqlite"
        advisories.build({"PyPI": make_zip(self.root / "many.zip", many)}, path)
        db = advisories.open_database(path)
        found = advisories.check("requirements.txt", b"big==1.0\n", db)[0]
        self.assertEqual(len(found), advisories.MAX_PER_PACKAGE + 1)
        db.close()


class Response(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class Updating(unittest.TestCase):
    def test_update_downloads_each_ecosystem_and_builds_the_database(self):
        with tempfile.TemporaryDirectory() as tmp:
            body = io.BytesIO()
            make_zip(body, {"a.json": advisory("A-1", "requests")})
            asked = []

            def opener(request, timeout):
                asked.append(request.full_url)
                return Response(body.getvalue())
            counts = learn.update_advisories(["PyPI"], opener, Path(tmp))
            self.assertEqual(counts, {"PyPI": 1})
            self.assertEqual(asked, ["https://storage.googleapis.com/osv-vulnerabilities/PyPI/all.zip"])
            self.assertTrue((Path(tmp) / "osv.sqlite").is_file())
            self.assertEqual([p.name for p in Path(tmp).iterdir()], ["osv.sqlite"])  # no leftovers

    def test_failures_are_clear_errors_and_keep_the_old_database(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "osv.sqlite").write_bytes(b"old")

            def refuse(request, timeout):
                raise urllib.error.HTTPError(request.full_url, 503, "no", {}, None)
            with self.assertRaises(learn.LearnError):
                learn.update_advisories(["npm"], refuse, Path(tmp))
            with mock.patch.object(learn, "MAX_DOWNLOAD", 10), self.assertRaises(learn.LearnError):
                learn.update_advisories(["npm"], lambda r, timeout: Response(b"x" * 100), Path(tmp))
            with self.assertRaises(learn.LearnError):
                learn.update_advisories(["npm"], lambda r, timeout: Response(b"not a zip"), Path(tmp))
            self.assertEqual((Path(tmp) / "osv.sqlite").read_bytes(), b"old")
            with self.assertRaises(learn.LearnError):
                learn.download_advisories("../etc", Path(tmp) / "x")


if __name__ == "__main__":
    unittest.main()
