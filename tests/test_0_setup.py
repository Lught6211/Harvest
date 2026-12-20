"""Runs first when tests are discovered. Tests must never read or write the real Harvest data (YARA rules, known-bad
list, advisory database, result cache), or a person's own imported rules would change the test results."""
import os
import tempfile

os.environ["HARVEST_NO_CACHE"] = "1"
os.environ["HARVEST_HOME"] = tempfile.mkdtemp(prefix="harvest-tests-")
