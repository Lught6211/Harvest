"""Small window choices kept between runs (size, file list, sort order). Nothing about files or scans is stored."""
import json

from harvest import rules

PATH = rules.HOME / "prefs.json"


def load():
    try:
        data = json.loads(PATH.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def save(data):
    try:
        PATH.parent.mkdir(parents=True, exist_ok=True)
        PATH.write_text(json.dumps(data, indent=1), encoding="utf-8")
    except OSError:
        pass  # a read-only folder must never stop the window from closing
