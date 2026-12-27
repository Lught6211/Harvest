"""Finds passwords and keys written into source code: an AST-based check for Python, and a cross-language
text+entropy check for every other language (read_file dispatches the right one by extension)."""
import ast
import re

from harvest.detectors.util import entropy

SECRET_ENDINGS = ("password", "passwd", "pwd", "secret", "secret_key", "api_key", "apikey", "token",
                  "access_key", "private_key")
SECRET = ("WEAK NOW", "Secret written into the code; load it from the environment instead", "py.secret", ("CWE-798",))

# generic, language-agnostic check: NAME [:=] "VALUE" where NAME looks like a secret and VALUE looks random.
# Found in two steps (keyword first, then a bounded look at what follows it) so a huge file with no keyword in it
# is one fast linear scan, not a wildcard regex retried at every byte position.
KEYWORD = re.compile(rb"(?i)password|passwd|pwd|secret(?:_key)?|api_?key|access_?key|private_?key|auth_?token|token")
VALUE_AFTER = re.compile(rb"[\w.-]{0,10}[ \t]*[:=][ \t]*[\"']([^\"'\n]{12,100})[\"']")  # matched via .match(data, pos, end), so no leading ^
PLACEHOLDER = re.compile(rb"(?i)^(x+|\*+|0+|change.?me|example|sample|dummy|fake|test\w*|insert.*|your.*key.*|"
                          rb"<.*>|\{.*\}|\$\{.*\}|%.*%|todo|fixme|placeholder)$")
LOOKAHEAD = 150  # bytes after a keyword that "name [:=] \"value\"" must fit in


def find_secrets_text(data):
    """Generic cross-language check: a secret-looking name assigned a high-entropy literal value.
    shortcut: regex over raw text, not a real parser; misses values split across lines or built at runtime."""
    hits = []
    for km in KEYWORD.finditer(data):
        vm = VALUE_AFTER.match(data, km.end(), km.end() + LOOKAHEAD)
        if not vm:
            continue
        value = vm.group(1)
        if PLACEHOLDER.match(value.strip()) or len(set(value)) < 6 or entropy(value) < 3.0:
            continue
        hits.append((vm.start(1), "WEAK NOW",
                     "Looks like a hardcoded secret (a high-entropy value assigned to a password/key/token-like name); "
                     "load it from the environment instead", "secret.hardcoded-value", ("CWE-798",), 0))
    return hits


def name_of(target):
    """The name being given a value: x, self.x or config["x"]."""
    if isinstance(target, ast.Name):
        return target.id
    if isinstance(target, ast.Attribute):
        return target.attr
    if isinstance(target, ast.Subscript):
        target = target.slice
    if isinstance(target, ast.Constant) and isinstance(target.value, str):
        return target.value
    return ""


def pairs(node):
    """Yield (name, value) for every way a node can give a name a value."""
    if isinstance(node, ast.Assign):
        for target in node.targets:
            yield name_of(target), node.value
    elif isinstance(node, ast.AnnAssign):
        yield name_of(node.target), node.value
    elif isinstance(node, ast.Call):
        for item in node.keywords:
            yield item.arg or "", item.value
    elif isinstance(node, ast.Dict):
        for key, value in zip(node.keys, node.values):
            yield name_of(key), value


def find_secrets(tree):
    lines = set()
    for node in ast.walk(tree):
        for name, value in pairs(node):
            if (name.lower().endswith(SECRET_ENDINGS)
                    and isinstance(value, ast.Constant)
                    and isinstance(value.value, (str, bytes))
                    and value.value):
                lines.add(value.lineno)
    return [(line, *SECRET) for line in lines]
