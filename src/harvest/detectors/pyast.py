"""Helpers for reading Python code by structure: what does a name stand for?"""
import ast
from collections import Counter

MAX_ALIAS_DEPTH = 5


def dotted(node):
    """Turn a.b.c into the string 'a.b.c'. Anything else gives ''."""
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return ""


def mentions(node, words):
    """True if any name inside the expression contains one of the words (for example 'password')."""
    for part in ast.walk(node):
        name = part.id if isinstance(part, ast.Name) else part.attr if isinstance(part, ast.Attribute) else ""
        if name and any(word in name.lower() for word in words):
            return True
    return False


class Names:
    """Works out the full name behind a short one, following imports, one-time assignments and getattr.
    shortcut: flow-insensitive (a name assigned twice is ignored) and one file only; needs real data-flow for more."""

    def __init__(self, tree):
        self.imports = {}
        assigned = Counter()
        values = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                self.imports.update({a.asname: a.name for a in node.names if a.asname})
            elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
                self.imports.update({a.asname or a.name: f"{node.module}.{a.name}" for a in node.names})
            elif isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        assigned[target.id] += 1
                        values[target.id] = node.value
                    else:  # tuple unpacking and the like: give up on every name inside
                        for part in ast.walk(target):
                            if isinstance(part, ast.Name):
                                assigned[part.id] += 2
            elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value is not None:
                assigned[node.target.id] += 1
                values[node.target.id] = node.value
            elif isinstance(node, (ast.AugAssign, ast.For, ast.AsyncFor, ast.comprehension)):
                for part in ast.walk(node.target):
                    if isinstance(part, ast.Name):
                        assigned[part.id] += 2
            elif isinstance(node, ast.arg):
                assigned[node.arg] += 2
        once = {name: value for name, value in values.items() if assigned[name] == 1}
        self.alias = {name: dotted(value) for name, value in once.items() if dotted(value)}
        self.consts = {name: value.value for name, value in once.items()
                       if isinstance(value, ast.Constant) and isinstance(value.value, (int, str, bytes))}

    def resolve(self, text):
        for _ in range(MAX_ALIAS_DEPTH):
            first, dot, rest = text.partition(".")
            if first in self.alias and self.alias[first] != text:
                text = self.alias[first] + dot + rest
            elif first in self.imports:
                text = self.imports[first] + dot + rest
                break
            else:
                break
        return text

    def full(self, node):
        """Full dotted name of an expression, for example hashlib.md5 whatever it was imported as."""
        if (isinstance(node, ast.Call) and dotted(node.func) == "getattr" and len(node.args) == 2
                and isinstance(node.args[1], ast.Constant) and isinstance(node.args[1].value, str)):
            base = self.full(node.args[0])
            return f"{base}.{node.args[1].value}" if base else ""
        text = dotted(node)
        return self.resolve(text) if text else ""

    def value(self, node):
        """The written-out value of an expression, or None if it is not a plain constant."""
        if isinstance(node, ast.Constant):
            return node.value
        if isinstance(node, ast.Name):
            return self.consts.get(node.id)
        return None


def argument(call, keyword, position=None):
    """The expression passed for a parameter, by name or by position, or None."""
    for item in call.keywords:
        if item.arg == keyword:
            return item.value
    if position is not None and len(call.args) > position and not isinstance(call.args[position], ast.Starred):
        return call.args[position]
    return None
