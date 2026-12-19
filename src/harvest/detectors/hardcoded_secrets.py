"""Finds passwords and keys written into a parsed Python file."""
import ast

SECRET_ENDINGS = ("password", "passwd", "pwd", "secret", "secret_key", "api_key", "apikey", "token",
                  "access_key", "private_key")
SECRET = ("WEAK NOW", "Secret written into the code; load it from the environment instead", "py.secret", ("CWE-798",))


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
