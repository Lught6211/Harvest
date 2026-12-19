"""Insecure code patterns in a parsed Python file (cryptography itself is in crypto.py)."""
import ast

from harvest.detectors.pyast import Names, argument, mentions

WEAK = "WEAK NOW"


def spec(rule, advice, *tags):
    return WEAK, advice, rule, tags


EVAL = spec("py.eval", "Runs text as code; attacker-controlled input becomes code execution", "CWE-95")
SHELL = spec("py.shell", "Builds a shell command from variable text; attacker input can run commands", "CWE-78")
UNSAFE_LOAD = spec("py.deserialize", "Loads objects from data that may be untrusted; this can run attacker code", "CWE-502")
YAML = spec("py.yaml-load", "yaml.load without SafeLoader can run code; use yaml.safe_load", "CWE-502")
SQL = spec("py.sql-injection", "SQL built by joining text; use parameters (?, %s) instead", "CWE-89")
MKTEMP = spec("py.mktemp", "mktemp has a race that attackers use; use tempfile.mkstemp", "CWE-377")
DEBUG = spec("py.debug", "Debug mode shows internal details to visitors; turn it off in production", "CWE-489")
VERIFY_OFF = spec("py.tls-verify-off", "Turns off certificate checking; anyone on the network can read or change the traffic", "CWE-295")
OLD_TLS = spec("py.old-tls", "Old SSL/TLS version is broken; use TLS 1.2 or newer", "CWE-327")
WEAK_RANDOM = spec("py.weak-random", "Predictable random numbers used for a secret; use the secrets module", "CWE-330")
CHMOD = spec("py.chmod", "Makes the file writable by every user", "CWE-732")
JWT = spec("py.jwt-unverified", "Accepts a token without checking its signature", "CWE-347")

UNSAFE_LOADERS = ("pickle.load", "pickle.loads", "pickle.Unpickler", "cPickle.load", "cPickle.loads", "marshal.load",
                  "marshal.loads", "shelve.open", "jsonpickle.decode", "dill.load", "dill.loads")
PROCESS_CALLS = ("call", "run", "Popen", "check_call", "check_output", "getoutput", "getstatusoutput")
SQL_METHODS = {"execute", "executemany", "executescript", "raw", "read_sql", "read_sql_query"}
SQL_WORDS = ("select ", "insert ", "update ", "delete ", "drop ", "create ", " where ", " from ")
SECRET_WORDS = ("token", "secret", "password", "passwd", "salt", "nonce", "session", "otp", "apikey", "api_key")
OLD_PROTOCOLS = ("PROTOCOL_SSLv2", "PROTOCOL_SSLv3", "PROTOCOL_TLSv1", "PROTOCOL_TLSv1_1")


def is_constant(node):
    return isinstance(node, ast.Constant)


def text_parts(node):
    """The fixed text pieces of an expression that builds a string."""
    return "".join(part.value.lower() for part in ast.walk(node)
                   if isinstance(part, ast.Constant) and isinstance(part.value, str))


def builds_text(node):
    """True if the expression makes a string out of variable pieces (f-string, +, %, .format)."""
    if isinstance(node, ast.JoinedStr):
        return any(isinstance(v, ast.FormattedValue) for v in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return not (is_constant(node.left) and is_constant(node.right))
    return (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format"
            and is_constant(node.func.value))


def check_call(call, names):
    name = names.full(call.func)
    results = []
    first = call.args[0] if call.args else None

    if name in ("eval", "exec") and first is not None and not is_constant(first):
        results.append(EVAL)
    if name in ("os.system", "os.popen") and first is not None and not is_constant(first):
        results.append(SHELL)
    if name.startswith("subprocess.") and name.split(".")[-1] in PROCESS_CALLS and first is not None \
            and not is_constant(first) and names.value(argument(call, "shell")) is True:
        results.append(SHELL)
    if any(name == loader or name.endswith("." + loader) for loader in UNSAFE_LOADERS):
        results.append(UNSAFE_LOAD)
    if name.endswith("yaml.unsafe_load"):
        results.append(YAML)
    elif name.endswith("yaml.load"):
        loader = argument(call, "Loader", 1)
        if loader is None or not names.full(loader).split(".")[-1].startswith(("Safe", "CSafe")):
            results.append(YAML)
    if name.endswith("tempfile.mktemp"):
        results.append(MKTEMP)
    if isinstance(call.func, ast.Attribute) and call.func.attr == "run" and names.value(argument(call, "debug")) is True:
        results.append(DEBUG)
    if name.endswith("jwt.decode"):
        options = argument(call, "options")
        unsigned = isinstance(options, ast.Dict) and any(
            is_constant(k) and k.value == "verify_signature" and names.value(v) is False
            for k, v in zip(options.keys, options.values))
        if names.value(argument(call, "verify")) is False or unsigned:
            results.append(JWT)
    elif names.value(argument(call, "verify")) is False or names.value(argument(call, "cert_reqs")) == "CERT_NONE":
        results.append(VERIFY_OFF)
    if name == "os.chmod":
        mode = names.value(argument(call, "mode", 1))
        if isinstance(mode, int) and mode & 0o002:
            results.append(CHMOD)
    if isinstance(call.func, ast.Attribute) and call.func.attr in SQL_METHODS and first is not None \
            and builds_text(first) and any(word in text_parts(first) for word in SQL_WORDS):
        results.append(SQL)
    return results


def find_risks(tree, names=None):
    names = names or Names(tree)
    findings = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            findings += [(node.lineno, *result) for result in check_call(node, names)]
        elif isinstance(node, ast.Attribute):
            full = names.full(node)
            if full.endswith(("ssl.CERT_NONE", "ssl._create_unverified_context")):
                findings.append((node.lineno, *VERIFY_OFF))
            elif full.endswith(tuple("ssl." + p for p in OLD_PROTOCOLS)):
                findings.append((node.lineno, *OLD_TLS))
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                label = target.attr if isinstance(target, ast.Attribute) else target.id if isinstance(target, ast.Name) else ""
                if label == "check_hostname" and names.value(node.value) is False:
                    findings.append((node.lineno, *VERIFY_OFF))
                if label == "DEBUG" and isinstance(node.value, ast.Constant) and node.value.value is True:
                    findings.append((node.lineno, *DEBUG))
                if any(word in label.lower() for word in SECRET_WORDS) and any(
                        isinstance(part, ast.Call) and names.full(part.func).startswith("random.")
                        for part in ast.walk(node.value)):
                    findings.append((node.lineno, *WEAK_RANDOM))
    return findings
