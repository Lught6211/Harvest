"""Follows input that an outsider controls (web requests, network data, typed input, command line) to dangerous calls.

Python is followed by structure, inside one function at a time. JavaScript is followed by text, inside one file.
shortcut: a value passed to another function, or returned from one, is not followed; that needs whole-program analysis.
A finding here is a path from input to a dangerous call that nothing on the way cleaned. No finding does NOT mean safe."""
import ast
import re

from harvest.detectors.pyast import Names, argument, dotted

WEB_ATTRS = {"args", "form", "values", "json", "data", "cookies", "headers", "files", "GET", "POST", "body", "query_params",
             "path_params", "get_json", "get_data", "query", "params"}
SOURCE_METHODS = {"get_argument", "get_query_argument", "get_body_argument", "recv", "recvfrom", "recv_into"}
SOURCE_CALLS = {"input", "raw_input"}
CLEANERS = {"int", "float", "bool", "len", "uuid.UUID", "os.path.basename", "shlex.quote", "html.escape", "markupsafe.escape",
            "escape", "secure_filename", "werkzeug.utils.secure_filename", "urllib.parse.quote", "quote", "pipes.quote",
            "re.escape", "bleach.clean", "django.utils.html.escape", "json.dumps", "hashlib.sha256", "hashlib.md5"}
CARRIERS = {"str", "bytes", "bytearray", "os.path.join", "os.path.abspath", "os.path.normpath", "os.path.expanduser", "pathlib.Path",
            "pathlib.PurePath", "Path", "urllib.parse.unquote", "urllib.parse.unquote_plus", "base64.b64decode", "json.loads",
            "shlex.split", "list", "tuple", "set", "sorted", "reversed", "format", "decode", "encode"}
ROUTE_WORDS = {"route", "get", "post", "put", "delete", "patch", "websocket", "api_route"}
PROCESS = {"call", "run", "Popen", "check_call", "check_output", "getoutput", "getstatusoutput"}
SQL_METHODS = {"execute", "executemany", "executescript", "raw", "read_sql", "read_sql_query", "extra"}
FILE_SINKS = {"open", "os.remove", "os.unlink", "os.rmdir", "os.rename", "os.listdir", "os.makedirs", "os.mkdir", "shutil.copy",
              "shutil.copyfile", "shutil.move", "shutil.rmtree", "send_file", "flask.send_file", "send_from_directory",
              "flask.send_from_directory", "FileResponse"}
NETWORK = {"get", "post", "put", "delete", "head", "patch", "request", "urlopen"}
LOADERS = ("pickle.load", "pickle.loads", "marshal.load", "marshal.loads", "dill.loads", "jsonpickle.decode", "shelve.open")
TEMPLATE = {"render_template_string", "flask.render_template_string", "Markup", "markupsafe.Markup", "mark_safe", "django.utils.safestring.mark_safe"}

KINDS = {  # kind -> (advice, rule, tag)
    "shell": ("{source} reaches a shell command: an attacker can run commands. Pass a list without shell=True, or validate the input", "py.taint-shell", "CWE-78"),
    "code": ("{source} reaches eval/exec: an attacker can run code", "py.taint-code", "CWE-95"),
    "sql": ("{source} reaches a SQL query as text: SQL injection. Pass values as parameters", "py.taint-sql", "CWE-89"),
    "path": ("{source} chooses a file path: an attacker can read or change other files (../). Check the path stays in one folder", "py.taint-path", "CWE-22"),
    "load": ("{source} is loaded as objects: an attacker can run code. Use JSON instead", "py.taint-deserialize", "CWE-502"),
    "ssrf": ("{source} chooses the address this program connects to: an attacker can reach internal services. Allow only known hosts", "py.taint-ssrf", "CWE-918"),
    "template": ("{source} becomes a page template or trusted HTML: cross-site scripting or template injection. Escape it", "py.taint-template", "CWE-79"),
    "redirect": ("{source} chooses where the visitor is sent: open redirect. Allow only known addresses", "py.taint-redirect", "CWE-601"),
}


LOCAL = {"Command-line or typed input", "Typed input"}


def source_of(full):
    """A description if this dotted name is input an outsider controls."""
    parts = full.split(".")
    if full in ("sys.argv", "sys.stdin") or full.startswith(("sys.argv.", "sys.stdin.")):
        return "Command-line or typed input"
    if any(p == "request" and i + 1 < len(parts) and parts[i + 1] in WEB_ATTRS for i, p in enumerate(parts)):
        return "Web request data"
    if parts[-1] in SOURCE_METHODS:
        return "Network or request data"
    return None


class Scope:
    def __init__(self, names, label_for_parameters=None, parameters=()):
        self.names, self.tainted, self.found = names, {}, []
        for name in parameters:
            self.tainted[name] = label_for_parameters

    # -- is this expression built from outside input? --
    def taint(self, node):
        if isinstance(node, ast.Name):
            return self.tainted.get(node.id)
        if isinstance(node, (ast.Attribute, ast.Subscript)):
            full = self.names.full(node if isinstance(node, ast.Attribute) else node.value)
            return (source_of(full) if full else None) or self.taint(node.value)
        if isinstance(node, ast.Call):
            return self.call_taint(node)
        if isinstance(node, ast.BinOp):
            return self.taint(node.left) or self.taint(node.right)
        if isinstance(node, ast.JoinedStr):
            return next((t for v in node.values if isinstance(v, ast.FormattedValue) and (t := self.taint(v.value))), None)
        if isinstance(node, ast.IfExp):
            return self.taint(node.body) or self.taint(node.orelse)
        if isinstance(node, ast.BoolOp):
            return next((t for v in node.values if (t := self.taint(v))), None)
        if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
            return next((t for v in node.elts if (t := self.taint(v))), None)
        if isinstance(node, ast.Dict):
            return next((t for v in node.values if v is not None and (t := self.taint(v))), None)
        if isinstance(node, (ast.Starred, ast.Await)):
            return self.taint(node.value)
        return None

    def call_taint(self, call):
        full = self.names.full(call.func)
        if full in SOURCE_CALLS:
            return "Typed input"
        if full and source_of(full):
            return source_of(full)
        short = full.split(".")[-1] if full else (call.func.attr if isinstance(call.func, ast.Attribute) else "")
        if full in CLEANERS or short in CLEANERS:
            return None
        args = [*call.args, *(k.value for k in call.keywords)]
        if isinstance(call.func, ast.Attribute):
            inner = self.taint(call.func.value)
            if inner:
                return inner                                  # a method on tainted text: .strip(), .get(), .lower()
            if call.func.attr in ("format", "join"):
                return next((t for a in args if (t := self.taint(a))), None)
        if full in CARRIERS or short in CARRIERS:
            return next((t for a in args if (t := self.taint(a))), None)
        return None

    # -- walking the statements in order --
    def run(self, body):
        for _ in range(2):                                    # a second pass catches values set later in a loop
            self.block(body)
        return self.found

    def block(self, body):
        for stmt in body:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue                                      # each function is its own scope
            self.statement(stmt)

    def statement(self, stmt):
        if isinstance(stmt, ast.Assign):
            label = self.taint(stmt.value)
            for target in stmt.targets:
                self.assign(target, label)
        elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
            self.assign(stmt.target, self.taint(stmt.value))
        elif isinstance(stmt, ast.AugAssign):
            label = self.taint(stmt.value)
            if label:
                self.assign(stmt.target, label)
        elif isinstance(stmt, (ast.For, ast.AsyncFor)):
            self.assign(stmt.target, self.taint(stmt.iter))
        elif isinstance(stmt, (ast.With, ast.AsyncWith)):
            for item in stmt.items:
                if item.optional_vars is not None:
                    self.assign(item.optional_vars, self.taint(item.context_expr))
        for part in self.own_nodes(stmt):
            if isinstance(part, ast.Call):
                self.check(part)
        for field in ("body", "orelse", "finalbody"):
            self.block(getattr(stmt, field, None) or [])
        for handler in getattr(stmt, "handlers", []) or []:
            self.block(handler.body)

    @staticmethod
    def own_nodes(stmt):
        """Nodes of this statement only: nested statements are visited by block(), so a call is checked once."""
        stack = list(ast.iter_child_nodes(stmt))
        while stack:
            node = stack.pop()
            if isinstance(node, ast.stmt):
                continue
            yield node
            stack.extend(ast.iter_child_nodes(node))

    def assign(self, target, label):
        if isinstance(target, ast.Name):
            if label:
                self.tainted[target.id] = label
            else:
                self.tainted.pop(target.id, None)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for part in target.elts:
                self.assign(part, label)
        elif isinstance(target, ast.Starred):
            self.assign(target.value, label)

    # -- dangerous calls --
    def report(self, call, kind, label):
        if label in LOCAL and kind in ("path", "ssrf", "redirect"):
            return    # a command-line tool that opens the file or address its user typed is doing its job
        advice, rule, tag = KINDS[kind]
        item = (call.lineno, "WEAK NOW", advice.format(source=label), rule, (tag,))
        if item not in self.found:
            self.found.append(item)

    def check(self, call):
        name = self.names.full(call.func)
        short = name.split(".")[-1] if name else (call.func.attr if isinstance(call.func, ast.Attribute) else "")
        first = call.args[0] if call.args else None
        label = self.taint(first) if first is not None else None
        if name in ("eval", "exec", "compile") and label:
            self.report(call, "code", label)
        elif name in ("os.system", "os.popen") and label:
            self.report(call, "shell", label)
        elif name.startswith("subprocess.") and short in PROCESS and label and self.names.value(argument(call, "shell")) is True:
            self.report(call, "shell", label)
        elif any(name == loader or name.endswith("." + loader) for loader in LOADERS) and label:
            self.report(call, "load", label)
        elif isinstance(call.func, ast.Attribute) and short in SQL_METHODS and label:
            self.report(call, "sql", label)
        elif (name in FILE_SINKS or short in ("send_file", "send_from_directory")) and label:
            self.report(call, "path", label)
        elif (name.split(".")[0] in ("requests", "httpx") and short in NETWORK or name.endswith("urlopen")) and label:
            self.report(call, "ssrf", label)
        elif name in TEMPLATE and label:
            self.report(call, "template", label)
        elif short == "redirect" and label:
            self.report(call, "redirect", label)


def find_flows(tree, names=None):
    """[(line, label, advice, rule, tags)] for input that reaches a dangerous call inside one function or the module body."""
    names = names or Names(tree)
    found = Scope(names).run(tree.body)
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            routed = any(dotted(d.func if isinstance(d, ast.Call) else d).split(".")[-1] in ROUTE_WORDS for d in node.decorator_list)
            args = node.args
            every = [a.arg for a in (*args.posonlyargs, *args.args, *args.kwonlyargs)]
            params = [a for a in every if a not in ("self", "cls")] if routed else []
            found += Scope(names, "A web address or form value", params).run(node.body)
    return list(dict.fromkeys(found))


# ---- JavaScript, by text ----

REQ = r"req(?:uest)?\.(?:query|body|params|headers|cookies)"
JS_ASSIGN = re.compile(rf"\b(?:const|let|var)\s+(\w+)\s*=\s*[^;\n]*?{REQ}\b|\b(?:const|let|var)\s*\{{([^}}]+)\}}\s*=\s*{REQ}\b")
JS_CLEAN = re.compile(r"parseInt|parseFloat|Number\(|encodeURIComponent|escape\(|path\.basename|\.replace\(|sanitize|validator\.")
JS_SINKS = (
    ("shell", re.compile(r"\b(?:exec|execSync)\s*\(|child_process\.\w+\s*\(|\bspawn(?:Sync)?\s*\([^)]*shell\s*:\s*true"), "CWE-78",
     "{source} reaches a shell command: an attacker can run commands"),
    ("code", re.compile(r"\beval\s*\(|new\s+Function\s*\(|vm\.run\w*\s*\("), "CWE-95", "{source} reaches eval: an attacker can run code"),
    ("sql", re.compile(r"\.(?:query|execute|raw|run|all|get)\s*\(\s*(?:`[^`]*\$\{|[\"'][^\"']*[\"']\s*\+)"), "CWE-89",
     "{source} is joined into a SQL query: SQL injection. Use placeholders"),
    ("path", re.compile(r"\bfs\.(?:readFile|readFileSync|createReadStream|writeFile|writeFileSync|unlink|rm|readdir)\w*\s*\(|res\.(?:sendFile|download)\s*\("), "CWE-22",
     "{source} chooses a file path: an attacker can read other files (../)"),
    ("redirect", re.compile(r"res\.redirect\s*\("), "CWE-601", "{source} chooses where the visitor is sent: open redirect"),
    ("ssrf", re.compile(r"\b(?:axios(?:\.\w+)?|fetch|got|http\.get|https\.get|request)\s*\("), "CWE-918",
     "{source} chooses the address this program connects to: it can reach internal services"),
    ("xss", re.compile(r"res\.send\s*\(\s*`[^`]*\$\{|\.innerHTML\s*=|document\.write\s*\("), "CWE-79",
     "{source} is written into a page without escaping: cross-site scripting"),
)


def find_js_flows(text):
    """[(line, label, advice, rule, tags)] for request data that reaches a dangerous call in the same file."""
    lines = text.split("\n")[:20000]
    tainted = set()
    for line in lines:
        for m in JS_ASSIGN.finditer(line):
            if m.group(1):
                tainted.add(m.group(1))
            elif m.group(2):
                tainted |= {part.split(":")[-1].split("=")[0].strip() for part in m.group(2).split(",") if part.strip()}
    tainted.discard("")
    pattern = re.compile(rf"\b(?:{'|'.join(map(re.escape, sorted(tainted)))})\b|{REQ}\b") if tainted else re.compile(REQ + r"\b")
    found = []
    for number, line in enumerate(lines, 1):
        if len(line) > 2000 or not pattern.search(line):
            continue
        for kind, sink, tag, advice in JS_SINKS:
            if sink.search(line) and not JS_CLEAN.search(line):
                found.append((number, "WEAK NOW", advice.format(source="Web request data"), f"js.taint-{kind}", (tag,)))
    return found
