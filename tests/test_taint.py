import ast
import unittest

from harvest import scanner
from harvest.detectors import taint


def flows(code):
    return [(f[0], f[3]) for f in taint.find_flows(ast.parse(code))]


def rules_of(name, code):
    return sorted({f.rule for f in scanner.analyze(name, code.encode()).findings})


class PythonFlows(unittest.TestCase):
    def test_web_input_to_shell_sql_and_path(self):
        code = ("from flask import request, send_file\nimport os\n\n"
                "def view():\n    name = request.args.get('n')\n    os.system('ping ' + name)\n"
                "    cur.execute(f\"select * from t where id = {request.form['id']}\")\n"
                "    return send_file(request.args['f'])\n")
        self.assertEqual(flows(code), [(6, "py.taint-shell"), (7, "py.taint-sql"), (8, "py.taint-path")])

    def test_cleaned_or_constant_values_do_not_fire(self):
        code = ("import os, shlex\nfrom flask import request\n\ndef view():\n"
                "    os.system('x ' + shlex.quote(request.args['a']))\n"
                "    i = int(request.args['id'])\n    cur.execute(f'select * from t where id = {i}')\n"
                "    cur.execute('select * from t where id = %s', (request.form['id'],))\n"
                "    name = request.args['a']\n    name = 'fixed'\n    os.system(name)\n    os.system('ls')\n"
                "    open(os.path.basename(request.args['f']))\n")
        self.assertEqual(flows(code), [])

    def test_route_parameters_and_typed_input(self):
        self.assertEqual(flows("@app.route('/f/<p>')\ndef f(p):\n    return send_file(p)\n"), [(3, "py.taint-path")])
        self.assertEqual(flows("def f(p):\n    return send_file(p)\n"), [])      # not a web handler: parameters are not assumed hostile
        self.assertEqual(flows("eval(input())\n"), [(1, "py.taint-code")])
        self.assertEqual(flows("import subprocess\nx = input()\ny = x.strip().lower()\nsubprocess.run(y, shell=True)\n"), [(4, "py.taint-shell")])
        self.assertEqual(flows("import subprocess\nsubprocess.run(input())\n"), [])  # no shell: not a shell injection

    def test_loops_methods_unpacking_and_other_sinks(self):
        code = ("import os, pickle, requests, sys\n"
                "for i in range(2):\n    os.system(cmd)\n    cmd = input()\n"
                "a, b = sys.argv[1:3]\npickle.loads(a)\nrequests.get(request.args['u'])\n"
                "redirect(request.args['next'])\nrender_template_string(request.form['t'])\n")
        self.assertEqual(sorted(r for _, r in flows(code)), ["py.taint-deserialize", "py.taint-redirect", "py.taint-shell", "py.taint-ssrf", "py.taint-template"])

    def test_a_command_line_tool_opening_the_file_its_user_named_is_not_a_finding(self):
        self.assertEqual(flows("import sys\nopen(sys.argv[1])\n"), [])
        self.assertEqual(flows("import sys, os\nos.system(sys.argv[1])\n"), [(2, "py.taint-shell")])

    def test_each_function_is_its_own_scope(self):
        code = "def a():\n    x = input()\n\ndef b():\n    os.system(x)\n"
        self.assertEqual(flows(code), [])

    def test_scanner_replaces_the_generic_finding_on_the_same_line(self):
        code = "import os\nfrom flask import request\n\ndef v():\n    os.system('ping ' + request.args['h'])\n"
        found = rules_of("app.py", code)
        self.assertIn("py.taint-shell", found)
        self.assertNotIn("py.shell", found)
        self.assertIn("py.shell", rules_of("tool.py", "import os\ndef v(x):\n    os.system('ping ' + x)\n"))

    def test_python_standard_library_does_not_crash_the_walker(self):
        import sysconfig
        from pathlib import Path
        count = 0
        for path in sorted(Path(sysconfig.get_paths()["stdlib"]).glob("*.py"))[:250]:
            try:
                tree = ast.parse(path.read_text(errors="replace"))
            except (SyntaxError, ValueError):
                continue
            count += len(taint.find_flows(tree))
        self.assertLess(count, 15)        # the standard library is not full of injection holes


class JavaScriptFlows(unittest.TestCase):
    def test_request_data_to_dangerous_calls(self):
        code = ("const id = req.query.id;\nconst { dir, name: n } = req.body;\n"
                "db.query(`select * from t where id = ${id}`);\nexec('ls ' + dir);\nres.redirect(req.query.next);\n"
                "fs.readFile(n, cb);\nres.send(`<p>${id}</p>`);\n")
        self.assertEqual(sorted({f[3] for f in taint.find_js_flows(code)}),
                         ["js.taint-path", "js.taint-redirect", "js.taint-shell", "js.taint-sql", "js.taint-xss"])

    def test_cleaned_or_unrelated_values_do_not_fire(self):
        code = ("const id = parseInt(req.query.id);\nconst other = 5;\ndb.query(`select ${other}`);\n"
                "exec('ls');\nfs.readFile(path.basename(req.query.f), cb);\n")
        self.assertEqual(taint.find_js_flows(code), [])

    def test_scanner_reads_js_files(self):
        self.assertIn("js.taint-shell", rules_of("server.js", "app.get('/', (req, res) => { exec('ls ' + req.query.d); });\n"))

    def test_huge_or_odd_input_is_fine(self):
        taint.find_js_flows("const a = req.query.a;\n" + "x" * 3_000_000)
        taint.find_js_flows("\n".join(f"const v{i} = req.query.q{i};" for i in range(50000)))


if __name__ == "__main__":
    unittest.main()
