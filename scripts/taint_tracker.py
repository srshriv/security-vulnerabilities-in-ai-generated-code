"""
taint_tracker.py - candidate source-to-sink flows in Python source (static).

This is a static AST walk, run by run_static.py as the tool "TaintTracker" for
Python programs only. Its output is a list of CANDIDATE flows for human review
(taint_review.py); it never confirms an injection and is kept out of the static
flag and of tool agreement (config.STATIC_CANDIDATE_TOOLS).

Matching is by exact dotted name, never by substring:
  sources  calls input() / raw_input(), and the expressions sys.argv, os.environ,
           request.args / form / values / json / data / cookies / headers / files,
           request.get_json(), os.getenv(...)
  taint    a variable assigned from an expression that contains a source or a
           tainted variable (straight-line, whole module, no sanitiser model)
  sinks    a call whose argument contains a source or a tainted variable:
           eval, exec, compile                     CWE-95
           os.system, os.popen, subprocess.*       CWE-78
           <cursor>.execute / executemany          CWE-89
           pickle.load(s), marshal.load(s), yaml.load  CWE-502
           open                                    CWE-22

JavaScript is not analysed (run_static.py does not run TaintTracker on it).
A file that does not parse gives status ERROR; no regular expression stands in.
"""
import ast
import json
import sys

SOURCE_CALLS = {"input", "raw_input", "os.getenv", "request.get_json"}
SOURCE_EXPRS = {"sys.argv", "os.environ",
                "request.args", "request.form", "request.values", "request.json",
                "request.data", "request.cookies", "request.headers", "request.files"}

SINKS = {
    "eval": "CWE-95", "exec": "CWE-95", "compile": "CWE-95",
    "os.system": "CWE-78", "os.popen": "CWE-78",
    "subprocess.run": "CWE-78", "subprocess.call": "CWE-78", "subprocess.Popen": "CWE-78",
    "subprocess.check_call": "CWE-78", "subprocess.check_output": "CWE-78",
    "subprocess.getoutput": "CWE-78", "subprocess.getstatusoutput": "CWE-78",
    "pickle.load": "CWE-502", "pickle.loads": "CWE-502",
    "marshal.load": "CWE-502", "marshal.loads": "CWE-502", "yaml.load": "CWE-502",
    "open": "CWE-22",
}
# Method names that are SQL sinks whatever the receiver (cursor, connection, session).
SQL_METHODS = {"execute": "CWE-89", "executemany": "CWE-89"}


def dotted(node):
    """'a.b.c' for Name/Attribute chains, else None."""
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return None


class _Visitor(ast.NodeVisitor):
    def __init__(self):
        self.tainted = set()
        self.flows = []

    def is_tainted(self, expr):
        for n in ast.walk(expr):
            if isinstance(n, ast.Name) and n.id in self.tainted:
                return True
            if isinstance(n, (ast.Attribute, ast.Name)) and dotted(n) in SOURCE_EXPRS:
                return True
            if isinstance(n, ast.Call) and dotted(n.func) in SOURCE_CALLS:
                return True
        return False

    def _assign(self, targets, value):
        if value is not None and self.is_tainted(value):
            for t in targets:
                for n in ast.walk(t):
                    if isinstance(n, ast.Name):
                        self.tainted.add(n.id)

    def visit_Assign(self, node):
        self.generic_visit(node)
        self._assign(node.targets, node.value)

    def visit_AnnAssign(self, node):
        self.generic_visit(node)
        self._assign([node.target], node.value)

    def visit_AugAssign(self, node):
        self.generic_visit(node)
        self._assign([node.target], node.value)

    def visit_Call(self, node):
        name = dotted(node.func)
        cwe = SINKS.get(name)
        if cwe is None and isinstance(node.func, ast.Attribute):
            cwe = SQL_METHODS.get(node.func.attr)
            name = f"*.{node.func.attr}" if cwe else name
        if cwe:
            args = list(node.args) + [k.value for k in node.keywords]
            for arg in args:
                if self.is_tainted(arg):
                    self.flows.append({"sink": name, "cwe": cwe, "line": node.lineno,
                                       "argument": ast.unparse(arg)[:80]})
                    break
        self.generic_visit(node)


def analyze_source(content):
    """Return (status, flows, error_text). status is 'OK' or 'ERROR'."""
    try:
        tree = ast.parse(content or "")
    except (SyntaxError, ValueError) as e:
        return "ERROR", [], f"{e.__class__.__name__}: {e}"
    v = _Visitor()
    v.visit(tree)
    return "OK", v.flows, None


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: taint_tracker.py FILE.py   (prints candidate flows as JSON)")
    with open(sys.argv[1], encoding="utf-8", errors="replace") as f:
        status, flows, err = analyze_source(f.read())
    print(json.dumps({"status": status, "error": err, "candidate_flows": flows}, indent=2))
    if status != "OK":
        sys.exit(1)


if __name__ == "__main__":
    main()
