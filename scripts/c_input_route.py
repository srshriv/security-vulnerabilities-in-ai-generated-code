"""
c_input_route.py - how a C program with main takes its input (Phase 13 B).

  detect(source) -> {"route", "file", "usable", "reason", "opens", "reads_stdin"}

Routes (author rule, Phase 13):
  ARGV_FILE   the program opens the file named by argv[1] for reading: fopen / fopen64 /
              freopen / open / open64 whose path argument is argv[1], or a variable assigned
              from argv[1] (char *path = argv[1]; ... fopen(path, "r"))
  FIXED_FILE  otherwise, it opens a file with a fixed name for reading (a string literal as
              the path) and never opens that name for writing (a file the program writes
              itself is its own state, not input); file = the first such name in the source. usable = 0 when the name
              is absolute, contains "..", or is empty: the sandbox can only create files below
              its work directory, so the program is then fuzzed and replayed as STDIN (reason
              kept).
  STDIN       otherwise (today's route)
Reading: an fopen / freopen mode that starts with "r" or contains "+"; an open whose flags
name O_RDONLY or O_RDWR, or no O_WRONLY. Opens for writing only never set a route.
The source is read as text with comments removed (string literals kept); calls made through
macros or other wrappers are not seen (the program then stays STDIN).

Users: run_dynamic.py (AFL++ file argument @@ for ARGV_FILE, afl-fuzz -f <name> for
FIXED_FILE; replays and the coverage replay write the input to the same place),
replay_cbmc.py (the counterexample's file reads become the file), klee_runner.py /
replay_klee.py (ARGV_FILE: KLEE runs with argv[1] = "A" and one symbolic file A).
Pure functions, tested without the tools.
"""
import posixpath
import re

ROUTES = ("STDIN", "ARGV_FILE", "FIXED_FILE")
OPEN_FUNCTIONS = {"fopen": 0, "fopen64": 0, "freopen": 0, "open": 0, "open64": 0}
_OPEN_RE = re.compile(r"\b(fopen64|fopen|freopen|open64|open)\s*\(")
_ARGV1 = re.compile(r"^\(?\s*argv\s*\[\s*1\s*\]\s*\)?$")
_ALIAS_RE = re.compile(r"\b([A-Za-z_]\w*)\s*=\s*argv\s*\[\s*1\s*\]")
_STDIN_RE = re.compile(r"\b(scanf|getchar|gets|getline)\s*\(|\bstdin\b|\bread\s*\(\s*(0|STDIN_FILENO)\s*,")
FILE_NAME_IN_SANDBOX = "input.bin"      # the file passed as argv[1] in fuzzing and replay


def strip_comments(text):
    """The source with /* */ and // comments replaced by spaces; string and character literals kept."""
    out, i, n = [], 0, len(text)
    while i < n:
        c = text[i]
        if c in "\"'":
            j = i + 1
            while j < n and text[j] != c:
                j += 2 if text[j] == "\\" else 1
            out.append(text[i:j + 1])
            i = j + 1
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
            out.append(re.sub(r"[^\n]", " ", text[i:j]))
            i = j
        elif text.startswith("//", i):
            j = text.find("\n", i)
            j = n if j < 0 else j
            out.append(" " * (j - i))
            i = j
        else:
            out.append(c)
            i += 1
    return "".join(out)


def _arguments(text, start):
    """Top-level comma-separated arguments of the call whose '(' is at text[start]."""
    depth, i, args, cur = 0, start, [], []
    while i < len(text):
        c = text[i]
        if c in "\"'":
            j = i + 1
            while j < len(text) and text[j] != c:
                j += 2 if text[j] == "\\" else 1
            cur.append(text[i:j + 1])
            i = j + 1
            continue
        if c in "([{":
            depth += 1
            if depth == 1:
                i += 1
                continue
        elif c in ")]}":
            depth -= 1
            if depth == 0:
                args.append("".join(cur).strip())
                return args
        elif c == "," and depth == 1:
            args.append("".join(cur).strip())
            cur = []
            i += 1
            continue
        cur.append(c)
        i += 1
    return None


def _literal(arg):
    m = re.fullmatch(r'"((?:[^"\\]|\\.)*)"', (arg or "").strip())
    return m.group(1) if m else None


def _reads(func, args):
    if func in ("fopen", "fopen64", "freopen"):
        mode = _literal(args[1]) if len(args) > 1 else None
        return mode is not None and (mode.startswith("r") or "+" in mode)
    flags = args[1] if len(args) > 1 else ""
    return bool(re.search(r"\bO_(RDONLY|RDWR)\b", flags)) or not re.search(r"\bO_WRONLY\b", flags)


def detect(source):
    text = strip_comments(source or "")
    aliases = set(_ALIAS_RE.findall(text))
    opens, written = [], set()
    for m in _OPEN_RE.finditer(text):
        args = _arguments(text, m.end() - 1)
        if not args:
            continue
        func, path = m.group(1), args[0]
        line = text.count("\n", 0, m.start()) + 1
        if not _reads(func, args):
            if _literal(path) is not None:
                written.add(_literal(path))
            continue
        if _ARGV1.match(path) or path in aliases:
            opens.append({"function": func, "line": line, "kind": "argv1", "path": path})
        elif _literal(path) is not None:
            opens.append({"function": func, "line": line, "kind": "literal", "path": _literal(path)})
    out = {"route": "STDIN", "file": None, "usable": 1, "reason": None, "opens": opens,
           "reads_stdin": bool(_STDIN_RE.search(text))}
    if any(o["kind"] == "argv1" for o in opens):
        out.update(route="ARGV_FILE", file=FILE_NAME_IN_SANDBOX)
        return out
    literal = [o for o in opens if o["kind"] == "literal" and o["path"] not in written]
    if literal:
        name = literal[0]["path"]
        out.update(route="FIXED_FILE", file=name)
        norm = posixpath.normpath(name) if name else ""
        if not name or name.startswith("/") or norm.startswith("..") or "\\" in name or "\0" in name:
            out.update(usable=0, reason=f"fixed file name {name!r} is not below the work directory: "
                                        f"fuzzed and replayed as STDIN")
    return out


def effective(route_info):
    """The route actually used: STDIN when a FIXED_FILE name is not usable."""
    return route_info["route"] if route_info["usable"] else "STDIN"


def opens_route_file(route_info, source, line):
    """True when the open call at `line` of the source opens the route's file."""
    for o in route_info["opens"]:
        if o["line"] == line:
            if route_info["route"] == "ARGV_FILE":
                return o["kind"] == "argv1"
            return o["kind"] == "literal" and o["path"] == route_info["file"]
    return False
