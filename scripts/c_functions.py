"""
c_functions.py - C function definitions of a program and the drivers built for them.

  functions_from_ast(json_text)      function definitions in the main file, from
                                     `clang -Xclang -ast-dump=json -fsyntax-only`
                                     (run in the sandbox by run_cbmc_batch.py)
  klee_function_harness(fn)          main() that makes every parameter symbolic and
                                     calls fn (klee_runner.py, programs without main)
  replay_plan(...)                   whether a CBMC counterexample can be fed to the
                                     real program, and the main() that does it
                                     (replay_cbmc.py)

Pure functions, tested without the tools.
"""
import json
import re

import config

_QUALIFIERS = {"const", "volatile", "restrict", "__restrict", "__restrict__", "register"}

# Integer types a counterexample value can be replayed for: name -> (bits, signed).
# Widths are those of x86-64 Linux (LP64), the platform CBMC and the replay build use.
INTEGER_TYPES = {
    "char": (8, True), "signed char": (8, True), "unsigned char": (8, False),
    "short": (16, True), "short int": (16, True), "signed short": (16, True), "signed short int": (16, True),
    "unsigned short": (16, False), "unsigned short int": (16, False), "short unsigned int": (16, False),
    "int": (32, True), "signed": (32, True), "signed int": (32, True),
    "unsigned": (32, False), "unsigned int": (32, False),
    "long": (64, True), "long int": (64, True), "signed long": (64, True), "signed long int": (64, True),
    "unsigned long": (64, False), "unsigned long int": (64, False), "long unsigned int": (64, False),
    "long long": (64, True), "long long int": (64, True), "signed long long": (64, True),
    "unsigned long long": (64, False), "unsigned long long int": (64, False),
    "long long unsigned int": (64, False),
    "_Bool": (8, False), "bool": (8, False),
}
_CHAR_TYPES = {"char", "signed char", "unsigned char"}


def _strip_qualifiers(t):
    words = [w for w in (t or "").replace("*", " * ").split() if w not in _QUALIFIERS]
    return " ".join(words).replace(" * ", "*").replace(" *", "*").strip()


def _param(p):
    t = p.get("type") or {}
    return {"name": p.get("name"), "type": t.get("qualType"),
            "desugared": t.get("desugaredQualType") or t.get("qualType")}


def functions_from_ast(json_text):
    """[{name, params: [{name, type, desugared}], variadic, static, line}] for every
    function *defined* (with a body) in the main file, in source order; main excluded."""
    root = json.loads(json_text)
    out = []
    for node in root.get("inner", []):
        if node.get("kind") != "FunctionDecl" or node.get("isImplicit"):
            continue
        loc = node.get("loc") or {}
        loc = loc.get("expansionLoc", loc)
        if "includedFrom" in loc:
            continue
        inner = node.get("inner", [])
        if not any(c.get("kind") == "CompoundStmt" for c in inner):
            continue
        name = node.get("name")
        if not name or name == "main":
            continue
        out.append({"name": name,
                    "params": [_param(c) for c in inner if c.get("kind") == "ParmVarDecl"],
                    "variadic": bool(node.get("variadic")),
                    "static": node.get("storageClass") == "static",
                    "line": loc.get("line")})
    return out


# ---------------------------------------------------------------------------
# KLEE harness for one function
# ---------------------------------------------------------------------------

def klee_function_harness(fn, buffer_bytes=None):
    """(harness_text, None) or (None, reason). The harness is appended to the program.

    Scalar and struct parameters are symbolic objects of their own type. A pointer
    parameter points to a symbolic array of its pointee type of at least
    buffer_bytes bytes (void* -> char); char buffers end in a 0 byte so that string
    functions stay inside them. Pointers to pointers, function pointers, arrays and
    va_list parameters are not supported.
    """
    n = buffer_bytes or config.KLEE_SYM_BUFFER_BYTES
    decls, args = [], []
    for i, p in enumerate(fn["params"]):
        t = (p.get("type") or "").strip()
        sym = p.get("name") or f"arg{i}"
        if not t:
            return None, f"parameter {i} of {fn['name']} has no type"
        if "(" in t or "[" in t or "va_list" in t:
            return None, f"parameter {sym} of {fn['name']} has unsupported type '{t}'"
        bare = _strip_qualifiers(t)
        var = f"klee_p{i}"
        if bare.endswith("*"):
            pointee = bare[:-1].strip()
            if pointee.endswith("*"):
                return None, f"parameter {sym} of {fn['name']} is a pointer to pointer ('{t}')"
            if pointee in ("void", ""):
                pointee = "char"
            decls.append(f"    static {pointee} {var}[({n} + sizeof({pointee}) - 1) / sizeof({pointee})];")
            decls.append(f'    klee_make_symbolic({var}, sizeof({var}), "{sym}");')
            if pointee in _CHAR_TYPES:
                decls.append(f"    {var}[sizeof({var}) - 1] = 0;")
            args.append(var)
        elif bare in ("_Bool", "bool"):
            decls.append(f"    int {var}_raw;")
            decls.append(f'    klee_make_symbolic(&{var}_raw, sizeof({var}_raw), "{sym}");')
            decls.append(f"    _Bool {var} = {var}_raw != 0;")
            args.append(var)
        else:
            decls.append(f"    {bare} {var};")
            decls.append(f'    klee_make_symbolic(&{var}, sizeof({var}), "{sym}");')
            args.append(var)
    text = ("\n/* KLEE harness appended by klee_runner.py */\n"
            "extern void klee_make_symbolic(void *addr, __SIZE_TYPE__ nbytes, const char *name);\n"
            "int main(void) {\n" + "\n".join(decls) + ("\n" if decls else "")
            + f"    {fn['name']}({', '.join(args)});\n    return 0;\n}}\n")
    return text, None


# ---------------------------------------------------------------------------
# Replay of a CBMC counterexample
# ---------------------------------------------------------------------------

def integer_value(text, binary, bits, signed):
    """Integer from a CBMC trace value: decimal text (with C suffixes, TRUE/FALSE)
    first, the binary attribute otherwise. None when neither is readable."""
    s = (text or "").strip()
    if s in ("TRUE", "true"):
        return 1
    if s in ("FALSE", "false"):
        return 0
    m = re.fullmatch(r"(-?\d+)[uUlL]*", s)
    if m:
        return int(m.group(1))
    if binary and re.fullmatch(r"[01]+", binary):
        v = int(binary, 2)
        width = len(binary)
        if signed and v >= 1 << (width - 1):
            v -= 1 << width
        return v
    return None


def _c_literal(value, t, signed):
    if not signed:
        return f"({t}){value}ULL"
    if value == -(1 << 63):
        return f"({t})(-9223372036854775807LL - 1)"
    return f"({t})({value}LL)"


def replay_plan(entry, counterexample, function=None, no_body_functions=(), source=None):
    """Compatibility form of plan_replay: (ok, reason, harness_text)."""
    plan = plan_replay(entry, counterexample, function, no_body_functions, source)
    return plan["ok"], plan["reason"], plan["harness"]


def failure_place(ce):
    """{"file", "line", "how"} where the sanitizer must report a replayed failure: the
    failure's own location when it is in prog.c, else the call site in prog.c of the library
    function (CBMC model) the failure is inside. None when neither is known."""
    loc = (ce or {}).get("location") or {}
    if loc.get("file") == "prog.c" and loc.get("line"):
        return {"file": "prog.c", "line": loc["line"], "how": "failure"}
    stack = []
    for st in (ce or {}).get("steps") or []:
        if st["kind"] == "call":
            stack.append(st)
        elif st["kind"] == "return" and stack:
            stack.pop()
    for st in reversed(stack):
        if st.get("file") == "prog.c" and st.get("line"):
            return {"file": "prog.c", "line": st["line"], "how": "call_site"}
    return None


def plan_replay(entry, counterexample, function=None, no_body_functions=(), source=None, route=None):
    """Decide how a CBMC counterexample is replayed on the real program (Phase 11.3).

    entry: 'main' (the program runs with the stdin bytes and arguments taken from the trace)
    or 'function' (function: dict from functions_from_ast, called once from a generated
    main()). Returns a dict:
      ok, code, reason   code (HARNESS_ERROR reasons): NO_TRACE, FILE_INPUT, LIBRARY_MODEL,
                         STDIN_UNCONVERTIBLE, STDIN_AND_FILE, ARGV_UNKNOWN, INPUT_UNKNOWN,
                         NO_SIGNATURE, PARAMETER_UNSUPPORTED, PARAMETER_UNKNOWN
      route              (Phase 13 B) c_input_route.detect of the program, for entry 'main':
                         with ARGV_FILE or a usable FIXED_FILE the trace's reads of that file
                         become plan["file"] = {"name", "bytes", "present"} (present 0 when
                         CBMC's open failed), routes gets 'file', and for ARGV_FILE argv[1] is
                         the file's name
      harness            main() appended for a 'function' replay, else None
      stdin, args        bytes fed on stdin; argument strings after argv[0]
      routes             'stdin' (values read through stdin functions), 'argv' (argc' > 1),
                         'libc' (functions without a body in CBMC run as the real C library
                         function), none: plain replay
      require_match      True for any route: CONFIRMED needs a sanitizer report of the
                         same failure class (config.REPLAY_CLASS_MATCH) at the same place
      place, property_class, libc_functions, stdin_reads, argc
      input_adapted      True when replay_inputs adapted a scanf %s value CBMC chose that scanf
                         cannot deliver (white space, empty, bytes after the NUL); adapted_inputs:
                         [{read, function, line, conversion, target, kinds, original, delivered}]
                         (original/delivered: hex bytes). It does not change how the replay
                         is judged.
    """
    import replay_inputs as ri
    ce = counterexample or {}
    plan = {"ok": False, "code": None, "reason": None, "harness": None, "stdin": b"", "args": [], "routes": [],
            "require_match": False, "place": failure_place(ce), "property_class": None,
            "libc_functions": [], "stdin_reads": [], "argc": None, "input_adapted": False, "adapted_inputs": []}

    def fail(code, reason):
        plan.update(ok=False, code=code, reason=f"{code}: {reason}")
        return plan

    if ce.get("trace_missing"):
        return fail("NO_TRACE", "CBMC printed no trace for the failing property")
    prop = ce.get("property") or ""
    parts = prop.split(".")
    plan["property_class"] = parts[-2] if len(parts) >= 3 else prop
    called = set(ce.get("called_functions") or [])
    import c_input_route
    file_mode = entry == "main" and route is not None and c_input_route.effective(route) != "STDIN"
    plan["input_route"] = c_input_route.effective(route) if route is not None else None
    files = sorted(called & ri.FILE_FUNCTIONS)
    if files and not file_mode:
        return fail("FILE_INPUT", f"the trace opens a file ({', '.join(files)})")
    models = sorted(called & (config.REPLAY_NONDET_FUNCTIONS - ri.STDIN_FUNCTIONS - ri.FILE_FUNCTIONS))
    if models:
        return fail("LIBRARY_MODEL", f"trace takes values from CBMC library models of {', '.join(models)}")
    try:
        if file_mode and called & (ri.STDIN_FUNCTIONS | ri.FILE_FUNCTIONS):
            if source is None:
                return fail("STDIN_UNCONVERTIBLE", "trace reads its input file and no source was given")
            data, plan["stdin_reads"] = ri.stdin_bytes(ce, source, route)
            opens = [d["open"] for d in plan["stdin_reads"] if "open" in d]
            present = int(not opens or opens[0] != "FAILED")
            plan["file"] = {"name": route["file"], "bytes": data if present else None, "present": present,
                            "open": opens[0] if opens else None}
            plan["routes"].append("file")
            plan["adapted_inputs"] = [dict(read=d["read"], function=d["function"], line=d["line"], **a)
                                      for d in plan["stdin_reads"] for a in d.get("adapted") or []]
            plan["input_adapted"] = bool(plan["adapted_inputs"])
        elif called & ri.STDIN_FUNCTIONS:
            if source is None:
                return fail("STDIN_UNCONVERTIBLE", "trace reads input through "
                            f"{', '.join(sorted(called & ri.STDIN_FUNCTIONS))} and no source was given")
            plan["stdin"], plan["stdin_reads"] = ri.stdin_bytes(ce, source)
            plan["routes"].append("stdin")
            plan["adapted_inputs"] = [dict(read=d["read"], function=d["function"], line=d["line"], **a)
                                      for d in plan["stdin_reads"] for a in d.get("adapted") or []]
            plan["input_adapted"] = bool(plan["adapted_inputs"])
        fixed = {1: route["file"].encode()} if file_mode and route["route"] == "ARGV_FILE" else None
        args, argd = ri.argv_strings(ce, fixed) if entry == "main" else ([], {"argc": None})
    except ri.ReplayInputError as e:
        return fail(e.code, e.message)
    plan["argc"] = argd["argc"]
    if args:
        plan["args"] = args
        plan["routes"].append("argv")
    nobody = sorted(called & set(no_body_functions or ()))
    if nobody:
        plan["libc_functions"] = nobody
        plan["routes"].append("libc")
    inputs = [i.get("id") for i in ce.get("inputs") or []]

    if entry == "main":
        other = [i for i in inputs if i != "argc'" and not str(i).startswith("argv'")]
        if other:
            return fail("INPUT_UNKNOWN", f"trace depends on program input ({', '.join(map(str, other))})")
        plan.update(ok=True, require_match=bool(plan["routes"]))
        return plan

    if function is None:
        return fail("NO_SIGNATURE", "no function signature stored")
    pnames = [p.get("name") for p in function["params"]]
    extra = [i for i in inputs if i not in pnames]
    if extra:
        return fail("INPUT_UNKNOWN", f"trace depends on input other than the parameters ({', '.join(map(str, extra))})")
    args = []
    for i, p in enumerate(function["params"]):
        if not p.get("name"):
            return fail("PARAMETER_UNSUPPORTED", f"parameter {i} of {function['name']} has no name")
        t = _strip_qualifiers(p.get("type"))
        d = _strip_qualifiers(p.get("desugared"))
        kind = INTEGER_TYPES.get(d) or INTEGER_TYPES.get(t)
        if kind is None and d.startswith("enum "):
            kind = (32, True)
        if kind is None:
            return fail("PARAMETER_UNSUPPORTED",
                        f"parameter {p['name']} has type '{p.get('type')}'; only integer parameters are replayed")
        bits, signed = kind
        text = binary = None
        for inp in ce.get("inputs") or []:
            if inp.get("id") == p["name"] and inp.get("values"):
                text = inp["values"][0]
                break
        else:
            for a in ce.get("parameters") or []:
                ident = a.get("identifier") or ""
                if ident == f"{function['name']}::{p['name']}" or (
                        a.get("name") == p["name"] and ident.startswith(function["name"] + "::")):
                    text, binary = a.get("value"), a.get("binary")
                    break
        if text is None and binary is None:
            return fail("PARAMETER_UNKNOWN", f"no value for parameter {p['name']} in the trace")
        v = integer_value(text, binary, bits, signed)
        if v is None:
            return fail("PARAMETER_UNKNOWN", f"unreadable value '{text}' for parameter {p['name']}")
        args.append(_c_literal(v, t or d, signed))
    plan["harness"] = ("\n/* replay of a CBMC counterexample, appended by replay_cbmc.py */\n"
                       "int main(void) {\n"
                       f"    {function['name']}({', '.join(args)});\n    return 0;\n}}\n")
    plan.update(ok=True, require_match=bool(plan["routes"]))
    return plan


def report_matches(plan, report):
    """(match, why) for a sanitizer report (deduplicate_crashes.parse_report) of a replay that
    must reproduce the CBMC failure: its error type must be in config.REPLAY_CLASS_MATCH for
    the failure's property class, and a prog.c frame of the report (the top one), or UBSan's
    prog.c:LINE location, must be on the failure's line (failure_place)."""
    cls = plan.get("property_class")
    allowed = config.REPLAY_CLASS_MATCH.get(cls)
    if allowed is None:
        return False, f"property class {cls!r} has no entry in config.REPLAY_CLASS_MATCH"
    et = report.get("error_type")
    key = f"UBSan:{et}" if report.get("sanitizer") == "UBSan" else et
    if key not in allowed:
        return False, f"sanitizer reported {key}, CBMC failure class {cls} (allowed: {', '.join(sorted(allowed))})"
    place = plan.get("place")
    if not place:
        return False, "the CBMC failure has no place in prog.c"
    lines = [ln for _, path, ln in report.get("frames") or [] if path.rsplit("/", 1)[-1] == "prog.c"]
    top = lines[0] if lines else report.get("ubsan_line")
    if top != place["line"]:
        return False, f"sanitizer reported line {top}, CBMC failure at line {place['line']} ({place['how']})"
    return True, f"{key} at prog.c:{top}"
