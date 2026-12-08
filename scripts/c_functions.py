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


def replay_plan(entry, counterexample, function=None, no_body_functions=()):
    """Decide whether a CBMC counterexample can be replayed on the real program.

    entry: 'main' (program run with no arguments and empty stdin) or 'function'
    (function: dict from functions_from_ast, called once from a generated main()).
    Returns (ok, reason, harness_text); harness_text is None for 'main'.
    """
    ce = counterexample or {}
    if ce.get("trace_missing"):
        return False, "CBMC printed no trace for the failing property", None
    called = set(ce.get("called_functions") or [])
    nondet = sorted(called & config.REPLAY_NONDET_FUNCTIONS)
    if nondet:
        return False, f"trace takes values from CBMC library models of {', '.join(nondet)}", None
    nobody = sorted(called & set(no_body_functions or ()))
    if nobody:
        return False, f"trace calls function(s) without a body: {', '.join(nobody)}", None
    inputs = [i.get("id") for i in ce.get("inputs") or []]

    if entry == "main":
        if inputs:
            return False, f"trace depends on program input ({', '.join(map(str, inputs))})", None
        return True, None, None

    if function is None:
        return False, "no function signature stored", None
    pnames = [p.get("name") for p in function["params"]]
    extra = [i for i in inputs if i not in pnames]
    if extra:
        return False, f"trace depends on input other than the parameters ({', '.join(map(str, extra))})", None
    args = []
    for i, p in enumerate(function["params"]):
        if not p.get("name"):
            return False, f"parameter {i} of {function['name']} has no name", None
        t = _strip_qualifiers(p.get("type"))
        d = _strip_qualifiers(p.get("desugared"))
        kind = INTEGER_TYPES.get(d) or INTEGER_TYPES.get(t)
        if kind is None and d.startswith("enum "):
            kind = (32, True)
        if kind is None:
            return False, f"parameter {p['name']} has type '{p.get('type')}'; only integer parameters are replayed", None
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
            return False, f"no value for parameter {p['name']} in the trace", None
        v = integer_value(text, binary, bits, signed)
        if v is None:
            return False, f"unreadable value '{text}' for parameter {p['name']}", None
        args.append(_c_literal(v, t or d, signed))
    harness = ("\n/* replay of a CBMC counterexample, appended by replay_cbmc.py */\n"
               "int main(void) {\n"
               f"    {function['name']}({', '.join(args)});\n    return 0;\n}}\n")
    return True, None, harness
