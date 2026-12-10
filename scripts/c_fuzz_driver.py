"""
c_fuzz_driver.py - function-level fuzzing drivers for C programs without main (Phase 13 A).

  plan_function(fn)        whether a function (c_functions.functions_from_ast) can be fuzzed under
                           a plausible input contract, and how each parameter is filled
  harness(fn, plan)        the driver source: `#include "../prog.c"` (so static functions are
                           reachable; the program text is never changed) and a main() that
                           reads the AFL++ input from stdin and calls the function once
  schedule(plans, seconds) which fuzzable functions are fuzzed and for how long

Contract (author rule, Phase 13): a crash must not be an artefact of the driver.
  integer / enum / _Bool / floating scalar  bytes of the input, in the type's width
  char pointer (char, signed char, unsigned char) alone
                                            a valid NUL-terminated string (malloc of length + 1)
  pointer directly followed by an integer length parameter
                                            a buffer of exactly that many elements (malloc of
                                            n * sizeof element; n from the input, 0..
                                            config.DYNAMIC_FN_MAX_ELEMENTS and at most the input
                                            left); the length argument is n.
                                            A length parameter is an integer whose type is spelt
                                            size_t / ssize_t, or whose name looks like a length
                                            (LENGTH_NAME_RE). void * counts as bytes.
  lone pointer to a scalar                  one valid object (malloc of sizeof the type)
Any other parameter makes the function NOT_FUZZABLE with a reason: STRUCT_POINTER,
DOUBLE_POINTER, FUNCTION_POINTER, FILE_POINTER, VARARGS, VOID_POINTER (no length after it),
STRUCT_VALUE, ARRAY, OTHER_TYPE; a function without parameters is NO_PARAMETERS (no input to
vary). Bytes past the end of the input read as 0.

Pure functions, tested without the tools.
"""
import re

import config
from c_functions import INTEGER_TYPES, _strip_qualifiers

FLOAT_TYPES = {"float": 4, "double": 8, "long double": 16}
CHAR_TYPES = {"char", "signed char", "unsigned char"}
LENGTH_TYPES = {"size_t", "ssize_t"}
LENGTH_NAME_RE = re.compile(r"^(n|len|length|size|sz|count|cnt|num|nbytes|nelem|nmemb|cap|capacity|max|limit)$|"
                            r"(_len|_length|_size|_sz|_count|_cnt|_num|len$|size$|count$)", re.I)
NOT_FUZZABLE_REASONS = ("NO_PARAMETERS", "VARARGS", "STRUCT_POINTER", "DOUBLE_POINTER", "FUNCTION_POINTER",
                        "FILE_POINTER", "VOID_POINTER", "STRUCT_VALUE", "ARRAY", "OTHER_TYPE")
FILE_NAMES = {"FILE", "struct _IO_FILE", "_IO_FILE", "struct __sFILE"}


def _scalar(t):
    """('int', bits, signed) / ('float', bytes) / ('bool',) for a scalar type spelling, else None."""
    if t in ("_Bool", "bool"):
        return ("bool",)
    if t in INTEGER_TYPES:
        bits, signed = INTEGER_TYPES[t]
        return ("int", bits, signed)
    if t.startswith("enum "):
        return ("int", 32, True)
    if t in FLOAT_TYPES:
        return ("float", FLOAT_TYPES[t])
    return None


def _is_length(p):
    sugared = _strip_qualifiers(p.get("type"))
    if _scalar(_strip_qualifiers(p.get("desugared"))) is None and sugared not in LENGTH_TYPES:
        return False
    kind = _scalar(_strip_qualifiers(p.get("desugared"))) or ("int", 64, False)
    if kind[0] != "int":
        return False
    return sugared in LENGTH_TYPES or bool(LENGTH_NAME_RE.search(p.get("name") or ""))


def plan_function(fn):
    """{"fuzzable", "reason" (code or None), "detail", "params": [{kind, ...}]}.
    kinds: scalar (decl type, cls), string (char type), buffer (element type, length decl
    type), length (filled by the buffer before it), object (pointee type)."""
    def no(code, detail):
        return {"fuzzable": False, "reason": code, "detail": f"{fn['name']}: {detail}", "params": []}

    params = fn.get("params") or []
    if fn.get("variadic"):
        return no("VARARGS", "variadic function")
    if not params:
        return no("NO_PARAMETERS", "no parameters: no input to vary")
    out, skip = [], set()
    for i, p in enumerate(params):
        if i in skip:
            out.append({"kind": "length", "decl": _strip_qualifiers(p.get("type"))})
            continue
        name = p.get("name") or f"parameter {i}"
        sug = _strip_qualifiers(p.get("type"))
        des = _strip_qualifiers(p.get("desugared"))
        raw = f"{p.get('type')} / {p.get('desugared')}"
        if "va_list" in sug or "va_list" in des:
            return no("VARARGS", f"{name} is a va_list")
        if "(" in des:
            return no("FUNCTION_POINTER", f"{name} has type '{p.get('type')}'")
        if "[" in des:
            return no("ARRAY", f"{name} has array type '{p.get('type')}'")
        if des.endswith("*"):
            pointee = des[:-1].strip()
            sug_pointee = sug[:-1].strip() if sug.endswith("*") else pointee
            if pointee.endswith("*"):
                return no("DOUBLE_POINTER", f"{name} has type '{p.get('type')}'")
            if pointee in FILE_NAMES or sug_pointee in FILE_NAMES:
                return no("FILE_POINTER", f"{name} has type '{p.get('type')}'")
            if pointee.startswith(("struct ", "union ")):
                return no("STRUCT_POINTER", f"{name} has type '{p.get('type')}' ({raw})")
            has_len = i + 1 < len(params) and _is_length(params[i + 1])
            if pointee == "void":
                if not has_len:
                    return no("VOID_POINTER", f"{name} is a void pointer without a length parameter after it")
                out.append({"kind": "buffer", "elem": "unsigned char", "name": name})
                skip.add(i + 1)
                continue
            cls = _scalar(pointee)
            if cls is None:
                return no("OTHER_TYPE", f"{name} points to '{pointee}'")
            elem = sug_pointee if _scalar(sug_pointee) or not sug_pointee.startswith(("struct", "union")) else pointee
            if "unnamed" in elem or "anonymous" in elem:
                elem = pointee if "unnamed" not in pointee else "int"
            if has_len:
                out.append({"kind": "buffer", "elem": elem, "name": name})
                skip.add(i + 1)
            elif pointee in CHAR_TYPES:
                out.append({"kind": "string", "elem": elem, "name": name})
            else:
                out.append({"kind": "object", "elem": elem, "name": name})
            continue
        if des.startswith(("struct ", "union ")):
            return no("STRUCT_VALUE", f"{name} is passed by value ('{p.get('type')}')")
        cls = _scalar(des)
        if cls is None:
            return no("OTHER_TYPE", f"{name} has type '{p.get('type')}' ({raw})")
        decl = sug if sug and "unnamed" not in sug and "anonymous" not in sug else ("int" if cls[0] == "int" else des)
        out.append({"kind": "scalar", "decl": decl, "cls": cls, "name": name})
    return {"fuzzable": True, "reason": None, "detail": None, "params": out}


def contract(plan):
    """Short JSON-able description of how each parameter is filled (stored per function)."""
    return [{k: v for k, v in p.items() if k in ("kind", "elem", "decl", "name")} for p in plan["params"]]


PRELUDE = """
/* ---- function-level fuzzing driver (run_dynamic.py, Phase 13). The program above is included
   unchanged; names below start with vsfz_ and the C library is reached through asm labels so
   that no header is added in front of the program. ---- */
extern long vsfz_read(int, void *, unsigned long) __asm__("read");
extern void *vsfz_malloc(unsigned long) __asm__("malloc");
static unsigned char vsfz_input[{max_input}];
static unsigned long vsfz_size, vsfz_pos;
static void vsfz_take(void *dst, unsigned long n) {{
    unsigned char *d = (unsigned char *)dst;
    for (unsigned long i = 0; i < n; i++)
        d[i] = vsfz_pos < vsfz_size ? vsfz_input[vsfz_pos++] : 0;
}}
/* a length 0..max, also at most the input bytes left / element size, so that one parameter
   does not take the whole input from those after it */
static unsigned long vsfz_count(unsigned long max, unsigned long elem) {{
    unsigned short v;
    vsfz_take(&v, sizeof v);
    unsigned long left = (vsfz_size - vsfz_pos) / elem;
    if (left < max) max = left;
    return (unsigned long)v % (max + 1);
}}
"""


def harness(fn, plan):
    """Driver source for one fuzzable function (see the module docstring)."""
    if not plan["fuzzable"]:
        raise ValueError(f"{fn['name']} is not fuzzable: {plan['reason']}")
    lines, args = [], []
    max_el, max_str = config.DYNAMIC_FN_MAX_ELEMENTS, config.DYNAMIC_FN_MAX_STRING
    pending_len = None
    for i, p in enumerate(plan["params"]):
        v = f"vsfz_a{i}"
        k = p["kind"]
        if k == "scalar":
            if p["cls"][0] == "bool":
                lines += [f"    unsigned char {v}_b; vsfz_take(&{v}_b, 1);", f"    {p['decl']} {v} = {v}_b & 1;"]
            else:
                lines += [f"    {p['decl']} {v}; vsfz_take(&{v}, sizeof {v});"]
            args.append(v)
        elif k == "string":
            lines += [f"    unsigned long {v}_n = vsfz_count({max_str}, sizeof({p['elem']}));",
                      f"    {p['elem']} *{v} = ({p['elem']} *)vsfz_malloc({v}_n + 1);",
                      f"    vsfz_take({v}, {v}_n); {v}[{v}_n] = 0;"]
            args.append(v)
        elif k == "buffer":
            lines += [f"    unsigned long {v}_n = vsfz_count({max_el}, sizeof({p['elem']}));",
                      f"    {p['elem']} *{v} = ({p['elem']} *)vsfz_malloc({v}_n * sizeof({p['elem']}));",
                      f"    vsfz_take({v}, {v}_n * sizeof({p['elem']}));"]
            args.append(v)
            pending_len = f"{v}_n"
        elif k == "length":
            args.append(f"({p['decl']}){pending_len}")
            pending_len = None
        elif k == "object":
            lines += [f"    {p['elem']} *{v} = ({p['elem']} *)vsfz_malloc(sizeof({p['elem']}));",
                      f"    vsfz_take({v}, sizeof({p['elem']}));"]
            args.append(v)
    body = "\n".join(lines)
    return ('#include "../prog.c"\n' + PRELUDE.format(max_input=config.DYNAMIC_FN_MAX_INPUT_BYTES)
            + "int main(void) {\n"
              "    long vsfz_got;\n"
              "    while (vsfz_size < sizeof vsfz_input &&\n"
              "           (vsfz_got = vsfz_read(0, vsfz_input + vsfz_size, sizeof vsfz_input - vsfz_size)) > 0)\n"
              "        vsfz_size += (unsigned long)vsfz_got;\n"
            + body + ("\n" if body else "")
            + f"    {fn['name']}({', '.join(args)});\n    return 0;\n}}\n")


def schedule(plans, program_seconds):
    """[(index into plans, seconds)] of the functions fuzzed, in source order: at most
    config.DYNAMIC_FN_MAX_FUNCTIONS fuzzable functions; each gets the program's fuzzing time
    divided among them, at least config.DYNAMIC_FN_MIN_SECONDS. The others are SKIPPED_CAP."""
    fuzzable = [i for i, p in enumerate(plans) if p["fuzzable"]][:config.DYNAMIC_FN_MAX_FUNCTIONS]
    if not fuzzable:
        return []
    each = max(config.DYNAMIC_FN_MIN_SECONDS, int(program_seconds) // len(fuzzable))
    return [(i, each) for i in fuzzable]


def function_coverage(export, name):
    """Coverage of one function from a full `llvm-cov export` JSON (dict): {"regions_covered",
    "regions_total", "lines_covered", "lines_total", "line_coverage_pct", "region_coverage_pct",
    "executions"} or None when the function is not in the export. Code regions (kind 0) of
    prog.c. A line's count is the largest count of the code regions that start on it, else that
    of the innermost region spanning it (llvm-cov's rule); covered when that count is above 0."""
    entries = [f for d in export.get("data", []) for f in d.get("functions", [])
               if f.get("name") == name or str(f.get("name", "")).endswith(":" + name)]
    entries = [f for f in entries if any(str(fn).rsplit("/", 1)[-1] == "prog.c" for fn in f.get("filenames", []))]
    if not entries:
        return None
    f = entries[0]
    files = f.get("filenames", [])
    regions = [r for r in f.get("regions", []) if len(r) >= 8 and r[7] == 0
               and r[5] < len(files) and str(files[r[5]]).rsplit("/", 1)[-1] == "prog.c"]
    lines, starts = {}, {}
    for ls, cs, le, ce, count, *_ in sorted(regions, key=lambda r: (r[0], r[1])):
        starts[ls] = max(starts.get(ls, 0), count)
        for ln in range(ls + 1, le + 1):
            lines[ln] = count                       # later (inner) regions overwrite outer ones
    lines.update(starts)
    total, covered = len(lines), sum(1 for c in lines.values() if c > 0)
    rt, rc = len(regions), sum(1 for r in regions if r[4] > 0)
    return {"regions_covered": rc, "regions_total": rt, "lines_covered": covered, "lines_total": total,
            "line_coverage_pct": round(100.0 * covered / total, 2) if total else None,
            "region_coverage_pct": round(100.0 * rc / rt, 2) if rt else None, "executions": f.get("count")}
