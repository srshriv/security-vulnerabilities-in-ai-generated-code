"""
replay_inputs.py - turn the input a CBMC counterexample takes into stdin bytes and
command-line arguments for the replay of the real program (Phase 11.3a). Pure functions;
used by c_functions.plan_replay and tested without CBMC.

CBMC models the C library: scanf / fscanf / vscanf / vfscanf write nondeterministic values
into their target objects (__CPROVER_havoc_object), getchar / getc / fgetc return one,
fgets / gets / read / fread fill a buffer. The trace (parse_cbmc_xml.trace_steps) shows a
call of such a function from prog.c, then assignments of the chosen values to program
objects, then the return. For each read, in trace order:

  scanf family   the format string is read from the source at the call site (a string
                 literal; anything else is not converted). Each conversion's target value
                 is rendered as text: %d %i %u %x %X %o (length modifiers hh h l ll j z t
                 L q), %c (width 1), %s (see below), %f %e %g %a. Literal
                 format characters are written as they are, format white space as one
                 space; consecutive conversions that skip white space get one space between
                 them; a newline ends each call's input.
  getchar / getc / fgetc   the return value: one byte, or -1 (EOF: the input ends there).
  fgets / gets   the buffer up to its first NUL, then a newline (when it does not already
                 end in one); a NULL return (0) is EOF. A newline before the end, or no NUL,
                 is not converted.
  read / fread   the first <return value> bytes of the buffer.
  Streams: fscanf / getc / fgetc / fgets / fread must name stdin and read must use
  descriptor 0 (or STDIN_FILENO) in the call's source text; otherwise the program reads a
  file: FILE_INPUT.
After an EOF no later read may need bytes (STDIN_UNCONVERTIBLE).

Target values (real CBMC 5.95.1 traces, Phase 11 Linux round 2): the scanf model havocs each
target object inside __isoc99_vfscanf (a hidden assignment of the whole object), and may
follow it with visible writes of single elements (name[0l] = ...). Each program object is one
target, in the order it is first written; its value is the last whole-object value with the
later element writes applied. goto_symex::return_value::* (a library function's return slot)
is not a program object.

%s and bytes scanf cannot deliver: CBMC's model may choose any bytes for a %s target, also
ones that scanf %s never stores (white space, an empty string, bytes after the NUL). The
input is then adapted: cut at the first NUL byte, each white space byte (C isspace) replaced
by 'A', and a value that is empty after the cut becomes the single byte 'A' (Linux round 2
decision). The read's details get "adapted": [{conversion, target, kinds, original (hex of
the bytes CBMC chose), delivered (hex)}], kinds (ADAPTATION_KINDS) naming each change made:
  whitespace_replaced  white space bytes became 'A'
  empty_filled         the value was empty after the cut and became "A"
  after_nul_dropped    non-zero bytes after the first NUL were dropped
A plain C string (only NUL bytes after the first NUL) is not adapted. Only %s is adapted;
%c and %[ are unchanged. A %s value longer than the width, or unreadable, stays
STDIN_UNCONVERTIBLE. An adapted input changes nothing in how a replay is judged: CONFIRMED
still needs a sanitizer report that matches the CBMC property.

argc / argv: CBMC's entry point gives argc as input "argc'". argc' = 1 needs no argument.
For argc' > 1 every argv[1..argc'-1] string must be in the trace (input or assignment of an
"argv'" object); otherwise ARGV_UNKNOWN: no argument is ever made up.

File input (Phase 13 B, c_input_route): for a program whose route is ARGV_FILE or a usable
FIXED_FILE, stdin_bytes(ce, source, route) converts the reads of that file instead: an open
call (fopen / open ...) is accepted only when the source opens the route's file at that line
(argv[1] or its alias, or the fixed name); its result in the trace is recorded ("open":
OPENED, FAILED when CBMC's model returned NULL / -1, UNKNOWN): a FAILED open replays without
the file. Each read must then name a stream other than stdin (descriptor other than 0); the
bytes, converted as above, are the file's content. A read of stdin in such a trace is
STDIN_AND_FILE (not converted). argv_strings(ce, fixed={1: name}) puts the file's name in
argv[1] instead of requiring CBMC's value.

Every failure raises ReplayInputError(code, message); codes: FILE_INPUT,
STDIN_UNCONVERTIBLE, ARGV_UNKNOWN, STDIN_AND_FILE.

A real CBMC trace names the call by glibc's symbol (__isoc99_scanf for source text scanf,
GLIBC_NAMES); the source is searched for the source-level name (source_name), the trace for
the traced one.

The XML shape follows CBMC's XML trace writer and its library models (CBMC 5.95). The real
CBMC test (tests/test_p11_3_replay.py, needs_formal, Linux) checks it against real traces.
"""
import re
import struct

import c_input_route
from c_functions import integer_value

PROGRAM_FILE = "prog.c"

# Source-level names (as the program text calls them) -> position of the stream / format.
SCANF_FUNCTIONS = {"scanf": 0, "fscanf": 1}
VSCANF_FUNCTIONS = {"vscanf", "vfscanf"}
CHAR_FUNCTIONS = {"getchar": None, "getchar_unlocked": None, "getc": 0, "fgetc": 0, "getc_unlocked": 0}
LINE_FUNCTIONS = {"fgets": 2, "gets": None}
BLOCK_FUNCTIONS = {"read": 0, "fread": 3}
# Names under which a call appears in a real CBMC trace when the source says the key's
# value. CBMC preprocesses with gcc and glibc's <stdio.h>, whose declarations carry an asm
# label: in C99 or later mode scanf is the symbol __isoc99_scanf (glibc >= 2.7), and with
# C2x/C23 features (glibc >= 2.38) __isoc23_scanf; likewise for the whole scanf family.
# Older glibc defines getc as the macro _IO_getc. Seen on Linux (Phase 11, round 1):
# "no call of __isoc99_scanf found at line 5" for source text scanf(...).
_ISO_SCANF = ("scanf", "fscanf", "sscanf", "vscanf", "vfscanf", "vsscanf")
GLIBC_NAMES = {f"{prefix}{name}": name for prefix in ("__isoc99_", "__isoc23_") for name in _ISO_SCANF}
GLIBC_NAMES["_IO_getc"] = "getc"


def source_name(function):
    """The name the program text uses for a function named `function` in a CBMC trace."""
    return GLIBC_NAMES.get(function, function)


_SOURCE_STDIN = set(SCANF_FUNCTIONS) | VSCANF_FUNCTIONS | set(CHAR_FUNCTIONS) | set(LINE_FUNCTIONS) | \
    set(BLOCK_FUNCTIONS)
# Every name (source-level or glibc's) of a function that reads stdin.
STDIN_FUNCTIONS = _SOURCE_STDIN | {g for g, name in GLIBC_NAMES.items() if name in _SOURCE_STDIN}
# Functions whose values come from a file (never replayed: FILE_INPUT).
FILE_FUNCTIONS = {"fopen", "fopen64", "fdopen", "freopen", "open", "open64", "openat"}


class ReplayInputError(ValueError):
    def __init__(self, code, message):
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


# ---------------------------------------------------------------- source text

def call_arguments(source, line, function):
    """Argument texts of the first call of `function` that starts on `line` of source
    (the call may continue on later lines). None when there is none."""
    lines = (source or "").splitlines()
    if not line or line < 1 or line > len(lines):
        return None
    text = "\n".join(lines[line - 1:line + 30])
    m = re.search(r"(?<![A-Za-z0-9_])" + re.escape(function) + r"\s*\(", text)
    if not m or "\n" in text[:m.start()]:
        return None
    args, depth, cur, i, quote = [], 1, "", m.end(), None
    while i < len(text):
        ch = text[i]
        if quote:
            cur += ch
            if ch == "\\" and i + 1 < len(text):
                cur += text[i + 1]
                i += 1
            elif ch == quote:
                quote = None
        elif ch in "\"'":
            quote = ch
            cur += ch
        elif ch in "([{":
            depth += 1
            cur += ch
        elif ch in ")]}":
            depth -= 1
            if depth == 0:
                args.append(cur.strip())
                return args
            cur += ch
        elif ch == "," and depth == 1:
            args.append(cur.strip())
            cur = ""
        else:
            cur += ch
        i += 1
    return None


_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "0": "\0", "\\": "\\", "\"": "\"", "'": "'", "a": "\a",
            "b": "\b", "f": "\f", "v": "\v", "?": "?"}


def string_literal(arg):
    """The value of a C string literal argument (adjacent literals joined), or None."""
    parts = re.findall(r'"((?:[^"\\]|\\.)*)"', arg or "")
    rest = re.sub(r'"((?:[^"\\]|\\.)*)"', "", arg or "").strip()
    if not parts or rest:
        return None
    out = ""
    for p in parts:
        i = 0
        while i < len(p):
            if p[i] == "\\" and i + 1 < len(p):
                nxt = p[i + 1]
                if nxt == "x":
                    m = re.match(r"[0-9a-fA-F]+", p[i + 2:])
                    out += chr(int(m.group(0), 16) & 0xFF) if m else "x"
                    i += 2 + (len(m.group(0)) if m else 0)
                    continue
                if nxt in "01234567":
                    m = re.match(r"[0-7]{1,3}", p[i + 1:])
                    out += chr(int(m.group(0), 8) & 0xFF)
                    i += 1 + len(m.group(0))
                    continue
                out += _ESCAPES.get(nxt, nxt)
                i += 2
            else:
                out += p[i]
                i += 1
    return out


def names_stdin(arg):
    return bool(re.fullmatch(r"\s*(stdin|\(\s*FILE\s*\*\s*\)\s*stdin)\s*", arg or ""))


def is_fd_zero(arg):
    return bool(re.fullmatch(r"\s*(0|STDIN_FILENO)\s*", arg or ""))


# ---------------------------------------------------------------- formats

_CONV = re.compile(r"%(\*)?(\d+)?(hh|h|ll|l|j|z|t|L|q)?([diouxXcsfeEgGaAn%\[])")


def conversions(fmt):
    """[(kind, literal_before, suppress, width, length, conv)] of a scanf format; kind 'conv'
    or 'end' (the literal tail). Raises ReplayInputError for %[ and %n."""
    out, pos = [], 0
    for m in _CONV.finditer(fmt):
        lit = fmt[pos:m.start()]
        pos = m.end()
        suppress, width, length, conv = bool(m.group(1)), m.group(2), m.group(3), m.group(4)
        if conv == "%":
            lit += "%"
            out.append(("lit", lit, False, None, None, None))
            continue
        if conv in "[n":
            raise ReplayInputError("STDIN_UNCONVERTIBLE", f"scanf conversion %{conv} is not converted")
        out.append(("conv", lit, suppress, int(width) if width else None, length, conv))
    out.append(("end", fmt[pos:], False, None, None, None))
    return out


# ---------------------------------------------------------------- values

_CHAR_LIT = re.compile(r"'((?:[^'\\]|\\.)+)'")


def _elem_byte(e):
    e = e.strip()
    m = _CHAR_LIT.fullmatch(e)
    if m:
        s = string_literal('"' + m.group(1).replace('"', '\\"') + '"')
        if s is None or len(s) != 1:
            return None
        return ord(s) & 0xFF
    v = integer_value(e, None, 8, True)
    return None if v is None else v & 0xFF


def array_bytes(text):
    """Bytes of a CBMC array value '{ 'a', 98, 0, ... }' or a string value '"ab"'. None
    when unreadable."""
    t = (text or "").strip()
    if t.startswith('"'):
        s = string_literal(t)
        return None if s is None else s.encode("latin-1", "replace")
    if not (t.startswith("{") and t.endswith("}")):
        return None
    inner = t[1:-1]
    elems, cur, quote = [], "", False
    i = 0
    while i < len(inner):
        ch = inner[i]
        if quote:
            cur += ch
            if ch == "\\" and i + 1 < len(inner):
                cur += inner[i + 1]
                i += 1
            elif ch == "'":
                quote = False
        elif ch == "'":
            quote = True
            cur += ch
        elif ch == ",":
            elems.append(cur)
            cur = ""
        else:
            cur += ch
        i += 1
    if cur.strip():
        elems.append(cur)
    out = bytearray()
    for e in elems:
        b = _elem_byte(e)
        if b is None:
            return None
        out.append(b)
    return bytes(out)


def float_text(value, binary):
    """Text of a floating value: the exact IEEE value from the binary attribute (repr of
    the double), else the decimal text."""
    if binary and re.fullmatch(r"[01]{32}|[01]{64}", binary):
        if len(binary) == 64:
            return repr(struct.unpack(">d", int(binary, 2).to_bytes(8, "big"))[0])
        return repr(struct.unpack(">f", int(binary, 2).to_bytes(4, "big"))[0])
    t = (value or "").strip().rstrip("fFlL")
    try:
        float(t)
    except ValueError:
        return None
    return t


WHITE_SPACE = b" \t\n\r\v\f"
ADAPTATION_KINDS = ("whitespace_replaced", "empty_filled", "after_nul_dropped")


def render(conv, length, width, step, adapted=None):
    """Text a scanf conversion reads to give the value of one assignment step. A %s value
    that scanf cannot deliver as it is gets adapted (module docstring); adapted, a list,
    then receives {target, original, delivered}."""
    if conv in "diouxX":
        v = integer_value(step["value"], step.get("binary"), 64, conv in "di")
        if v is None:
            raise ReplayInputError("STDIN_UNCONVERTIBLE", f"unreadable value {step['value']!r} for %{conv}")
        if conv in "uxXo" and v < 0:
            bits = len(step.get("binary") or "") or 32
            v &= (1 << bits) - 1
        text = {"d": str(v), "i": str(v), "u": str(v), "x": format(v, "x"), "X": format(v, "X"),
                "o": format(v, "o")}[conv]
    elif conv == "c":
        if width not in (None, 1):
            raise ReplayInputError("STDIN_UNCONVERTIBLE", f"%{width}c is not converted")
        b = array_bytes(step["value"])
        if b is None:
            v = integer_value(step["value"], step.get("binary"), 8, True)
            if v is None:
                raise ReplayInputError("STDIN_UNCONVERTIBLE", f"unreadable value {step['value']!r} for %c")
            b = bytes([v & 0xFF])
        return b[:1]
    elif conv == "s":
        raw = array_bytes(step["value"])
        if raw is None:
            raise ReplayInputError("STDIN_UNCONVERTIBLE", f"unreadable string {step['value']!r} for %s")
        cut, _, rest = raw.partition(b"\0")
        kinds = []
        if not cut:
            b = b"A"
            kinds.append("empty_filled")
        else:
            b = bytes(ord("A") if ch in WHITE_SPACE else ch for ch in cut)
            if b != cut:
                kinds.append("whitespace_replaced")
        if any(rest):
            kinds.append("after_nul_dropped")
        if width and len(b) > width:
            raise ReplayInputError("STDIN_UNCONVERTIBLE", f"%s value longer than width {width}")
        if adapted is not None and kinds:
            adapted.append({"target": step.get("identifier"), "kinds": kinds, "original": raw.hex(),
                            "delivered": b.hex()})
        return b
    else:
        text = float_text(step["value"], step.get("binary"))
        if text is None:
            raise ReplayInputError("STDIN_UNCONVERTIBLE", f"unreadable value {step['value']!r} for %{conv}")
    if width and len(text) > width:
        raise ReplayInputError("STDIN_UNCONVERTIBLE", f"value {text} longer than width {width}")
    return text.encode()


# ---------------------------------------------------------------- trace walking

def _scope(identifier):
    return (identifier or "").split("::", 1)[0] if "::" in (identifier or "") else None


def _is_program_object(step, library):
    ident = step.get("identifier") or ""
    if not ident or "#return_value" in ident or ident.startswith("__CPROVER") or "'" in ident:
        return False
    scope = _scope(ident)
    return scope not in library and scope != "goto_symex"


_ELEMENT = re.compile(r"[A-Za-z_][A-Za-z0-9_$]*\[(\d+)[lLuU]*\]")


def target_objects(targets):
    """One step per program object written in a read, in the order of first write: the last
    whole-object value with the later single-element writes (lhs 'name[3l]') applied. An
    element write that cannot be applied (no readable whole value, index out of range, value
    not a byte) makes the object's value unreadable (None), so its conversion is refused."""
    objs = {}
    for st in targets:
        ident = st.get("identifier")
        m = _ELEMENT.fullmatch((st.get("lhs") or "").replace(" ", ""))
        if not m:
            objs[ident] = dict(st)
            continue
        cur = objs.setdefault(ident, dict(st, value=None))
        b = array_bytes(cur["value"]) if cur["value"] is not None else None
        v = integer_value(st["value"], st.get("binary"), 8, True)
        i = int(m.group(1))
        if b is None or v is None or i >= len(b):
            cur["value"], cur["binary"] = None, None
            continue
        b = bytearray(b)
        b[i] = v & 0xFF
        cur["value"], cur["binary"] = "{ " + ", ".join(str(x) for x in b) + " }", None
    return list(objs.values())


def _return_value(window, after, function, call_line):
    names = {f"{function}#return_value", f"{source_name(function)}#return_value"}
    for st in window:
        if st["kind"] == "assign" and (st.get("identifier") or "") in names:
            v = integer_value(st["value"], st.get("binary"), 64, True)
            if v is not None:
                return v
    for st in after:
        if st["kind"] == "assign" and st.get("file") == PROGRAM_FILE and st.get("line") == call_line:
            v = integer_value(st["value"], st.get("binary"), 64, True)
            return v
        if st["kind"] in ("call", "assign") and st.get("file") == PROGRAM_FILE and st.get("line") != call_line:
            return None
    return None


def stdin_reads(steps):
    """[{function, line, window, after}] for every call from prog.c of a function in
    STDIN_FUNCTIONS or FILE_FUNCTIONS, in trace order. window: the steps between the call and
    its return; after: the steps following the return."""
    out = []
    i = 0
    while i < len(steps):
        st = steps[i]
        fn = st.get("function")
        if st["kind"] == "call" and st.get("file") == PROGRAM_FILE and fn in STDIN_FUNCTIONS | FILE_FUNCTIONS:
            depth, j = 1, i + 1
            while j < len(steps) and depth:
                if steps[j]["kind"] == "call":
                    depth += 1
                elif steps[j]["kind"] == "return":
                    depth -= 1
                j += 1
            out.append({"function": fn, "line": st.get("line"), "window": steps[i + 1:j - 1 if depth == 0 else j],
                        "after": steps[j:]})
            i = j
            continue
        i += 1
    return out


NULL_TEXTS = {"NULL", "0", "((void *)0)", "(void *)0", "((FILE *)NULL)", "(FILE *)NULL", "-1"}


def _open_result(window, after, function, call_line):
    """OPENED / FAILED / UNKNOWN for an open call of the trace (fopen returns NULL, open -1)."""
    names = {f"{function}#return_value", f"{source_name(function)}#return_value"}
    steps = [st for st in window if st["kind"] == "assign" and (st.get("identifier") or "") in names]
    for st in after:
        if st["kind"] == "assign" and st.get("file") == PROGRAM_FILE and st.get("line") == call_line:
            steps.append(st)
            break
        if st["kind"] in ("call", "assign") and st.get("file") == PROGRAM_FILE and st.get("line") != call_line:
            break
    if not steps:
        return "UNKNOWN"
    v = (steps[0].get("value") or "").replace(" ", "")
    return "FAILED" if v in {t.replace(" ", "") for t in NULL_TEXTS} else "OPENED"


def _library_scopes(window, function):
    scopes = {function, source_name(function)}
    for st in window:
        if st["kind"] == "call" and st.get("function"):
            scopes.add(st["function"])
    return scopes


def stdin_bytes(ce, source, route=None):
    """(stdin bytes, details) for a counterexample whose trace reads input, or raises
    ReplayInputError. details: [{function (source name), trace_function, line, bytes,
    return_value, read[, adapted]}] per read; adapted only for a scanf read whose %s input was
    adapted (module docstring). With a file route (c_input_route.detect, effective route not
    STDIN) the bytes are the content of the program's input file and details also hold
    {function, line, open, read} per open call (module docstring)."""
    file_mode = route is not None and c_input_route.effective(route) != "STDIN"
    reads = stdin_reads((ce or {}).get("steps") or [])
    data, details, eof = b"", [], False

    def stream_ok(arg, fd=False):
        if not file_mode:
            return is_fd_zero(arg) if fd else names_stdin(arg)
        if (is_fd_zero(arg) if fd else names_stdin(arg)):
            raise ReplayInputError("STDIN_AND_FILE", f"the trace reads stdin ({arg}) and the {route['route']} input")
        return True

    def no_stream(fn, line):
        if file_mode:
            raise ReplayInputError("STDIN_AND_FILE", f"{fn} at line {line} reads stdin; the program's input is "
                                                     f"its {route['route']} file")
    for k, rd in enumerate(reads):
        traced, line = rd["function"], rd["line"]
        if traced in FILE_FUNCTIONS:
            if not file_mode:
                raise ReplayInputError("FILE_INPUT", f"the trace opens a file ({traced} at line {line})")
            if not c_input_route.opens_route_file(route, source, line):
                raise ReplayInputError("FILE_INPUT", f"the trace opens another file than the {route['route']} "
                                                     f"input ({traced} at line {line})")
            details.append({"function": traced, "line": line, "read": k,
                            "open": _open_result(rd["window"], rd["after"], traced, line)})
            continue
        # The source says scanf where the trace says __isoc99_scanf (GLIBC_NAMES); a program
        # may also call the glibc name itself.
        fn = source_name(traced)
        args = call_arguments(source, line, fn)
        if args is None and fn != traced:
            args = call_arguments(source, line, traced)
        if args is None:
            shown = fn if fn == traced else f"{fn} (trace: {traced})"
            raise ReplayInputError("STDIN_UNCONVERTIBLE", f"no call of {shown} found at line {line} of the source")
        lib = _library_scopes(rd["window"], traced)
        targets = target_objects([st for st in rd["window"]
                                  if st["kind"] == "assign" and _is_program_object(st, lib)])
        ret = _return_value(rd["window"], rd["after"], traced, line)
        if fn in VSCANF_FUNCTIONS:
            raise ReplayInputError("STDIN_UNCONVERTIBLE", f"{fn}: the format comes from the caller")
        piece, adapted = None, []
        if fn in SCANF_FUNCTIONS:
            stream_pos = 0 if fn.endswith("fscanf") else None
            if stream_pos is None:
                no_stream(fn, line)
            elif not stream_ok(args[0] if args else ""):
                raise ReplayInputError("FILE_INPUT", f"{fn} at line {line} reads from {args[0] if args else '?'}")
            fmt = string_literal(args[SCANF_FUNCTIONS[fn]] if len(args) > SCANF_FUNCTIONS[fn] else "")
            if fmt is None:
                raise ReplayInputError("STDIN_UNCONVERTIBLE", f"{fn} at line {line}: format is not a string literal")
            convs = conversions(fmt)
            wanted = [c for c in convs if c[0] == "conv" and not c[2]]
            if ret == -1:
                piece, eof_here = b"", True
            else:
                if ret is not None and ret != len(wanted):
                    raise ReplayInputError("STDIN_UNCONVERTIBLE",
                                           f"{fn} at line {line} returns {ret} of {len(wanted)} conversions")
                if len(targets) < len(wanted):
                    raise ReplayInputError("STDIN_UNCONVERTIBLE", f"{fn} at line {line}: {len(targets)} value(s) "
                                           f"in the trace for {len(wanted)} conversion(s)")
                piece, ti, prev_conv = b"", 0, None
                for kind, lit, suppress, width, length, conv in convs:
                    if kind in ("lit", "end"):
                        piece += re.sub(r"\s+", " ", lit).encode("latin-1", "replace")
                        continue
                    lit_b = re.sub(r"\s+", " ", lit).encode("latin-1", "replace")
                    if suppress:
                        raise ReplayInputError("STDIN_UNCONVERTIBLE", f"suppressed conversion %*{conv} has no value")
                    if not lit_b and prev_conv is not None and conv != "c":
                        lit_b = b" "
                    if not lit_b and prev_conv in tuple("diouxXfeEgGaAs") and conv == "c":
                        raise ReplayInputError("STDIN_UNCONVERTIBLE", "%c directly after a number or string")
                    before = len(adapted)
                    piece += lit_b + render(conv, length, width, targets[ti], adapted)
                    for a in adapted[before:]:
                        a["conversion"] = ti + 1
                    ti += 1
                    prev_conv = conv
                piece += b"\n"
                eof_here = False
        elif fn in CHAR_FUNCTIONS:
            pos = CHAR_FUNCTIONS[fn]
            if pos is None:
                no_stream(fn, line)
            elif not stream_ok(args[pos] if len(args) > pos else ""):
                raise ReplayInputError("FILE_INPUT", f"{fn} at line {line} reads from {args[pos] if args else '?'}")
            if ret is None:
                raise ReplayInputError("STDIN_UNCONVERTIBLE", f"{fn} at line {line}: return value not in the trace")
            if ret == -1:
                piece, eof_here = b"", True
            elif 0 <= ret <= 255:
                piece, eof_here = bytes([ret]), False
            else:
                raise ReplayInputError("STDIN_UNCONVERTIBLE", f"{fn} at line {line} returns {ret}")
        elif fn in LINE_FUNCTIONS:
            pos = LINE_FUNCTIONS[fn]
            if pos is None:
                no_stream(fn, line)
            elif not stream_ok(args[pos] if len(args) > pos else ""):
                raise ReplayInputError("FILE_INPUT", f"{fn} at line {line} reads from {args[pos] if args else '?'}")
            if ret == 0:
                piece, eof_here = b"", True
            else:
                if not targets:
                    raise ReplayInputError("STDIN_UNCONVERTIBLE", f"{fn} at line {line}: buffer not in the trace")
                b = array_bytes(targets[-1]["value"])
                if b is None or b"\0" not in b:
                    raise ReplayInputError("STDIN_UNCONVERTIBLE", f"{fn} at line {line}: buffer without a NUL")
                b = b.split(b"\0", 1)[0]
                if b"\n" in b[:-1]:
                    raise ReplayInputError("STDIN_UNCONVERTIBLE", f"{fn} at line {line}: newline inside the line")
                piece, eof_here = (b if b.endswith(b"\n") else b + b"\n"), False
        else:   # read / fread
            pos = BLOCK_FUNCTIONS[fn]
            arg = args[pos] if len(args) > pos else ""
            if not stream_ok(arg, fd=fn == "read"):
                raise ReplayInputError("FILE_INPUT", f"{fn} at line {line} reads from {arg or '?'}")
            if ret is None or not targets:
                raise ReplayInputError("STDIN_UNCONVERTIBLE", f"{fn} at line {line}: count or buffer not in the trace")
            if fn == "fread":
                size = integer_value(args[1], None, 64, False) if len(args) > 1 else None
                if size is None:
                    raise ReplayInputError("STDIN_UNCONVERTIBLE", f"fread at line {line}: element size not literal")
                ret *= size
            b = array_bytes(targets[-1]["value"])
            if b is None or len(b) < ret:
                raise ReplayInputError("STDIN_UNCONVERTIBLE", f"{fn} at line {line}: buffer shorter than {ret}")
            piece, eof_here = b[:ret], ret == 0
        if eof and piece:
            raise ReplayInputError("STDIN_UNCONVERTIBLE", f"{fn} at line {line} reads after an end of input")
        eof = eof or eof_here
        data += piece
        d = {"function": fn, "trace_function": traced, "line": line, "bytes": len(piece), "return_value": ret,
             "read": k}
        if adapted:
            d["adapted"] = [{"conversion": a["conversion"], "target": a["target"], "kinds": a["kinds"],
                             "original": a["original"], "delivered": a["delivered"]} for a in adapted]
        details.append(d)
    return data, details


def argv_strings(ce, fixed=None):
    """(arguments after argv[0], details) or raises ReplayInputError(ARGV_UNKNOWN). fixed:
    {index: bytes} arguments given by the replay (the ARGV_FILE input file's name), used
    instead of the trace's value."""
    fixed = fixed or {}
    ce = ce or {}
    argc = None
    for inp in ce.get("inputs") or []:
        if inp.get("id") == "argc'" and inp.get("values"):
            argc = integer_value(inp["values"][0], None, 32, True)
    if argc is None:
        return [], {"argc": None}
    if argc < 1:
        raise ReplayInputError("ARGV_UNKNOWN", f"argc' = {argc}")
    if argc == 1:
        return [], {"argc": 1}
    found = {}
    for inp in ce.get("inputs") or []:
        m = re.fullmatch(r"argv'\[(\d+)\]", inp.get("id") or "")
        if m and inp.get("values"):
            found[int(m.group(1))] = inp["values"][0]
    for st in ce.get("steps") or []:
        m = re.fullmatch(r"argv'\[(\d+)l?\]", (st.get("lhs") or "").replace(" ", ""))
        if st["kind"] == "assign" and m:
            found[int(m.group(1))] = st["value"]
    args = []
    for i in range(1, argc):
        if i in fixed:
            args.append(fixed[i])
            continue
        if i not in found:
            raise ReplayInputError("ARGV_UNKNOWN", f"argc' = {argc}, argv[{i}] is not in the trace")
        b = array_bytes(found[i])
        if b is None:
            raise ReplayInputError("ARGV_UNKNOWN", f"unreadable argv[{i}] value {found[i]!r}")
        args.append(b.split(b"\0", 1)[0])
    return args, {"argc": argc}
