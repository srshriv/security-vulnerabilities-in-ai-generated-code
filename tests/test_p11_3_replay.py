"""Phase 11.3: replay of CBMC counterexamples with stdin / argv values from the trace,
real C library functions for functions without a body, file input as its own reason,
and KLEE error test cases as a second confirmation route.

Trial run 20261209T131643Z: replay confirmed 1 of 6 SAT results; HARNESS_ERROR came from
CBMC's models of scanf / vfscanf (1) and fopen (2), argc (1) and dup2 without a body (1).

The CBMC traces below are written by hand in the shape of CBMC 5.95's XML trace writer
(call site as a direct <location> child of <function_call>, havoc of scanf targets as
assignments inside the library model). They are not checked against real CBMC output on
this machine (no formal image); tests marked needs_formal do that on Linux. Tests marked
needs_dynamic_image run the replay driver with gcc ASan/UBSan for real (the dynamic image has
the same gcc sanitizer runtime as the formal image's replay build).
"""
import json
import os
import re
import struct

from xml.sax.saxutils import escape

import pytest

import build_pillar_matrix
import c_functions
import config
import formal_common as fc
import klee_seed_prep
import parse_cbmc_xml
import replay_cbmc
import replay_inputs as ri
import replay_klee
import sandbox

DYN_OK, DYN_REASON = sandbox.check(config.DYNAMIC_SANDBOX_IMAGE)
needs_dynamic_image = pytest.mark.skipif(not DYN_OK, reason=f"dynamic sandbox unavailable: {DYN_REASON}")
FORMAL_OK, FORMAL_REASON = sandbox.check(config.FORMAL_SANDBOX_IMAGE)
needs_formal = pytest.mark.skipif(not FORMAL_OK, reason=f"formal sandbox unavailable: {FORMAL_REASON}")


def call(fn, line, file="prog.c"):
    return (f'<function_call hidden="false" step_nr="1" thread="0"><function display_name="{fn}" identifier="{fn}">'
            f'<location file="&lt;builtin-library-{fn}&gt;" line="1"/></function>'
            f'<location file="{escape(file)}" function="main" line="{line}"/></function_call>')


def ret(fn, line, file="prog.c"):
    return (f'<function_return hidden="false" step_nr="2" thread="0"><function display_name="{fn}" identifier="{fn}">'
            f'<location file="&lt;builtin-library-{fn}&gt;" line="1"/></function>'
            f'<location file="{escape(file)}" function="main" line="{line}"/></function_return>')


def assign(ident, value, func="main", file="prog.c", line=3, binary=None, lhs=None, hidden="false"):
    b = f' binary="{binary}"' if binary else ""
    base = ident.split("::")[-1]
    return (f'<assignment assignment_type="state" base_name="{base}" display_name="{base}" hidden="{hidden}" '
            f'identifier="{escape(ident)}" mode="C" step_nr="3" thread="0"><location file="{escape(file)}" function="{func}" '
            f'line="{line}"/><full_lhs>{escape(lhs or base)}</full_lhs><full_lhs_value{b}>{escape(value)}</full_lhs_value>'
            f'</assignment>')


def result_xml(steps, prop="main.array_bounds.1", fail_line=6, fail_file="prog.c", reason="array 'b' upper bound"):
    return (f'<cprover><result property="{prop}" status="FAILURE"><goto_trace>'
            + call("main", 0, "<built-in-additions>") + "".join(steps)
            + f'<failure hidden="false" property="{prop}" reason="{reason}" step_nr="9" thread="0">'
              f'<location file="{escape(fail_file)}" function="main" line="{fail_line}"/></failure>'
              f'</goto_trace></result><cprover-status>FAILURE</cprover-status></cprover>')


def ce_of(steps, **kw):
    return parse_cbmc_xml.classify(result_xml(steps, **kw))["counterexample"]


SCANF_SRC = """#include <stdio.h>
int main(void) {
    char b[4]; int n = 0;
    char name[8];
    scanf("%d %7s", &n, name);
    b[n] = 1;
    return 0;
}
"""


def scanf_steps(n="9", name="{ 'a', 'b', 0, 0, 0, 0, 0, 0 }", ret_value="2"):
    return [call("scanf", 5), call("vfscanf", 10, "<builtin-library-scanf>"),
            assign("vfscanf::1::result", ret_value, func="vfscanf", file="<builtin-library-vfscanf>", hidden="true"),
            assign("main::1::n", n, func="vfscanf", file="<builtin-library-vfscanf>", hidden="true"),
            assign("main::1::name", name, func="vfscanf", file="<builtin-library-vfscanf>", hidden="true"),
            ret("vfscanf", 10, "<builtin-library-scanf>"),
            assign("scanf#return_value", ret_value, func="scanf", file="<builtin-library-scanf>"),
            ret("scanf", 5)]


# ---------------------------------------------------------------- trace steps and stdin conversion

def test_trace_steps_keep_call_sites_in_order():
    ce = ce_of(scanf_steps())
    calls = [(s["function"], s["file"], s["line"]) for s in ce["steps"] if s["kind"] == "call"]
    assert calls[1:] == [("scanf", "prog.c", 5), ("vfscanf", "<builtin-library-scanf>", 10)]
    assert ce["called_functions"] == ["main", "scanf", "vfscanf"]


def test_scanf_values_become_stdin_bytes():
    data, details = ri.stdin_bytes(ce_of(scanf_steps()), SCANF_SRC)
    assert data == b"9 ab\n"
    assert details == [{"function": "scanf", "trace_function": "scanf", "line": 5, "bytes": 5, "return_value": 2,
                        "read": 0}]
    plan = c_functions.plan_replay("main", ce_of(scanf_steps()), source=SCANF_SRC)
    assert plan["ok"] and plan["stdin"] == b"9 ab\n" and plan["routes"] == ["stdin"] and plan["require_match"]
    assert plan["place"] == {"file": "prog.c", "line": 6, "how": "failure"} and plan["property_class"] == "array_bounds"


def test_scanf_conversion_errors():
    with pytest.raises(ri.ReplayInputError) as e:
        ri.stdin_bytes(ce_of(scanf_steps(ret_value="1")), SCANF_SRC)
    assert e.value.code == "STDIN_UNCONVERTIBLE" and "returns 1 of 2" in e.value.message
    # white space and empty %s values are no longer refused but adapted (Linux round 2 and its
    # decision): test_scanf_white_space_is_adapted, test_real_trace_empty_string_is_filled. What
    # stays refused for %s: a value longer than the width, and an unreadable value
    with pytest.raises(ri.ReplayInputError) as e:
        ri.stdin_bytes(ce_of(scanf_steps(name="{ 'a', 'b', 'c', 'd', 0, 0, 0, 0 }")), SCANF_SRC.replace("%7s", "%3s"))
    assert e.value.code == "STDIN_UNCONVERTIBLE" and "%s value longer than width 3" in e.value.message
    with pytest.raises(ri.ReplayInputError) as e:
        ri.stdin_bytes(ce_of(scanf_steps(name="name_buf!0")), SCANF_SRC)
    assert e.value.code == "STDIN_UNCONVERTIBLE" and "unreadable string 'name_buf!0' for %s" in e.value.message
    src = SCANF_SRC.replace('"%d %7s"', "FMT")
    with pytest.raises(ri.ReplayInputError) as e:
        ri.stdin_bytes(ce_of(scanf_steps()), src)
    assert "not a string literal" in e.value.message


def test_scanf_eof_and_negative_and_hex():
    assert ri.stdin_bytes(ce_of(scanf_steps(ret_value="-1")), SCANF_SRC)[0] == b""
    src = SCANF_SRC.replace('"%d %7s"', '"%x,%7s"')
    assert ri.stdin_bytes(ce_of(scanf_steps(n="255")), src)[0] == b"ff,ab\n"
    assert ri.stdin_bytes(ce_of(scanf_steps(n="-3")), SCANF_SRC)[0] == b"-3 ab\n"


def test_getchar_fgets_and_read():
    src = 'int main(void){\n char b[8]; int c;\n c = getchar();\n fgets(b, 8, stdin);\n read(0, b, 3);\n b[c]=1;\n}\n'
    steps = [call("getchar", 3), assign("getchar#return_value", "65", func="getchar", file="<builtin-library-getchar>"),
             ret("getchar", 3),
             call("fgets", 4), assign("main::1::b", "{ 'h', 'i', 0, 0, 0, 0, 0, 0 }", func="fgets",
                                      file="<builtin-library-fgets>"),
             assign("fgets#return_value", "&b[0]", func="fgets", file="<builtin-library-fgets>"), ret("fgets", 4),
             call("read", 5), assign("main::1::b", "{ 'x', 'y', 'z', 'w', 0, 0, 0, 0 }", func="read",
                                     file="<builtin-library-read>"),
             assign("read#return_value", "3", func="read", file="<builtin-library-read>"), ret("read", 5)]
    data, details = ri.stdin_bytes(ce_of(steps), src)
    assert data == b"Ahi\nxyz"
    assert [d["function"] for d in details] == ["getchar", "fgets", "read"]


def test_reading_after_eof_is_refused():
    src = 'int main(void){\n int c;\n c = getchar();\n c = getchar();\n}\n'
    steps = [call("getchar", 3), assign("getchar#return_value", "-1", func="getchar"), ret("getchar", 3),
             call("getchar", 4), assign("getchar#return_value", "66", func="getchar"), ret("getchar", 4)]
    with pytest.raises(ri.ReplayInputError) as e:
        ri.stdin_bytes(ce_of(steps), src)
    assert "after an end of input" in e.value.message


def test_file_input_has_its_own_reason():
    src = 'int main(void){\n FILE *f = fopen("x", "r");\n int n;\n fscanf(f, "%d", &n);\n}\n'
    ce = ce_of([call("fopen", 2), ret("fopen", 2), call("fscanf", 4), ret("fscanf", 4)])
    ok, why, _ = c_functions.replay_plan("main", ce, source=src)
    assert not ok and why.startswith("FILE_INPUT")
    # fscanf on a stream other than stdin, without fopen in the trace
    ce = ce_of([call("fscanf", 4), assign("main::1::n", "1", func="vfscanf"), ret("fscanf", 4)])
    plan = c_functions.plan_replay("main", ce, source=src.replace('fopen("x", "r")', "get_stream()"))
    assert plan["code"] == "FILE_INPUT" and "reads from f" in plan["reason"]
    # other library models keep their own reason
    ce = ce_of([call("getenv", 2), ret("getenv", 2)])
    assert c_functions.plan_replay("main", ce, source=src)["code"] == "LIBRARY_MODEL"


def test_argv_values_become_arguments():
    ce = ce_of([])
    ce["inputs"] = [{"id": "argc'", "values": ["3"]}, {"id": "argv'[1]", "values": ['"-v"']},
                    {"id": "argv'[2]", "values": ["{ 'a', 'b', 10, 0 }"]}]
    plan = c_functions.plan_replay("main", ce, source="int main(int c, char **v){}\n")
    assert plan["ok"] and plan["args"] == [b"-v", b"ab\n"] and plan["routes"] == ["argv"] and plan["argc"] == 3
    ce["inputs"] = [{"id": "argc'", "values": ["3"]}, {"id": "argv'[1]", "values": ['"-v"']}]
    plan = c_functions.plan_replay("main", ce, source="")
    assert plan["code"] == "ARGV_UNKNOWN" and "argv[2]" in plan["reason"]


def test_failure_inside_a_library_model_is_placed_at_the_call_site():
    steps = [call("strcpy", 7), assign("strcpy::1::i", "4", func="strcpy", file="<builtin-library-strcpy>")]
    ce = ce_of(steps, fail_file="<builtin-library-strcpy>", fail_line=30, prop="strcpy.pointer_dereference.3")
    assert c_functions.failure_place(ce) == {"file": "prog.c", "line": 7, "how": "call_site"}


# ---------------------------------------------------------------- matching

def rep(error_type, line, sanitizer="ASan"):
    return {"sanitizer": sanitizer, "error_type": error_type, "frames": [["main", "/work/in/prog.c", line]],
            "ubsan_line": None}


def test_report_matches_class_and_place():
    plan = {"property_class": "array_bounds", "place": {"file": "prog.c", "line": 6, "how": "failure"}}
    assert c_functions.report_matches(plan, rep("stack-buffer-overflow", 6))[0]
    ok, why = c_functions.report_matches(plan, rep("stack-buffer-overflow", 9))
    assert not ok and "line 9" in why
    ok, why = c_functions.report_matches(plan, rep("signed-integer-overflow", 6, "UBSan"))
    assert not ok and "UBSan:signed-integer-overflow" in why
    assert c_functions.report_matches(plan, rep("out-of-bounds-index", 6, "UBSan"))[0]
    assert not c_functions.report_matches({"property_class": "pointer_primitive", "place": plan["place"]},
                                          rep("SEGV", 6))[0]


def res(files, **kw):
    return sandbox.Result(0, "", "", False, 1.0, {k: v.encode() for k, v in files.items()}, **kw)


def test_mismatched_report_is_not_confirmed_and_link_failure_is_no_body_not_library():
    asan = ("==1==ERROR: AddressSanitizer: heap-use-after-free on address 0x1\n    #0 0x1 in main /work/in/prog.c:9\n"
            "SUMMARY: AddressSanitizer: heap-use-after-free /work/in/prog.c:9 in main\n")
    plan = {"require_match": True, "property_class": "array_bounds",
            "place": {"file": "prog.c", "line": 6, "how": "failure"}, "libc_functions": ["dup2"]}
    st, reason, _, _, match = replay_cbmc.interpret(res({"build.rc": "0", "run.rc": "1", "run.err": asan}), plan)
    assert st == "NOT_CONFIRMED" and reason.startswith("MISMATCH") and match["matched"] is False
    st, reason, _, _, _ = replay_cbmc.interpret(res({"build.rc": "0", "run.rc": "1", "run.err": asan}), {})
    assert st == "CONFIRMED"                                     # plain replay: any report, as before
    log = "/usr/bin/ld: /tmp/x.o: in function `main':\nprog.c:(.text+0x1): undefined reference to `my_dup2'\n"
    st, reason, _, _, _ = replay_cbmc.interpret(res({"build.rc": "1", "build.log": log}),
                                                dict(plan, libc_functions=["my_dup2"]))
    assert st == "HARNESS_ERROR" and reason.startswith("NO_BODY_NOT_LIBRARY") and "my_dup2" in reason


# ---------------------------------------------------------------- real sanitizer runs (dynamic image's gcc)

@needs_dynamic_image
def test_real_stdin_replay_confirms_at_the_failure_line(tmp_path):
    plan = c_functions.plan_replay("main", ce_of(scanf_steps()), source=SCANF_SRC)
    st, reason, summary, sb, match = replay_cbmc.replay(SCANF_SRC, str(tmp_path / "r"), plan,
                                                        image=config.DYNAMIC_SANDBOX_IMAGE)
    assert (st, sb) == ("CONFIRMED", False) and match["matched"], (st, reason, match)
    assert open(tmp_path / "r" / "stdin.bin", "rb").read() == b"9 ab\n"
    # a value that does not reach the failing write: no report, NOT_CONFIRMED
    plan = c_functions.plan_replay("main", ce_of(scanf_steps(n="1")), source=SCANF_SRC)
    assert replay_cbmc.replay(SCANF_SRC, str(tmp_path / "r2"), plan, image=config.DYNAMIC_SANDBOX_IMAGE)[0] == \
        "NOT_CONFIRMED"


@needs_dynamic_image
def test_real_argument_passing_keeps_bytes(tmp_path):
    src = ('#include <string.h>\nint main(int c, char **v) {\n    char b[4];\n'
           '    if (c == 2 && strcmp(v[1], "ab\\n") == 0) b[strlen(v[1]) + 5] = 1;\n    return 0;\n}\n')
    plan = {"args": [b"ab\n"], "stdin": b"", "require_match": True, "property_class": "array_bounds",
            "place": {"file": "prog.c", "line": 4, "how": "failure"}, "libc_functions": []}
    st, reason, _, _, match = replay_cbmc.replay(src, str(tmp_path / "a"), plan, image=config.DYNAMIC_SANDBOX_IMAGE)
    assert st == "CONFIRMED" and match["matched"], (st, reason, match)


@needs_dynamic_image
def test_real_libc_function_without_body_and_missing_function(tmp_path):
    src = ('#include <unistd.h>\nint main(void) {\n    int a[2];\n    int r = dup2(1, 1);\n'
           '    a[r + 1] = 0;\n    return 0;\n}\n')
    plan = {"stdin": b"", "args": [], "require_match": True, "property_class": "array_bounds",
            "place": {"file": "prog.c", "line": 5, "how": "failure"}, "libc_functions": ["dup2"]}
    st, reason, _, _, match = replay_cbmc.replay(src, str(tmp_path / "l"), plan, image=config.DYNAMIC_SANDBOX_IMAGE)
    assert st == "CONFIRMED" and match["matched"], (st, reason)
    missing = "int not_in_libc(int);\nint main(void) { return not_in_libc(1); }\n"
    st, reason, _, _, _ = replay_cbmc.replay(missing, str(tmp_path / "m"), dict(plan, libc_functions=["not_in_libc"]),
                                             image=config.DYNAMIC_SANDBOX_IMAGE)
    assert st == "HARNESS_ERROR" and reason.startswith("NO_BODY_NOT_LIBRARY")


# ---------------------------------------------------------------- KLEE error test replay

def ktest(objects):
    out = b"KTEST" + struct.pack(">I", 3) + struct.pack(">I", 1) + struct.pack(">I", 7) + b"prog.bc"
    out += struct.pack(">II", 0, 0) + struct.pack(">I", len(objects))
    for name, data in objects:
        out += struct.pack(">I", len(name)) + name.encode() + struct.pack(">I", len(data)) + data
    return out


def test_ktest_input_decodes_posix_objects():
    data = ktest([("n_args", struct.pack("<i", 2)), ("arg00", b"-x\0\0\0"), ("arg01", b"ab\0zz"),
                  ("stdin", b"5\n\0\0"), ("stdin-stat", b"\0" * 8), ("model_version", b"\1\0\0\0")])
    assert replay_klee.ktest_input(data) == ([b"-x", b"ab"], b"5\n\0\0")
    assert replay_klee.ktest_input(ktest([("stdin", b"q")])) == ([], b"q")
    with pytest.raises(klee_seed_prep.KTestError):
        replay_klee.ktest_input(ktest([("n_args", struct.pack("<i", 1))]))


@pytest.fixture
def results_dir(tmp_path, monkeypatch):
    d = tmp_path / "results"
    monkeypatch.setattr(config, "RESULTS_DIR", str(d))
    monkeypatch.setattr(config, "FORMAL_RUNS_DIR", str(d / "formal"))
    return d


def put_klee_tests(run_id, pid, tests):
    d = config.klee_tests_dir(run_id, pid)
    os.makedirs(d)
    for name, kind, data in tests:
        open(os.path.join(d, name + ".ktest"), "wb").write(data)
        if kind:
            open(os.path.join(d, f"{name}.{kind}.err"), "w").write("Error\n")


def test_klee_replay_statuses_with_a_fake_sandbox(results_dir, monkeypatch):
    put_klee_tests("R1", "p1", [("test000001", None, ktest([("stdin", b"a")])),
                                ("test000002", "ptr", ktest([("stdin", b"bb")]))])
    assert replay_klee.error_tests("R1", "p1") == [("test000002", "ptr")]
    seen = {}

    def run(image, argv, files, timeout, outputs=(), env=None, **kw):
        seen.update(files)
        return res({"build.rc": "0", "t0.rc": "1",
                    "t0.err": "==1==ERROR: AddressSanitizer: stack-buffer-overflow on address 0x1\n"
                              "SUMMARY: AddressSanitizer: stack-buffer-overflow prog.c:3 in main\n"},
                   oom_kills=0, memory={})
    monkeypatch.setattr(sandbox, "run", run)
    r = replay_klee.analyse_program("R1", "p1", "int main(){}", "main")
    assert r["status"] == "CONFIRMED" and r["summary"].startswith("SUMMARY: AddressSanitizer")
    assert seen["t0.stdin"] == b"bb" and r["details"]["tests"][0]["kind"] == "ptr"
    assert replay_klee.analyse_program("R1", "p2", "", "main")["status"] == "NO_ERROR_TESTS"
    assert replay_klee.analyse_program("R1", "p3", "", "functions")["status"] == "NOT_REPLAYED"


@needs_dynamic_image
def test_real_klee_error_test_replay(results_dir):
    src = ('#include <stdio.h>\n#include <string.h>\nint main(int c, char **v) {\n    char b[4]; char in[8] = {0};\n'
           '    fread(in, 1, 4, stdin);\n    if (c > 1 && in[0] == \'Z\') memcpy(b, v[1], strlen(v[1]));\n'
           '    return 0;\n}\n')
    put_klee_tests("R1", "p1", [("test000003", "ptr", ktest([("n_args", struct.pack("<i", 1)),
                                                             ("arg00", b"AAAAAAAAAAAA\0"), ("stdin", b"Z123")])),
                                ("test000004", "ptr", ktest([("n_args", struct.pack("<i", 0)), ("stdin", b"Y")]))])
    r = replay_klee.analyse_program("R1", "p1", src, "main", image=config.DYNAMIC_SANDBOX_IMAGE)
    assert r["status"] == "CONFIRMED", r
    assert [t["outcome"] for t in r["details"]["tests"]] == ["CONFIRMED", "NO_REPORT"]


# ---------------------------------------------------------------- confirmation source in the matrix

def test_confirmation_sources():
    states = {"static": "NOT_FLAGGED", "formal": "FLAGGED", "dynamic": "NOT_FLAGGED"}
    rec = {"cbmc_replay_result": "NOT_CONFIRMED", "cbmc_entry": "main", "klee_replay_result": "CONFIRMED",
           "sanitizer_crash": None}
    assert build_pillar_matrix.confirmation_sources("C", states, rec, "whole_program") == ["klee_replay"]
    assert build_pillar_matrix.classify("C", states, dict(rec, cbmc_status="SAT", exec_status="NO_CRASH",
                                                          line_coverage_pct=None), "whole_program") == "CONFIRMED"
    rec = dict(rec, cbmc_replay_result="CONFIRMED", cbmc_entry="functions", klee_replay_result="NOT_CONFIRMED")
    assert build_pillar_matrix.confirmation_sources("C", states, rec, "whole_program") == []
    assert build_pillar_matrix.confirmation_sources("C", states, rec, "whole_program_plus_functions") == \
        ["cbmc_replay"]
    states["dynamic"] = "FLAGGED"
    assert build_pillar_matrix.confirmation_sources("C", states, dict(rec, sanitizer_crash=1),
                                                    "whole_program_plus_functions") == ["fuzzing", "cbmc_replay"]


# ---------------------------------------------------------------- glibc names in real traces (Phase 11, Linux round 1)

REAL_SCANF_XML = os.path.join(os.path.dirname(__file__), "fixtures", "formal", "cbmc_trace_isoc99_scanf.xml")


def real_format_ce(old="__isoc99_scanf", new="__isoc99_scanf", name=None):
    """Counterexample of the real CBMC 5.95.1 trace (fixture captured on Linux, round 2).
    CBMC chose n = -2147483648 and an empty string for name (name does not matter for
    b[n]). name: 8 bytes the test puts where __isoc99_vfscanf writes name (the hidden whole
    value and the visible element writes) for tests that need a value scanf can deliver;
    every other value stays CBMC's."""
    with open(REAL_SCANF_XML, encoding="utf-8") as f:
        ce = parse_cbmc_xml.classify(f.read().replace(old, new))["counterexample"]
    if name is not None:
        assert len(name) == 8
        for st in ce["steps"]:
            if st["kind"] == "assign" and st.get("identifier") == "main::1::name" and \
                    st.get("function") == "__isoc99_vfscanf":
                m = re.fullmatch(r"name\[(\d)l\]", st["lhs"])
                st["value"] = str(name[int(m.group(1))]) if m else "{ " + ", ".join(map(str, name)) + " }"
                st["binary"] = None
    return ce


def scanf_return_index(ce):
    return next(i for i, st in enumerate(ce["steps"]) if st["kind"] == "return" and st.get("function") in
                ("__isoc99_scanf", "__isoc23_scanf"))


def test_glibc_names_map_to_source_names():
    for prefix in ("__isoc99_", "__isoc23_"):
        for name in ("scanf", "fscanf", "sscanf", "vscanf", "vfscanf", "vsscanf"):
            assert ri.source_name(prefix + name) == name
    assert ri.source_name("_IO_getc") == "getc" and ri.source_name("scanf") == "scanf"
    assert {"__isoc99_scanf", "__isoc23_scanf", "__isoc99_fscanf", "__isoc23_vfscanf", "_IO_getc"} <= ri.STDIN_FUNCTIONS
    assert "__isoc99_sscanf" not in ri.STDIN_FUNCTIONS                  # reads a string, not stdin
    assert {"__isoc23_scanf", "__isoc23_sscanf"} <= config.REPLAY_NONDET_FUNCTIONS


def test_real_trace_targets_are_the_values_scanf_writes():
    # Linux round 2, B.2: the parser takes what __isoc99_vfscanf writes (n = INT_MIN, name all
    # NUL), not the declarations' values (n = 0 at line 3); one target per object, the element
    # writes name[0l]..name[7l] merged into name; goto_symex::return_value::* is no target.
    ce = real_format_ce()
    assert ce["property"] == "main.array_bounds.1"
    assert ce["called_functions"] == ["__CPROVER_initialize", "main", "__isoc99_scanf", "__isoc99_vfscanf"]
    (rd,) = ri.stdin_reads(ce["steps"])
    lib = ri._library_scopes(rd["window"], rd["function"])
    raw = [st for st in rd["window"] if st["kind"] == "assign" and ri._is_program_object(st, lib)]
    assert [st["lhs"] for st in raw] == ["n", "name"] + [f"name[{i}l]" for i in range(8)]
    objs = ri.target_objects(raw)
    assert [(o["identifier"], o["value"]) for o in objs] == [("main::1::n", "-2147483648"),
                                                             ("main::1::name", "{ 0, 0, 0, 0, 0, 0, 0, 0 }")]
    assert all(o["hidden"] for o in objs)       # the havoc itself is hidden in the real trace


def test_real_trace_empty_string_is_filled():
    # Linux round 2, B.2 (ii): CBMC really chose bytes scanf %s cannot deliver: an empty string.
    # Decision: an empty %s value becomes the single byte "A" (kind empty_filled).
    data, details = ri.stdin_bytes(real_format_ce(), SCANF_SRC)
    assert data == b"-2147483648 A\n"
    assert details[0]["adapted"] == [{"conversion": 2, "target": "main::1::name", "kinds": ["empty_filled"],
                                      "original": "0000000000000000", "delivered": "41"}]
    plan = c_functions.plan_replay("main", real_format_ce(), source=SCANF_SRC)
    assert plan["ok"] and plan["routes"] == ["stdin"] and plan["require_match"], plan["reason"]
    assert plan["input_adapted"] is True
    assert plan["adapted_inputs"] == [{"read": 0, "function": "scanf", "line": 5, "conversion": 2,
                                       "target": "main::1::name", "kinds": ["empty_filled"],
                                       "original": "0000000000000000", "delivered": "41"}]
    # a NUL first and other bytes behind it: empty after the cut, and bytes dropped
    _, details = ri.stdin_bytes(real_format_ce(name=b"\0ab\0\0\0\0\0"), SCANF_SRC)
    assert details[0]["adapted"][0]["kinds"] == ["empty_filled", "after_nul_dropped"]
    assert details[0]["adapted"][0]["original"] == "0061620000000000"


@pytest.mark.parametrize("traced", ["__isoc99_scanf", "__isoc23_scanf"])
def test_real_format_trace_with_glibc_scanf_name_becomes_stdin_bytes(traced):
    ce = real_format_ce(new=traced, name=b"ab\0\0\0\0\0\0")
    calls = [(s["function"], s["file"], s["line"]) for s in ce["steps"] if s["kind"] == "call"]
    assert (traced, "prog.c", 5) in calls
    assert ce["called_functions"] == ["__CPROVER_initialize", "main", traced, "__isoc99_vfscanf"]
    data, details = ri.stdin_bytes(ce, SCANF_SRC)
    assert data == b"-2147483648 ab\n"
    # the program ignores scanf's return value: real CBMC shows it only inside the library
    # scopes (where its model returns 0 whatever it wrote), so there is none to check
    assert details == [{"function": "scanf", "trace_function": traced, "line": 5, "bytes": 15,
                        "return_value": None, "read": 0}]
    plan = c_functions.plan_replay("main", ce, source=SCANF_SRC)
    assert plan["ok"], plan["reason"]
    assert plan["stdin"] == b"-2147483648 ab\n" and plan["routes"] == ["stdin"] and plan["require_match"]
    assert plan["place"] == {"file": "prog.c", "line": 6, "how": "failure"} and plan["property_class"] == "array_bounds"
    assert plan["input_adapted"] is False and plan["adapted_inputs"] == []


def test_real_format_trace_return_value_mismatch_is_still_refused():
    # A program that uses scanf's return value gets it in main's temporary at the call line
    # after the return (the form CBMC gives a used return value); inserted by the test.
    def with_return(value):
        ce = real_format_ce(name=b"ab\0\0\0\0\0\0")
        ce["steps"].insert(scanf_return_index(ce) + 1, {
            "kind": "assign", "identifier": "main::$tmp::return_value___isoc99_scanf",
            "base_name": "return_value___isoc99_scanf", "lhs": "return_value___isoc99_scanf", "value": value,
            "binary": None, "assignment_type": "state", "function": "main", "file": "prog.c", "line": 5,
            "hidden": False})
        return ce
    with pytest.raises(ri.ReplayInputError) as e:
        ri.stdin_bytes(with_return("1"), SCANF_SRC)
    assert "scanf at line 5 returns 1 of 2" in e.value.message
    assert ri.stdin_bytes(with_return("2"), SCANF_SRC)[1][0]["return_value"] == 2


def test_glibc_name_without_a_source_call_names_both():
    with pytest.raises(ri.ReplayInputError) as e:
        ri.stdin_bytes(real_format_ce(), SCANF_SRC.replace("scanf(", "my_read("))
    assert e.value.code == "STDIN_UNCONVERTIBLE"
    assert "no call of scanf (trace: __isoc99_scanf) found at line 5" in e.value.message


def test_source_that_calls_the_glibc_name_itself():
    src = SCANF_SRC.replace("scanf(", "__isoc99_scanf(")
    assert ri.stdin_bytes(real_format_ce(name=b"ab\0\0\0\0\0\0"), src)[0] == b"-2147483648 ab\n"


def test_real_format_element_writes_override_the_whole_value():
    ce = real_format_ce(name=b"hi\0\0\0\0\0\0")
    for st in ce["steps"]:
        if st.get("identifier") == "main::1::name" and st["lhs"] == "name" and st.get("function") == "__isoc99_vfscanf":
            st["value"] = "{ 0, 0, 0, 0, 0, 0, 0, 0 }"        # the havoc's value; element writes follow
    assert ri.stdin_bytes(ce, SCANF_SRC)[0] == b"-2147483648 hi\n"


def test_element_writes_do_not_shift_later_conversions():
    # before round 2 every assignment was a target: a third conversion took name[0l]
    src = SCANF_SRC.replace('"%d %7s", &n, name', '"%d %7s %d", &n, name, &m').replace("int n = 0;", "int n = 0, m;")
    lib = dict(func="__isoc99_vfscanf", file="<builtin-library-__isoc99_vfscanf>")
    steps = [call("__isoc99_scanf", 5), call("__isoc99_vfscanf", 17, "<builtin-library-__isoc99_scanf>"),
             assign("main::1::n", "9", hidden="true", **lib),
             assign("main::1::name", "{ 0, 0, 0, 0, 0, 0, 0, 0 }", hidden="true", **lib),
             assign("main::1::name", "120", lhs="name[0l]", **lib), assign("main::1::name", "0", lhs="name[1l]", **lib),
             assign("main::1::m", "5", hidden="true", **lib),
             assign("goto_symex::return_value::__isoc99_vfscanf", "0", hidden="true", **lib),
             ret("__isoc99_vfscanf", 17, "<builtin-library-__isoc99_scanf>"), ret("__isoc99_scanf", 5)]
    assert ri.stdin_bytes(ce_of(steps), src)[0] == b"9 x 5\n"
    # an element write without a readable whole value makes the object unreadable
    steps[3] = assign("main::1::name", "?", hidden="true", **lib)
    with pytest.raises(ri.ReplayInputError) as e:
        ri.stdin_bytes(ce_of(steps), src)
    assert e.value.code == "STDIN_UNCONVERTIBLE" and "unreadable string" in e.value.message


ADAPTED_NAME = b"a b\0x\0\0\0"       # white space, and a byte after the NUL


def test_scanf_white_space_is_adapted():
    # Linux round 2, B.2 (ii): cut at the first NUL, each white space byte becomes 'A'
    data, details = ri.stdin_bytes(ce_of(scanf_steps(name="{ 'a', ' ', 'b', 0, 0, 0, 0, 0 }")), SCANF_SRC)
    assert data == b"9 aAb\n"
    assert details[0]["adapted"] == [{"conversion": 2, "target": "main::1::name", "kinds": ["whitespace_replaced"],
                                      "original": "6120620000000000", "delivered": "614162"}]
    # every C white space byte
    data, details = ri.stdin_bytes(ce_of(scanf_steps(name="{ '\\t', 'q', 10, 13, 11, 12, 0, 0 }")), SCANF_SRC)
    assert data == b"9 AqAAAA\n" and details[0]["adapted"][0]["delivered"] == b"AqAAAA".hex()
    # only bytes after the NUL dropped: adapted too; a plain C string is not
    _, details = ri.stdin_bytes(ce_of(scanf_steps(name="{ 'a', 'b', 0, 'z', 0, 0, 0, 0 }")), SCANF_SRC)
    assert details[0]["adapted"] == [{"conversion": 2, "target": "main::1::name", "kinds": ["after_nul_dropped"],
                                      "original": "6162007a00000000", "delivered": "6162"}]
    assert "adapted" not in ri.stdin_bytes(ce_of(scanf_steps()), SCANF_SRC)[1][0]
    # the width still applies to the adapted value
    with pytest.raises(ri.ReplayInputError) as e:
        ri.stdin_bytes(ce_of(scanf_steps(name="{ 'a', ' ', 'b', 'c', 'd', 'e', 'f', 'g' }")),
                       SCANF_SRC.replace("%7s", "%3s"))
    assert "longer than width 3" in e.value.message


def test_real_format_adapted_input_in_plan_and_replay_details():
    ce = real_format_ce(name=ADAPTED_NAME)
    plan = c_functions.plan_replay("main", ce, source=SCANF_SRC)
    assert plan["ok"], plan["reason"]
    assert plan["stdin"] == b"-2147483648 aAb\n" and plan["require_match"]
    assert plan["input_adapted"] is True
    assert plan["adapted_inputs"] == [{"read": 0, "function": "scanf", "line": 5, "conversion": 2,
                                       "target": "main::1::name", "kinds": ["whitespace_replaced", "after_nul_dropped"],
                                       "original": ADAPTED_NAME.hex(), "delivered": b"aAb".hex()}]
    d = replay_cbmc.details_of(plan, None)
    assert d["input_adapted"] is True and d["adapted_inputs"] == plan["adapted_inputs"]
    assert d["stdin_reads"][0]["adapted"][0]["original"] == ADAPTED_NAME.hex()
    assert replay_cbmc.details_of(c_functions.plan_replay("main", real_format_ce(name=b"ab\0\0\0\0\0\0"),
                                                          source=SCANF_SRC), None)["input_adapted"] is False
    assert fc.input_adapted(d) and fc.input_adapted({"functions": {"f": None, "g": d}})
    assert not fc.input_adapted(None) and not fc.input_adapted({"functions": {"f": {"input_adapted": False}}})
    assert fc.adaptation_kinds(d) == {"whitespace_replaced", "after_nul_dropped"}
    assert fc.adaptation_kinds({"functions": {"f": None, "g": d}}) == {"whitespace_replaced", "after_nul_dropped"}
    assert fc.adaptation_kinds(None) == set()


def test_adapted_input_is_judged_like_any_replay():
    # B.3: CONFIRMED still needs a sanitizer report matching the CBMC property; an adapted
    # input that does not reproduce is an ordinary NOT_CONFIRMED
    plan = c_functions.plan_replay("main", real_format_ce(name=ADAPTED_NAME), source=SCANF_SRC)

    def res(files):
        return sandbox.Result(0, "", "", False, 1.0, {k: v.encode() for k, v in files.items()}, None)
    st, reason, _, _, match = replay_cbmc.interpret(res({"build.rc": "0", "run.rc": "0", "run.err": ""}), plan)
    assert st == "NOT_CONFIRMED" and match is None
    other = "prog.c:9:5: runtime error: signed integer overflow: 2147483647 + 1 cannot be represented in type 'int'\n"
    st, reason, _, _, match = replay_cbmc.interpret(res({"build.rc": "0", "run.rc": "1", "run.err": other}), plan)
    assert st == "NOT_CONFIRMED" and reason.startswith("MISMATCH") and not match["matched"]
    same = "prog.c:6:6: runtime error: index -2147483648 out of bounds for type 'char [4]'\n"
    st, _, _, _, match = replay_cbmc.interpret(res({"build.rc": "0", "run.rc": "1", "run.err": same}), plan)
    assert st == "CONFIRMED" and match["matched"]


def test_glibc_fscanf_and_getc_names():
    src = 'int main(void){\n int n; FILE *f = 0;\n fscanf(stdin, "%d", &n);\n fscanf(f, "%d", &n);\n}\n'
    steps = [call("__isoc99_fscanf", 3), assign("main::1::n", "7", func="vfscanf", file="<builtin-library-vfscanf>"),
             assign("__isoc99_fscanf#return_value", "1", func="__isoc99_fscanf"), ret("__isoc99_fscanf", 3)]
    assert ri.stdin_bytes(ce_of(steps), src) == (b"7\n", [{"function": "fscanf", "trace_function": "__isoc99_fscanf",
                                                          "line": 3, "bytes": 2, "return_value": 1, "read": 0}])
    steps = [call("__isoc99_fscanf", 4), ret("__isoc99_fscanf", 4)]
    with pytest.raises(ri.ReplayInputError) as e:
        ri.stdin_bytes(ce_of(steps), src)
    assert e.value.code == "FILE_INPUT" and "reads from f" in e.value.message
    src = 'int main(void){\n char b[4];\n int c = getc(stdin);\n b[c] = 1;\n}\n'
    steps = [call("_IO_getc", 3), assign("_IO_getc#return_value", "66", func="_IO_getc"), ret("_IO_getc", 3)]
    assert ri.stdin_bytes(ce_of(steps), src)[0] == b"B"


def test_replay_refuses_the_old_harness_string():
    with pytest.raises(TypeError, match="plan dict of c_functions.plan_replay"):
        replay_cbmc.replay("int main(void){return 0;}\n", "/nonexistent", "int main(void) { f(1); }\n")


@needs_dynamic_image
def test_real_stdin_replay_of_the_real_format_trace(tmp_path):
    plan = c_functions.plan_replay("main", real_format_ce(name=b"ab\0\0\0\0\0\0"), source=SCANF_SRC)
    st, reason, _, sb, match = replay_cbmc.replay(SCANF_SRC, str(tmp_path / "r"), plan,
                                                  image=config.DYNAMIC_SANDBOX_IMAGE)
    assert (st, sb) == ("CONFIRMED", False) and match["matched"], (st, reason, match)


@needs_dynamic_image
def test_real_stdin_replay_of_the_unchanged_real_trace(tmp_path):
    # what test_real_cbmc_scanf_trace_replays_through_stdin does on Linux, from the captured
    # trace: CBMC's empty name becomes "A"; b[INT_MIN] gives the matching UBSan report
    plan = c_functions.plan_replay("main", real_format_ce(), source=SCANF_SRC)
    assert plan["ok"] and plan["routes"] == ["stdin"], plan["reason"]
    st, reason, _, sb, match = replay_cbmc.replay(SCANF_SRC, str(tmp_path / "r"), plan,
                                                  image=config.DYNAMIC_SANDBOX_IMAGE)
    assert (st, sb) == ("CONFIRMED", False) and match["matched"], (st, reason, match)
    assert replay_cbmc.details_of(plan, match)["adapted_inputs"][0]["kinds"] == ["empty_filled"]


@needs_dynamic_image
def test_real_stdin_replay_with_adapted_input(tmp_path):
    plan = c_functions.plan_replay("main", real_format_ce(name=ADAPTED_NAME), source=SCANF_SRC)
    assert plan["input_adapted"]
    st, reason, _, sb, match = replay_cbmc.replay(SCANF_SRC, str(tmp_path / "r"), plan,
                                                  image=config.DYNAMIC_SANDBOX_IMAGE)
    assert (st, sb) == ("CONFIRMED", False) and match["matched"], (st, reason, match)
    with open(tmp_path / "r" / "stdin.bin", "rb") as f:
        assert f.read() == b"-2147483648 aAb\n"


# ---------------------------------------------------------------- real CBMC (Linux)

@needs_formal
def test_real_cbmc_scanf_trace_replays_through_stdin(tmp_path):
    import run_cbmc_batch
    res_ = run_cbmc_batch.analyse_program("scanf", SCANF_SRC, str(tmp_path))["program"]
    assert res_["cbmc_status"] == "SAT"
    plan = c_functions.plan_replay("main", res_["counterexample"], source=SCANF_SRC)
    assert plan["ok"] and plan["routes"] == ["stdin"], plan["reason"]
    st, reason, _, _, match = replay_cbmc.replay(SCANF_SRC, str(tmp_path / "r"), plan)
    assert st == "CONFIRMED" and match["matched"], (st, reason, json.dumps(plan["stdin_reads"]))


def test_gcc_ubsan_type_from_message():
    # real gcc output (dynamic image, -fsanitize=address,undefined -fno-sanitize-recover=all): no SUMMARY line
    err = ("prog.c:1:46: runtime error: index 9 out of bounds for type 'char [4]'\n"
           "    #0 0xaaaac0580fa0 in main /work/in/prog.c:1\n")
    r = replay_cbmc.sanitizer_report(err, "1")
    assert (r["sanitizer"], r["error_type"], r["error_type_from"], r["ubsan_line"]) == \
        ("UBSan", "out-of-bounds-index", "message", 1)
    r = replay_cbmc.sanitizer_report("prog.c:4:12: runtime error: signed integer overflow: 2147483647 + 1\n", "1")
    assert r["error_type"] == "signed-integer-overflow"
    assert replay_cbmc.sanitizer_report("prog.c:4:12: runtime error: something new\n", "1")["error_type"] is None


def test_formal_summary_counts_adapted_replays_separately():
    # B.4: input_adapted lives in replay_details (no new column); the report counts it apart
    import formal_summary
    base = {"cbmc_status": "SAT", "cbmc_entry": "main", "cbmc_unwinding_complete": 1, "property_type": None,
            "cbmc_cwes": None, "cbmc_failures": None, "formal_flag": 1, "formal_function_flag": 0,
            "klee_status": None, "klee_error": None, "klee_test_cases": None, "klee_paths_explored": None,
            "not_confirmed_reason": None, "klee_replay_result": None}
    adapted = json.dumps({"input_adapted": True, "adapted_inputs": [{"kinds": ["whitespace_replaced"],
                                                                      "original": "6120620000000000"}]})
    filled = json.dumps({"input_adapted": True, "adapted_inputs": [{"kinds": ["empty_filled"],
                                                                     "original": "0000000000000000"}]})
    rows = [dict(base, program_id="p1", asan_harness_result="CONFIRMED", replay_details=filled),
            dict(base, program_id="p2", asan_harness_result="NOT_CONFIRMED", replay_details=adapted),
            dict(base, program_id="p3", asan_harness_result="CONFIRMED",
                 replay_details=json.dumps({"input_adapted": False})),
            dict(base, program_id="p4", asan_harness_result="CONFIRMED", replay_details=None),
            dict(base, program_id="p5", cbmc_entry="functions", formal_flag=0, formal_function_flag=1,
                 asan_harness_result="NOT_CONFIRMED",
                 replay_details=json.dumps({"functions": {"f": json.loads(filled), "g": None}}))]
    fn_rows = [("SAT", None, "NOT_CONFIRMED", filled),
               ("SAT", None, "HARNESS_ERROR", None)]
    whole = formal_summary._section(rows, fn_rows, "whole_program")["replay"]
    assert whole["result_counts"] == {"CONFIRMED": 3, "NOT_CONFIRMED": 1}
    assert whole["adapted_input"]["programs"] == 2
    assert whole["adapted_input"]["result_counts"] == {"CONFIRMED": 1, "NOT_CONFIRMED": 1}
    assert whole["trace_input_result_counts"] == {"CONFIRMED": 2}
    assert whole["adapted_input"]["functions"] == 0
    both = formal_summary._section(rows, fn_rows, "whole_program_plus_functions")["replay"]
    assert both["adapted_input"]["programs"] == 3
    assert both["adapted_input"]["result_counts"] == {"CONFIRMED": 1, "NOT_CONFIRMED": 2}
    assert both["adapted_input"]["functions"] == 1
    assert both["adapted_input"]["function_result_counts"] == {"NOT_CONFIRMED": 1}
    # counted separately by kind (decision, item 2)
    assert set(whole["adapted_input"]["by_kind"]) == set(ri.ADAPTATION_KINDS) == set(formal_summary.ADAPTATION_KINDS)
    assert whole["adapted_input"]["by_kind"]["empty_filled"] == {
        "programs": 1, "result_counts": {"CONFIRMED": 1}, "functions": 0, "function_result_counts": {}}
    assert whole["adapted_input"]["by_kind"]["whitespace_replaced"] == {
        "programs": 1, "result_counts": {"NOT_CONFIRMED": 1}, "functions": 0, "function_result_counts": {}}
    assert whole["adapted_input"]["by_kind"]["after_nul_dropped"]["programs"] == 0
    assert both["adapted_input"]["by_kind"]["empty_filled"] == {
        "programs": 2, "result_counts": {"CONFIRMED": 1, "NOT_CONFIRMED": 1}, "functions": 1,
        "function_result_counts": {"NOT_CONFIRMED": 1}}
