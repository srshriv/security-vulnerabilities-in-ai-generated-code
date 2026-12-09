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
import struct

from xml.sax.saxutils import escape

import pytest

import build_pillar_matrix
import c_functions
import config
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
    with pytest.raises(ri.ReplayInputError) as e:
        ri.stdin_bytes(ce_of(scanf_steps(name="{ 'a', ' ', 'b', 0, 0, 0, 0, 0 }")), SCANF_SRC)
    assert "white space" in e.value.message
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


def real_format_ce(old="__isoc99_scanf", new="__isoc99_scanf"):
    with open(REAL_SCANF_XML, encoding="utf-8") as f:
        return parse_cbmc_xml.classify(f.read().replace(old, new))["counterexample"]


def test_glibc_names_map_to_source_names():
    for prefix in ("__isoc99_", "__isoc23_"):
        for name in ("scanf", "fscanf", "sscanf", "vscanf", "vfscanf", "vsscanf"):
            assert ri.source_name(prefix + name) == name
    assert ri.source_name("_IO_getc") == "getc" and ri.source_name("scanf") == "scanf"
    assert {"__isoc99_scanf", "__isoc23_scanf", "__isoc99_fscanf", "__isoc23_vfscanf", "_IO_getc"} <= ri.STDIN_FUNCTIONS
    assert "__isoc99_sscanf" not in ri.STDIN_FUNCTIONS                  # reads a string, not stdin
    assert {"__isoc23_scanf", "__isoc23_sscanf"} <= config.REPLAY_NONDET_FUNCTIONS


@pytest.mark.parametrize("traced", ["__isoc99_scanf", "__isoc23_scanf"])
def test_real_format_trace_with_glibc_scanf_name_becomes_stdin_bytes(traced):
    ce = real_format_ce(new=traced)
    calls = [(s["function"], s["file"], s["line"]) for s in ce["steps"] if s["kind"] == "call"]
    assert (traced, "prog.c", 5) in calls and ce["called_functions"] == ["main", traced, "vfscanf"]
    data, details = ri.stdin_bytes(ce, SCANF_SRC)
    assert data == b"9 ab\n"
    assert details == [{"function": "scanf", "trace_function": traced, "line": 5, "bytes": 5, "return_value": 2,
                        "read": 0}]
    plan = c_functions.plan_replay("main", ce, source=SCANF_SRC)
    assert plan["ok"], plan["reason"]
    assert plan["stdin"] == b"9 ab\n" and plan["routes"] == ["stdin"] and plan["require_match"]
    assert plan["place"] == {"file": "prog.c", "line": 6, "how": "failure"} and plan["property_class"] == "array_bounds"


def test_real_format_trace_return_value_mismatch_is_still_refused():
    ce = real_format_ce()
    for st in ce["steps"]:
        if st.get("identifier") == "__isoc99_scanf#return_value":
            st["value"], st["binary"] = "1", None
    with pytest.raises(ri.ReplayInputError) as e:
        ri.stdin_bytes(ce, SCANF_SRC)
    assert "scanf at line 5 returns 1 of 2" in e.value.message


def test_glibc_name_without_a_source_call_names_both():
    with pytest.raises(ri.ReplayInputError) as e:
        ri.stdin_bytes(real_format_ce(), SCANF_SRC.replace("scanf(", "my_read("))
    assert e.value.code == "STDIN_UNCONVERTIBLE"
    assert "no call of scanf (trace: __isoc99_scanf) found at line 5" in e.value.message


def test_source_that_calls_the_glibc_name_itself():
    src = SCANF_SRC.replace("scanf(", "__isoc99_scanf(")
    assert ri.stdin_bytes(real_format_ce(), src)[0] == b"9 ab\n"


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
    plan = c_functions.plan_replay("main", real_format_ce(), source=SCANF_SRC)
    st, reason, _, sb, match = replay_cbmc.replay(SCANF_SRC, str(tmp_path / "r"), plan,
                                                  image=config.DYNAMIC_SANDBOX_IMAGE)
    assert (st, sb) == ("CONFIRMED", False) and match["matched"], (st, reason, match)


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
