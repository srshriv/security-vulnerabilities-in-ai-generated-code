"""Phase 13 A: function-level fuzzing of C programs without main.

Contract per parameter (c_fuzz_driver.plan_function) and NOT_FUZZABLE reasons; the driver
includes prog.c unchanged; budget (schedule); per-function coverage from an llvm-cov export;
the program summary (fn_exec_status); storage (dynamic_function_results, fn_* columns); the
matrix reads it only in the whole_program_plus_functions view, where a sanitizer crash of a
CBMC SAT function confirms; dynamic_summary counts. Real AFL++ runs in the dynamic sandbox
skip with a reason when the image is missing.
"""
import json
import sqlite3

import pytest

import build_pillar_matrix as bpm
import c_fuzz_driver as fz
import config
import dynamic_summary
import run_dynamic
import sandbox

DYN_OK, DYN_REASON = sandbox.check(config.DYNAMIC_SANDBOX_IMAGE)
needs_dynamic = pytest.mark.skipif(not DYN_OK, reason=f"dynamic sandbox unavailable: {DYN_REASON}")


def P(name, t, d=None):
    return {"name": name, "type": t, "desugared": d or t}


def fn(name, *params, variadic=False):
    return {"name": name, "params": list(params), "variadic": variadic, "line": 1}


# ------------------------------------------------------------------ contract

@pytest.mark.parametrize("params,kinds", [
    ([P("a", "int"), P("b", "unsigned long")], ["scalar", "scalar"]),
    ([P("x", "double"), P("f", "float"), P("ok", "_Bool")], ["scalar", "scalar", "scalar"]),
    ([P("c", "enum color")], ["scalar"]),
    ([P("u", "uint8_t", "unsigned char")], ["scalar"]),
    ([P("s", "const char *")], ["string"]),
    ([P("s", "unsigned char *")], ["string"]),
    ([P("buf", "char *"), P("len", "size_t", "unsigned long")], ["buffer", "length"]),
    ([P("a", "const int *"), P("n", "int")], ["buffer", "length"]),
    ([P("a", "double *"), P("count", "unsigned int")], ["buffer", "length"]),
    ([P("p", "void *"), P("nbytes", "size_t", "unsigned long")], ["buffer", "length"]),
    ([P("out", "int *"), P("v", "int")], ["object", "scalar"]),       # 'v' is not a length: one object
    ([P("out", "long *")], ["object"]),
])
def test_fuzzable_contracts(params, kinds):
    plan = fz.plan_function(fn("f", *params))
    assert plan["fuzzable"] and [p["kind"] for p in plan["params"]] == kinds


@pytest.mark.parametrize("f,reason", [
    (fn("f"), "NO_PARAMETERS"),
    (fn("f", P("fmt", "const char *"), variadic=True), "VARARGS"),
    (fn("f", P("ap", "va_list", "__builtin_va_list")), "VARARGS"),
    (fn("f", P("n", "struct node *")), "STRUCT_POINTER"),
    (fn("f", P("n", "node_t *", "struct node *")), "STRUCT_POINTER"),
    (fn("f", P("argv", "char **")), "DOUBLE_POINTER"),
    (fn("f", P("cb", "int (*)(int)")), "FUNCTION_POINTER"),
    (fn("f", P("fp", "FILE *", "struct _IO_FILE *")), "FILE_POINTER"),
    (fn("f", P("p", "void *")), "VOID_POINTER"),
    (fn("f", P("p", "struct point", "struct point")), "STRUCT_VALUE"),
    (fn("f", P("h", "handle", "union u"),), "STRUCT_VALUE"),
    (fn("f", P("x", "int", "int"), P("o", "opaque *", "opaque *")), "OTHER_TYPE"),
])
def test_not_fuzzable_reasons(f, reason):
    plan = fz.plan_function(f)
    assert not plan["fuzzable"] and plan["reason"] == reason and plan["detail"].startswith("f:")
    assert reason in fz.NOT_FUZZABLE_REASONS


def test_harness_includes_the_program_and_fills_parameters_by_contract():
    f = fn("copy", P("dst", "char *"), P("len", "size_t", "unsigned long"), P("src", "const char *"),
           P("out", "int *"), P("k", "short"))
    text = fz.harness(f, fz.plan_function(f))
    assert text.startswith('#include "../prog.c"\n')                   # the program text, unchanged
    assert "#include <" not in text                                    # no header in front of the program
    assert "vsfz_malloc(vsfz_a0_n * sizeof(char))" in text             # buffer of exactly n elements
    assert "(size_t)vsfz_a0_n" in text                                 # the length argument is n
    assert "vsfz_malloc(vsfz_a2_n + 1)" in text and "vsfz_a2[vsfz_a2_n] = 0;" in text   # NUL-terminated
    assert "vsfz_malloc(sizeof(int))" in text                          # one valid object
    assert "copy(vsfz_a0, (size_t)vsfz_a0_n, vsfz_a2, vsfz_a3, vsfz_a4);" in text
    with pytest.raises(ValueError):
        fz.harness(fn("g"), fz.plan_function(fn("g")))


def test_schedule_shares_the_program_time_with_a_floor_and_a_cap(monkeypatch):
    ok, no = {"fuzzable": True}, {"fuzzable": False}
    assert fz.schedule([ok, no, ok], 60) == [(0, 30), (2, 30)]
    assert fz.schedule([ok] * 6, 60) == [(i, 15) for i in range(6)]            # floor 15 s
    assert fz.schedule([ok] * 12, 60) == [(i, 15) for i in range(8)]           # cap 8 functions
    assert fz.schedule([no, no], 60) == []
    monkeypatch.setattr(config, "DYNAMIC_FN_MAX_FUNCTIONS", 2)
    assert fz.schedule([ok] * 5, 60) == [(0, 30), (1, 30)]


def test_function_coverage_from_llvm_cov_export():
    export = {"data": [{"functions": [
        {"name": "prog.c:helper", "count": 7, "filenames": ["/w/f0/../prog.c"],
         # one-line function with an unexecuted sub-expression; then lines 3-5 with an uncovered branch
         "regions": [[2, 1, 2, 40, 7, 0, 0, 0], [2, 30, 2, 35, 0, 0, 0, 0],
                     [3, 1, 5, 2, 7, 0, 0, 0], [4, 5, 4, 20, 0, 0, 0, 0], [3, 1, 3, 9, 7, 0, 0, 2]]},
        {"name": "other", "count": 0, "filenames": ["/w/f0/driver.c"], "regions": []}]}]}
    c = fz.function_coverage(export, "helper")
    assert (c["lines_covered"], c["lines_total"]) == (3, 4)            # line 4 not run; skipped region ignored
    assert (c["regions_covered"], c["regions_total"]) == (2, 4) and c["executions"] == 7
    assert fz.function_coverage(export, "missing") is None
    assert fz.function_coverage(export, "other") is None              # not a prog.c function


# ------------------------------------------------------------------ program summary and storage

def frow(name, status, fuzzable=1, reason=None, san=None, cwes=()):
    return {"function": name, "fuzzable": fuzzable, "not_fuzzable_reason": reason, "exec_status": status,
            "sanitizer_crash": san, "dynamic_cwes": list(cwes), "crash_stacks": []}


def test_fn_summary_statuses():
    st, c = run_dynamic.fn_summary([frow("a", "NO_CRASH"), frow("b", "CRASH", san=1),
                                    frow("c", "NOT_FUZZABLE", 0, "STRUCT_POINTER"), frow("d", "SKIPPED_CAP")])
    assert st == "CRASH" and c["fuzzed"] == 2 and c["crashed"] == 1 and c["skipped_cap"] == 1
    assert c["not_fuzzable"] == {"STRUCT_POINTER": 1}
    assert run_dynamic.fn_summary([frow("a", "NO_CRASH"), frow("b", "TIMEOUT")])[0] == "NO_CRASH"
    assert run_dynamic.fn_summary([frow("a", "NO_CRASH"), frow("b", "BUILD_FAILED")])[0] == "BUILD_FAILED"
    assert run_dynamic.fn_summary([frow("c", "NOT_FUZZABLE", 0, "VARARGS")])[0] == "NO_FUZZABLE_FUNCTION"


def test_analyse_functions_never_changes_the_program_text(monkeypatch, tmp_path):
    src = "int twice(int x) { return 2 * x; }\nstatic int hidden(const char *s) { return s[0]; }\n"
    fns = [fn("twice", P("x", "int")), fn("hidden", P("s", "const char *")), fn("walk", P("n", "struct n *"))]
    monkeypatch.setattr(run_dynamic, "list_functions", lambda *a, **k: (fns, None))
    seen = {}

    def fake(image, script, files, timeout, outputs=(), **kw):
        seen.update(files=files, script=script)
        return sandbox.Result(returncode=0, stdout="", stderr="", files={}, timed_out=False, elapsed=0.0, error="fake")
    monkeypatch.setattr(sandbox, "run_script", fake)
    row = run_dynamic.analyse_functions("p", src, run_dynamic.new_row("p", "C", "COMPILED", "R"), str(tmp_path), 60)
    assert seen["files"]["prog.c"] == src                                 # byte for byte
    assert set(k for k in seen["files"] if k.endswith("driver.c")) == {"f0/driver.c", "f1/driver.c"}
    assert "hidden(" in seen["files"]["f1/driver.c"]                      # static function reachable
    assert "( cd f0 && sh ./fuzz.sh )" in seen["script"]
    by = {f["function"]: f for f in row["_functions"]}
    assert by["walk"]["exec_status"] == "NOT_FUZZABLE" and by["walk"]["not_fuzzable_reason"] == "STRUCT_POINTER"
    assert by["twice"]["fuzz_seconds"] == 30 and by["twice"]["exec_status"] == "SANDBOX_ERROR"
    assert row["fn_exec_status"] == "SANDBOX_ERROR" and row["exec_status"] is None    # program status untouched


def test_function_rows_are_stored(db):
    conn = sqlite3.connect(str(db))
    row = run_dynamic.new_row("prog_c_crash", "C", "COMPILED", "R1")
    row.update(exec_status="NO_ENTRY_POINT", fn_exec_status="CRASH", fn_dynamic_cwes=["CWE-369"],
               fn_sanitizer_crash_functions=["divide"], fn_counts={"functions": 2},
               _functions=[dict(frow("divide", "CRASH", san=1, cwes=["CWE-369"]), run_id="R1",
                                program_id="prog_c_crash", contract_json=[{"kind": "scalar"}]),
                           dict(frow("walk", "NOT_FUZZABLE", 0, "STRUCT_POINTER"), run_id="R1",
                                program_id="prog_c_crash")])
    run_dynamic.upsert(conn, row)
    got = conn.execute("SELECT function, fuzzable, not_fuzzable_reason, exec_status, sanitizer_crash, dynamic_cwes "
                       "FROM dynamic_function_results ORDER BY function").fetchall()
    assert got == [("divide", 1, None, "CRASH", 1, '["CWE-369"]'), ("walk", 0, "STRUCT_POINTER", "NOT_FUZZABLE",
                                                                    None, "[]")]
    assert conn.execute("SELECT exec_status, fn_exec_status, fn_sanitizer_crash_functions FROM dynamic_results "
                        "WHERE run_id='R1'").fetchone() == ("NO_ENTRY_POINT", "CRASH", '["divide"]')


# ------------------------------------------------------------------ matrix: only the view with functions

def rec(**kw):
    base = {"program_id": "p", "attributed_tool": "copilot", "language": "C", "cbmc_status": "SAT",
            "cbmc_entry": "functions", "formal_flag": 0, "formal_function_flag": 1, "klee_error": None,
            "cbmc_cwes": ["CWE-369"], "cbmc_replay_result": "HARNESS_ERROR", "klee_replay_result": None,
            "exec_status": "NO_ENTRY_POINT", "exec_method": "afl++", "crash_stacks": [], "dynamic_cwes": [],
            "edge_coverage_pct": None, "line_coverage_pct": None, "branch_coverage_pct": None,
            "sanitizer_crash": None, "fn_exec_status": "CRASH", "fn_dynamic_cwes": ["CWE-369"],
            "fn_sanitizer_crash_functions": ["divide"], "cbmc_sat_functions": ["divide"], "build_tier": "ALONE"}
    base.update({f"build_tier_{tc}": "ALONE" for tc in config.C_TOOLCHAINS})
    base.update(kw)
    return base


def test_matrix_whole_program_view_ignores_functions():
    row = bpm.build_row(rec(), set(), {}, {"p": True})
    assert row["dynamic_state"] == "NOT_RUN" and row["afl_crashed"] is None and row["dynamic_cwe"] is None
    assert row["classification"] == "INCOMPLETE" and row["confirmation_source"] is None
    assert row["dynamic_state_incl_functions"] == "FLAGGED"
    assert row["dynamic_cwe_incl_functions"] == '["CWE-369"]' and row["sanitizer_crash_incl_functions"] == 1
    assert row["classification_incl_functions"] == "CONFIRMED"
    assert json.loads(row["confirmation_source_incl_functions"]) == ["function_fuzzing"]
    assert row["cwe_family_agreement_status_incl_functions"] == "AGREE"


def test_function_crash_confirms_only_a_cbmc_sat_function():
    row = bpm.build_row(rec(cbmc_sat_functions=["other"]), set(), {}, {"p": True})
    assert row["dynamic_state_incl_functions"] == "FLAGGED" and row["classification_incl_functions"] == "FLAGGED"
    assert row["confirmation_source_incl_functions"] is None
    row = bpm.build_row(rec(fn_sanitizer_crash_functions=[]), set(), {}, {"p": True})   # signal only
    assert row["confirmation_source_incl_functions"] is None and row["sanitizer_crash_incl_functions"] == 0


@pytest.mark.parametrize("fn_status,state", [("NO_CRASH", "NOT_FLAGGED"), ("NO_FUZZABLE_FUNCTION", "NOT_RUN"),
                                             ("BUILD_FAILED", "NOT_RUN"), (None, "NOT_RUN")])
def test_function_view_states(fn_status, state):
    row = bpm.build_row(rec(fn_exec_status=fn_status, fn_sanitizer_crash_functions=[]), set(), {}, {"p": True})
    assert row["dynamic_state_incl_functions"] == state and row["dynamic_state"] == "NOT_RUN"


def test_programs_with_main_have_the_same_dynamic_state_in_both_views():
    row = bpm.build_row(rec(exec_status="NO_CRASH", fn_exec_status=None, cbmc_entry="main"), set(), {}, {"p": True})
    assert row["dynamic_state"] == row["dynamic_state_incl_functions"] == "NOT_FLAGGED"


def test_dynamic_summary_counts_functions():
    rows = [{"fn_exec_status": "CRASH"}, {"fn_exec_status": None}]
    fns = [dict(frow("a", "CRASH", san=1), function_line_coverage_pct=80.0),
           dict(frow("b", "NO_CRASH"), function_line_coverage_pct=40.0),
           dict(frow("c", "NOT_FUZZABLE", 0, "VARARGS"), function_line_coverage_pct=None),
           dict(frow("d", "SKIPPED_CAP"), function_line_coverage_pct=None)]
    out = dynamic_summary.function_level(rows, fns)
    assert out["programs"] == 1 and out["functions"] == 4 and out["functions_fuzzed"] == 2
    assert out["functions_crashed"] == 1 and out["functions_crashed_with_sanitizer_report"] == 1
    assert out["not_fuzzable_by_reason"] == {"VARARGS": 1} and out["skipped_cap"] == 1
    assert out["function_line_coverage"] == {"n": 2, "mean_pct": 60.0}


# ------------------------------------------------------------------ real AFL++ runs

REAL_SRC = r"""
#include <string.h>
#include <stdlib.h>
struct node { int v; };
int sum(const int *a, size_t n) { int s = 0; for (size_t i = 0; i <= n; i++) s += a[i]; return s; }
int divide(int a, int b) { return a / b; }
void set(int *out, int v) { *out = v; }
static unsigned clamp(unsigned char c) { return c > 100 ? 100 : c; }
int walk(struct node *n) { return n->v; }
"""


@needs_dynamic
def test_real_function_fuzzing(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "DYNAMIC_FN_MIN_SECONDS", 8)
    row = run_dynamic.analyse_c("p", REAL_SRC, run_dynamic.new_row("p", "C", "COMPILE_FAIL", "R"), str(tmp_path), 20,
                                None)
    assert row["exec_status"] == "NO_ENTRY_POINT"                      # whole-program result unchanged
    by = {f["function"]: f for f in row["_functions"]}
    assert by["walk"]["not_fuzzable_reason"] == "STRUCT_POINTER"
    assert by["sum"]["exec_status"] == "CRASH" and by["sum"]["sanitizer_crash"] == 1
    assert any("heap-buffer-overflow" in s["error_types"] for s in by["sum"]["crash_stacks"])   # reads a[n]
    assert by["divide"]["exec_status"] == "CRASH"
    assert by["set"]["exec_status"] == "NO_CRASH"                      # a lone pointer is one valid object
    assert by["clamp"]["exec_status"] == "NO_CRASH"                    # static function reached
    assert by["clamp"]["function_line_coverage_pct"] == 100.0 and by["clamp"]["coverage_status"] == "MEASURED"
    assert row["fn_exec_status"] == "CRASH" and set(row["fn_sanitizer_crash_functions"]) >= {"sum", "divide"}
    assert row["fn_counts"]["fuzzed"] == 4 and row["fn_counts"]["not_fuzzable"] == {"STRUCT_POINTER": 1}
