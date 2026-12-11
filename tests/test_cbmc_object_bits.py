"""CBMC --object-bits (config.CBMC_OBJECT_BITS), the OBJECT_LIMIT status, and harness-error
reason categories in formal_summary (trial 5 decisions)."""
import os
import re

import pytest

import json
import sqlite3

import c_functions
import config
import formal_summary
import parse_cbmc_xml
import run_cbmc_batch
import run_pipeline
import sandbox

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIX = os.path.join(REPO, "tests", "fixtures", "formal")
SANDBOX_OK, SANDBOX_REASON = sandbox.check(config.FORMAL_SANDBOX_IMAGE)
needs_sandbox = pytest.mark.skipif(not SANDBOX_OK, reason=f"formal sandbox unavailable: {SANDBOX_REASON}")

LIMIT_MSG = "too many addressed objects: maximum number of objects is set to 2^n=256 (with n=8)"
LIMIT_XML = ('<?xml version="1.0" encoding="UTF-8"?>\n<cprover>\n'
             '<message type="STATUS-MESSAGE"><text>Generating GOTO Program</text></message>\n'
             f'<message type="ERROR"><text>{LIMIT_MSG}</text></message>\n</cprover>\n')


def fixture(name):
    with open(os.path.join(FIX, name), encoding="utf-8") as f:
        return f.read()


# ---------------------------------------------------------------- command and manifest

def test_every_cbmc_call_has_object_bits_16():
    assert config.CBMC_OBJECT_BITS == 16
    for cmd in (run_cbmc_batch.cbmc_command(), run_cbmc_batch.cbmc_command(function="f"),
                run_cbmc_batch.cbmc_command(flags=["-D_GNU_SOURCE", "-I", "/hdr/1"])):
        assert cmd.count("--object-bits") == 1 and cmd[cmd.index("--object-bits") + 1] == "16"
        # nothing else we pass sets the object / offset split
        assert not any(a.startswith("--object-bits=") or a in ("--16", "--32", "--64", "--LP32", "--ILP32")
                       for a in cmd)
    assert run_cbmc_batch.cbmc_command(function="f")[-2:] == ["--function", "f"]


def test_object_bits_is_recorded_in_the_pipeline_manifest_config():
    assert run_pipeline.config_snapshot()["CBMC_OBJECT_BITS"] == 16
    src = open(os.path.join(REPO, "scripts", "run_cbmc_batch.py"), encoding="utf-8").read()
    assert '"CBMC_OBJECT_BITS": config.CBMC_OBJECT_BITS' in src            # CBMC step manifest


def test_fixture_has_more_than_256_distinct_address_taken_objects():
    """many_objects.c: 320 globals, each address taken once in a table read through a
    nondeterministic index (so CBMC cannot simplify the pointer away). Its real-CBMC behaviour
    (OBJECT_LIMIT at 8 bits, finished at 16) is checked only by the needs_sandbox test below."""
    text = fixture("many_objects.c")
    blocks = re.findall(r"^G10\((v\d+)\)$", text, re.M)
    table = re.findall(r"^    T10\((v\d+)\)$", text, re.M)
    assert blocks == table and len(set(blocks)) * 10 == 320 > 2 ** 8
    assert "nondet_uint()" in text and "table[i]" in text

# ---------------------------------------------------------------- OBJECT_LIMIT

def test_object_limit_is_its_own_status():
    res = parse_cbmc_xml.classify(LIMIT_XML, "", 6, False)
    assert res["status"] == "OBJECT_LIMIT" and LIMIT_MSG in res["error_text"]
    # also when the message comes on stderr next to an "error:" line (not PARSE_ERROR)
    res = parse_cbmc_xml.classify("", "error: " + LIMIT_MSG, 6, False)
    assert res["status"] == "OBJECT_LIMIT"
    assert "OBJECT_LIMIT" in config.CBMC_STATUSES and "OBJECT_LIMIT" in config.CBMC_FINISHED_STATUSES
    assert parse_cbmc_xml.classify("", "some other failure", 1, False)["status"] == "TOOL_ERROR"


def test_object_limit_in_function_aggregation():
    r = lambda s: {"status": s, "unwinding_complete": 1}          # noqa: E731
    assert parse_cbmc_xml.aggregate_functions([("a", r("UNSAT_BOUNDED")), ("b", r("OBJECT_LIMIT"))]) == \
        ("OBJECT_LIMIT", None)
    assert parse_cbmc_xml.aggregate_functions([("a", r("OBJECT_LIMIT")), ("b", r("TOOL_ERROR"))])[0] == "OBJECT_LIMIT"
    assert parse_cbmc_xml.aggregate_functions([("a", r("OBJECT_LIMIT")), ("b", r("SAT"))])[0] == "SAT"


def test_object_limit_through_the_sandbox_layer(monkeypatch, tmp_path):
    """run_cbmc_once on a CBMC that stops with the object limit (fake sandbox)."""
    seen = []

    def fake_run(image, cmd, files, timeout=None, **kw):
        seen.append(cmd)
        bits = int(cmd[cmd.index("--object-bits") + 1])
        out = LIMIT_XML if 2 ** bits < 320 else (
            '<?xml version="1.0"?><cprover><result property="main.pointer_dereference.1" status="SUCCESS"/>'
            '<cprover-status>SUCCESS</cprover-status></cprover>')
        return sandbox.Result(returncode=6 if out is LIMIT_XML else 0, stdout=out, stderr="", timed_out=False, elapsed=0.1)
    monkeypatch.setattr(sandbox, "run", fake_run)
    monkeypatch.setattr(config, "CBMC_OBJECT_BITS", 8)
    p = run_cbmc_batch.analyse_program("many", fixture("many_objects.c"), str(tmp_path))["program"]
    assert p["cbmc_status"] == "OBJECT_LIMIT"
    monkeypatch.setattr(config, "CBMC_OBJECT_BITS", 16)
    p = run_cbmc_batch.analyse_program("many", fixture("many_objects.c"), str(tmp_path))["program"]
    assert p["cbmc_status"] == "UNSAT_BOUNDED"
    assert [c[c.index("--object-bits") + 1] for c in seen] == ["8", "16"]


@needs_sandbox
def test_real_cbmc_hits_the_object_limit_at_8_bits_and_finishes_at_16(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "CBMC_OBJECT_BITS", 8)
    p = run_cbmc_batch.analyse_program("many8", fixture("many_objects.c"), str(tmp_path / "8"))["program"]
    assert p["cbmc_status"] == "OBJECT_LIMIT", p["cbmc_error"]
    assert "too many addressed objects" in p["cbmc_error"]
    monkeypatch.setattr(config, "CBMC_OBJECT_BITS", 16)
    p = run_cbmc_batch.analyse_program("many16", fixture("many_objects.c"), str(tmp_path / "16"))["program"]
    assert p["cbmc_status"] in config.CBMC_FINISHED_STATUSES and p["cbmc_status"] != "OBJECT_LIMIT", p["cbmc_error"]
    assert p["cbmc_status"] != "PARSE_ERROR", p["cbmc_error"]


# ---------------------------------------------------------------- harness-error reason categories

@pytest.mark.parametrize("reason, want", [
    ("printProfile: BUILD_FAILED: replay build failed (exit 1): x.c:3: error: y", ["BUILD_FAILED"]),
    ("NO_TRACE: CBMC printed no trace for the failing property", ["NO_TRACE"]),
    ("f: FILE_INPUT: the trace opens a file (fopen); g: PARAMETER_UNSUPPORTED: struct", ["FILE_INPUT", "PARAMETER_UNSUPPORTED"]),
    ("NOT_LINKABLE: gcc11 tier ...: the program does not link", ["NOT_LINKABLE"]),
    ("SANDBOX: docker failed", ["SANDBOX"]),
    ("no SAT function", ["NO_SAT_FUNCTION"]),
    ("something unexpected", ["OTHER"]),
    (None, ["OTHER"]),
])
def test_harness_error_reasons_are_categories_not_function_names(reason, want):
    assert formal_summary.harness_error_categories(reason) == want


def test_every_harness_error_code_is_a_known_category():
    src = open(c_functions.__file__, encoding="utf-8").read()
    plan_codes = set(re.findall(r'fail\("([A-Z_]+)"', src))
    replay = open(os.path.join(REPO, "scripts", "replay_cbmc.py"), encoding="utf-8").read()
    harness_codes = set(re.findall(r'"HARNESS_ERROR",\s*\(?f?"([A-Z_]+): ', replay)) | {"NOT_LINKABLE"}
    assert plan_codes and harness_codes
    assert plan_codes | harness_codes <= set(config.REPLAY_HARNESS_ERROR_CODES)


# ---------------------------------------------------------------- function lister: credited file only

def test_lister_returns_only_functions_defined_in_the_credited_file():
    """Real clang JSON AST (Apple clang 14; header_functions_prog.c with -I to
    header_functions_util.h): static inline functions and a macro-generated function defined in
    the header are left out; a function generated by a macro *invoked* in the credited file is
    kept (its expansion is in the file). clang writes includedFrom on every location inside an
    included file, even when it omits the unchanged file name."""
    ast = open(os.path.join(FIX, "header_functions_ast.json"), encoding="utf-8").read()
    locs = {n["name"]: n["loc"] for n in json.loads(ast)["inner"] if n.get("kind") == "FunctionDecl"}
    assert "file" not in locs["h_two"] and "includedFrom" in locs["h_two"]   # the case to guard
    fns = c_functions.functions_from_ast(ast)
    assert [f["name"] for f in fns] == ["get_3", "api", "helper"]


# ---------------------------------------------------------------- function cap (CBMC_FN_MAX_FUNCTIONS)

def test_cap_setting():
    assert config.CBMC_FN_MAX_FUNCTIONS == 50 and config.CBMC_FN_SKIPPED_STATUS == "SKIPPED_CAP"
    assert config.CBMC_FN_SKIPPED_STATUS not in config.CBMC_STATUSES          # never a program status


def test_cap_analyses_the_first_functions_in_source_order(monkeypatch, tmp_path):
    fns = [{"name": f"f{i:02d}", "params": [], "variadic": False, "static": False, "line": i} for i in range(60)]
    monkeypatch.setattr(run_cbmc_batch, "list_functions", lambda *a, **k: (fns, None))
    calls = []
    ok = ('<?xml version="1.0"?><cprover><result property="x.pointer_dereference.1" status="SUCCESS"/>'
          '<cprover-status>SUCCESS</cprover-status></cprover>')
    no_entry = '<?xml version="1.0"?><cprover><message type="ERROR"><text>the program has no entry point</text></message></cprover>'

    def fake_run(image, cmd, files, timeout=None, **kw):
        calls.append(cmd)
        out = ok if "--function" in cmd else no_entry
        return sandbox.Result(returncode=0 if out is ok else 6, stdout=out, stderr="", timed_out=False, elapsed=0.1)
    monkeypatch.setattr(sandbox, "run", fake_run)
    res = run_cbmc_batch.analyse_program("big", "int f(void){return 0;}", str(tmp_path))
    p = res["program"]
    analysed = [c[c.index("--function") + 1] for c in calls if "--function" in c]
    assert analysed == [f"f{i:02d}" for i in range(50)]                       # source order, at most 50
    assert (p["cbmc_status"], p["cbmc_functions_total"], p["cbmc_functions_analysed"],
            p["cbmc_functions_skipped"]) == ("UNSAT_BOUNDED", 60, 50, 10)
    rows = {f["function"]: f["cbmc_status"] for f in res["functions"]}
    assert len(rows) == 60 and [rows[f"f{i}"] for i in range(50, 60)] == ["SKIPPED_CAP"] * 10
    assert p["cbmc_error"] is None                                           # not a tool error


from test_formal import formal_db, results_dir  # noqa: E402,F401  (fixtures)


def test_cap_end_to_end_in_formal_summary(formal_db, results_dir, monkeypatch):
    """no_main.c defines write_at (SAT) then add_small; with a cap of 1 add_small is skipped."""
    monkeypatch.setattr(config, "CBMC_FN_MAX_FUNCTIONS", 1)
    assert run_cbmc_batch.main(["--db", str(formal_db), "--run-id", "R1"]) == 0
    c = sqlite3.connect(formal_db)
    fn = dict(c.execute("SELECT function, cbmc_status FROM formal_function_results WHERE program_id='prog_000002'"))
    prog = c.execute("SELECT cbmc_status, cbmc_functions_total, cbmc_functions_sat FROM formal_results "
                     "WHERE program_id='prog_000002'").fetchone()
    c.close()
    assert fn == {"write_at": "SAT", "add_small": "SKIPPED_CAP"} and prog == ("SAT", 2, 1)
    man = json.load(open(results_dir / "formal" / "R1" / "manifest.json"))
    assert man["function_cap"] == {"CBMC_FN_MAX_FUNCTIONS": 1, "functions_listed": 2, "functions_analysed": 1,
                                   "functions_skipped": 1, "programs_over_cap": 1}
    conn = config.connect(str(formal_db), read_only=True)
    s = formal_summary.compute(conn)
    conn.close()
    cap = s["function_cap"]
    assert (cap["functions_listed"], cap["functions_analysed"], cap["functions_skipped"],
            cap["programs_over_cap"]) == (2, 1, 1, 1)
    counts = s["whole_program_plus_functions"]["cbmc"]["function_status_counts"]
    assert counts.get("SKIPPED_CAP") == 1 and "TOOL_ERROR" not in counts


# ---------------------------------------------------------------- CLEARED rule and KLEE cap

import build_pillar_matrix as bpm  # noqa: E402
import compute_headline_metrics as chm  # noqa: E402
import klee_runner  # noqa: E402

PLUS = "whole_program_plus_functions"


def rec(**kw):
    base = {"language": "C", "cbmc_status": "UNSAT_BOUNDED", "cbmc_entry": "functions", "exec_status": "NO_CRASH",
            "line_coverage_pct": 100.0, "sanitizer_crash": None, "cbmc_replay_result": None,
            "klee_replay_result": None, "fn_sanitizer_crash_functions": [], "cbmc_sat_functions": [],
            "fn_over_cap": False}
    return dict(base, **kw)


STATES = {"static": "NOT_FLAGGED", "formal": "NOT_FLAGGED", "dynamic": "NOT_FLAGGED"}


def test_program_over_the_cap_is_never_cleared():
    assert bpm.classify("C", STATES, rec(), PLUS) == "CLEARED"
    assert bpm.classify("C", STATES, rec(fn_over_cap=True), PLUS) != "CLEARED"
    # a program with main is not affected; the whole-program view never clears function files anyway
    assert bpm.classify("C", STATES, rec(cbmc_entry="main", fn_over_cap=True), PLUS) == "CLEARED"
    assert bpm.classify("C", STATES, rec(), "whole_program") != "CLEARED"
    # a confirmed crash still counts
    crash = rec(fn_over_cap=True, sanitizer_crash=1)
    assert bpm.classify("C", dict(STATES, dynamic="FLAGGED"), crash, PLUS) == "CONFIRMED"
    # the headline metrics use the same rule
    row = {"cbmc_status": "UNSAT_BOUNDED", "cbmc_entry": "functions", "dynamic_exec_status": "NO_CRASH",
           "line_coverage_pct": 100.0}
    assert chm.is_cleared(row, PLUS, 50) and not chm.is_cleared(dict(row, fn_over_cap=True), PLUS, 50)
    assert "never CLEARED" in bpm.CLEARED_FUNCTION_CAP_RULE


@pytest.mark.parametrize("bad", ["TIMEOUT", config.OUT_OF_MEMORY, "TOOL_ERROR", "OBJECT_LIMIT"])
def test_a_failed_function_keeps_the_program_from_cleared(bad):
    r = lambda s: {"status": s, "unwinding_complete": 1}          # noqa: E731
    status, _ = parse_cbmc_xml.aggregate_functions([("a", r("UNSAT_BOUNDED")), ("b", r(bad)), ("c", r("UNSAT_BOUNDED"))])
    assert status == bad
    assert bpm.classify("C", STATES, rec(cbmc_status=status), PLUS) != "CLEARED"


def test_klee_runs_only_the_functions_cbmc_analysed(monkeypatch):
    ran = []

    def fake_klee(source, out_dir, posix, image=None, build=None, route="STDIN"):
        ran.append(out_dir)
        return {"status": "OK", "errors": [], "error_text": None, "tests": 2, "paths": 3}, False
    monkeypatch.setattr(klee_runner, "run_klee", fake_klee)
    fns = [("f0", [], "UNSAT_BOUNDED"), ("f1", [], "SAT"), ("f2", [], "SKIPPED_CAP"), ("f3", [], "SKIPPED_CAP")]
    res = klee_runner.analyse_program("R1", "p", "int f0(void){return 0;}", "functions", fns)
    status = {f["function"]: f["status"] for f in res["functions"]}
    assert len(ran) == 2 and status == {"f0": "OK", "f1": "OK", "f2": "SKIPPED_CAP", "f3": "SKIPPED_CAP"}
    assert res["status"] == "OK" and res["error_text"] is None and res["tests"] == 4   # skipped: not an error


def test_cap_rule_end_to_end(formal_db, results_dir, monkeypatch):
    monkeypatch.setattr(config, "CBMC_FN_MAX_FUNCTIONS", 1)
    assert run_cbmc_batch.main(["--db", str(formal_db), "--run-id", "R1"]) == 0
    conn = config.connect(str(formal_db), read_only=True)
    assert bpm.over_function_cap(conn) == {"prog_000002"}
    conn.close()
    _, progs = klee_runner.load(str(formal_db), None)
    fns = {pid: f for pid, _, _, f in progs}
    assert fns["prog_000002"] == [("write_at", fns["prog_000002"][0][1], "SAT"),
                                  ("add_small", fns["prog_000002"][1][1], "SKIPPED_CAP")]
    s = formal_summary.compute(config.connect(str(formal_db), read_only=True))
    assert "never CLEARED" in s["function_cap"]["cleared_rule"]
