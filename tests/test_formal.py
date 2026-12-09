"""Phase 4: formal pillar (run_cbmc_batch.py, parse_cbmc_xml.py, c_functions.py,
klee_runner.py, klee_seed_prep.py, replay_cbmc.py, formal_summary.py,
run_calibration.py, sandbox.py, build_pillar_matrix.py).

Tests marked `needs_sandbox` run CBMC, KLEE and the ASan replay for real, in the
Docker sandbox (config.FORMAL_SANDBOX_IMAGE); they are skipped when Docker or the
image is absent. The other tests use hand-written CBMC output shaped like
CBMC 5.95 --xml-ui output and a fake sandbox.
"""
import json
import os
import shutil
import sqlite3
import struct

import pytest

import build_analysis_set
import c_functions
import config
import formal_summary
import klee_runner
import klee_seed_prep
import parse_cbmc_xml
import replay_cbmc
import run_calibration
import run_cbmc_batch
import sandbox

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIX = os.path.join(REPO, "tests", "fixtures", "formal")
SANDBOX_OK, SANDBOX_REASON = sandbox.check(config.FORMAL_SANDBOX_IMAGE)
needs_sandbox = pytest.mark.skipif(not SANDBOX_OK, reason=f"formal sandbox unavailable: {SANDBOX_REASON}")


def fixture(name):
    with open(os.path.join(FIX, name), encoding="utf-8") as f:
        return f.read()


@pytest.fixture
def results_dir(tmp_path, monkeypatch):
    d = tmp_path / "results"
    monkeypatch.setattr(config, "RESULTS_DIR", str(d))
    monkeypatch.setattr(config, "FORMAL_RUNS_DIR", str(d / "formal"))
    return d


# ---------------------------------------------------------------- CBMC output samples

SAT_XML = """<?xml version="1.0" encoding="UTF-8"?>
<cprover>
<program>CBMC 5.95.1 (cbmc-5.95.1)</program>
<message type="STATUS-MESSAGE"><text>Parsing prog.c</text></message>
<result property="main.array_bounds.1" status="SUCCESS"/>
<result property="main.array_bounds.2" status="FAILURE">
  <goto_trace>
    <function_call hidden="false" step_nr="20" thread="0">
      <function display_name="main" identifier="main"><location file="prog.c" line="2"/></function>
    </function_call>
    <assignment assignment_type="state" base_name="i" display_name="i" hidden="false"
                identifier="main::1::1::i" mode="C" step_nr="25" thread="0">
      <location file="prog.c" function="main" line="4"/>
      <full_lhs>i</full_lhs>
      <full_lhs_value binary="00000000000000000000000000000100">4</full_lhs_value>
    </assignment>
    <failure hidden="false" property="main.array_bounds.2"
             reason="array 'buf' upper bound in buf[(signed long int)i]" step_nr="30" thread="0">
      <location file="prog.c" function="main" line="5"/>
    </failure>
  </goto_trace>
</result>
<result property="main.unwind.0" status="SUCCESS"/>
<message type="STATUS-MESSAGE"><text>VERIFICATION FAILED</text></message>
<cprover-status>FAILURE</cprover-status>
</cprover>
"""

UNSAT_XML = """<?xml version="1.0" encoding="UTF-8"?>
<cprover>
<result property="main.array_bounds.1" status="SUCCESS"/>
<result property="main.unwind.0" status="SUCCESS"/>
<cprover-status>SUCCESS</cprover-status>
</cprover>
"""

UNWIND_ONLY_XML = """<?xml version="1.0" encoding="UTF-8"?>
<cprover>
<result property="main.array_bounds.1" status="SUCCESS"/>
<result property="main.unwind.0" status="FAILURE"><goto_trace/></result>
<cprover-status>FAILURE</cprover-status>
</cprover>
"""

PARSE_ERROR_XML = """<?xml version="1.0" encoding="UTF-8"?>
<cprover>
<message type="ERROR"><text>prog.c:2:10: fatal error: header_that_does_not_exist.h: No such file or directory</text></message>
<message type="ERROR"><text>GCC preprocessing failed</text></message>
<message type="ERROR"><text>PARSING ERROR</text></message>
</cprover>
"""

NO_ENTRY_XML = """<?xml version="1.0" encoding="UTF-8"?>
<cprover>
<message type="WARNING"><text>**** WARNING: no body for function helper</text></message>
<message type="ERROR"><text>the program has no entry point</text></message>
</cprover>
"""


def fn_sat_xml(fn, param, value, binary):
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<cprover>
<result property="{fn}.array_bounds.1" status="FAILURE">
  <goto_trace>
    <function_call hidden="false" step_nr="3" thread="0">
      <function display_name="{fn}" identifier="{fn}"/>
    </function_call>
    <assignment assignment_type="actual_parameter" base_name="{param}" display_name="{param}" hidden="false"
                identifier="{fn}::{param}" mode="C" step_nr="4" thread="0">
      <full_lhs>{param}</full_lhs>
      <full_lhs_value binary="{binary}">{value}</full_lhs_value>
    </assignment>
    <failure property="{fn}.array_bounds.1" reason="array 'buf' upper bound" step_nr="9" thread="0">
      <location file="prog.c" function="{fn}" line="5"/>
    </failure>
  </goto_trace>
</result>
<cprover-status>FAILURE</cprover-status>
</cprover>
"""


NO_MAIN_AST = json.dumps({"kind": "TranslationUnitDecl", "inner": [
    {"kind": "TypedefDecl", "isImplicit": True, "name": "__int128_t"},
    {"kind": "FunctionDecl", "loc": {"file": "/usr/include/stdio.h", "line": 356, "includedFrom": {"file": "prog.c"}},
     "name": "printf", "inner": [{"kind": "ParmVarDecl", "type": {"qualType": "const char *"}}]},
    {"kind": "FunctionDecl", "loc": {"file": "prog.c", "line": 3}, "name": "write_at",
     "inner": [{"kind": "ParmVarDecl", "name": "i", "type": {"qualType": "int"}}, {"kind": "CompoundStmt"}]},
    {"kind": "FunctionDecl", "loc": {"line": 9}, "name": "add_small", "storageClass": "static",
     "inner": [{"kind": "ParmVarDecl", "name": "a", "type": {"qualType": "unsigned char"}},
               {"kind": "ParmVarDecl", "name": "b", "type": {"qualType": "unsigned char"}},
               {"kind": "CompoundStmt"}]},
    {"kind": "FunctionDecl", "loc": {"line": 12}, "name": "proto_only",
     "inner": [{"kind": "ParmVarDecl", "name": "x", "type": {"qualType": "int"}}]},
]})


# ---------------------------------------------------------------- 4.1 / 4.4 flags

def test_cbmc_command_has_valid_flags_only():
    cmd = run_cbmc_batch.cbmc_command()
    assert "--timeout" not in cmd and "--nil-pointer-check" not in cmd
    assert "--unwinding-assertions" in cmd and "--xml-ui" in cmd and "--trace" in cmd
    assert cmd[cmd.index("--unwind") + 1] == str(config.CBMC_UNWIND)
    assert run_cbmc_batch.cbmc_command(function="f")[-2:] == ["--function", "f"]


# ---------------------------------------------------------------- 4.2 classification

def test_classify_sat_with_counterexample():
    r = parse_cbmc_xml.classify(SAT_XML, "", 10, False)
    assert r["status"] == "SAT"
    assert r["failed_properties"] == ["main.array_bounds.2"]
    assert r["property_classes"] == ["array_bounds"]
    assert r["unwinding_complete"] == 1
    ce = r["counterexample"]
    assert ce["location"]["line"] == 5 and "upper bound" in ce["reason"]
    assert ce["called_functions"] == ["main"] and ce["inputs"] == []


def test_classify_unsat_is_bounded_never_safe():
    r = parse_cbmc_xml.classify(UNSAT_XML, "", 0, False)
    assert r["status"] == "UNSAT_BOUNDED" and r["unwinding_complete"] == 1


def test_failing_unwinding_assertion_is_not_sat():
    r = parse_cbmc_xml.classify(UNWIND_ONLY_XML, "", 10, False)
    assert r["status"] == "UNSAT_BOUNDED" and r["unwinding_complete"] == 0
    assert r["failed_properties"] == []


def test_classify_parse_error_keeps_message():
    r = parse_cbmc_xml.classify(PARSE_ERROR_XML, "", 6, False)
    assert r["status"] == "PARSE_ERROR"
    assert "No such file or directory" in r["error_text"]


def test_classify_no_entry_point_and_no_body():
    r = parse_cbmc_xml.classify(NO_ENTRY_XML, "", 6, False)
    assert r["status"] == "NO_ENTRY_POINT"
    assert r["no_body_functions"] == ["helper"]


def test_classify_timeout_and_tool_errors():
    assert parse_cbmc_xml.classify("<cprover><result", "", None, True)["status"] == "TIMEOUT"
    usage = parse_cbmc_xml.classify("", "Usage error!\nUnknown option: --timeout", 1, False)
    assert usage["status"] == "TOOL_ERROR" and "Unknown option" in usage["error_text"]
    assert "exit 1" in usage["error_text"]
    assert parse_cbmc_xml.classify("", "", 134, False)["status"] == "TOOL_ERROR"
    assert parse_cbmc_xml.classify("<cprover><resu", "", 134, False)["status"] == "TOOL_ERROR"


def test_aggregate_functions():
    sat = parse_cbmc_xml.classify(SAT_XML)
    unsat = parse_cbmc_xml.classify(UNSAT_XML)
    unwind = parse_cbmc_xml.classify(UNWIND_ONLY_XML)
    to = parse_cbmc_xml.classify("", "", None, True)
    agg = parse_cbmc_xml.aggregate_functions
    assert agg([]) == ("NO_ENTRY_POINT", None)
    assert agg([("f", unsat), ("g", sat)]) == ("SAT", None)
    assert agg([("f", unsat), ("g", unwind)]) == ("UNSAT_BOUNDED", 0)
    assert agg([("f", unsat), ("g", unsat)]) == ("UNSAT_BOUNDED", 1)
    assert agg([("f", unsat), ("g", to)]) == ("TIMEOUT", None)


# ---------------------------------------------------------------- 4.3 functions of a file

def test_functions_from_ast_lists_main_file_definitions_only():
    fns = c_functions.functions_from_ast(NO_MAIN_AST)
    assert [f["name"] for f in fns] == ["write_at", "add_small"]
    assert fns[1]["static"] and fns[1]["params"][0]["type"] == "unsigned char"


@needs_sandbox
def test_functions_from_real_clang_ast():
    # Phase 9 (Linux fix 9): the clang of the formal sandbox, which the pipeline uses
    # (run_cbmc_batch.list_functions), not a host clang; so no skip on a prepared machine.
    src = ("#include <stdio.h>\n#include <string.h>\nstatic int helper(const char *s) { return (int)strlen(s); }\n"
           "int api(int n, char *buf);\n" + fixture("no_main.c"))
    r = sandbox.run(config.FORMAL_SANDBOX_IMAGE, ["clang", "-Xclang", "-ast-dump=json", "-fsyntax-only", "-w", "prog.c"],
                    {"prog.c": src}, timeout=120)
    assert r.error is None and r.returncode == 0, r.error or r.stderr[-2000:]
    fns = c_functions.functions_from_ast(r.stdout)
    assert [f["name"] for f in fns] == ["helper", "write_at", "add_small"]
    assert fns[0]["params"] == [{"name": "s", "type": "const char *", "desugared": "const char *"}]


# ---------------------------------------------------------------- 4.6 KLEE harness

def test_klee_function_harness():
    fn = {"name": "f", "params": [{"name": "n", "type": "int"}, {"name": "s", "type": "const char *"},
                                  {"name": "p", "type": "void *"}, {"name": "ok", "type": "_Bool"}]}
    text, reason = c_functions.klee_function_harness(fn, buffer_bytes=32)
    assert reason is None
    assert 'klee_make_symbolic(&klee_p0, sizeof(klee_p0), "n");' in text
    assert "static char klee_p1[(32 + sizeof(char) - 1) / sizeof(char)];" in text
    assert "klee_p1[sizeof(klee_p1) - 1] = 0;" in text
    assert "static char klee_p2[" in text            # void* -> char buffer
    assert "f(klee_p0, klee_p1, klee_p2, klee_p3);" in text
    for bad in ("char **", "int (*)(int)", "va_list"):
        h, why = c_functions.klee_function_harness({"name": "g", "params": [{"name": "x", "type": bad}]})
        assert h is None and "g" in why


@needs_sandbox
def test_klee_harness_compiles():
    # Syntax check of fixture code + generated harness with the formal sandbox's clang (Linux
    # fix 9; no KLEE needed, nothing is run).
    fns = [{"name": "write_at", "params": [{"name": "i", "type": "int"}]},
           {"name": "add_small", "params": [{"name": "a", "type": "unsigned char"},
                                            {"name": "b", "type": "unsigned char"}]}]
    for fn in fns:
        h, _ = c_functions.klee_function_harness(fn)
        r = sandbox.run(config.FORMAL_SANDBOX_IMAGE,
                        ["clang", "-fsyntax-only", "-Werror=implicit-function-declaration", "prog.c"],
                        {"prog.c": fixture("no_main.c") + h}, timeout=120)
        assert r.error is None and r.returncode == 0, (fn["name"], r.error or r.stderr[-2000:])


def test_klee_interpret(tmp_path):
    def res(files, rc=0, timed_out=False, error=None):
        return sandbox.Result(rc, "", "", timed_out, 1.0, {k: v.encode() for k, v in files.items()}, error)

    ok, sb = klee_runner.interpret(res({
        "build.rc": "0\n", "klee.rc": "0\n", "klee.log": "KLEE: done: completed paths = 7\n",
        "klee-out/info": "KLEE: done: completed paths = 7\n", "klee-out/test000001.ktest": "x",
        "klee-out/test000002.ktest": "x", "klee-out/test000002.ptr.err": "Error: out of bound pointer"}),
        str(tmp_path / "a"))
    assert not sb and ok["status"] == "OK" and ok["errors"] == ["ptr"]
    assert ok["tests"] == 2 and ok["paths"] == 7
    assert os.path.exists(tmp_path / "a" / "klee-out" / "test000002.ptr.err")
    clean, _ = klee_runner.interpret(res({"build.rc": "0", "klee.rc": "0", "klee-out/info": "x"}), str(tmp_path / "b"))
    assert clean["errors"] == [] and clean["paths"] is None
    built, _ = klee_runner.interpret(res({"build.rc": "1", "build.log": "error: x"}), str(tmp_path / "c"))
    assert built["status"] == "BUILD_FAILED" and built["tests"] is None and built["errors"] is None
    nomain, _ = klee_runner.interpret(res({"build.rc": "0", "klee.rc": "1",
                                           "klee.log": "KLEE: ERROR: Entry function 'main' not found in module."}),
                                      str(tmp_path / "d"))
    assert nomain["status"] == "NO_ENTRY_POINT"
    to, _ = klee_runner.interpret(res({}, rc=124, timed_out=True), str(tmp_path / "e"))
    assert to["status"] == "TIMEOUT" and to["errors"] is None
    err, sb = klee_runner.interpret(res({}, rc=None, error="docker died"), str(tmp_path / "f"))
    assert err["status"] == "TOOL_ERROR" and sb
    assert klee_runner.aggregate(["OK", "OK"]) == "OK"
    assert klee_runner.aggregate(["OK", "BUILD_FAILED"]) == "INCOMPLETE"
    assert klee_runner.aggregate([]) == "NO_ENTRY_POINT"


def test_klee_run_script_uses_symbolic_input():
    s = klee_runner.run_script(posix=True)
    lo, hi, n = config.KLEE_SYM_ARGS
    assert "--posix-runtime" in s and f"--sym-args {lo} {hi} {n}" in s
    assert f"--sym-stdin {config.KLEE_SYM_STDIN_BYTES}" in s
    assert "--output-dir=klee-out" in s
    assert "--sym-stdin" not in klee_runner.run_script(posix=False)


# ---------------------------------------------------------------- 4.8 ktest decoding

def ktest_bytes(objects, args=("prog.bc",), version=3):
    out = b"KTEST" + struct.pack(">I", version) + struct.pack(">I", len(args))
    for a in args:
        out += struct.pack(">I", len(a)) + a.encode()
    out += struct.pack(">II", 0, 0)
    out += struct.pack(">I", len(objects))
    for name, data in objects:
        out += struct.pack(">I", len(name)) + name.encode() + struct.pack(">I", len(data)) + data
    return out


def test_read_ktest():
    kt = klee_seed_prep.read_ktest(ktest_bytes([("model_version", b"\x01\x00\x00\x00"), ("stdin", b"AB\x00C")]))
    assert kt["version"] == 3 and kt["args"] == ["prog.bc"]
    assert dict(kt["objects"])["stdin"] == b"AB\x00C"
    with pytest.raises(klee_seed_prep.KTestError):
        klee_seed_prep.read_ktest(b"NOTKT")
    with pytest.raises(klee_seed_prep.KTestError):
        klee_seed_prep.read_ktest(ktest_bytes([("stdin", b"abc")])[:-2])


def test_seed_type_klee_or_default(results_dir):
    d = config.klee_tests_dir("R1", "prog_000001")
    os.makedirs(d)
    with open(os.path.join(d, "test000001.ktest"), "wb") as f:
        f.write(ktest_bytes([("stdin", b"hello"), ("stdin-stat", b"\x00" * 8)]))
    with open(os.path.join(d, "test000002.ktest"), "wb") as f:
        f.write(ktest_bytes([("stdin", b"hello")]))           # same input: one seed
    st, seeds, n, problems = klee_seed_prep.seeds_for("R1", "prog_000001", "posix", "OK")
    assert (st, seeds, n, problems) == ("klee", [b"hello"], 2, [])
    st, seeds, n, _ = klee_seed_prep.seeds_for("R1", "prog_000002", "posix", "BUILD_FAILED")
    assert st == "default" and seeds == list(klee_seed_prep.DEFAULT_SEEDS) and n == 0


# ---------------------------------------------------------------- 4.9 replay

def test_replay_plan_main():
    ce = parse_cbmc_xml.classify(SAT_XML)["counterexample"]
    assert c_functions.replay_plan("main", ce) == (True, None, None)
    # Phase 11.3: argc' = 1 needs no argument; argc' > 1 needs argv strings from the trace
    assert c_functions.replay_plan("main", dict(ce, inputs=[{"id": "argc'", "values": ["1"]}]))[0]
    ok, why, _ = c_functions.replay_plan("main", dict(ce, inputs=[{"id": "argc'", "values": ["2"]}]))
    assert not ok and why.startswith("ARGV_UNKNOWN") and "argv[1]" in why
    ok, why, _ = c_functions.replay_plan("main", dict(ce, called_functions=["main", "__isoc99_scanf"]))
    assert not ok and "scanf" in why                     # no source given: not converted
    plan = c_functions.plan_replay("main", dict(ce, called_functions=["main", "helper"]),
                                   no_body_functions=["helper"])
    assert plan["ok"] and plan["routes"] == ["libc"] and plan["require_match"]
    ok, why, _ = c_functions.replay_plan("main", {"trace_missing": True})
    assert not ok


def test_replay_plan_function_arguments():
    fn = {"name": "write_at", "params": [{"name": "i", "type": "int", "desugared": "int"}]}
    ce = parse_cbmc_xml.classify(fn_sat_xml("write_at", "i", "4", "0" * 29 + "100"))["counterexample"]
    ok, why, harness = c_functions.replay_plan("function", ce, fn)
    assert ok, why
    assert "write_at((int)(4LL));" in harness
    # value printed in another form: the binary attribute is used (two's complement)
    ce = parse_cbmc_xml.classify(fn_sat_xml("write_at", "i", "weird", "1" * 32))["counterexample"]
    assert "write_at((int)(-1LL));" in c_functions.replay_plan("function", ce, fn)[2]
    big = {"name": "g", "params": [{"name": "n", "type": "size_t", "desugared": "unsigned long"}]}
    ce = parse_cbmc_xml.classify(fn_sat_xml("g", "n", "18446744073709551615ul", ""))["counterexample"]
    assert "g((size_t)18446744073709551615ULL);" in c_functions.replay_plan("function", ce, big)[2]
    ptr = {"name": "h", "params": [{"name": "s", "type": "char *", "desugared": "char *"}]}
    ok, why, _ = c_functions.replay_plan("function", ce, ptr)
    assert not ok and "only integer parameters" in why


def test_replay_interpret():
    def res(files, timed_out=False, error=None):
        return sandbox.Result(0, "", "", timed_out, 1.0, {k: v.encode() for k, v in files.items()}, error)

    asan = ("==1==ERROR: AddressSanitizer: stack-buffer-overflow on address 0x7ff\n"
            "SUMMARY: AddressSanitizer: stack-buffer-overflow prog.c:5 in main\n")
    st, reason, summary, sb, _ = replay_cbmc.interpret(res({"build.rc": "0", "run.rc": "1", "run.err": asan}))
    assert st == "CONFIRMED" and summary.startswith("SUMMARY: AddressSanitizer") and not sb
    ub = "prog.c:4:12: runtime error: signed integer overflow: 2147483647 + 1\n"
    assert replay_cbmc.interpret(res({"build.rc": "0", "run.rc": "1", "run.err": ub}))[0] == "CONFIRMED"
    st, reason, _, _, _ = replay_cbmc.interpret(res({"build.rc": "0", "run.rc": "0", "run.err": ""}))
    assert st == "NOT_CONFIRMED" and "status 0" in reason
    assert replay_cbmc.interpret(res({"build.rc": "1", "build.log": "error"}))[0] == "HARNESS_ERROR"
    assert replay_cbmc.interpret(res({"build.rc": "0", "run.rc": "124"}))[0] == "TIMEOUT"
    assert replay_cbmc.interpret(res({}, timed_out=True))[0] == "TIMEOUT"
    assert replay_cbmc.interpret(res({}, error="docker died"))[3] is True
    assert replay_cbmc.combine([("NOT_CONFIRMED", "f: x", None), ("CONFIRMED", None, "S")]) == ("CONFIRMED", None, "S")
    assert replay_cbmc.combine([("HARNESS_ERROR", "f: y", None)])[0] == "HARNESS_ERROR"
    flags = " ".join(config.REPLAY_CFLAGS)
    assert "-fsanitize=address,undefined" in flags and "-fsanitize=address,undefined" in replay_cbmc.run_script()


# ---------------------------------------------------------------- sandbox

def test_sandbox_command_isolation_flags():
    cmd = sandbox.docker_command("img", "n1", 30, outputs=("out",), env={"A": "1"}, argv=["cbmc", "prog.c"])
    s = " ".join(cmd)
    for flag in ("--network none", "--read-only", "--cap-drop ALL", "--security-opt no-new-privileges",
                 f"--user {config.SANDBOX_USER}", f"--pids-limit {config.SANDBOX_LIMITS['pids']}",
                 f"--memory {config.SANDBOX_LIMITS['memory']}", f"--cpus {config.SANDBOX_LIMITS['cpus']}",
                 "--tmpfs /work:", "SB_TIMEOUT=30", "A=1"):
        assert flag in s, flag
    assert "-v" not in cmd and "--volume" not in cmd and "--mount" not in cmd   # no host directory
    assert cmd[-2:] == ["cbmc", "prog.c"]
    with pytest.raises(ValueError):
        sandbox.docker_command("img", "n", 1, outputs=("../x",))


def test_sandbox_refuses_without_docker(monkeypatch):
    monkeypatch.setenv("PATH", "/nonexistent")
    ok, reason = sandbox.check("img")
    assert not ok and "docker" in reason
    with pytest.raises(SystemExit) as e:
        sandbox.require("img")
    assert "sandbox unavailable" in str(e.value)
    with pytest.raises(SystemExit) as e:
        run_cbmc_batch.preflight("img")
    assert e.value.code == 2


def test_formal_scripts_never_run_corpus_code_on_the_host():
    for name in ("run_cbmc_batch.py", "klee_runner.py", "replay_cbmc.py", "run_calibration.py"):
        with open(os.path.join(REPO, "scripts", name)) as f:
            text = f.read()
        assert "subprocess" not in text and "os.system" not in text, name
        assert "INCONCLUSIVE" not in text, name


# ---------------------------------------------------------------- end to end with a fake sandbox

def fake_sandbox_run(image, argv, files, timeout, outputs=(), stdin_name=None, env=None, executables=()):
    src = files.get("prog.c", "")
    if argv[0] == "cbmc":
        if "--function" in argv:
            fn = argv[argv.index("--function") + 1]
            xml = fn_sat_xml(fn, "i", "4", "0" * 29 + "100") if fn == "write_at" else UNSAT_XML
        elif "header_that_does_not_exist" in src:
            xml = PARSE_ERROR_XML
        elif "int main" not in src:
            xml = NO_ENTRY_XML
        elif "<= 4" in src:
            xml = SAT_XML
        else:
            xml = UNSAT_XML
        return sandbox.Result(0, xml, "", False, 0.1, {})
    if argv[0] == "clang":
        return sandbox.Result(0, NO_MAIN_AST, "", False, 0.1, {})
    raise AssertionError(f"unexpected sandbox command {argv}")


def human_rows(path):
    c = sqlite3.connect(path)
    out = {t: sorted(c.execute(f"SELECT * FROM {t}").fetchall(), key=repr) for t in config.HUMAN_TABLES}
    c.close()
    return out


@pytest.fixture
def formal_db(db, results_dir, monkeypatch):
    """Fixture DB whose two runnable C programs are oob_write.c and no_main.c."""
    c = sqlite3.connect(db)
    c.execute("UPDATE raw_files SET file_content=? WHERE id=1", (fixture("oob_write.c"),))
    c.execute("UPDATE filtered_files SET repaired_content=? WHERE program_id='prog_000002'", (fixture("no_main.c"),))
    c.commit()
    c.close()
    build_analysis_set.build(str(db))
    monkeypatch.setattr(sandbox, "run", fake_sandbox_run)
    monkeypatch.setattr(run_cbmc_batch, "preflight", lambda image=None: {"image": "fake"})
    return db


def test_cbmc_batch_end_to_end(formal_db, results_dir):
    before = human_rows(formal_db)
    assert run_cbmc_batch.main(["--db", str(formal_db), "--run-id", "R1"]) == 0
    c = sqlite3.connect(formal_db)
    rows = {r[0]: r[1:] for r in c.execute(
        "SELECT program_id, run_id, cbmc_status, cbmc_entry, cbmc_functions_total, cbmc_functions_sat, cwe, "
        "cbmc_result, klee_status, cbmc_error FROM formal_results")}
    assert set(rows) == {"prog_000001", "prog_000002", "prog_000003"}      # every C program of analysis_set
    assert rows["prog_000001"][:6] == ("R1", "SAT", "main", None, None, "CWE-119")   # array_bounds
    assert rows["prog_000002"][:5] == ("R1", "SAT", "functions", 2, 1)
    assert rows["prog_000003"][1] == "NOT_RUN" and rows["prog_000003"][7] == "NOT_RUN"
    assert "build tier NONE" in rows["prog_000003"][8]          # Phase 12: the tier is the reason
    assert all(r[6] is None for r in rows.values())                         # cbmc_result no longer written
    fns = c.execute("SELECT function, cbmc_status, params_json FROM formal_function_results "
                    "WHERE program_id='prog_000002' ORDER BY rowid").fetchall()
    assert [(f, s) for f, s, _ in fns] == [("write_at", "SAT"), ("add_small", "UNSAT_BOUNDED")]
    ce = json.loads(c.execute("SELECT counterexample_json FROM formal_results WHERE program_id='prog_000002'")
                    .fetchone()[0])
    assert ce["function"] == "write_at"
    flags = {r[0]: r[1:] for r in c.execute(
        "SELECT program_id, formal_flag, formal_function_flag, cwe_source, cbmc_cwes FROM formal_results")}
    assert flags["prog_000001"] == (1, 0, "author_mapping", '["CWE-119"]')
    assert flags["prog_000002"] == (0, 1, "author_mapping", '["CWE-119"]')    # per-function SAT
    assert flags["prog_000003"] == (None, None, None, None)                   # NOT_RUN
    failures = json.loads(c.execute("SELECT cbmc_failures FROM formal_results WHERE program_id='prog_000002'")
                          .fetchone()[0])
    assert failures == [{"property": "write_at.array_bounds.1", "class": "array_bounds",
                         "reason": "array 'buf' upper bound", "cwe": "CWE-119", "cwe_source": "author_mapping",
                         "function": "write_at"}]
    c.close()
    assert os.path.exists(results_dir / "formal" / "R1" / "cbmc" / "prog_000001.xml")
    assert os.path.exists(results_dir / "formal" / "R1" / "cbmc" / "prog_000002" / "write_at.xml")
    assert json.load(open(results_dir / "formal" / "R1" / "manifest.json"))["status_counts"] == \
        {"SAT": 2, "NOT_RUN": 1}
    # a second run replaces the first: still one row per program
    assert run_cbmc_batch.main(["--db", str(formal_db), "--run-id", "R2"]) == 0
    c = sqlite3.connect(formal_db)
    assert c.execute("SELECT COUNT(*), COUNT(DISTINCT program_id), MIN(run_id), MAX(run_id) FROM formal_results")\
        .fetchone() == (3, 3, "R2", "R2")
    assert c.execute("SELECT COUNT(*) FROM formal_function_results").fetchone()[0] == 2
    c.close()
    assert human_rows(formal_db) == before
    with pytest.raises(SystemExit):                                            # run directories never mix
        run_cbmc_batch.main(["--db", str(formal_db), "--run-id", "R2"])


def test_parse_error_program_stored(formal_db):
    c = sqlite3.connect(formal_db)
    c.execute("UPDATE raw_files SET file_content=? WHERE id=1", (fixture("missing_header.c"),))
    c.commit()
    c.close()
    run_cbmc_batch.main(["--db", str(formal_db), "--run-id", "R1"])
    c = sqlite3.connect(formal_db)
    st, err = c.execute("SELECT cbmc_status, cbmc_error FROM formal_results WHERE program_id='prog_000001'").fetchone()
    assert st == "PARSE_ERROR" and "No such file" in err
    c.close()


def test_klee_store_keeps_cbmc_columns(formal_db, results_dir):
    run_cbmc_batch.main(["--db", str(formal_db), "--run-id", "R1"])
    run_id, progs = klee_runner.load(str(formal_db), None)
    assert run_id == "R1" and [p[0] for p in progs] == ["prog_000001", "prog_000002"]   # NOT_RUN skipped
    assert progs[1][2] == "functions" and [f[0] for f in progs[1][3]] == ["write_at", "add_small"]
    results = [
        {"program_id": "prog_000001", "entry": "posix", "status": "OK", "errors": ["ptr"], "error_text": None,
         "tests": 3, "paths": 3, "functions": []},
        {"program_id": "prog_000002", "entry": "function_harness", "status": "INCOMPLETE", "errors": [],
         "error_text": "add_small: BUILD_FAILED", "tests": 1, "paths": 1,
         "functions": [{"function": "write_at", "status": "OK", "errors": [], "error_text": None, "tests": 1,
                        "paths": 1},
                       {"function": "add_small", "status": "BUILD_FAILED", "errors": None, "error_text": "x",
                        "tests": None, "paths": None}]}]
    klee_runner.store(str(formal_db), run_id, results)
    c = sqlite3.connect(formal_db)
    got = dict((r[0], r[1:]) for r in c.execute(
        "SELECT program_id, cbmc_status, klee_status, klee_error, klee_test_cases, klee_direct_crash, klee_seeding "
        "FROM formal_results"))
    assert got["prog_000001"] == ("SAT", "OK", '["ptr"]', 3, None, None)
    assert got["prog_000002"][:3] == ("SAT", "INCOMPLETE", "[]")
    assert got["prog_000003"][:2] == ("NOT_RUN", "NOT_RUN")
    assert c.execute("SELECT klee_status FROM formal_function_results WHERE function='add_small'").fetchone() == \
        ("BUILD_FAILED",)
    c.close()


def test_replay_load_and_store(formal_db, results_dir, monkeypatch):
    run_cbmc_batch.main(["--db", str(formal_db), "--run-id", "R1"])
    run_id, progs = replay_cbmc.load(str(formal_db), None)
    assert [p[0] for p in progs] == ["prog_000001", "prog_000002"]
    calls = []

    def fake_replay(source, out_dir, plan=None, image=None, build=None):
        calls.append(plan["harness"])
        return "CONFIRMED", None, "SUMMARY: AddressSanitizer: stack-buffer-overflow", False, None

    monkeypatch.setattr(replay_cbmc, "replay", fake_replay)
    results = [replay_cbmc.analyse_program(run_id, p) for p in progs]
    assert calls[0] is None and "write_at((int)(4LL));" in calls[1]
    replay_cbmc.store(str(formal_db), run_id, results, reset=False)
    c = sqlite3.connect(formal_db)
    assert c.execute("SELECT program_id, asan_harness_result FROM formal_results ORDER BY program_id").fetchall() == \
        [("prog_000001", "CONFIRMED"), ("prog_000002", "CONFIRMED"), ("prog_000003", None)]
    assert c.execute("SELECT function, replay_result FROM formal_function_results ORDER BY rowid").fetchall() == \
        [("write_at", "CONFIRMED"), ("add_small", None)]
    c.close()


def test_formal_summary_counts(formal_db, results_dir):
    run_cbmc_batch.main(["--db", str(formal_db), "--run-id", "R1"])
    conn = config.connect(str(formal_db), read_only=True)
    s = formal_summary.compute(conn)
    conn.close()
    assert s["c_programs_in_analysis_set"] == 3
    whole, both = s["whole_program"], s["whole_program_plus_functions"]
    # prog_000001 (main, SAT), prog_000003 (NOT_RUN); prog_000002 has no main
    assert whole["programs"] == 2 and both["programs"] == 3
    assert whole["cbmc"]["status_counts"] == {"NOT_RUN": 1, "SAT": 1}
    assert both["cbmc"]["status_counts"] == {"NOT_RUN": 1, "SAT": 2}
    assert whole["cbmc"]["formally_flagged_programs"] == 1
    assert both["cbmc"]["formally_flagged_programs"] == 2
    assert whole["cbmc"]["sat_programs_per_cwe"] == {"CWE-119": 1}
    assert both["cbmc"]["sat_programs_per_cwe"] == {"CWE-119": 2}
    assert whole["cbmc"]["function_status_counts"] == {}
    assert both["cbmc"]["function_status_counts"] == {"SAT": 1, "UNSAT_BOUNDED": 1}
    assert both["klee"]["status_counts"] == {"NULL (not run)": 2}
    assert both["klee"]["test_cases_total"] is None
    assert whole["replay"]["result_counts"] == {"NULL (not run)": 1}
    assert both["replay"]["result_counts"] == {"NULL (not run)": 2}
    assert "asan_harnesses_ready" not in json.dumps(s)


def test_pillar_matrix_formal_columns(formal_db, results_dir, monkeypatch):
    import build_pillar_matrix
    run_cbmc_batch.main(["--db", str(formal_db), "--run-id", "R1"])
    c = sqlite3.connect(formal_db)
    c.execute("UPDATE formal_results SET klee_error='[\"ptr\"]' WHERE program_id='prog_000001'")
    c.commit()
    c.close()
    monkeypatch.setattr(config, "CORPUS_DB", str(formal_db))
    monkeypatch.setattr(config, "RUN_MANIFEST", str(results_dir / "run_manifest.json"))
    monkeypatch.setattr(config, "MATRIX_RUNS_DIR", str(results_dir / "matrix"))
    build_pillar_matrix.build_matrix()
    c = sqlite3.connect(formal_db)
    rows = {r[0]: r[1:] for r in c.execute(
        "SELECT program_id, cbmc_status, cbmc_sat, formal_function_flag, klee_error, formal_state, "
        "formal_state_incl_functions, cell_label, cell_label_incl_functions FROM pillar_matrix")}
    c.close()
    # no static and no dynamic run: those pillars are NOT_RUN, so every cell is INCOMPLETE
    assert rows["prog_000001"] == ("SAT", 1, 0, '["ptr"]', "FLAGGED", "FLAGGED", "INCOMPLETE", "INCOMPLETE")
    # per-function SAT: flagged only in the second variant; no whole-program run -> NOT_RUN there
    assert rows["prog_000002"] == ("SAT", None, 1, None, "NOT_RUN", "FLAGGED", "INCOMPLETE", "INCOMPLETE")
    assert rows["prog_000003"][:3] == ("NOT_RUN", None, None)
    assert rows["prog_000003"][4:6] == ("NOT_RUN", "NOT_RUN")
    # a KLEE error alone never sets a formal flag
    c = sqlite3.connect(formal_db)
    c.execute("UPDATE formal_results SET cbmc_status='UNSAT_BOUNDED', formal_flag=0 WHERE program_id='prog_000001'")
    c.commit()
    c.close()
    build_pillar_matrix.build_matrix()
    c = sqlite3.connect(formal_db)
    assert c.execute("SELECT cbmc_sat, formal_state FROM pillar_matrix WHERE program_id='prog_000001'").fetchone() \
        == (0, "NOT_FLAGGED")
    c.close()


# ---------------------------------------------------------------- decision 1: CWE mapping

def test_cwe_map_rules():
    m = parse_cbmc_xml.map_cwe
    assert m("array_bounds", "array 'buf' upper bound in buf[i]") == ("CWE-119", "author_mapping")
    assert m("array_bounds", None) == ("CWE-119", "author_mapping")
    assert m("pointer_dereference", "dereference failure: pointer NULL in *p") == ("CWE-476", "author_mapping")
    assert m("pointer_dereference", "dereference failure: deallocated dynamic object in *p")[0] == "CWE-416"
    assert m("pointer_dereference", "dereference failure: dead object in *p")[0] == "CWE-825"
    assert m("pointer_dereference", "dereference failure: pointer outside object bounds in *p")[0] == "CWE-119"
    assert m("pointer_dereference", "dereference failure: pointer outside dynamic object bounds in p[i]")[0] \
        == "CWE-119"
    assert m("pointer_dereference", "dereference failure: invalid integer address") == ("UNMAPPED", None)
    assert m("pointer_dereference", None) == ("UNMAPPED", None)
    assert m("overflow", "arithmetic overflow on signed + in x + 1") == ("CWE-190", "author_mapping")
    assert m("overflow", "arithmetic overflow on unsigned + in x + 1") == ("UNMAPPED", None)
    assert m("division-by-zero", "division by zero in a / b") == ("CWE-369", "author_mapping")
    assert m("assertion", "assertion x == 2") == ("UNMAPPED", None)
    assert m("pointer_arithmetic", "pointer arithmetic: pointer NULL") == ("UNMAPPED", None)


def test_cwe_map_file_and_old_map_removed():
    data = json.load(open(os.path.join(REPO, "scripts", "cbmc_cwe_map.json")))
    assert set(data["classes"]) == {"array_bounds", "pointer_dereference", "overflow", "division-by-zero"}
    assert not os.path.exists(os.path.join(REPO, "scripts", "cwe_to_property.json"))


def result_xml(*failures, status="FAILURE"):
    """CBMC-shaped XML with one failing <result> per (property, reason)."""
    body = "".join(f"""<result property="{p}" status="FAILURE"><goto_trace>
      <failure property="{p}" reason="{r}" step_nr="9" thread="0"><location file="prog.c" line="3"/></failure>
    </goto_trace></result>""" for p, r in failures)
    return f"<cprover>{body}<result property=\"main.unwind.0\" status=\"SUCCESS\"/>" \
           f"<cprover-status>{status}</cprover-status></cprover>"


def test_classify_maps_each_failure():
    r = parse_cbmc_xml.classify(result_xml(
        ("main.pointer_dereference.1", "dereference failure: pointer NULL in *p"),
        ("main.pointer_dereference.2", "dereference failure: invalid integer address in *p"),
        ("main.overflow.1", "arithmetic overflow on signed * in a * b")))
    assert r["status"] == "SAT"
    assert [(f["class"], f["cwe"], f["cwe_source"]) for f in r["failures"]] == [
        ("pointer_dereference", "CWE-476", "author_mapping"),
        ("pointer_dereference", "UNMAPPED", None),
        ("overflow", "CWE-190", "author_mapping")]
    assert r["cwes"] == ["CWE-190", "CWE-476"] and r["cwe"] == "CWE-476"


# ---------------------------------------------------------------- decision 2: user assertions

def test_assertion_only_is_not_sat():
    r = parse_cbmc_xml.classify(result_xml(("main.assertion.1", "assertion x == 2")))
    assert r["status"] == "ASSERTION_ONLY"
    assert r["failed_properties"] == ["main.assertion.1"]          # stored
    assert r["failures"][0]["cwe"] == "UNMAPPED" and r["cwes"] == [] and r["cwe"] == "UNMAPPED"
    assert r["counterexample"]["property"] == "main.assertion.1"
    assert run_cbmc_batch.formal_flags("ASSERTION_ONLY", "main") == (0, 0)


def test_assertion_with_real_failure_is_sat_from_the_real_failure():
    r = parse_cbmc_xml.classify(result_xml(("main.assertion.1", "assertion x == 2"),
                                           ("main.array_bounds.1", "array 'a' upper bound in a[i]")))
    assert r["status"] == "SAT"
    assert r["failed_properties"] == ["main.assertion.1", "main.array_bounds.1"]
    assert r["counterexample"]["property"] == "main.array_bounds.1"
    assert r["cwe"] == "CWE-119" and r["cwes"] == ["CWE-119"]


def test_unwinding_assertions_unchanged():
    r = parse_cbmc_xml.classify(UNWIND_ONLY_XML)
    assert r["status"] == "UNSAT_BOUNDED" and r["failures"] == []


def test_aggregate_with_assertion_only():
    agg = parse_cbmc_xml.aggregate_functions
    a = parse_cbmc_xml.classify(result_xml(("f.assertion.1", "assertion")))
    unsat = parse_cbmc_xml.classify(UNSAT_XML)
    sat = parse_cbmc_xml.classify(SAT_XML)
    to = parse_cbmc_xml.classify("", "", None, True)
    assert agg([("f", a), ("g", unsat)]) == ("ASSERTION_ONLY", 1)
    assert agg([("f", a), ("g", sat)]) == ("SAT", None)
    assert agg([("f", a), ("g", to)]) == ("TIMEOUT", None)


# ---------------------------------------------------------------- decision 3: two formal flags

def test_formal_flags():
    f = run_cbmc_batch.formal_flags
    assert f("SAT", "main") == (1, 0)
    assert f("SAT", "functions") == (0, 1)
    assert f("UNSAT_BOUNDED", "main") == (0, 0)
    assert f("PARSE_ERROR", "main") == (0, 0)
    assert f("TOOL_ERROR", "functions") == (0, 0)
    assert f("NOT_RUN", None) == (None, None)


def test_pillar_cells():
    import build_pillar_matrix as b
    F, N = "FLAGGED", "NOT_FLAGGED"
    assert b.cell_of("C", {"static": F, "formal": F, "dynamic": F}) == "ALL_THREE"
    assert b.cell_of("C", {"static": N, "formal": N, "dynamic": N}) == "NONE"
    assert b.cell_of("C", {"static": F, "formal": N, "dynamic": F}) == "STATIC_DYNAMIC"
    assert b.cell_of("C", {"static": N, "formal": F, "dynamic": N}) == "FORMAL_ONLY"


def test_assertion_only_program_stored_without_flag(formal_db, monkeypatch):
    c = sqlite3.connect(formal_db)
    c.execute("UPDATE raw_files SET file_content=? WHERE id=1", (fixture("assertion_only.c"),))
    c.commit()
    c.close()
    orig = sandbox.run

    def run(image, argv, files, timeout, **kw):
        if argv[0] == "cbmc" and "assert(" in files["prog.c"]:
            return sandbox.Result(10, result_xml(("main.assertion.1", "assertion x == 2")), "", False, 0.1, {})
        return orig(image, argv, files, timeout, **kw)

    monkeypatch.setattr(sandbox, "run", run)
    run_cbmc_batch.main(["--db", str(formal_db), "--run-id", "R1"])
    c = sqlite3.connect(formal_db)
    assert c.execute("SELECT cbmc_status, formal_flag, formal_function_flag, cbmc_failed_properties, cwe "
                     "FROM formal_results WHERE program_id='prog_000001'").fetchone() == \
        ("ASSERTION_ONLY", 0, 0, '["main.assertion.1"]', "UNMAPPED")
    c.close()
    _, progs = replay_cbmc.load(str(formal_db), None)
    assert "prog_000001" not in [p[0] for p in progs]                 # only SAT is replayed


# ---------------------------------------------------------------- 4.11 calibration

def test_calibration_not_run_when_empty(tmp_path, capsys):
    assert run_calibration.main(["--dir", str(tmp_path)]) == 0
    assert "NOT RUN: add files" in capsys.readouterr().out


def test_calibration_manifest_must_match_files(tmp_path, capsys):
    (tmp_path / "a.c").write_text("int main(void){return 0;}\n")
    assert run_calibration.main(["--dir", str(tmp_path)]) == 1
    (tmp_path / "manifest.csv").write_text("file,cve,cwe\nb.c,CVE-2019-0001,CWE-787\n")
    assert run_calibration.main(["--dir", str(tmp_path)]) == 1
    err = capsys.readouterr().err
    assert "not found: b.c" in err and "not listed in manifest: a.c" in err


def test_calibration_runs_cbmc_like_the_corpus(tmp_path, results_dir, monkeypatch):
    shutil.copyfile(os.path.join(FIX, "oob_write.c"), tmp_path / "CWE-787_X_vuln.c")
    (tmp_path / "manifest.csv").write_text("file,cve,cwe\nCWE-787_X_vuln.c,CVE-0000-0000,CWE-787\n")
    monkeypatch.setattr(sandbox, "run", fake_sandbox_run)
    monkeypatch.setattr(run_cbmc_batch, "preflight", lambda image=None: {"image": "fake"})
    assert run_calibration.main(["--dir", str(tmp_path), "--run-id", "C1"]) == 0
    s = json.load(open(results_dir / "calibration" / "C1" / "summary.json"))
    assert s["files"] == 1 and s["sat_files"] == 1 and s["status_counts"] == {"SAT": 1}
    assert s["formally_flagged_files"] == {"whole_program": 1, "whole_program_plus_functions": 1}
    import csv
    row = list(csv.DictReader(open(results_dir / "calibration" / "C1" / "results.csv")))[0]
    assert row["mapped_cwes"] == '["CWE-119"]' and row["manifest_cwe_among_mapped"] == "0"   # manifest says 787
    assert row["manifest_cwe_family_match"] == "1"           # CWE-787 is in the CWE-119 family
    assert s["flagged_files_matching_manifest_cwe"] == {
        "whole_program": {"exact": 0, "family": 1}, "whole_program_plus_functions": {"exact": 0, "family": 1}}


def test_shipped_calibration_set_reports_not_run(capsys):
    # calibration_set/ holds no Big-Vul files yet.
    if any(n.endswith(".c") for n in os.listdir(os.path.join(REPO, "calibration_set"))):
        pytest.skip("calibration files present")
    assert run_calibration.main(["--dir", os.path.join(REPO, "calibration_set")]) == 0
    assert "NOT RUN" in capsys.readouterr().out


# ---------------------------------------------------------------- real tools in the sandbox (Phase 4 checks)

@needs_sandbox
def test_real_cbmc_out_of_bounds_write_is_sat(tmp_path):
    res = run_cbmc_batch.analyse_program("oob", fixture("oob_write.c"), str(tmp_path))
    p = res["program"]
    assert p["cbmc_status"] == "SAT", p["cbmc_error"]
    assert "array_bounds" in p["property_type"] and p["cbmc_entry"] == "main"


@needs_sandbox
def test_real_cbmc_bounded_safe_loop(tmp_path):
    p = run_cbmc_batch.analyse_program("safe", fixture("bounded_safe.c"), str(tmp_path))["program"]
    assert p["cbmc_status"] == "UNSAT_BOUNDED", p["cbmc_error"]
    assert p["cbmc_unwinding_complete"] == 1


@needs_sandbox
def test_real_cbmc_missing_header_is_parse_error(tmp_path):
    p = run_cbmc_batch.analyse_program("hdr", fixture("missing_header.c"), str(tmp_path))["program"]
    assert p["cbmc_status"] == "PARSE_ERROR"
    assert "header_that_does_not_exist" in p["cbmc_error"]


@needs_sandbox
def test_real_cbmc_file_without_main_is_analysed_per_function(tmp_path):
    res = run_cbmc_batch.analyse_program("nomain", fixture("no_main.c"), str(tmp_path))
    p = res["program"]
    assert p["cbmc_entry"] == "functions" and p["cbmc_functions_total"] == 2
    status = {f["function"]: f["cbmc_status"] for f in res["functions"]}
    assert status == {"write_at": "SAT", "add_small": "UNSAT_BOUNDED"}
    assert p["cbmc_status"] == "SAT"


@needs_sandbox
def test_real_replay_confirms_out_of_bounds_write(tmp_path):
    p = run_cbmc_batch.analyse_program("oob", fixture("oob_write.c"), str(tmp_path / "cbmc"))["program"]
    # Phase 11.3: replay takes the plan dict of c_functions.plan_replay, as analyse_program does.
    plan = c_functions.plan_replay("main", p["counterexample"], no_body_functions=p["no_body_functions"],
                                   source=fixture("oob_write.c"))
    assert plan["ok"], plan["reason"]
    assert plan["routes"] == [] and not plan["require_match"]          # reads no input: plain replay
    status, reason, summary, sb, match = replay_cbmc.replay(fixture("oob_write.c"), str(tmp_path / "replay"), plan)
    assert status == "CONFIRMED", reason
    assert sb is False and match is None
    # Either sanitizer may report first (Phase 9, Linux fix 5): built with
    # -fsanitize=address,undefined, the UBSan bounds check on buf[i] fires before ASan's
    # memory check. Real output on the Linux machine:
    #   prog.c:5:12: runtime error: index 4 out of bounds for type 'int [4]'
    assert "AddressSanitizer" in summary or "runtime error:" in summary, summary


@needs_sandbox
def test_real_replay_of_function_counterexample(tmp_path):
    res = run_cbmc_batch.analyse_program("nomain", fixture("no_main.c"), str(tmp_path / "cbmc"))
    f = next(x for x in res["functions"] if x["function"] == "write_at")
    plan = c_functions.plan_replay("function", f["counterexample"], {"name": "write_at", "params": f["params"]},
                                   source=fixture("no_main.c"))
    assert plan["ok"], plan["reason"]
    assert "write_at(" in plan["harness"]
    status, reason, _, sb, _ = replay_cbmc.replay(fixture("no_main.c"), str(tmp_path / "replay"), plan)
    assert status == "CONFIRMED", reason
    assert sb is False


@needs_sandbox
def test_real_replay_of_safe_program_not_confirmed(tmp_path):
    status, reason, _, sb, match = replay_cbmc.replay(fixture("bounded_safe.c"), str(tmp_path))
    assert status == "NOT_CONFIRMED", reason
    assert sb is False and match is None


@needs_sandbox
def test_real_klee_finds_out_of_bounds_write(tmp_path):
    res, sb = klee_runner.run_klee(fixture("oob_write.c"), str(tmp_path / "klee"), posix=True)
    assert res["status"] == "OK", res["error_text"]
    assert "ptr" in res["errors"]
    assert res["tests"] >= 1


@needs_sandbox
def test_real_klee_function_harness(tmp_path):
    harness, _ = c_functions.klee_function_harness({"name": "write_at", "params": [{"name": "i", "type": "int"}]})
    res, _ = klee_runner.run_klee(fixture("no_main.c") + harness, str(tmp_path / "klee"), posix=False)
    assert res["status"] == "OK", res["error_text"]
    assert "ptr" in res["errors"]


@needs_sandbox
def test_sandbox_has_no_network_and_read_only_root():
    probe = r"""
#include <stdio.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
int main(void) {
    int s = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = {0};
    a.sin_family = AF_INET; a.sin_port = htons(53); a.sin_addr.s_addr = inet_addr("1.1.1.1");
    int net = (s >= 0 && connect(s, (struct sockaddr *)&a, sizeof a) == 0);
    FILE *f1 = fopen("/etc/sandbox_probe", "w");
    FILE *f2 = fopen("/tmp/sandbox_probe", "w");
    FILE *f3 = fopen("/work/in/ok.txt", "w");
    printf("net=%d etc=%d tmp=%d work=%d uid=%d\n", net, f1 != NULL, f2 != NULL, f3 != NULL, (int)getuid());
    return 0;
}
"""
    r = sandbox.run(config.FORMAL_SANDBOX_IMAGE, ["sh", "-c", "gcc -w p.c -o p && ./p"], {"p.c": probe}, timeout=60)
    assert r.error is None and r.returncode == 0, r.stderr
    assert "net=0 etc=0 tmp=0 work=1" in r.stdout
    assert "uid=0" not in r.stdout


@needs_sandbox
def test_sandbox_timeout():
    r = sandbox.run(config.FORMAL_SANDBOX_IMAGE, ["sleep", "30"], {"x": ""}, timeout=2)
    assert r.timed_out


@needs_sandbox
@pytest.mark.parametrize("name, cls, cwe", [
    ("oob_write.c", "array_bounds", "CWE-119"),
    ("null_deref.c", "pointer_dereference", "CWE-476"),
    ("use_after_free.c", "pointer_dereference", "CWE-416"),
    ("dead_object.c", "pointer_dereference", "CWE-825"),
    ("ptr_out_of_bounds.c", "pointer_dereference", "CWE-119"),
    ("signed_overflow.c", "overflow", "CWE-190"),
    ("div_by_zero.c", "division-by-zero", "CWE-369"),
])
def test_real_cbmc_cwe_mapping(tmp_path, name, cls, cwe):
    # Checks the class names and description texts of cbmc_cwe_map.json against CBMC 5.95.1.
    p = run_cbmc_batch.analyse_program("x", fixture(name), str(tmp_path))["program"]
    assert p["cbmc_status"] == "SAT", p["cbmc_error"]
    got = [(f["class"], f["reason"], f["cwe"]) for f in p["failures"]]
    assert any(c == cls and w == cwe for c, _, w in got), got


@needs_sandbox
def test_real_cbmc_user_assertion_is_assertion_only(tmp_path):
    p = run_cbmc_batch.analyse_program("a", fixture("assertion_only.c"), str(tmp_path))["program"]
    assert p["cbmc_status"] == "ASSERTION_ONLY", (p["cbmc_status"], p["failures"], p["cbmc_error"])
    assert [f["class"] for f in p["failures"]] == ["assertion"]
