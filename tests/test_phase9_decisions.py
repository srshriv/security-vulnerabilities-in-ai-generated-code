"""Phase 9 author decisions: source-based C coverage (llvm-cov) and CLEARED on line coverage,
the exact KLEE command line in the formal manifest, UNEXPLAINED_SIGNAL counts, and the
UBSan mapping strings. Real-tool tests skip with a reason when the dynamic sandbox is missing."""
import json
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import build_pillar_matrix as bpm  # noqa: E402
import config  # noqa: E402
import deduplicate_crashes as dd  # noqa: E402
import klee_runner  # noqa: E402
import run_dynamic  # noqa: E402
import sandbox  # noqa: E402

from test_dynamic import c_files  # noqa: E402

FIX = os.path.join(ROOT, "tests", "fixtures")
DYN_OK, DYN_REASON = sandbox.check(config.DYNAMIC_SANDBOX_IMAGE)
needs_dynamic = pytest.mark.skipif(not DYN_OK, reason=f"dynamic sandbox unavailable: {DYN_REASON}")


def interp(files):
    return run_dynamic.interpret_c(files, run_dynamic.new_row("p", "C", "COMPILED", "R"))


# ---------------------------------------------------------------- source-based coverage

def test_coverage_settings_are_the_decided_ones():
    assert config.CLEARED_MIN_LINE_COVERAGE_PCT == 80.0
    assert config.COVERAGE_SENSITIVITY_PCT == (50.0,)
    assert config.DYNAMIC_AFL_SECONDS == 60
    assert "-fprofile-instr-generate" in config.DYNAMIC_COV_CFLAGS
    assert "-fcoverage-mapping" in config.DYNAMIC_COV_CFLAGS
    assert not any("sanitize" in f for f in config.DYNAMIC_COV_CFLAGS)
    assert "afl" not in config.DYNAMIC_COV_CC


def test_coverage_build_is_separate_and_replays_the_final_queue():
    script = run_dynamic.c_driver(60)
    build = [ln for ln in script.splitlines() if "-fprofile-instr-generate" in ln][0]
    assert " clang " in build and "afl-clang" not in build and "-fsanitize" not in build
    assert "for f in afl/default/queue/id:*" in script
    assert "LLVM_PROFILE_FILE=prof/q$k.profraw" in script and "./prog_cov" in script
    assert "llvm-profdata merge" in script and "llvm-cov export -summary-only" in script
    # a crashing (signal) or timed-out input is dropped from the profile, never fatal
    assert 'if [ $rc -gt 128 ] || [ $rc = 124 ]; then rm -f prof/q$k.profraw; fi' in script


def test_crashing_and_timed_out_inputs_are_skipped_and_counted():
    row = interp(c_files())
    assert row["coverage_status"] == "MEASURED" and row["line_coverage_pct"] == 85.0
    assert row["exec_details"]["coverage_replay"] == {
        "queue_inputs_replayed": 5, "used": 3, "skipped_crash": 1, "skipped_timeout": 1,
        "nonzero_exit": 1, "incomplete": False}


def test_every_input_skipped_gives_no_percentage_but_keeps_the_result():
    files = c_files(cov_replay_DOT_tsv="1 139\n2 124\n", profdata_DOT_rc=None, llvm_cov_DOT_rc=None,
                    llvm_cov_DOT_json=None)
    row = interp(files)
    assert row["exec_status"] == "NO_CRASH"
    assert row["coverage_status"] == "NO_PROFILE" and row["line_coverage_pct"] is None
    assert row["exec_details"]["coverage_replay"]["used"] == 0


def test_coverage_build_failure_and_tool_errors():
    row = interp(c_files(cov_build_DOT_rc="1\n", cov_build_DOT_log="prog.c: error: x"))
    assert row["coverage_status"] == "COV_BUILD_FAILED" and row["line_coverage_pct"] is None
    row = interp(c_files(llvm_cov_DOT_rc="1\n"))
    assert row["coverage_status"] == "COV_TOOL_ERROR" and row["line_coverage_pct"] is None
    row = interp(c_files(cov_replay_incomplete="budget\n"))
    assert row["coverage_status"] == "COV_REPLAY_INCOMPLETE" and row["line_coverage_pct"] is None
    row = interp(c_files(cov_build_DOT_rc=None))
    assert row["coverage_status"] == "NO_QUEUE"


def test_only_prog_c_is_counted():
    other = {"filename": "/usr/include/x.h", "summary": {k: {"count": 100, "covered": 0}
                                                         for k in ("lines", "branches", "regions", "functions")}}
    data = json.loads(c_files()["llvm_cov.json"])
    data["data"][0]["files"].insert(0, other)
    row = interp(c_files(llvm_cov_DOT_json=json.dumps(data)))
    assert (row["lines_covered"], row["lines_total"]) == (17, 20)
    data["data"][0]["files"] = [other]
    assert interp(c_files(llvm_cov_DOT_json=json.dumps(data)))["coverage_status"] == "COV_TOOL_ERROR"


def test_cleared_uses_line_coverage_never_fuzzer_map_entries():
    args = ("UNSAT_BOUNDED", "main", "NO_CRASH")
    assert bpm.cleared(*args, 85.0, "whole_program", config.CLEARED_MIN_LINE_COVERAGE_PCT)
    assert not bpm.cleared(*args, 79.99, "whole_program", config.CLEARED_MIN_LINE_COVERAGE_PCT)
    assert not bpm.cleared(*args, None, "whole_program", config.CLEARED_MIN_LINE_COVERAGE_PCT)
    assert bpm.cleared(*args, 50.0, "whole_program", config.COVERAGE_SENSITIVITY_PCT[0])
    assert "branch_coverage_pct" in bpm.MATRIX_COLUMNS and "edge_coverage_pct" in bpm.MATRIX_COLUMNS


def real_c(tmp_path, path, seconds=15):
    name = os.path.basename(path)
    with open(os.path.join(FIX, path), encoding="utf-8") as f:
        code = f.read()
    return run_dynamic.analyse_c(name, code, run_dynamic.new_row(name, "C", "COMPILED", "REAL"),
                                 str(tmp_path / "dyn"), seconds, None)


@needs_dynamic
def test_real_clean_program_reaches_high_line_coverage(tmp_path):
    row = real_c(tmp_path, "dynamic/clean.c")
    assert row["exec_status"] == "NO_CRASH", row["exec_error"]
    assert row["coverage_status"] == "MEASURED", row["exec_details"]["coverage_error"]
    assert row["line_coverage_pct"] >= config.CLEARED_MIN_LINE_COVERAGE_PCT
    assert row["functions_covered"] == row["functions_total"] == 1


@needs_dynamic
def test_real_unreachable_function_keeps_line_coverage_low(tmp_path):
    row = real_c(tmp_path, "dynamic/unreachable_function.c")
    assert row["exec_status"] == "NO_CRASH", row["exec_error"]
    assert row["coverage_status"] == "MEASURED", row["exec_details"]["coverage_error"]
    assert row["line_coverage_pct"] < config.COVERAGE_SENSITIVITY_PCT[0]
    assert (row["functions_covered"], row["functions_total"]) == (1, 2)


@needs_dynamic
def test_real_crashing_queue_inputs_do_not_fail_the_measurement(tmp_path):
    # use_after_free.c gave SHOWMAP_ERROR before; its queue holds inputs that crash the
    # plain coverage build
    row = real_c(tmp_path, "formal/use_after_free.c")
    assert row["exec_status"] == "CRASH", row["exec_error"]
    assert row["coverage_status"] == "MEASURED", row["exec_details"]["coverage_error"]
    rep = row["exec_details"]["coverage_replay"]
    assert rep["used"] >= 1 and rep["used"] + rep["skipped_crash"] + rep["skipped_timeout"] == \
        rep["queue_inputs_replayed"]


# ---------------------------------------------------------------- KLEE command line

def test_exact_klee_command_line_is_the_one_run_and_recorded():
    for posix in (True, False):
        cmd = klee_runner.klee_command(posix)
        assert f"  {cmd} >klee.log 2>&1" in klee_runner.run_script(posix)
        assert "--max-memory=1024" in cmd and "--only-output-states-covering-new" in cmd
    src = open(os.path.join(ROOT, "scripts", "klee_runner.py"), encoding="utf-8").read()
    assert '"klee_command": {"main": klee_command(True), "function": klee_command(False)}' in src


# ---------------------------------------------------------------- UNEXPLAINED_SIGNAL count

def test_unexplained_signal_is_not_executed_and_its_count_is_stored():
    assert "UNEXPLAINED_SIGNAL" not in config.DYNAMIC_EXECUTED["C"]
    assert bpm.dynamic_state("C", "UNEXPLAINED_SIGNAL") == "NOT_RUN"
    for name, key in (("run_dynamic.py", '"unexplained_signal_not_executed"'),
                      ("replay_cbmc.py", '"unexplained_signal"')):
        src = open(os.path.join(ROOT, "scripts", name), encoding="utf-8").read()
        assert key in src and "UNEXPLAINED_SIGNAL (bare signal on every re-run" in src


# ---------------------------------------------------------------- UBSan mapping strings

def cwe_map():
    with open(config.SANITIZER_CWE_MAP_FILE, encoding="utf-8") as f:
        return json.load(f)


def ubsan_keys(m):
    return {k for k in m if k.startswith("UBSan:")}


def test_ubsan_mapping_uses_the_strings_ubsan_prints():
    m = cwe_map()
    assert m["_author_mapping"] is True
    assert "UBSan:null-pointer-dereference" not in m and "UBSan:shift-exponent" not in m
    assert dd.lookup_cwe("UBSan", "null-pointer-use", None) == ("CWE-476", "author_mapping")
    assert dd.lookup_cwe("UBSan", "invalid-shift-exponent", None) == ("CWE-1335", "author_mapping")
    assert dd.lookup_cwe("UBSan", "insufficient-object-size", None) == ("CWE-119", "author_mapping")
    not_seen = set(m["_not_yet_observed"])
    assert not_seen <= ubsan_keys(m)


OBSERVE_SCRIPT = """\
mkdir -p out
for src in src/*.c; do
  n=$(basename "$src" .c)
  {cc} {cflags} "$src" -o "bin_$n" {libs} >/dev/null 2>&1 || continue
  ./"bin_$n" </dev/null >/dev/null 2>out/$n.0.err; echo $? >out/$n.0.rc
  ./"bin_$n" <long.txt >/dev/null 2>out/$n.1.err; echo $? >out/$n.1.rc
done
"""


@needs_dynamic
def test_every_ubsan_key_is_seen_in_a_real_fixture_run_or_listed_as_not_yet_observed():
    files = {"long.txt": "A" * 300 + "\n"}
    for sub in ("dynamic", "formal", "static"):
        for name in sorted(os.listdir(os.path.join(FIX, sub))):
            if name.endswith(".c"):
                with open(os.path.join(FIX, sub, name), encoding="utf-8") as f:
                    files[f"src/{sub}_{name}"] = f.read()
    script = OBSERVE_SCRIPT.format(cc=config.DYNAMIC_C_CC, cflags=" ".join(config.DYNAMIC_C_CFLAGS),
                                   libs=" ".join(config.DYNAMIC_C_LIBS))
    files["observe.sh"] = script
    res = sandbox.run(config.DYNAMIC_SANDBOX_IMAGE, ["sh", "observe.sh"], files, 600, outputs=("out",),
                      env=config.DYNAMIC_REPLAY_ENV)
    assert not res.error, res.error
    seen = set()
    for name, data in res.files.items():
        if name.endswith(".err"):
            rc = int(res.files[name[:-4] + ".rc"].decode().strip() or 0)
            rep = dd.parse_report(data.decode("utf-8", "replace"), rc, False)
            if rep["sanitizer"] == "UBSan":
                seen.add(f"UBSan:{rep['error_type']}")
    m = cwe_map()
    not_seen = set(m["_not_yet_observed"])
    assert ubsan_keys(m) - not_seen <= seen, f"mapped but never produced: {ubsan_keys(m) - not_seen - seen}"
    assert not (not_seen & seen), f"observed now; remove from _not_yet_observed: {not_seen & seen}"
