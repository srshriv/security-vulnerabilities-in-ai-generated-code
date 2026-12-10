#!/usr/bin/env python3
"""
run_dynamic.py - dynamic pillar: AFL++ on C programs, scripted execution of Python
programs. Every compile and execute step runs in the Docker sandbox
(config.DYNAMIC_SANDBOX_IMAGE, scripts/sandbox.py); nothing runs on the host.

  python3 scripts/run_dynamic.py [--db PATH] [--language C|Python|JavaScript|all]
                                 [--limit N] [--workers N] [--run-id ID]
                                 [--fuzz-seconds S] [--seed-run FORMAL_RUN_ID]

Programs: every program of analysis_set in the chosen languages.
  C whose clang16 build tier links (Phase 12, config.C_TIER_USES "fuzz"), one container per program,
  built with the tier's -D _GNU_SOURCE / -I <project header directories> (headers read-only):
    1. afl-clang-fast <config.DYNAMIC_C_CFLAGS> -c prog.c. A failed build is BUILD_FAILED
       and nothing runs (no build without sanitizers). (The compiler pass prints no
       instrumentation count without a terminal, so the build log is not read for it.)
    2. No `main` symbol in the object (nm): NO_ENTRY_POINT. Nothing runs; never clean.
    3. Link, then afl-fuzz -i seeds -o afl -V <fuzz seconds> -t <ms> -m none, input on
       stdin. Seeds: KLEE seeds of --seed-run (klee_seed_prep.py output, seed_type
       'klee') when that program has them, else klee_seed_prep.DEFAULT_SEEDS
       (seed_type 'default').
    4. Every seed, up to config.DYNAMIC_MAX_REPLAY_CRASHES crash inputs and
       config.DYNAMIC_MAX_REPLAY_HANGS hang inputs are run again with symbolized
       sanitizer output and a config.DYNAMIC_EXEC_TIMEOUT_SECONDS limit. A replay killed
       by a signal without a sanitizer report is run config.SIGNAL_RERUNS more times
       (deduplicate_crashes.resolve_reruns): a re-run's report is used, else the input is
       UNEXPLAINED_SIGNAL (never a crash; counts in exec_details).
       deduplicate_crashes.py reads each report: CWE from the sanitizer error type
       only, crashes grouped by the top program frames. An AFL++ crash input that does
       not crash again is counted, not reported as a crash.
    5. Secondary, "fuzzer map entries": afl-showmap -C over the AFL++ queue: edges hit
       (tuples in the map). edges_total = the binary's edge map size: "total_edges" of
       afl-fuzz's fuzzer_stats, else "map size N" of the afl-showmap log (never the
       rounded "out of N existing" figure). When both are present they must agree, else
       exec_details.fuzzer_map_status EDGES_TOTAL_MISMATCH. edge_coverage_pct = edges
       hit / edges_total; NULL when either is unknown. Never the coverage measure.
    6. Coverage (Phase 9 decision): a third build of prog.c with clang
       -fprofile-instr-generate -fcoverage-mapping, no sanitizers, no AFL++
       instrumentation, replays every input of the final AFL++ queue
       (config.DYNAMIC_COV_*). An input that crashes (signal) or times out is skipped
       and counted (exec_details.coverage_replay), never failing the measurement.
       llvm-profdata merge + llvm-cov export: line, branch, region and function
       coverage of prog.c only (lines_* / branches_* / regions_* / functions_*).
       coverage_status: MEASURED, NO_QUEUE, COV_BUILD_FAILED, NO_PROFILE (every input
       skipped), COV_TOOL_ERROR, COV_REPLAY_INCOMPLETE (replay budget exceeded).
    Status: CRASH, else UNEXPLAINED_SIGNAL (an input gave only bare signals), else
    TIMEOUT (a replay exceeded the limit), else FUZZ_ERROR (afl-fuzz failed), else
    NO_CRASH. A status other than CRASH / NO_CRASH / NO_ENTRY_POINT becomes OUT_OF_MEMORY
    when the container's memory-kill counter rose during the driver (Phase 11.2).
  C whose build tier does not link (or NONE): NOT_RUNNABLE, with the tier as reason.
  Python with compile_status SYNTAX_OK, one container per program: python3 prog.py under
    coverage.py with config.PYTHON_HEADLESS_ENV (Qt offscreen, SDL dummy, matplotlib Agg),
    once per input of config.DYNAMIC_SCRIPTED_INPUTS on stdin, each with a
    config.DYNAMIC_EXEC_TIMEOUT_SECONDS limit. Each run is OK, CRASH, TIMEOUT, ENV_ERROR,
    INPUT_ERROR or EXIT_NONZERO (config.py); the program status is the first of
    config.PYTHON_STATUS_PRECEDENCE seen, else NO_CRASH. Line coverage is combined over
    all inputs (line_coverage_pct). This is scripted execution, not fuzzing.
  Python / JavaScript with compile_status SYNTAX_FAIL: NOT_RUNNABLE, never executed.
  Any other Python compile_status stops the run (run compile_check.py first).
  JavaScript otherwise: NOT_SUPPORTED (no dynamic step for JavaScript).

Output
  dynamic_results: one row per program per run (UPSERT on run_id, program_id), written
  as each program finishes. Old rows are never reused: every run has its own run_id.
  dynamic_runs: one row per run; complete = 1 only for a run over every language with
  no --limit whose sandbox errors are within config.SANDBOX_ERROR_MAX_SHARE (readers use
  the newest complete run).
  results/dynamic/<run_id>/: c/<program_id>/, python/<program_id>/ (raw output),
  manifest.json.
  Smoke tests: run on tests/fixtures/test_corpus.db (or a copy), not on the corpus;
  a --limit run is never complete.

Exit status: 0; 1 when sandbox calls that failed after their retry exceed
config.SANDBOX_ERROR_MAX_SHARE (each such program is stored as SANDBOX_ERROR);
2 on preflight errors (Docker or image missing, sanitizer self-test failed).
"""
import argparse
import json
import os
import posixpath
import re
import shlex
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed

from c_functions import functions_from_ast
from datetime import datetime, timezone

import c_build
import c_fuzz_driver as fz
import c_input_route
import config
import deduplicate_crashes as dd
import dynamic_common as dc
import formal_common as fc
import run_scope
import klee_seed_prep
import sandbox

LANGUAGES = ("C", "Python", "JavaScript")
SHOWMAP_MAP_SIZE_RE = re.compile(r"Captured \d+ tuples \(map size (\d+)")
CRASH_TIME_RE = re.compile(r"time:(\d+)")
MAP_LINE_RE = re.compile(r"^\d+:\d+$")
TRACEBACK = "Traceback (most recent call last):"
# grep -E pattern of a sanitizer report in a replay's stderr (as deduplicate_crashes reads it).
SANITIZER_MARKERS = "ERROR: AddressSanitizer|runtime error: |SUMMARY: (AddressSanitizer|UndefinedBehaviorSanitizer)"
RERUN_RE = re.compile(r"\.r\d+$")
EXC_LINE_RE = re.compile(r"([A-Za-z_][\w.]*)(?::|$)")
SYNTAX_OK = "SYNTAX_OK"

COLUMNS = ("program_id", "run_id", "language", "compile_status", "exec_method", "exec_status", "exec_error",
           "inputs_run", "outcome_counts", "exception_types", "crash_stacks", "dynamic_cwes",
           "confirmed_crash_count", "unique_crash_hashes", "afl_crashed", "afl_hang",
           "time_to_first_crash_seconds", "seed_type", "afl_execs", "edges_hit", "edges_total",
           "edge_coverage_pct", "lines_covered", "lines_total", "line_coverage_pct",
           "branches_covered", "branches_total", "branch_coverage_pct", "regions_covered", "regions_total",
           "region_coverage_pct", "functions_covered", "functions_total", "function_coverage_pct",
           "coverage_status",
           "exec_details", "raw_path", "env_error_subtype", "missing_modules", "project_context",
           "fn_exec_status", "fn_dynamic_cwes", "fn_crash_stacks", "fn_sanitizer_crash_functions", "fn_counts",
           "input_route", "input_route_detail")
FUNCTION_COLUMNS = ("run_id", "program_id", "function", "line", "params_json", "fuzzable", "not_fuzzable_reason",
                    "not_fuzzable_detail", "contract_json", "fuzz_seconds", "exec_status", "exec_error",
                    "crash_stacks", "dynamic_cwes", "sanitizer_crash", "afl_execs", "function_lines_covered",
                    "function_lines_total", "function_line_coverage_pct", "function_regions_covered",
                    "function_regions_total", "function_region_coverage_pct", "prog_line_coverage_pct",
                    "coverage_status", "details", "raw_path")
# Columns of earlier versions that are no longer written: always NULL in new rows
# (several have DEFAULT 0 in schema.sql, which would read as "measured, negative").
LEGACY_NULL = ("dynamic_cwe", "hang_cwe", "hang_confirmed", "msan_result", "atheris_crashed",
               "atheris_exception_type", "taint_flows", "final_injection_confirmed",
               "libfuzzer_differential", "classification")


def q(value):
    return shlex.quote(str(value))


def env_words(env):
    return " ".join(f"{k}={q(v)}" for k, v in sorted(env.items()))


def new_row(pid, language, compile_status, run_id):
    row = {c: None for c in COLUMNS}
    row.update(program_id=pid, language=language, compile_status=compile_status, run_id=run_id)
    return row


# --------------------------------------------------------------------------- C (AFL++)

def c_wall_timeout(n_seeds, fuzz_seconds):
    replays = n_seeds + config.DYNAMIC_MAX_REPLAY_CRASHES + config.DYNAMIC_MAX_REPLAY_HANGS
    return (6 * config.DYNAMIC_BUILD_TIMEOUT_SECONDS + fuzz_seconds + config.DYNAMIC_AFL_GRACE_SECONDS
            + config.DYNAMIC_COV_REPLAY_BUDGET_SECONDS + config.DYNAMIC_COV_EXEC_TIMEOUT_SECONDS + 5
            + replays * (1 + config.SIGNAL_RERUNS) * (config.DYNAMIC_EXEC_TIMEOUT_SECONDS + 3))


def route_commands(route="STDIN", file=None):
    """Shell pieces that feed one input to the program for an input route (Phase 13 B,
    c_input_route): replay (input "$1"), afl-fuzz / afl-showmap target, coverage replay
    (input "$f"). STDIN: on stdin, as before. ARGV_FILE: AFL++'s file argument @@; replays copy
    the input to input.bin and pass it as argv[1]. FIXED_FILE: the input is written to the fixed
    name (afl-fuzz / afl-showmap -f NAME), stdin is /dev/null."""
    if route == "STDIN":
        return {"replay": './prog <"$1"', "afl": "-- ./prog", "cov": './prog_cov <"$f"', "prep": ""}
    name = q(file)
    if route == "ARGV_FILE":
        return {"replay": f'./prog {name} </dev/null', "afl": "-- ./prog @@",
                "cov": f'./prog_cov {name} </dev/null', "prep": f'cp "$1" {name}; ', "prep_cov": f'cp "$f" {name}; '}
    if route == "FIXED_FILE":
        d = posixpath.dirname(file)
        mk = f"mkdir -p {q(d)}; " if d else ""
        return {"replay": "./prog </dev/null", "afl": f"-f {name} -- ./prog", "cov": "./prog_cov </dev/null",
                "prep": f'{mk}cp "$1" {name}; ', "prep_cov": f'{mk}cp "$f" {name}; ', "setup": f"{mk.rstrip('; ')}\n" if mk else ""}
    raise ValueError(f"unknown input route {route!r}")


def c_driver(fuzz_seconds, flags=(), src="prog.c", require_main=True, full_export=False, route="STDIN",
             route_file=None):
    """Shell script run in the sandbox for one C program (written here, not corpus code). flags:
    the clang16 build tier's -D _GNU_SOURCE and -I <project header directories> (Phase 12,
    c_build.Build.flags("fuzz")), used by the AFL++ build and the coverage build. Function-level
    fuzzing (Phase 13 A) runs the same steps on a driver (src driver.c, which includes prog.c),
    without the main check, and also exports llvm-cov's per-function data (full_export)."""
    cc = q(config.DYNAMIC_C_CC)
    cflags = " ".join(q(f) for f in tuple(config.DYNAMIC_C_CFLAGS) + tuple(flags))
    libs = " ".join(q(f) for f in config.DYNAMIC_C_LIBS)
    afl_env = env_words(config.DYNAMIC_AFL_ENV)
    replay_env = env_words(config.DYNAMIC_REPLAY_ENV)
    b = config.DYNAMIC_BUILD_TIMEOUT_SECONDS
    t = config.DYNAMIC_EXEC_TIMEOUT_SECONDS
    tms = config.DYNAMIC_AFL_EXEC_TIMEOUT_MS
    fuzz_wall = int(fuzz_seconds) + config.DYNAMIC_AFL_GRACE_SECONDS
    cov_cc = q(config.DYNAMIC_COV_CC)
    cov_cflags = " ".join(q(f) for f in tuple(config.DYNAMIC_COV_CFLAGS) + tuple(flags))
    cov_t = config.DYNAMIC_COV_EXEC_TIMEOUT_SECONDS
    cov_budget = config.DYNAMIC_COV_REPLAY_BUDGET_SECONDS
    main_check = ("if nm prog.o | grep -Eq ' T main$'; then echo 1 >$R/has_main; else echo 0 >$R/has_main; exit 0; fi"
                  if require_main else "echo 1 >$R/has_main")
    full_export_cmd = (f"        timeout -k 5 {b} llvm-cov export -instr-profile=cov.profdata ./prog_cov "
                       f">$R/llvm_cov_full.json 2>/dev/null\n" if full_export else "")
    src = q(src)
    rc_ = route_commands(route, route_file)
    return f"""set -u
R=res
mkdir -p $R/replay $R/crashes $R/hangs
{rc_.get('setup', '')}cap() {{ head -c 200000 "$1" >"$2"; rm -f "$1"; }}
run1() {{
  s=$(date +%s%N)
  {rc_['prep']}env {replay_env} timeout -k 2 {t} {rc_['replay']} >/dev/null 2>$R/replay/.tmp
  rc=$?
  echo $rc >$R/replay/$2.rc
  echo $(( ($(date +%s%N) - s) / 1000000 )) >$R/replay/$2.ms
}}
replay() {{
  run1 "$1" "$2"
  # killed by a signal without a sanitizer report: run again (Linux fix 4b)
  if [ $rc -gt 128 ] && [ $rc -le 192 ] && ! grep -qE '{SANITIZER_MARKERS}' $R/replay/.tmp; then
    cap $R/replay/.tmp $R/replay/$2.err
    k=1
    while [ $k -le {config.SIGNAL_RERUNS} ]; do
      run1 "$1" "$2.r$k"
      cap $R/replay/.tmp $R/replay/$2.r$k.err
      k=$((k+1))
    done
    return
  fi
  cap $R/replay/.tmp $R/replay/$2.err
}}
timeout -k 5 {b} {cc} {cflags} -c {src} -o prog.o >$R/.build 2>&1
echo $? >$R/build_obj.rc
cap $R/.build $R/build.log
[ "$(cat $R/build_obj.rc)" = 0 ] || exit 0
{main_check}
timeout -k 5 {b} {cc} {cflags} prog.o -o prog {libs} >$R/.link 2>&1
echo $? >$R/build.rc
cap $R/.link $R/link.log
[ "$(cat $R/build.rc)" = 0 ] || exit 0
env {afl_env} timeout -k 5 {fuzz_wall} afl-fuzz -i seeds -o afl -V {int(fuzz_seconds)} -t {tms} -m none {rc_['afl']} >$R/.fuzz 2>&1
echo $? >$R/fuzz.rc
tail -c 100000 $R/.fuzz >$R/fuzz.log; rm -f $R/.fuzz
[ -f afl/default/fuzzer_stats ] && cp afl/default/fuzzer_stats $R/fuzzer_stats
for f in seeds/*; do
  [ -f "$f" ] || continue
  replay "$f" "seed_$(basename "$f")"
done
n=0
for f in afl/default/crashes/id:*; do
  [ -f "$f" ] || continue
  n=$((n+1))
  if [ $n -le {config.DYNAMIC_MAX_REPLAY_CRASHES} ]; then
    i=$(printf %03d $n)
    cp "$f" $R/crashes/crash_$i
    echo "crash_$i $(basename "$f")" >>$R/crashes/index
    replay "$f" crash_$i
  fi
done
echo $n >$R/crashes/total
n=0
for f in afl/default/hangs/id:*; do
  [ -f "$f" ] || continue
  n=$((n+1))
  if [ $n -le {config.DYNAMIC_MAX_REPLAY_HANGS} ]; then
    i=$(printf %03d $n)
    cp "$f" $R/hangs/hang_$i
    echo "hang_$i $(basename "$f")" >>$R/hangs/index
    replay "$f" hang_$i
  fi
done
echo $n >$R/hangs/total
if ls afl/default/queue/id:* >/dev/null 2>&1; then
  env {afl_env} timeout -k 5 {b} afl-showmap -C -i afl/default/queue -o $R/cov.map -t {tms} -m none {rc_['afl']} >$R/.showmap 2>&1
  echo $? >$R/showmap.rc
  tail -c 20000 $R/.showmap >$R/showmap.log; rm -f $R/.showmap
  # Source-based coverage on a third build: no sanitizers, no AFL++ instrumentation.
  timeout -k 5 {b} {cov_cc} {cov_cflags} {src} -o prog_cov {libs} >$R/.covbuild 2>&1
  echo $? >$R/cov_build.rc
  cap $R/.covbuild $R/cov_build.log
  if [ "$(cat $R/cov_build.rc)" = 0 ]; then
    mkdir -p prof
    : >$R/cov_replay.tsv
    end=$(( $(date +%s) + {cov_budget} ))
    k=0
    for f in afl/default/queue/id:*; do
      [ -f "$f" ] || continue
      if [ $(date +%s) -ge $end ]; then echo budget >$R/cov_replay_incomplete; break; fi
      k=$((k+1))
      {rc_.get('prep_cov', '')}LLVM_PROFILE_FILE=prof/q$k.profraw timeout -k 1 {cov_t} {rc_['cov']} >/dev/null 2>&1
      rc=$?
      echo "$k $rc" >>$R/cov_replay.tsv
      # crashed (signal) or timed out: skipped, its profile (if any) dropped
      if [ $rc -gt 128 ] || [ $rc = 124 ]; then rm -f prof/q$k.profraw; fi
    done
    if ls prof/*.profraw >/dev/null 2>&1; then
      timeout -k 5 {b} llvm-profdata merge -sparse prof/*.profraw -o cov.profdata >$R/.prof 2>&1
      echo $? >$R/profdata.rc
      cap $R/.prof $R/profdata.log
      if [ "$(cat $R/profdata.rc)" = 0 ]; then
        timeout -k 5 {b} llvm-cov export -summary-only -instr-profile=cov.profdata ./prog_cov >$R/llvm_cov.json 2>$R/.llvmcov
        echo $? >$R/llvm_cov.rc
        cap $R/.llvmcov $R/llvm_cov.log
{full_export_cmd}      fi
    fi
  fi
fi
exit 0
"""


def _text(files, name):
    data = files.get(name)
    return None if data is None else data.decode("utf-8", "replace")


def _int(files, name):
    t = _text(files, name)
    try:
        return int(t.strip()) if t is not None else None
    except ValueError:
        return None


def _replay_timed_out(rc, ms):
    return rc == 124 or (rc == 137 and ms is not None and ms >= config.DYNAMIC_EXEC_TIMEOUT_SECONDS * 1000)


def interpret_c(files, row):
    """Fill row from the driver's res/ files ({path relative to res/: bytes})."""
    obj_rc, has_main, build_rc = _int(files, "build_obj.rc"), _int(files, "has_main"), _int(files, "build.rc")
    build_log = _text(files, "build.log") or ""
    if obj_rc is None:
        row.update(exec_status="SANDBOX_ERROR", exec_error="driver did not record the build result")
        return row
    if obj_rc != 0:
        row.update(exec_status="BUILD_FAILED", exec_error=build_log[-4000:], coverage_status="NOT_RUN")
        return row
    if has_main == 0:
        row.update(exec_status="NO_ENTRY_POINT", exec_error="no main symbol in the object file",
                   coverage_status="NOT_RUN")
        return row
    if build_rc != 0:
        row.update(exec_status="BUILD_FAILED", exec_error=(_text(files, "link.log") or "link step did not finish")[-4000:],
                   coverage_status="NOT_RUN")
        return row

    def report(base):
        rc = _int(files, f"replay/{base}.rc")
        ms = _int(files, f"replay/{base}.ms")
        return dd.parse_report(_text(files, f"replay/{base}.err"), rc, _replay_timed_out(rc, ms))

    reports = []
    for name in sorted(files):
        if name.startswith("replay/") and name.endswith(".rc") and not RERUN_RE.search(name[:-3]):
            base = name[len("replay/"):-3]
            reruns = [report(f"{base}.r{k}") for k in range(1, config.SIGNAL_RERUNS + 1)
                      if f"replay/{base}.r{k}.rc" in files]
            reports.append((base, dd.resolve_reruns(report(base), reruns)))
    stacks = dd.group_stacks(reports)
    crashed = {n for n, r in reports if r["outcome"] == "CRASH"}
    timeouts = {n for n, r in reports if r["outcome"] == "TIMEOUT"}
    unexplained = {n: r["rerun_counts"] for n, r in reports if r["outcome"] == "UNEXPLAINED_SIGNAL"}
    fuzz_rc = _int(files, "fuzz.rc")

    index = {}
    for line in (_text(files, "crashes/index") or "").splitlines():
        parts = line.split(" ", 1)
        if len(parts) == 2:
            index[parts[0]] = parts[1]
    times = [int(m.group(1)) for n, orig in index.items() if n in crashed
             for m in [CRASH_TIME_RE.search(orig)] if m]

    if stacks:
        status, err = "CRASH", None
    elif unexplained:
        status, err = "UNEXPLAINED_SIGNAL", (f"{len(unexplained)} input(s) killed by a signal without a sanitizer "
                                             f"report on every run: {json.dumps(unexplained, sort_keys=True)}")[:4000]
    elif timeouts:
        status, err = "TIMEOUT", None
    elif fuzz_rc != 0:
        status, err = "FUZZ_ERROR", (_text(files, "fuzz.log") or "afl-fuzz did not finish")[-4000:]
    else:
        status, err = "NO_CRASH", None

    stats = {}
    for line in (_text(files, "fuzzer_stats") or "").splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            stats[k.strip()] = v.strip()
    try:
        execs = int(stats["execs_done"]) if "execs_done" in stats else None
    except ValueError:
        execs = None

    # Secondary measure: AFL++ fuzzer map entries (not the coverage denominator).
    edges_total, total_source, map_sizes = edge_map_size(stats, _text(files, "showmap.log"))
    edges_hit, map_status = None, None
    if "cov.map" in files and _int(files, "showmap.rc") == 0:
        edges_hit = sum(1 for ln in _text(files, "cov.map").splitlines() if MAP_LINE_RE.match(ln.strip()))
        if total_source == "mismatch":
            map_status = "EDGES_TOTAL_MISMATCH"
        else:
            map_status = "MEASURED" if edges_total else "EDGES_ONLY"
    elif "showmap.rc" in files:
        map_status = "SHOWMAP_ERROR"
    else:
        map_status = "NO_QUEUE"
    pct = None
    if map_status == "MEASURED":
        if edges_hit > edges_total:
            map_status = "EDGES_EXCEED_TOTAL"
        else:
            pct = round(100.0 * edges_hit / edges_total, 2)
    source_cov = source_coverage(files)

    executed = status in config.DYNAMIC_EXECUTED["C"]
    seeds = [n for n, _ in reports if n.startswith("seed_")]
    details = {
        "fuzz_rc": fuzz_rc,
        "seeds": len(seeds), "seed_crashes": sum(1 for n in seeds if n in crashed),
        "crash_inputs_total": _int(files, "crashes/total"),
        "crash_inputs_replayed": sum(1 for n, _ in reports if n.startswith("crash_")),
        "crash_inputs_reproduced": sum(1 for n in crashed if n.startswith("crash_")),
        "hang_inputs_total": _int(files, "hangs/total"),
        "hang_inputs_replayed": sum(1 for n, _ in reports if n.startswith("hang_")),
        "hang_inputs_timed_out": sum(1 for n in timeouts if n.startswith("hang_")),
        "replay_timeouts": sorted(timeouts),
        "unexplained_signals": unexplained,
        "reports_from_rerun": sorted(n for n, r in reports if r.get("rerun")),
        "fuzzer_map_status": map_status, "edges_total_source": total_source, "edge_map_sizes": map_sizes,
        "coverage_replay": source_cov["replay"], "coverage_error": source_cov["error"],
        "unmapped_error_types": sorted({et for s in stacks for et in s["error_types"]
                                        if config.UNMAPPED_CWE in s["cwes"]}),
    }
    row.update(
        exec_status=status, exec_error=err, inputs_run=len(reports),
        outcome_counts={o: sum(1 for _, r in reports if r["outcome"] == o)
                        for o in ("CRASH", "UNEXPLAINED_SIGNAL", "TIMEOUT", "NO_CRASH")},
        crash_stacks=stacks,
        dynamic_cwes=sorted({c for s in stacks for c in s["cwes"] if c != config.UNMAPPED_CWE}),
        confirmed_crash_count=len(stacks), unique_crash_hashes=[s["stack_hash"] for s in stacks],
        afl_crashed=(1 if status == "CRASH" else 0) if executed else None,
        afl_hang=(1 if timeouts else 0) if executed else None,
        time_to_first_crash_seconds=(min(times) / 1000.0) if times else None,
        afl_execs=execs, edges_hit=edges_hit, edges_total=edges_total, edge_coverage_pct=pct,
        coverage_status=source_cov["status"], exec_details=details,
        **{c: source_cov["values"].get(c) for c in SOURCE_COV_COLUMNS})
    return row


# llvm-cov summary key -> percentage column (counts go to <key>_covered / <key>_total).
SOURCE_COV_PCT = {"lines": "line_coverage_pct", "branches": "branch_coverage_pct",
                  "regions": "region_coverage_pct", "functions": "function_coverage_pct"}
SOURCE_COV_COLUMNS = tuple(f"{k}_{x}" for k in SOURCE_COV_PCT for x in ("covered", "total")) + \
    tuple(SOURCE_COV_PCT.values())


def source_coverage(files):
    """Line / branch / region / function coverage of prog.c from llvm-cov export of the
    coverage build replaying the AFL++ queue. {"status", "values" {column: value},
    "replay" {counts}, "error"}. status: MEASURED, NO_QUEUE, COV_BUILD_FAILED, NO_PROFILE
    (every replayed input was skipped), COV_TOOL_ERROR, COV_REPLAY_INCOMPLETE."""
    out = {"status": None, "values": {}, "replay": None, "error": None}
    if "cov_build.rc" not in files:
        out["status"] = "NO_QUEUE"
        return out
    if _int(files, "cov_build.rc") != 0:
        out.update(status="COV_BUILD_FAILED", error=(_text(files, "cov_build.log") or "")[-2000:])
        return out
    codes = []
    for line in (_text(files, "cov_replay.tsv") or "").splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1].lstrip("-").isdigit():
            codes.append(int(parts[1]))
    timed_out = sum(1 for rc in codes if rc in (124, 137))
    crashed = sum(1 for rc in codes if rc > 128 and rc != 137)
    out["replay"] = {"queue_inputs_replayed": len(codes), "used": len(codes) - timed_out - crashed,
                     "skipped_crash": crashed, "skipped_timeout": timed_out,
                     "nonzero_exit": sum(1 for rc in codes if 0 < rc <= 128 and rc != 124),
                     "incomplete": "cov_replay_incomplete" in files}
    if out["replay"]["incomplete"]:
        out.update(status="COV_REPLAY_INCOMPLETE",
                   error=f"replay exceeded {config.DYNAMIC_COV_REPLAY_BUDGET_SECONDS} s")
        return out
    if "profdata.rc" not in files:
        out.update(status="NO_PROFILE", error="no replayed input left a profile (all skipped)")
        return out
    if _int(files, "profdata.rc") != 0 or _int(files, "llvm_cov.rc") != 0:
        out.update(status="COV_TOOL_ERROR", error=((_text(files, "profdata.log") or "")
                                                   + (_text(files, "llvm_cov.log") or ""))[-2000:])
        return out
    try:
        data = json.loads(_text(files, "llvm_cov.json"))
        entries = [f for d in data["data"] for f in d["files"]
                   if os.path.basename(f["filename"]) == "prog.c"]
        if len(entries) != 1:
            raise ValueError(f"{len(entries)} entries for prog.c")
        summary = entries[0]["summary"]
        for key, pct_col in SOURCE_COV_PCT.items():
            total, covered = int(summary[key]["count"]), int(summary[key]["covered"])
            if not 0 <= covered <= total:
                raise ValueError(f"{key}: covered {covered} of {total}")
            out["values"][f"{key}_covered"], out["values"][f"{key}_total"] = covered, total
            out["values"][pct_col] = round(100.0 * covered / total, 2) if total else None
    except (ValueError, KeyError, TypeError) as e:
        out.update(status="COV_TOOL_ERROR", values={}, error=f"unreadable llvm-cov export: {e}")
        return out
    out["status"] = "MEASURED"
    return out


def edge_map_size(stats, showmap_log):
    """(edges_total, source, {source: value}) of the fuzzed binary. Sources, both written by
    every real run: fuzzer_stats "total_edges" (afl-fuzz) and "Captured N tuples (map size M"
    of the afl-showmap log. source is 'fuzzer_stats', 'afl-showmap', 'mismatch' (both present,
    different: edges_total None) or None (neither)."""
    sizes = {}
    try:
        if "total_edges" in stats:
            sizes["fuzzer_stats"] = int(stats["total_edges"])
    except ValueError:
        pass
    m = SHOWMAP_MAP_SIZE_RE.search(showmap_log or "")
    if m:
        sizes["afl-showmap"] = int(m.group(1))
    sizes = {k: v for k, v in sizes.items() if v > 0}
    if not sizes:
        return None, None, sizes
    if len(set(sizes.values())) > 1:
        return None, "mismatch", sizes
    source = "fuzzer_stats" if "fuzzer_stats" in sizes else "afl-showmap"
    return sizes[source], source, sizes


def load_seeds(seed_run, pid):
    """(seed list, seed_type) for one C program."""
    if seed_run:
        d = os.path.join(config.formal_run_dir(seed_run), "afl_seeds", pid)
        meta_path = os.path.join(d, "seeds.json")
        if os.path.isfile(meta_path):
            with open(meta_path) as f:
                meta = json.load(f)
            seeds = []
            for name in meta["files"]:
                with open(os.path.join(d, name), "rb") as f:
                    seeds.append(f.read())
            if seeds:
                return seeds, meta["seed_type"]
    return list(klee_seed_prep.DEFAULT_SEEDS), "default"


def analyse_c(pid, source, row, run_dir, fuzz_seconds, seed_run, image=None, build=None):
    seeds, seed_type = load_seeds(seed_run, pid)
    files = {"prog.c": source}
    for i, s in enumerate(seeds):
        files[f"seeds/s{i:03d}"] = s
    route = c_input_route.detect(source)
    used = c_input_route.effective(route)
    row.update(exec_method="afl++", seed_type=seed_type, input_route=used,
               input_route_detail={k: route[k] for k in ("route", "file", "usable", "reason", "opens", "reads_stdin")})
    flags = build.flags("fuzz") if build is not None else ()
    r = sandbox.run_script(image or config.DYNAMIC_SANDBOX_IMAGE,
                           c_driver(fuzz_seconds, flags, route=used, route_file=route["file"]), files,
                           timeout=c_wall_timeout(len(seeds), fuzz_seconds), outputs=("res",),
                           **({"volumes": build.volumes} if build is not None and build.volumes else {}))
    if r.error or r.timed_out:
        row.update(exec_status="SANDBOX_ERROR", exec_error=f"sandbox: {r.error or 'driver exceeded its time limit'}")
        return row
    out_dir = os.path.join(run_dir, "c", pid)
    sandbox.write_outputs(r, out_dir, prefix="res")
    row["raw_path"] = fc.rel_results(out_dir)
    files = {k[len("res/"):]: v for k, v in r.files.items() if k.startswith("res/")}
    row = apply_memory_c(interpret_c(files, row), r)
    if row["exec_status"] == "NO_ENTRY_POINT" and config.DYNAMIC_FN_FUZZING:
        row = analyse_functions(pid, source, row, run_dir, fuzz_seconds, image=image, build=build)
    return row


# --------------------------------------------------------------------------- C functions (Phase 13 A)

def list_functions(source, image=None, build=None):
    """(functions, error): definitions in prog.c from clang's JSON AST, in the dynamic sandbox,
    with the fuzz tier's flags."""
    flags = build.flags("fuzz") if build is not None else []
    r = sandbox.run(image or config.DYNAMIC_SANDBOX_IMAGE,
                    ["clang", "-Xclang", "-ast-dump=json", "-fsyntax-only", "-w", *flags, "prog.c"],
                    {"prog.c": source}, timeout=config.DYNAMIC_FN_AST_TIMEOUT_SECONDS,
                    **({"volumes": build.volumes} if build is not None and build.volumes else {}))
    if r.error or r.timed_out:
        return None, f"function listing failed: {r.error or 'timed out'}"
    try:
        return functions_from_ast(r.stdout), None
    except ValueError as e:
        return None, f"function listing failed (clang exit {r.returncode}): {e}; {(r.stderr or '')[-1500:]}"


def function_script(entries):
    """Driver script: f<k>/fuzz.sh per fuzzed function (c_driver steps on f<k>/driver.c), its
    res/ moved to res/f<k>/."""
    lines = ["set -u", "mkdir -p res"]
    for k in entries:
        lines += [f"( cd f{k} && sh ./fuzz.sh )", f"mv f{k}/res res/f{k} 2>/dev/null || mkdir -p res/f{k}"]
    return "\n".join(lines) + "\nexit 0\n"


def fn_summary(fn_rows):
    """(fn_exec_status, counts) of a program from its function rows (config.DYNAMIC_FN_*)."""
    fuzzed = [f for f in fn_rows if f["fuzzable"] and f["exec_status"] != "SKIPPED_CAP"]
    reasons = {}
    for f in fn_rows:
        if not f["fuzzable"]:
            reasons[f["not_fuzzable_reason"]] = reasons.get(f["not_fuzzable_reason"], 0) + 1
    counts = {"functions": len(fn_rows), "fuzzed": len(fuzzed), "not_fuzzable": dict(sorted(reasons.items())),
              "skipped_cap": sum(1 for f in fn_rows if f["exec_status"] == "SKIPPED_CAP"),
              "crashed": sum(1 for f in fuzzed if f["exec_status"] == "CRASH"),
              "status_counts": {}}
    for f in fuzzed:
        counts["status_counts"][f["exec_status"]] = counts["status_counts"].get(f["exec_status"], 0) + 1
    if counts["crashed"]:
        return "CRASH", counts
    if not fuzzed:
        return "NO_FUZZABLE_FUNCTION", counts
    other = [f["exec_status"] for f in fuzzed if f["exec_status"] not in config.DYNAMIC_EXECUTED["C"]]
    return (other[0] if other else "NO_CRASH"), counts


def analyse_functions(pid, source, row, run_dir, fuzz_seconds, image=None, build=None):
    """Phase 13 A: fuzz the functions of a program without main (c_fuzz_driver). Fills the fn_*
    columns of row and row["_functions"] (rows of dynamic_function_results); the program's
    exec_status stays NO_ENTRY_POINT."""
    fns, err = list_functions(source, image=image, build=build)
    if fns is None:
        row.update(fn_exec_status="FUNCTION_LIST_FAILED", fn_counts={"error": err[:2000]}, _functions=[])
        return row
    plans = [fz.plan_function(f) for f in fns]
    chosen = dict(fz.schedule(plans, fuzz_seconds))
    fn_rows = []
    for i, (f, plan) in enumerate(zip(fns, plans)):
        fn_rows.append({"run_id": row["run_id"], "program_id": pid, "function": f["name"], "line": f.get("line"),
                        "params_json": f["params"], "fuzzable": int(plan["fuzzable"]),
                        "not_fuzzable_reason": plan["reason"], "not_fuzzable_detail": plan["detail"],
                        "contract_json": fz.contract(plan) if plan["fuzzable"] else None,
                        "fuzz_seconds": chosen.get(i),
                        "exec_status": (None if i in chosen else ("SKIPPED_CAP" if plan["fuzzable"] else
                                                                  "NOT_FUZZABLE"))})
    if chosen:
        seeds, _ = load_seeds(None, pid)
        files = {"prog.c": source}
        wall = 30
        for i, secs in chosen.items():
            files[f"f{i}/driver.c"] = fz.harness(fns[i], plans[i])
            files[f"f{i}/fuzz.sh"] = c_driver(secs, build.flags("fuzz") if build is not None else (),
                                              src="driver.c", require_main=False, full_export=True)
            for j, sd in enumerate(seeds):
                files[f"f{i}/seeds/s{j:03d}"] = sd
            wall += c_wall_timeout(len(seeds), secs)
        r = sandbox.run_script(image or config.DYNAMIC_SANDBOX_IMAGE, function_script(sorted(chosen)), files,
                               timeout=wall, outputs=("res",),
                               **({"volumes": build.volumes} if build is not None and build.volumes else {}))
        out_dir = os.path.join(run_dir, "c", pid, "functions")
        if r.error or r.timed_out:
            for i in chosen:
                fn_rows[i].update(exec_status="SANDBOX_ERROR",
                                  exec_error=f"sandbox: {r.error or 'driver exceeded its time limit'}")
        else:
            sandbox.write_outputs(r, out_dir, prefix="res")
            for i in chosen:
                pre = f"res/f{i}/"
                ffiles = {k[len(pre):]: v for k, v in r.files.items() if k.startswith(pre)}
                frow = interpret_c(ffiles, new_row(pid, "C", row["compile_status"], row["run_id"]))
                cov = None
                if "llvm_cov_full.json" in ffiles:
                    try:
                        cov = fz.function_coverage(json.loads(ffiles["llvm_cov_full.json"]), fns[i]["name"])
                    except ValueError:
                        cov = None
                stacks = frow["crash_stacks"] or []
                fn_rows[i].update(
                    exec_status=frow["exec_status"], exec_error=frow["exec_error"], crash_stacks=stacks,
                    dynamic_cwes=frow["dynamic_cwes"] or [],
                    sanitizer_crash=(int(any(t and not t.startswith("signal:") for s in stacks
                                             for t in s.get("error_types", []))) if stacks else None),
                    afl_execs=frow["afl_execs"], prog_line_coverage_pct=frow["line_coverage_pct"],
                    coverage_status=frow["coverage_status"] if cov or frow["coverage_status"] != "MEASURED"
                    else "FUNCTION_NOT_IN_EXPORT",
                    details=frow["exec_details"], raw_path=fc.rel_results(os.path.join(out_dir, f"f{i}")),
                    **({"function_lines_covered": cov["lines_covered"], "function_lines_total": cov["lines_total"],
                        "function_line_coverage_pct": cov["line_coverage_pct"],
                        "function_regions_covered": cov["regions_covered"],
                        "function_regions_total": cov["regions_total"],
                        "function_region_coverage_pct": cov["region_coverage_pct"]} if cov else {}))
        details = dict(row.get("exec_details") or {})
        details["function_fuzzing_memory"] = r.memory
        row["exec_details"] = details
    status, counts = fn_summary(fn_rows)
    crashed = [f for f in fn_rows if f["exec_status"] == "CRASH"]
    row.update(fn_exec_status=status, fn_counts=counts,
               fn_dynamic_cwes=sorted({c for f in crashed for c in f.get("dynamic_cwes") or []
                                       if c != config.UNMAPPED_CWE}),
               fn_crash_stacks={f["function"]: f["crash_stacks"] for f in crashed},
               fn_sanitizer_crash_functions=sorted(f["function"] for f in crashed if f.get("sanitizer_crash") == 1),
               _functions=fn_rows)
    return row


# C statuses that are a finished result: a memory kill during the driver never replaces them.
C_FINISHED_STATUSES = ("CRASH", "NO_CRASH", "NO_ENTRY_POINT")


def apply_memory_c(row, r):
    """Phase 11.2: record the container's memory-kill count (exec_details.memory); a C program
    whose result is not finished (BUILD_FAILED, FUZZ_ERROR, TIMEOUT, UNEXPLAINED_SIGNAL) while
    the counter rose is OUT_OF_MEMORY."""
    details = dict(row.get("exec_details") or {})
    details["memory"] = r.memory
    row["exec_details"] = details
    if r.out_of_memory and row["exec_status"] not in C_FINISHED_STATUSES:
        row["exec_error"] = (f"{sandbox.memory_note(r)}; was {row['exec_status']}: "
                             f"{row['exec_error'] or ''}")[:4000]
        row["exec_status"] = config.OUT_OF_MEMORY
        row["afl_crashed"] = row["afl_hang"] = None
    return row


# --------------------------------------------------------------------------- Python

COVERAGE_RC = """[run]
data_file = /work/in/.cov/data
parallel = true
sigterm = true
"""


# Installed as sitecustomize in the sandbox (PYTHONPATH=/work/in/.sbsite): records the
# MRO of an unhandled exception to $SB_EXC_FILE, then prints the traceback as usual.
# The variable is removed from the environment at start, so child processes never write.
EXC_HOOK = """import json, os, sys
_path = os.environ.pop("SB_EXC_FILE", None)
if _path:
    _previous = sys.excepthook
    def _sandbox_excepthook(typ, value, tb):
        try:
            names = [c.__qualname__ if c.__module__ == "builtins" else c.__module__ + "." + c.__qualname__
                     for c in typ.__mro__]
            with open(_path, "w") as f:
                json.dump(names, f)
            if isinstance(value, ImportError):
                info = {"name": getattr(value, "name", None), "message": str(value)[:500]}
                if info["name"]:
                    top = info["name"].split(".")[0]
                    info["stdlib"] = top in getattr(sys, "stdlib_module_names", ())
                    root = os.environ.get("SB_PROJECT_ROOT")
                    if root and os.path.isdir(root):
                        hits, seen = [], 0
                        for d, dirs, files in os.walk(root):
                            seen += 1
                            if seen > 20000 or len(hits) >= 5:
                                break
                            for n in dirs + files:
                                if n == top or n == top + ".py" or (n.startswith(top + ".") and n.endswith(".so")):
                                    hits.append(os.path.relpath(os.path.join(d, n), root))
                        info["project_hits"] = hits[:5]
                with open(_path + ".mod", "w") as f:
                    json.dump(info, f)
        except Exception as e:
            sys.stderr.write("[sandbox excepthook failed: %r]\\n" % (e,))
        _previous(typ, value, tb)
    sys.excepthook = _sandbox_excepthook
"""


def python_wall_timeout(n_inputs):
    return n_inputs * (config.DYNAMIC_EXEC_TIMEOUT_SECONDS + 3) + 2 * 120 + 30


def python_driver(n_inputs, extra_path=()):
    """extra_path: directories added to PYTHONPATH after the excepthook's (11.5c: the program's
    folder in the read-only project snapshot, then the project root)."""
    t = config.DYNAMIC_EXEC_TIMEOUT_SECONDS
    pythonpath = ":".join(["/work/in/.sbsite"] + [q(p) for p in extra_path])
    runs = "".join(f"""s=$(date +%s%N)
o=$(sb_oom)
SB_EXC_FILE=/work/in/$R/exc_{i} PYTHONPATH={pythonpath} timeout -k 2 {t} python3 -m coverage run --rcfile=.covrc prog.py <inputs/in_{i} >$R/.out 2>$R/.err
echo $? >$R/rc_{i}
echo $(( ($(date +%s%N) - s) / 1000000 )) >$R/ms_{i}
echo "$o $(sb_oom)" >$R/oom_{i}
cap $R/.out $R/out_{i}; cap $R/.err $R/err_{i}
""" for i in range(n_inputs))
    return f"""set -u
R=res
mkdir -p $R .cov
cap() {{ head -c 65536 "$1" >"$2"; rm -f "$1"; }}
{sandbox.OOM_COUNTER_SH}{runs}timeout -k 2 120 python3 -m coverage combine --rcfile=.covrc >$R/cov_combine.log 2>&1
timeout -k 2 120 python3 -m coverage json --rcfile=.covrc -o $R/cov.json --include=/work/in/prog.py >$R/cov_json.log 2>&1
echo $? >$R/cov.rc
exit 0
"""


def exception_line(stderr):
    """(type, message) of the last unhandled exception in a Python traceback, or (None, None)."""
    if not stderr or TRACEBACK not in stderr:
        return None, None
    tail = stderr.rsplit(TRACEBACK, 1)[1]
    for line in reversed(tail.splitlines()):
        if not line.strip() or line[0] in " \t":
            continue
        m = EXC_LINE_RE.match(line)
        if m:
            return m.group(1), line[m.end():].strip()
    return "UNKNOWN", ""


def exception_type(stderr):
    """Type of the last unhandled exception in a Python traceback, or None."""
    return exception_line(stderr)[0]


def env_error_rule(exc, mro, message, stderr=None):
    """Which ENV_ERROR rule of config.py matches an exception ('mro', 'name', 'package',
    'display'), or None. ('qt_display' is set for signal kills in classify_run_detail.) mro: class names from the sandbox excepthook, or None."""
    names = list(mro) if mro else [exc]
    if mro:
        if any(n in config.PYTHON_ENV_ERROR_BASES for n in names):
            return "mro"
    elif exc in config.PYTHON_ENV_ERROR_NAMES:
        return "name"
    if any(n.split(".", 1)[0] in config.PYTHON_ENV_ERROR_PACKAGES for n in names if "." in n):
        return "package"
    if any(n in config.PYTHON_DISPLAY_ERROR_CLASSES for n in names):
        return "display"
    low = (message or "").lower()
    if any(p in low for p in config.PYTHON_DISPLAY_ERROR_MESSAGES):
        return "display"
    if framework_context(names, message):
        return "framework"
    rule = sandbox_rule(names, message, stderr)
    return rule[0] if rule else None


def sandbox_rule(names, message, stderr):
    """The first row of config.PYTHON_SANDBOX_RULES that matches, or None."""
    msg = (message or "").strip()
    for row in config.PYTHON_SANDBOX_RULES:
        _, _, classes, prefixes, markers = row
        if not any(n in classes for n in names):
            continue
        if prefixes is not None and not msg.startswith(prefixes):
            continue
        if markers is not None and not any(m in (stderr or "") for m in markers):
            continue
        return row
    return None


def framework_context(names, message):
    """True for a framework file run outside its project (config.PYTHON_FRAMEWORK_CONTEXT_*):
    a listed class in the MRO (or the traceback name), or a listed type with a listed message."""
    if any(n in config.PYTHON_FRAMEWORK_CONTEXT_CLASSES for n in names):
        return True
    msg = (message or "").strip()
    return any(n in config.PYTHON_FRAMEWORK_CONTEXT_MESSAGES
               and msg.startswith(config.PYTHON_FRAMEWORK_CONTEXT_MESSAGES[n]) for n in names)


NO_MODULE_RE = re.compile(r"No module named '([^']+)'")
RELATIVE_IMPORT_MARKERS = ("attempted relative import", "relative import beyond top-level package")


def env_error_subtype(detail, message, modinfo=None, local_names=None, local_check="none"):
    """(subtype, evidence) of an ENV_ERROR run (config.ENV_ERROR_SUBTYPES); (None, None) for
    other outcomes. detail: classify_run_detail's dict. message: the exception message.
    modinfo: the sandbox excepthook's ImportError record (name, stdlib, project_hits), or None.
    local_names: module / directory names found in the project (corpus files of the same
    repository); local_check: where those came from."""
    if detail.get("outcome") != "ENV_ERROR":
        return None, None
    if detail.get("env_rule") in ("display", "qt_display"):
        return "DISPLAY", {"rule": detail["env_rule"]}
    if detail.get("env_rule") == "framework":
        return "FRAMEWORK_CONTEXT", {"type": detail.get("type"), "message": (message or "")[:300]}
    by_rule = {r[0]: r[1] for r in config.PYTHON_SANDBOX_RULES}
    if detail.get("env_rule") in by_rule:
        return by_rule[detail["env_rule"]], {"rule": detail["env_rule"], "type": detail.get("type"),
                                             "message": (message or "")[:300]}
    names = list(detail.get("mro") or [detail.get("type") or ""])
    short = {n.rsplit(".", 1)[-1] if n.startswith("builtins.") else n for n in names}
    msg = message or ""
    if short & {"ImportError", "ModuleNotFoundError"}:
        mod = (modinfo or {}).get("name")
        if not mod:
            m = NO_MODULE_RE.search(msg)
            mod = m.group(1) if m else None
        ev = {"module": mod, "local_check": local_check}
        if any(k in msg for k in RELATIVE_IMPORT_MARKERS):
            return "MISSING_LOCAL", dict(ev, evidence="relative_import")
        if not mod:
            return "OTHER", dict(ev, evidence="import_error_without_module_name")
        top = mod.split(".")[0]
        if (modinfo or {}).get("project_hits"):
            return "MISSING_LOCAL", dict(ev, evidence="snapshot_file", hits=modinfo["project_hits"])
        if local_names and top in local_names:
            return "MISSING_LOCAL", dict(ev, evidence="corpus_file")
        if (modinfo or {}).get("stdlib"):
            return "OTHER", dict(ev, evidence="stdlib_module_missing")
        if "ModuleNotFoundError" not in short:
            return "OTHER", dict(ev, evidence="import_error_installed_module")
        if modinfo is None:
            return "OTHER", dict(ev, evidence="no_excepthook_record")     # stdlib membership unknown
        return "MISSING_THIRD_PARTY", dict(ev, evidence="not_stdlib_not_found_in_project")
    if detail.get("env_rule") == "package" or short & config.PYTHON_NETWORK_ERROR_CLASSES:
        return "NETWORK", {"classes": sorted(short & config.PYTHON_NETWORK_ERROR_CLASSES) or None,
                           "rule": detail.get("env_rule")}
    if any(p in msg.lower() for p in config.PYTHON_NETWORK_ERROR_MESSAGES):
        return "NETWORK", {"message": True}
    return "OTHER", {"type": detail.get("type")}


def local_module_names(repo_name, paths):
    """Module and directory names in the corpus paths of one repository (Python files: the
    file stem; every directory component). Empty for synthetic programs."""
    out = set()
    if repo_name in (None, "SYNTHETIC"):
        return out
    for p in paths:
        parts = [x for x in p.replace("\\", "/").split("/") if x]
        out.update(parts[:-1])
        if parts and parts[-1].endswith(".py"):
            out.add(parts[-1][:-3])
    return out


def oom_delta(text):
    """Memory kills during one Python run from the driver's "before after" counter line;
    None when the counter was not readable."""
    parts = (text or "").split()
    if len(parts) != 2 or not all(p.isdigit() for p in parts):
        return None
    return int(parts[1]) - int(parts[0])


def classify_run_detail(rc, ms, stderr, mro=None, oom_kills=None):
    """{outcome, type, mro, env_rule} of one run of a Python program on one input.
    oom_kills: memory kills in the container during this run (Phase 11.2): a run that did
    not exit normally and was not timed out while it rose is OUT_OF_MEMORY."""
    out = {"outcome": None, "type": None, "mro": mro or None, "env_rule": None, "oom_kills": oom_kills}
    if rc == 124 or (rc == 137 and ms is not None and ms >= config.DYNAMIC_EXEC_TIMEOUT_SECONDS * 1000):
        out["outcome"] = "TIMEOUT"
        return out
    if rc == 0:
        out["outcome"] = "OK"
        return out
    if oom_kills:
        out["outcome"] = config.OUT_OF_MEMORY
        return out
    exc, message = exception_line(stderr)
    if exc is not None:
        out["type"] = exc
        rule = env_error_rule(exc, mro, message, stderr)
        if rule:
            out.update(outcome="ENV_ERROR", env_rule=rule)
        elif exc.rsplit(".", 1)[-1] in config.PYTHON_INPUT_ERRORS:
            out["outcome"] = "INPUT_ERROR"
        else:
            out["outcome"] = "CRASH"
        return out
    if rc is not None and 128 < rc <= 128 + 64:
        out["type"] = f"signal:{rc - 128}"
        low = (stderr or "").lower()
        if any(m in low for m in config.PYTHON_QT_DISPLAY_SIGNAL_MESSAGES):
            out.update(outcome="ENV_ERROR", env_rule="qt_display")
        else:
            out["outcome"] = "CRASH"
        return out
    out["outcome"] = "EXIT_NONZERO"
    return out


def classify_python_run(rc, ms, stderr, mro=None):
    """(outcome, exception type) of one run of a Python program on one input."""
    d = classify_run_detail(rc, ms, stderr, mro)
    return d["outcome"], d["type"]




def python_status(outcomes):
    for status in config.PYTHON_STATUS_PRECEDENCE:
        if status in outcomes:
            return status
    return "NO_CRASH"


def interpret_python(files, row, n_inputs, local_names=None, local_check="none"):
    outcomes, excs, details, missing = [], {}, [], []
    for i in range(n_inputs):
        rc = _int(files, f"rc_{i}")
        if rc is None:
            missing.append(i)
            continue
        mro = None
        if f"exc_{i}" in files:
            try:
                parsed = json.loads(_text(files, f"exc_{i}"))
                if isinstance(parsed, list) and parsed and all(isinstance(n, str) for n in parsed):
                    mro = parsed
            except ValueError:
                mro = None          # unreadable: the traceback name is used instead
        d = classify_run_detail(rc, _int(files, f"ms_{i}"), _text(files, f"err_{i}"), mro,
                                oom_delta(_text(files, f"oom_{i}")))
        d.update(input=i, exit_code=rc)
        if d["outcome"] == "ENV_ERROR":
            modinfo = None
            if f"exc_{i}.mod" in files:
                try:
                    modinfo = json.loads(_text(files, f"exc_{i}.mod"))
                except ValueError:
                    modinfo = None
                if not isinstance(modinfo, dict):
                    modinfo = None
            sub, ev = env_error_subtype(d, exception_line(_text(files, f"err_{i}"))[1], modinfo,
                                        local_names, local_check)
            d.update(env_subtype=sub, env_evidence=ev)
        details.append(d)
        outcomes.append(d["outcome"])
        if d["type"]:
            excs[str(i)] = d["type"]
    if missing:
        row.update(exec_status="SANDBOX_ERROR", exec_error=f"driver recorded no result for input(s) {missing}")
        return row
    lines_cov = lines_tot = pct = None
    cov_status = "NO_DATA"
    if _int(files, "cov.rc") == 0 and "cov.json" in files:
        try:
            totals = json.loads(_text(files, "cov.json"))["totals"]
            lines_cov, lines_tot = int(totals["covered_lines"]), int(totals["num_statements"])
        except (ValueError, KeyError, TypeError):
            cov_status = "UNREADABLE"
        else:
            if lines_tot > 0 and 0 <= lines_cov <= lines_tot:
                pct = round(100.0 * lines_cov / lines_tot, 2)
                cov_status = "MEASURED"
            else:
                lines_cov = lines_tot = None
                cov_status = "NO_STATEMENTS"
    env_runs = [d for d in details if d["outcome"] == "ENV_ERROR"]
    if env_runs:
        row["env_error_subtype"] = env_runs[0]["env_subtype"]
        mods = sorted({(d.get("env_evidence") or {}).get("module") for d in env_runs} - {None})
        row["missing_modules"] = mods or None
    row.update(exec_status=python_status(outcomes), inputs_run=n_inputs,
               outcome_counts={o: outcomes.count(o) for o in sorted(set(outcomes))},
               exception_types=excs or None, lines_covered=lines_cov, lines_total=lines_tot,
               line_coverage_pct=pct, coverage_status=cov_status,
               exec_details={"outcomes": outcomes, "runs": details})
    return row


def python_context(db_path, pids):
    """{program_id: {"repo_name", "file_path", "raw_file_id", "local_names", "local_check"}} for
    Python programs: local_names from the corpus paths of the same repository (Phase 11.5a)."""
    if not pids:
        return {}
    conn = config.connect(db_path, read_only=True)
    marks = ",".join("?" * len(pids))
    rows = conn.execute(f"SELECT program_id, repo_name, file_path, raw_file_id FROM {config.ANALYSIS_SET} "
                        f"WHERE program_id IN ({marks})", list(pids)).fetchall()
    repos = sorted({r[1] for r in rows if r[1] not in (None, "SYNTHETIC")})
    paths = {}
    for i in range(0, len(repos), 500):
        chunk = repos[i:i + 500]
        for repo, path in conn.execute(f"SELECT repo_name, file_path FROM raw_files WHERE repo_name IN "
                                       f"({','.join('?' * len(chunk))})", chunk):
            paths.setdefault(repo, []).append(path)
    conn.close()
    snaps = project_snapshots([r[3] for r in rows])
    out = {}
    for pid, repo, path, rid in rows:
        ctx = {"repo_name": repo, "file_path": path, "raw_file_id": rid,
               "local_names": local_module_names(repo, paths.get(repo, [])),
               "local_check": "none" if repo in (None, "SYNTHETIC") else "corpus_files", "snapshot": snaps.get(rid)}
        if ctx["snapshot"]:
            ctx["local_check"] = "snapshot_" + ctx["snapshot"]["snapshot_type"].lower()
        out[pid] = ctx
    return out


def project_snapshots(raw_file_ids, staging_path=None, snapshot_dir=None):
    """{raw_file_id: {"snapshot_type", "archive", "sha256", "file_path"}} from the Phase 10
    staging database (snapshot_files joined to snapshots; FULL and PARTIAL only). Empty when
    no staging database exists. Exits when a recorded archive is missing or its SHA-256 differs."""
    import staging
    staging_path = staging_path or config.COLLECTION_STAGING_DB
    snapshot_dir = snapshot_dir or config.SNAPSHOT_DIR
    if not raw_file_ids or not os.path.exists(staging_path):
        return {}
    st = staging.connect_read_only(staging_path)
    if not st.execute("SELECT name FROM sqlite_master WHERE name='snapshot_files'").fetchone():
        st.close()
        return {}
    out = {}
    ids = sorted(set(raw_file_ids))
    for i in range(0, len(ids), 500):
        chunk = ids[i:i + 500]
        for rid, stype, rel, sha, fpath in st.execute(
                "SELECT sf.raw_file_id, s.snapshot_type, s.archive_path, s.archive_sha256, sf.file_path "
                "FROM snapshot_files sf JOIN snapshots s ON s.id = sf.snapshot_id "
                f"WHERE sf.snapshot_type IN ('FULL', 'PARTIAL') AND sf.raw_file_id IN ({','.join('?' * len(chunk))})",
                chunk):
            out[rid] = {"snapshot_type": stype, "archive": os.path.join(snapshot_dir, rel), "sha256": sha,
                        "file_path": fpath}
    st.close()
    for rid, snap in out.items():
        if not os.path.isfile(snap["archive"]):
            sys.exit(f"ERROR: snapshot archive of raw file {rid} missing: {snap['archive']}")
    return out


def read_snapshot(snap):
    """Archive bytes after checking the recorded SHA-256 (never unpacked here)."""
    import hashlib
    with open(snap["archive"], "rb") as f:
        data = f.read()
    if hashlib.sha256(data).hexdigest() != snap["sha256"]:
        raise RuntimeError(f"snapshot archive {snap['archive']} does not match its recorded SHA-256")
    return data


def analyse_python(pid, source, row, run_dir, image=None, context=None):
    inputs = config.DYNAMIC_SCRIPTED_INPUTS
    files = {"prog.py": source, ".covrc": COVERAGE_RC, ".sbsite/sitecustomize.py": EXC_HOOK}
    for i, data in enumerate(inputs):
        files[f"inputs/in_{i}"] = data
    row["exec_method"] = "scripted_execution"
    ctx = context or {}
    snap = ctx.get("snapshot")
    image = image or config.DYNAMIC_SANDBOX_IMAGE
    row["project_context"] = f"SNAPSHOT_{snap['snapshot_type']}" if snap else "NONE"
    if snap:
        # Phase 11.5c: the program's project folder importable, read-only, at sandbox.PROJECT_MOUNT
        root = sandbox.PROJECT_MOUNT
        folder = posixpath.dirname(posixpath.normpath(snap["file_path"]))
        extra = ([posixpath.join(root, folder)] if folder not in ("", ".") else []) + [root]
        try:
            archive = read_snapshot(snap)
            with sandbox.project_volume(archive, 1 if snap["snapshot_type"] == "FULL" else 0, image) as vol:
                r = sandbox.run_script(image, python_driver(len(inputs), extra), files,
                                       timeout=python_wall_timeout(len(inputs)), outputs=("res",),
                                       env=dict(config.PYTHON_HEADLESS_ENV, SB_PROJECT_ROOT=root),
                                       volumes=[(vol, root)])
        except (RuntimeError, OSError) as e:
            row.update(exec_status="SANDBOX_ERROR", exec_error=f"project snapshot: {e}"[:4000])
            return row
    else:
        r = sandbox.run_script(image, python_driver(len(inputs)), files,
                               timeout=python_wall_timeout(len(inputs)), outputs=("res",),
                               env=config.PYTHON_HEADLESS_ENV)
    if r.error or r.timed_out:
        row.update(exec_status="SANDBOX_ERROR", exec_error=f"sandbox: {r.error or 'driver exceeded its time limit'}")
        return row
    out_dir = os.path.join(run_dir, "python", pid)
    sandbox.write_outputs(r, out_dir, prefix="res")
    row["raw_path"] = fc.rel_results(out_dir)
    files = {k[len("res/"):]: v for k, v in r.files.items() if k.startswith("res/")}
    ctx = context or {}
    row = interpret_python(files, row, len(inputs), ctx.get("local_names"), ctx.get("local_check", "none"))
    if isinstance(row.get("exec_details"), dict):
        row["exec_details"]["memory"] = r.memory
    return row


# --------------------------------------------------------------------------- plan, store

# Builds of the C programs read by plan_programs (Phase 12), for main().
PLAN_BUILDS = {}

def plan_programs(db_path, languages, limit):
    """[(program_id, language, compile_status, source, action, reason)]; action is 'c',
    'python', 'NOT_RUNNABLE' or 'NOT_SUPPORTED'. Exits on Python rows that were never
    syntax-checked."""
    conn = config.connect(db_path, read_only=True)
    fc.require_view(conn, config.ANALYSIS_SET)
    allowed, refused, builds = fc.c_programs(conn, "fuzz") if "C" in languages else ([], [], {})
    runnable = {pid for pid, _ in allowed}
    refused = dict(refused)
    PLAN_BUILDS.clear()
    PLAN_BUILDS.update(builds)
    marks = ",".join("?" * len(languages))
    rows = conn.execute(f"SELECT program_id, language, compile_status, file_content FROM {config.ANALYSIS_SET} "
                        f"WHERE language IN ({marks}) ORDER BY language, program_id", languages).fetchall()
    scope = run_scope.scope_set(conn, limit)
    conn.close()
    plan, unchecked = [], []
    for pid, lang, cs, src in rows:
        if scope is not None and pid not in scope:
            continue
        if lang == "C":
            if pid in runnable:
                plan.append((pid, lang, cs, src, "c", None))
            else:
                plan.append((pid, lang, cs, src, "NOT_RUNNABLE", refused.get(pid, f"compile_status={cs}")))
        elif cs == config.SYNTAX_FAIL:
            plan.append((pid, lang, cs, src, "NOT_RUNNABLE", f"compile_status={cs}"))
        elif lang == "Python":
            if cs == SYNTAX_OK:
                plan.append((pid, lang, cs, src, "python", None))
            else:
                unchecked.append(f"{pid} ({cs})")
        else:
            plan.append((pid, lang, cs, src, "NOT_SUPPORTED", f"no dynamic step for {lang}"))
    if unchecked:
        sys.exit(f"ERROR: {len(unchecked)} Python program(s) have no syntax-check result "
                 f"(compile_status not {SYNTAX_OK} or {config.SYNTAX_FAIL}): {', '.join(unchecked[:20])}. "
                 f"Run scripts/compile_check.py first. Nothing was run.")
    return plan


def upsert(conn, row):
    data = dict(row)
    for k in ("outcome_counts", "exception_types", "crash_stacks", "dynamic_cwes", "unique_crash_hashes",
              "exec_details", "missing_modules", "fn_dynamic_cwes", "fn_crash_stacks", "fn_sanitizer_crash_functions",
              "fn_counts", "input_route_detail"):
        data[k] = fc.dumps(data.get(k))
    for k in COLUMNS:
        data.setdefault(k, None)
    for f in data.get("_functions") or []:
        fr = {c: f.get(c) for c in FUNCTION_COLUMNS}
        for k in ("params_json", "contract_json", "crash_stacks", "dynamic_cwes", "details"):
            fr[k] = fc.dumps(fr[k])
        conn.execute(f"INSERT OR REPLACE INTO dynamic_function_results ({', '.join(FUNCTION_COLUMNS)}) "
                     f"VALUES ({', '.join('?' * len(FUNCTION_COLUMNS))})", [fr[c] for c in FUNCTION_COLUMNS])
    cols = list(COLUMNS) + list(LEGACY_NULL)
    values = [data[c] for c in COLUMNS] + [None] * len(LEGACY_NULL)
    updates = ", ".join(f"{c} = excluded.{c}" for c in cols if c not in ("run_id", "program_id"))
    conn.execute(f"INSERT INTO dynamic_results ({', '.join(cols)}) VALUES ({', '.join('?' * len(cols))}) "
                 f"ON CONFLICT(run_id, program_id) DO UPDATE SET {updates}", values)
    conn.commit()


def preflight(languages, image=None, self_test=True):
    """Tool versions for the manifest, or exit 2. For C, the sanitizer start-up self-test
    (sandbox.require_sanitizer_self_test) must pass; its result is recorded."""
    image = image or config.DYNAMIC_SANDBOX_IMAGE
    ok, reason = sandbox.check(image)
    if not ok:
        print(f"ERROR: sandbox unavailable ({reason}). Corpus code is never compiled or run outside the "
              f"sandbox; nothing was run.", file=sys.stderr)
        sys.exit(2)
    tools = {"image": image, "base_image": (sandbox.image_info(image) or {}).get("base_image")}
    if "C" in languages:
        tools["afl-clang-fast"] = sandbox.tool_version(image, [config.DYNAMIC_C_CC, "--version"])
        tools["llvm-symbolizer"] = sandbox.tool_version(image, ["llvm-symbolizer", "--version"])
        if self_test:
            tools["sanitizer_self_test"] = sandbox.require_sanitizer_self_test("dynamic")
    if "Python" in languages:
        got = sandbox.require_dynamic_versions(image)        # Phase 11.4: exactly config's versions
        tools["python3"], tools["coverage"] = got["python3"], got["coverage"]
        # Phase 11, trial 2: the packages the sandbox provides (pip freeze), checked against the pins
        tools["python_packages"] = sandbox.require_python_packages(image)
        tools["python_requirements_file"] = os.path.relpath(config.DYNAMIC_PYTHON_REQUIREMENTS, config.REPO_ROOT)
        tools["python_not_installed"] = list(config.DYNAMIC_PYTHON_NOT_INSTALLED)
    return tools


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--db", default=config.CORPUS_DB)
    ap.add_argument("--language", choices=LANGUAGES + ("all",), default="all")
    ap.add_argument("--limit", type=int, help="first N programs per language by program_id (smoke test; "
                                              "the run is never complete)")
    ap.add_argument("--workers", type=int, default=2, help="programs run in parallel")
    ap.add_argument("--run-id", help="default: UTC start time, e.g. 20261208T101500Z")
    ap.add_argument("--fuzz-seconds", type=int, default=config.DYNAMIC_AFL_SECONDS, help="afl-fuzz -V")
    ap.add_argument("--seed-run", help="formal run whose KLEE seeds (klee_seed_prep.py) are used")
    run_scope.add_arguments(ap)
    a = ap.parse_args(argv)
    a.limit = run_scope.from_args(a, ap)
    if a.fuzz_seconds <= 0:
        sys.exit("ERROR: --fuzz-seconds must be positive.")

    sandbox.reset_stats()
    started = datetime.now(timezone.utc)
    run_id = a.run_id or started.strftime("%Y%m%dT%H%M%SZ")
    languages = LANGUAGES if a.language == "all" else (a.language,)
    if a.seed_run and not os.path.isdir(os.path.join(config.formal_run_dir(a.seed_run), "afl_seeds")):
        sys.exit(f"ERROR: no KLEE seeds for formal run {a.seed_run}; run klee_seed_prep.py first.")
    conn = config.connect(a.db)
    dc.require_tables(conn)
    if conn.execute("SELECT 1 FROM dynamic_runs WHERE run_id=?", (run_id,)).fetchone():
        sys.exit(f"ERROR: dynamic run {run_id} already exists; choose another --run-id.")
    plan = plan_programs(a.db, languages, a.limit)
    if not plan:
        sys.exit(f"ERROR: no programs of {', '.join(languages)} in {config.ANALYSIS_SET}.")
    to_run = [p for p in plan if p[4] in ("c", "python")]
    tools = preflight({p[1] for p in to_run}) if to_run else {}
    run_dir = config.dynamic_run_dir(run_id)
    if os.path.exists(run_dir):
        sys.exit(f"ERROR: {run_dir} already exists; choose another --run-id.")
    os.makedirs(run_dir)

    conn.execute("INSERT INTO dynamic_runs (run_id, started_at, languages, limit_n, fuzz_seconds, complete) "
                 "VALUES (?,?,?,?,?,0)", (run_id, started.isoformat(), json.dumps(list(languages)), a.limit,
                                          a.fuzz_seconds))
    conn.commit()
    print(f"Dynamic run {run_id}: {len(to_run)} program(s) to execute "
          f"({sum(1 for p in to_run if p[4] == 'c')} C with AFL++ for {a.fuzz_seconds} s, "
          f"{sum(1 for p in to_run if p[4] == 'python')} Python scripted), "
          f"{len(plan) - len(to_run)} not executed")
    for k, v in tools.items():
        print(f"  {k:<16} {v}")

    counts = {}

    def record(row):
        upsert(conn, row)
        key = (row["language"], row["exec_status"])
        counts[key] = counts.get(key, 0) + 1

    for pid, lang, cs, _src, action, reason in plan:
        if action in ("NOT_RUNNABLE", "NOT_SUPPORTED"):
            record(dict(new_row(pid, lang, cs, run_id), exec_status=action, exec_error=reason,
                        coverage_status="NOT_RUN"))

    py_context = python_context(a.db, [p[0] for p in to_run if p[4] == "python"])

    builds = {p[0]: PLAN_BUILDS[p[0]] for p in to_run if p[4] == "c" and p[0] in PLAN_BUILDS}

    def work(item):
        pid, lang, cs, src, action, _ = item
        row = new_row(pid, lang, cs, run_id)
        if action == "c":
            return analyse_c(pid, src or "", row, run_dir, a.fuzz_seconds, a.seed_run, build=builds.get(pid))
        return analyse_python(pid, src or "", row, run_dir, context=py_context.get(pid))

    with c_build.header_mount(list(builds.values()), use="fuzz"):
        with ThreadPoolExecutor(max_workers=max(1, a.workers)) as ex:
            futures = [ex.submit(work, item) for item in to_run]
            for i, fut in enumerate(as_completed(futures), 1):
                record(fut.result())
                if i % 25 == 0 or i == len(futures):
                    print(f"  {i}/{len(futures)} executed")

    sandbox_errors = sum(v for (lang, st), v in counts.items() if st == "SANDBOX_ERROR")
    budget = sandbox.report_budget("dynamic")
    complete = int(a.limit is None and set(languages) == set(LANGUAGES) and budget["ok"])
    finished = datetime.now(timezone.utc)
    manifest_path = os.path.join(run_dir, "manifest.json")
    by_lang = {}
    for (lang, st), v in sorted(counts.items()):
        by_lang.setdefault(lang, {})[st] = v
    manifest = {
        "run_id": run_id, "step": "dynamic", "database": os.path.abspath(a.db),
        "started_at": started.isoformat(), "finished_at": finished.isoformat(),
        "languages": list(languages), "limit": a.limit, "scope": run_scope.describe(a.limit), "complete": bool(complete),
        "seed_run": a.seed_run, "tools": tools, "status_counts": by_lang, "sandbox_errors": sandbox_errors,
        # Phase 11.5c: Python programs run with their project snapshot importable (read-only)
        "python_project_snapshots": {"staging_db": config.COLLECTION_STAGING_DB,
                                     "staging_db_found": os.path.exists(config.COLLECTION_STAGING_DB),
                                     "programs_with_snapshot": sum(1 for c in py_context.values() if c["snapshot"]),
                                     "programs": len(py_context)},
        "sandbox": budget,
        # Phase 9 decision: not executed (dynamic pillar NOT_RUN), counted on its own
        "unexplained_signal_not_executed": by_lang.get("C", {}).get("UNEXPLAINED_SIGNAL", 0),
        "config": {"DYNAMIC_AFL_SECONDS": a.fuzz_seconds,
                   "DYNAMIC_AFL_EXEC_TIMEOUT_MS": config.DYNAMIC_AFL_EXEC_TIMEOUT_MS,
                   "DYNAMIC_EXEC_TIMEOUT_SECONDS": config.DYNAMIC_EXEC_TIMEOUT_SECONDS,
                   "DYNAMIC_C_CC": config.DYNAMIC_C_CC, "DYNAMIC_C_CFLAGS": config.DYNAMIC_C_CFLAGS,
                   "DYNAMIC_AFL_ENV": config.DYNAMIC_AFL_ENV, "DYNAMIC_REPLAY_ENV": config.DYNAMIC_REPLAY_ENV,
                   "DYNAMIC_MAX_REPLAY_CRASHES": config.DYNAMIC_MAX_REPLAY_CRASHES,
                   "DYNAMIC_MAX_REPLAY_HANGS": config.DYNAMIC_MAX_REPLAY_HANGS,
                   "CRASH_STACK_FRAMES": config.CRASH_STACK_FRAMES,
                   "DYNAMIC_COV_CC": config.DYNAMIC_COV_CC, "DYNAMIC_COV_CFLAGS": config.DYNAMIC_COV_CFLAGS,
                   "DYNAMIC_COV_EXEC_TIMEOUT_SECONDS": config.DYNAMIC_COV_EXEC_TIMEOUT_SECONDS,
                   "DYNAMIC_COV_REPLAY_BUDGET_SECONDS": config.DYNAMIC_COV_REPLAY_BUDGET_SECONDS,
                   "DYNAMIC_SCRIPTED_INPUTS": [x.decode("latin-1") for x in config.DYNAMIC_SCRIPTED_INPUTS],
                   "PYTHON_HEADLESS_ENV": config.PYTHON_HEADLESS_ENV,
                   "SANDBOX_LIMITS": config.SANDBOX_LIMITS, "SANDBOX_USER": config.SANDBOX_USER},
    }
    with open(manifest_path, "w") as f:
        json.dump(manifest, f, indent=2)
    conn.execute("UPDATE dynamic_runs SET finished_at=?, complete=?, manifest_path=? WHERE run_id=?",
                 (finished.isoformat(), complete, fc.rel_results(manifest_path), run_id))
    conn.commit()
    conn.close()

    for lang in languages:
        c = by_lang.get(lang, {})
        print(f"{lang}: " + (", ".join(f"{k}={v}" for k, v in sorted(c.items())) or "no programs"))
    if "C" in languages:
        print(f"C UNEXPLAINED_SIGNAL (bare signal on every re-run; not executed, dynamic pillar NOT_RUN): "
              f"{manifest['unexplained_signal_not_executed']}")
    for lang in ("Python", "JavaScript"):
        if lang in languages:
            print(f"{lang} NOT_RUNNABLE (compile_status {config.SYNTAX_FAIL}, not executed): "
                  f"{by_lang.get(lang, {}).get('NOT_RUNNABLE', 0)}")
    print(f"Run complete (used by readers by default): {'yes' if complete else 'no'}")
    print(f"Manifest: {manifest_path}")
    if sandbox_errors:
        print(f"The sandbox failed for {sandbox_errors} program(s) after a retry (exec_status SANDBOX_ERROR).",
              file=sys.stderr)
    return 0 if budget["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
