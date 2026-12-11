#!/usr/bin/env python3
"""
formal_summary.py - counts per status for the current formal run.

  python3 scripts/formal_summary.py [--db PATH]

Every number is a count of formal_results / formal_function_results rows of the
run; each comes with its denominator. Every number is given twice: for programs
analysed as a whole (formal flag = formal_flag) and for all programs including files
without main analysed per function (formal flag = formal_flag OR formal_function_flag). Nothing is estimated: a step that has not
run is reported as "not run" (NULL), never as zero.

Writes results/formal/<run_id>/formal_summary.json and a copy at
results/formal_summary.json (read by generate_final_result_doc.py).
"""
import argparse
import json
import os
import re
import shutil
import sqlite3
from collections import Counter

import c_build
import config
import formal_common as fc

# "CODE: ...", "<function>: CODE: ..." and several of these joined by "; " (function-level replay)
_REASON_CODE = re.compile(r"(?:^|; )(?:[A-Za-z_][A-Za-z0-9_]*: )?([A-Z][A-Z0-9_]+):")


def harness_error_categories(reason):
    """Categories (config.REPLAY_HARNESS_ERROR_CODES) of one HARNESS_ERROR reason, each once,
    never a function name. A program whose functions failed for different reasons has several;
    "no SAT function" is NO_SAT_FUNCTION; a reason without a known code is OTHER."""
    text = reason or ""
    found = sorted({m.group(1) for m in _REASON_CODE.finditer(text)
                    if m.group(1) in config.REPLAY_HARNESS_ERROR_CODES})
    if found:
        return found
    return ["NO_SAT_FUNCTION"] if text.strip() == "no SAT function" else ["OTHER"]


def _adapted(details_json):
    return fc.input_adapted(fc.loads(details_json))


def _kinds(details_json):
    return fc.adaptation_kinds(fc.loads(details_json))


# replay_inputs.ADAPTATION_KINDS (not imported: replay_inputs needs c_functions)
ADAPTATION_KINDS = ("whitespace_replaced", "empty_filled", "after_nul_dropped")


def _counts(rows):
    return dict(sorted(Counter("NULL (not run)" if r is None else r for r in rows).items()))


VIEWS = {
    "whole_program": "programs analysed as a whole (cbmc_entry 'main', plus NOT_RUN); "
                     "formal flag = formal_flag",
    "whole_program_plus_functions": "all C programs, including files without main analysed per "
                                    "function; formal flag = formal_flag OR formal_function_flag",
}


def _section(rows, fn_rows, view):
    """Every formal number over one set of programs."""
    if view == "whole_program":
        rows = [r for r in rows if r["cbmc_entry"] != "functions"]
        fn_rows = []
    flagged = [r for r in rows if r["formal_flag"] == 1
               or (view != "whole_program" and r["formal_function_flag"] == 1)]
    sat = [r for r in rows if r["cbmc_status"] == "SAT"]
    unsat = [r for r in rows if r["cbmc_status"] == "UNSAT_BOUNDED"]
    prop = Counter(c for r in sat for c in (fc.loads(r["property_type"]) or []))
    cwes = Counter(c for r in sat for c in (fc.loads(r["cbmc_cwes"]) or []))
    unmapped = sum(1 for r in sat for f in (fc.loads(r["cbmc_failures"]) or [])
                   if f.get("class") != "assertion" and f.get("cwe_source") is None)
    analysed = [r for r in rows if r["cbmc_status"] != "NOT_RUN"]
    klee_done = [r for r in analysed if r["klee_error"] is not None]
    err_kinds = Counter(k for r in klee_done for k in set(fc.loads(r["klee_error"]) or []))
    tests = [r["klee_test_cases"] for r in analysed if r["klee_test_cases"] is not None]
    paths = [r["klee_paths_explored"] for r in analysed if r["klee_paths_explored"] is not None]
    reasons = Counter(c for r in sat if r["asan_harness_result"] == "HARNESS_ERROR"
                      for c in harness_error_categories(r["not_confirmed_reason"]))
    adapted = [r for r in sat if _adapted(r["replay_details"])]
    fn_adapted = [r for r in fn_rows if r[0] == "SAT" and _adapted(r[3])]
    return {
        "programs": len(rows),
        "denominator": VIEWS[view],
        "cbmc": {
            "status_counts": _counts(r["cbmc_status"] for r in rows),
            "formally_flagged_programs": len(flagged),
            "sat_programs": len(sat),
            "assertion_only_programs": sum(1 for r in rows if r["cbmc_status"] == "ASSERTION_ONLY"),
            "sat_programs_per_failing_property_class": dict(sorted(prop.items())),
            "sat_programs_per_cwe": dict(sorted(cwes.items())),
            "unmapped_failures_in_sat_programs": unmapped,
            "unsat_bounded_programs": len(unsat),
            "unsat_bounded_unwinding_complete": _counts(
                {1: "complete", 0: "bound does not cover every loop"}.get(r["cbmc_unwinding_complete"])
                for r in unsat),
            "functions_analysed": len(fn_rows),
            "function_status_counts": _counts(r[0] for r in fn_rows),
        },
        "klee": {
            "status_counts": _counts(r["klee_status"] for r in analysed),
            "programs_with_finished_klee_run": len(klee_done),
            "programs_per_error_kind": dict(sorted(err_kinds.items())),
            "programs_with_any_error": sum(1 for r in klee_done if fc.loads(r["klee_error"])),
            "test_cases_total": sum(tests) if tests else None,
            "test_cases_measured_programs": len(tests),
            "paths_completed_total": sum(paths) if paths else None,
            "paths_measured_programs": len(paths),
            "function_harness_status_counts": _counts(r[1] for r in fn_rows),
        },
        "replay": {
            "denominator": "SAT programs of this view",
            "result_counts": _counts(r["asan_harness_result"] for r in sat),
            "harness_error_reasons": dict(reasons.most_common()),
            "harness_error_reasons_note": "SAT programs per reason category (config.REPLAY_HARNESS_ERROR_CODES); "
                                          "a program whose functions failed for different reasons counts once "
                                          "under each",
            "function_result_counts": _counts(r[2] for r in fn_rows if r[0] == "SAT"),
            "adapted_input": {
                "denominator": "SAT programs (functions) of this view whose replay stdin holds a scanf %s "
                               "value adapted from CBMC's choice (replay_inputs.py); also in result_counts",
                "programs": len(adapted),
                "result_counts": _counts(r["asan_harness_result"] for r in adapted),
                "functions": len(fn_adapted),
                "function_result_counts": _counts(r[2] for r in fn_adapted),
                "by_kind": {k: {"programs": sum(1 for r in adapted if k in _kinds(r["replay_details"])),
                                "result_counts": _counts(r["asan_harness_result"] for r in adapted
                                                         if k in _kinds(r["replay_details"])),
                                "functions": sum(1 for r in fn_adapted if k in _kinds(r[3])),
                                "function_result_counts": _counts(r[2] for r in fn_adapted if k in _kinds(r[3]))}
                            for k in ADAPTATION_KINDS},
                "note": "a replay with several kinds is counted under each of them",
            },
            "trace_input_result_counts": _counts(r["asan_harness_result"] for r in sat
                                                 if not _adapted(r["replay_details"])),
        },
        "klee_replay": {
            "denominator": "programs of this view analysed by CBMC",
            "result_counts": _counts(r["klee_replay_result"] for r in analysed),
        },
    }


def compute(conn):
    run_id = fc.current_run(conn)
    conn.row_factory = sqlite3.Row
    rows = conn.execute(
        "SELECT program_id, cbmc_status, cbmc_entry, cbmc_unwinding_complete, property_type, cbmc_cwes, "
        "cbmc_failures, formal_flag, formal_function_flag, klee_status, klee_error, klee_test_cases, "
        "klee_paths_explored, asan_harness_result, not_confirmed_reason, klee_replay_result, replay_details "
        "FROM formal_results WHERE run_id=? ORDER BY program_id", (run_id,)).fetchall()
    conn.row_factory = None
    fn_rows = conn.execute("SELECT cbmc_status, klee_status, replay_result, replay_details FROM formal_function_results "
                           "WHERE run_id=?", (run_id,)).fetchall()
    per_prog = conn.execute(
        "SELECT program_id, COUNT(*), SUM(cbmc_status = ?) FROM formal_function_results WHERE run_id=? "
        "GROUP BY program_id", (config.CBMC_FN_SKIPPED_STATUS, run_id)).fetchall()
    function_cap = {
        "CBMC_FN_MAX_FUNCTIONS": config.CBMC_FN_MAX_FUNCTIONS,
        "note": f"function-level CBMC analyses the first {config.CBMC_FN_MAX_FUNCTIONS} functions of a file in "
                f"source order; the others are {config.CBMC_FN_SKIPPED_STATUS} (not analysed, not a tool error)",
        "programs_analysed_per_function": len(per_prog),
        "functions_listed": sum(n for _, n, _ in per_prog),
        "functions_analysed": sum(n - (k or 0) for _, n, k in per_prog),
        "functions_skipped": sum(k or 0 for _, _, k in per_prog),
        "programs_over_cap": sum(1 for _, _, k in per_prog if k),
        "cleared_rule": "a program over the cap is never CLEARED in the plus-functions view (formal pillar "
                        "incomplete); a SAT function or a confirmed crash still counts. A function that is "
                        "TIMEOUT, OUT_OF_MEMORY, OBJECT_LIMIT or TOOL_ERROR also prevents CLEARED.",
        "klee": "KLEE runs only the functions CBMC analysed; the others get klee_status "
                f"{config.CBMC_FN_SKIPPED_STATUS}",
    }
    return {
        "run_id": run_id,
        "c_programs_in_analysis_set": len(rows),
        "function_cap": function_cap,
        "note": "UNSAT_BOUNDED means no violation within the unwind bound "
                f"({config.CBMC_UNWIND}); it is not a proof of safety. ASSERTION_ONLY: only the "
                "program's own assertions fail; never a formal flag. Per-function SAT comes from "
                "unconstrained parameters and is reported only in the second view.",
        **{view: _section(rows, fn_rows, view) for view in VIEWS},
        # Phase 12: results per build tier of the toolchain each tool uses (config.C_TIER_USES)
        "by_build_tier": {
            "cbmc_status_by_gcc11_tier": c_build.breakdown(conn, {r["program_id"]: r["cbmc_status"] for r in rows},
                                                           config.C_TIER_USES["cbmc"][0]),
            "klee_status_by_clang13_tier": c_build.breakdown(conn, {r["program_id"]: r["klee_status"] for r in rows},
                                                             config.C_TIER_USES["klee"][0]),
            "replay_result_by_gcc11_tier": c_build.breakdown(
                conn, {r["program_id"]: r["asan_harness_result"] for r in rows if r["cbmc_status"] == "SAT"},
                config.C_TIER_USES["replay"][0]),
        },
    }


def print_summary(s):
    print(f"=== Formal run {s['run_id']}: {s['c_programs_in_analysis_set']} C programs in analysis_set ===")
    fc_ = s["function_cap"]
    print(f"Function-level CBMC (cap {fc_['CBMC_FN_MAX_FUNCTIONS']} per file): {fc_['programs_analysed_per_function']} "
          f"programs; functions listed {fc_['functions_listed']}, analysed {fc_['functions_analysed']}, skipped over "
          f"the cap {fc_['functions_skipped']} ({fc_['programs_over_cap']} programs over the cap, never CLEARED in the "
          f"plus-functions view; KLEE skips the same functions)")
    for view in VIEWS:
        v = s[view]
        print(f"\n--- {view}: {v['programs']} programs ({v['denominator']}) ---")
        for section, keys in (("cbmc", ("status_counts", "formally_flagged_programs",
                                        "sat_programs_per_failing_property_class", "sat_programs_per_cwe",
                                        "unsat_bounded_unwinding_complete", "function_status_counts")),
                              ("klee", ("status_counts", "programs_per_error_kind", "test_cases_total",
                                        "paths_completed_total")),
                              ("replay", ("result_counts", "harness_error_reasons", "adapted_input",
                                          "trace_input_result_counts")),
                              ("klee_replay", ("result_counts",))):
            print(f"{section.upper()}")
            for k in keys:
                print(f"  {k}: {v[section][k]}")
    for k, v in s["by_build_tier"].items():
        print(f"BY BUILD TIER {k}: {v}")
    print(f"\n{s['note']}")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--db", default=config.CORPUS_DB)
    a = ap.parse_args(argv)
    conn = config.connect(a.db, read_only=True)
    s = compute(conn)
    conn.close()
    print_summary(s)
    path = os.path.join(config.formal_run_dir(s["run_id"]), "formal_summary.json")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        json.dump(s, f, indent=2)
    shutil.copyfile(path, config.results_path("formal_summary.json"))
    print(f"\nSaved {path} (copy: {config.results_path('formal_summary.json', make_dirs=False)})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
