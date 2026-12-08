#!/usr/bin/env python3
"""
formal_summary.py - counts per status for the current formal run.

  python3 scripts/formal_summary.py [--db PATH]

Every number is a count of formal_results / formal_function_results rows of the
run; each comes with its denominator. Nothing is estimated: a step that has not
run is reported as "not run" (NULL), never as zero.

Writes results/formal/<run_id>/formal_summary.json and a copy at
results/formal_summary.json (read by generate_final_result_doc.py).
"""
import argparse
import json
import os
import shutil
from collections import Counter

import config
import formal_common as fc


def _counts(rows):
    return dict(sorted(Counter("NULL (not run)" if r is None else r for r in rows).items()))


def compute(conn):
    run_id = fc.current_run(conn)
    rows = conn.execute(
        "SELECT program_id, cbmc_status, cbmc_entry, cbmc_unwinding_complete, property_type, "
        "klee_status, klee_error, klee_test_cases, klee_paths_explored, asan_harness_result, not_confirmed_reason "
        "FROM formal_results WHERE run_id=? ORDER BY program_id", (run_id,)).fetchall()
    fn_rows = conn.execute("SELECT cbmc_status, klee_status, replay_result FROM formal_function_results "
                           "WHERE run_id=?", (run_id,)).fetchall()

    c_programs = len(rows)
    sat = [r for r in rows if r[1] == "SAT"]
    unsat = [r for r in rows if r[1] == "UNSAT_BOUNDED"]
    prop = Counter(c for r in sat for c in (fc.loads(r[4]) or []))
    klee_ok = [r for r in rows if r[5] == "OK"]
    klee_with_errors = [r for r in rows if r[6] is not None]
    err_kinds = Counter(k for r in klee_with_errors for k in set(fc.loads(r[6]) or []))
    tests = [r[7] for r in rows if r[7] is not None]
    paths = [r[8] for r in rows if r[8] is not None]
    reasons = Counter((r[10] or "").split(":")[0][:120] for r in sat if r[9] == "HARNESS_ERROR")

    return {
        "run_id": run_id,
        "c_programs_in_analysis_set": c_programs,
        "cbmc": {
            "status_counts": _counts(r[1] for r in rows),
            "denominator": "C programs of analysis_set (NOT_RUN = not in analysis_set_c_runnable)",
            "entry_counts": _counts(r[2] for r in rows if r[1] != "NOT_RUN"),
            "sat_programs": len(sat),
            "sat_programs_per_failing_property_class": dict(sorted(prop.items())),
            "unsat_bounded_programs": len(unsat),
            "unsat_bounded_unwinding_complete": _counts(
                {1: "complete", 0: "bound does not cover every loop"}.get(r[3]) for r in unsat),
            "functions_analysed": len(fn_rows),
            "function_status_counts": _counts(r[0] for r in fn_rows),
            "note": "UNSAT_BOUNDED means no violation within the unwind bound "
                    f"({config.CBMC_UNWIND}); it is not a proof of safety.",
        },
        "klee": {
            "status_counts": _counts(r[5] for r in rows if r[1] != "NOT_RUN"),
            "denominator": "C programs of analysis_set_c_runnable",
            "programs_with_finished_klee_run": len(klee_with_errors),
            "programs_ok": len(klee_ok),
            "programs_per_error_kind": dict(sorted(err_kinds.items())),
            "programs_with_any_error": sum(1 for r in klee_with_errors if fc.loads(r[6])),
            "test_cases_total": sum(tests) if tests else None,
            "test_cases_measured_programs": len(tests),
            "paths_completed_total": sum(paths) if paths else None,
            "paths_measured_programs": len(paths),
            "function_harness_status_counts": _counts(r[1] for r in fn_rows),
        },
        "replay": {
            "result_counts": _counts(r[9] for r in sat),
            "denominator": "SAT programs",
            "harness_error_reasons": dict(reasons.most_common()),
            "function_result_counts": _counts(r[2] for r in fn_rows if r[0] == "SAT"),
        },
    }


def print_summary(s):
    print(f"=== Formal run {s['run_id']}: {s['c_programs_in_analysis_set']} C programs in analysis_set ===")
    for section, keys in (("cbmc", ("status_counts", "entry_counts", "sat_programs_per_failing_property_class",
                                    "unsat_bounded_unwinding_complete", "function_status_counts")),
                          ("klee", ("status_counts", "programs_per_error_kind", "test_cases_total",
                                    "paths_completed_total")),
                          ("replay", ("result_counts", "harness_error_reasons"))):
        print(f"\n{section.upper()}")
        for k in keys:
            print(f"  {k}: {s[section][k]}")
    print(f"\n{s['cbmc']['note']}")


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
