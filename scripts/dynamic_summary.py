#!/usr/bin/env python3
"""
dynamic_summary.py - summary of one dynamic run (run_dynamic.py). Reads the database
only; runs nothing and writes no table.

  python3 scripts/dynamic_summary.py [--db PATH] [--run-id ID]

Run: --run-id, else the newest complete run in dynamic_runs.
Per language (never pooled across languages):
  * count of every exec_status, including NOT_RUNNABLE (C: not compilable; Python /
    JavaScript: compile_status SYNTAX_FAIL), NOT_SUPPORTED and SANDBOX_ERROR;
  * executed = programs whose status is in config.DYNAMIC_EXECUTED[language]: the only
    denominator of a rate. crash_rate_pct = CRASH / executed; timeout_rate_pct =
    TIMEOUT / executed. Build failures, missing entry points, fuzzing errors, Python
    environment / input errors are counted separately, never as crashes. Python
    ENV_ERROR programs did not really run: they are not executed (not in any
    denominator) and are counted in env_error / env_error_not_executed, broken down by
    exception type and by the config rule that matched (mro, name, package, display).
  * C: de-duplicated crash stacks; CWE distribution = number of crashing programs with
    at least one stack of that CWE (mapped CWEs only; unmapped sanitizer error types
    are listed apart); source coverage of prog.c (llvm-cov: line, branch, region,
    function) with the replay counts (queue inputs used / skipped because they crashed
    or timed out); AFL++ edge coverage as a secondary measure labelled fuzzer map
    entries. Python: exception types of CRASH programs; line coverage.
  * analysis_set programs of the language that have no row in this run.
Each breakdown is also given per attributed_tool.

Writes results/dynamic/<run_id>/dynamic_summary.json, dynamic_summary.csv
(language x attributed_tool) and dynamic_cwe_breakdown.csv, and copies them to
results/ (read by generate_final_result_doc.py and list_all_outputs.py).
"""
import argparse
import csv
import json
import os
import shutil
import sqlite3
import sys

import c_build
import config
import dynamic_common as dc
import formal_common as fc
import model_verification
import metrics

STATUS_ORDER = ("CRASH", "UNEXPLAINED_SIGNAL", "TIMEOUT", "NO_CRASH", "OUT_OF_MEMORY", "ENV_ERROR", "INPUT_ERROR", "EXIT_NONZERO", "FUZZ_ERROR",
                "BUILD_FAILED", "NO_ENTRY_POINT", "NOT_RUNNABLE", "NOT_SUPPORTED", "SANDBOX_ERROR")


def _status_key(status):
    return (STATUS_ORDER.index(status) if status in STATUS_ORDER else len(STATUS_ORDER), status)


rate = metrics.rate


def percentile(sorted_vals, p):
    """Linear interpolation between closest ranks (numpy's default method)."""
    k = (len(sorted_vals) - 1) * p / 100.0
    lo = int(k)
    hi = min(lo + 1, len(sorted_vals) - 1)
    return sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * (k - lo)


def stats(values):
    vals = sorted(v for v in values if v is not None)
    if not vals:
        return {"n": 0, "mean": None, "median": None, "q25": None, "q75": None}
    return {"n": len(vals), "mean": round(sum(vals) / len(vals), 2), "median": round(percentile(vals, 50), 2),
            "q25": round(percentile(vals, 25), 2), "q75": round(percentile(vals, 75), 2)}


def block(rows, language):
    """Summary of the rows of one language (optionally of one attributed_tool)."""
    status = {}
    for r in rows:
        status[r["exec_status"]] = status.get(r["exec_status"], 0) + 1
    cr = metrics.crash_rate([r["exec_status"] for r in rows], language)
    executed = cr["executed"] if cr else 0
    crash = status.get("CRASH", 0)
    out = {
        "programs": len(rows),
        "status_counts": {s: status[s] for s in sorted(status, key=_status_key)},
        "executed": executed,
        "crashed": crash,
        "crash_rate_pct": cr["rate_pct"] if cr else None,
        "timed_out": status.get("TIMEOUT", 0),
        "timeout_rate_pct": rate(status.get("TIMEOUT", 0), executed),
        "not_runnable": status.get("NOT_RUNNABLE", 0),
    }
    if language == "C":
        stacks = [s for r in rows for s in (fc.loads(r["crash_stacks"]) or [])]
        cwe_programs, unmapped = {}, {}
        for r in rows:
            prog_stacks = fc.loads(r["crash_stacks"]) or []
            for c in sorted({c for s in prog_stacks for c in s["cwes"] if c != config.UNMAPPED_CWE}):
                cwe_programs[c] = cwe_programs.get(c, 0) + 1
            for et in sorted({et for s in prog_stacks if config.UNMAPPED_CWE in s["cwes"] for et in s["error_types"]}):
                unmapped[et] = unmapped.get(et, 0) + 1
        out.update(
            build_failed=status.get("BUILD_FAILED", 0), no_entry_point=status.get("NO_ENTRY_POINT", 0),
            fuzz_error=status.get("FUZZ_ERROR", 0), unique_crash_stacks=len(stacks),
            cwe_programs=dict(sorted(cwe_programs.items())), unmapped_error_type_programs=dict(sorted(unmapped.items())),
            line_coverage_pct=stats(r["line_coverage_pct"] for r in rows),
            branch_coverage_pct=stats(r["branch_coverage_pct"] for r in rows),
            region_coverage_pct=stats(r["region_coverage_pct"] for r in rows),
            function_coverage_pct=stats(r["function_coverage_pct"] for r in rows),
            coverage_status_counts=_counts(r["coverage_status"] for r in rows),
            coverage_replay=_replay_totals(rows),
            # secondary: AFL++ fuzzer map entries, not the coverage measure
            fuzzer_map_entries_pct=stats(r["edge_coverage_pct"] for r in rows),
            fuzzer_map_entries_hit=stats(r["edges_hit"] for r in rows),
            fuzzer_map_status_counts=_counts((fc.loads(r["exec_details"]) or {}).get("fuzzer_map_status")
                                             for r in rows),
            time_to_first_crash_seconds=stats(r["time_to_first_crash_seconds"] for r in rows))
    elif language == "Python":
        env_err = status.get("ENV_ERROR", 0)
        exc, env_exc, env_rules = {}, {}, {}
        for r in rows:
            types = sorted(set((fc.loads(r["exception_types"]) or {}).values()))
            if r["exec_status"] == "CRASH":
                for t in types:
                    exc[t] = exc.get(t, 0) + 1
            elif r["exec_status"] == "ENV_ERROR":
                runs = (fc.loads(r["exec_details"]) or {}).get("runs", [])
                for t in sorted({x["type"] for x in runs if x.get("outcome") == "ENV_ERROR"}):
                    env_exc[t] = env_exc.get(t, 0) + 1
                for rule in sorted({x["env_rule"] for x in runs if x.get("outcome") == "ENV_ERROR"}):
                    env_rules[rule] = env_rules.get(rule, 0) + 1
        # Phase 11.5a: ENV_ERROR subtypes (programs), how MISSING_THIRD_PARTY was checked for
        # project modules, and the most frequent missing modules per subtype
        env_rows = [r for r in rows if r["exec_status"] == "ENV_ERROR"]
        subtype_programs = {k: 0 for k in config.ENV_ERROR_SUBTYPES}
        third_party_check, modules = {}, {}
        for r in env_rows:
            sub = r.get("env_error_subtype")
            subtype_programs[sub or "NOT_RECORDED"] = subtype_programs.get(sub or "NOT_RECORDED", 0) + 1
            runs = [x for x in (fc.loads(r["exec_details"]) or {}).get("runs", []) if x.get("outcome") == "ENV_ERROR"]
            first = (runs[0].get("env_evidence") or {}) if runs else {}
            if sub == "MISSING_THIRD_PARTY":
                chk = first.get("local_check") or "not_recorded"
                third_party_check[chk] = third_party_check.get(chk, 0) + 1
            if sub in ("MISSING_THIRD_PARTY", "MISSING_LOCAL"):
                for m in fc.loads(r.get("missing_modules")) or []:
                    top = m.split(".")[0]
                    modules.setdefault(sub, {})[top] = modules.setdefault(sub, {}).get(top, 0) + 1
        out.update(
            env_error_subtype_programs=subtype_programs,
            missing_third_party_local_check=dict(sorted(third_party_check.items())),
            missing_module_programs={k: dict(sorted(v.items(), key=lambda kv: (-kv[1], kv[0])))
                                     for k, v in sorted(modules.items())},
            env_error=env_err, input_error=status.get("INPUT_ERROR", 0), exit_nonzero=status.get("EXIT_NONZERO", 0),
            env_error_not_executed=cr["env_error_not_executed"],
            crash_exception_type_programs=dict(sorted(exc.items())),
            env_error_exception_type_programs=dict(sorted(env_exc.items())),
            env_error_rule_programs=dict(sorted(env_rules.items())),
            line_coverage_pct=stats(r["line_coverage_pct"] for r in rows),
            coverage_status_counts=_counts(r["coverage_status"] for r in rows))
    return out


def _replay_totals(rows):
    """Sum of exec_details.coverage_replay counts (C source-coverage replay): inputs
    replayed, used, and skipped because they crashed or timed out."""
    out = {}
    for r in rows:
        rep = (fc.loads(r["exec_details"]) or {}).get("coverage_replay") or {}
        for k, v in rep.items():
            if isinstance(v, int) and not isinstance(v, bool):
                out[k] = out.get(k, 0) + v
    return out


def _counts(values):
    out = {}
    for v in values:
        key = v if v is not None else "NULL"
        out[key] = out.get(key, 0) + 1
    return dict(sorted(out.items()))


def function_level(rows, fn_rows):
    """Phase 13 A: counts of the function-level fuzzing of C programs without main."""
    fuzzed = [f for f in fn_rows if f["fuzzable"] and f["exec_status"] not in ("SKIPPED_CAP", None)]
    cov = [f["function_line_coverage_pct"] for f in fuzzed if f["function_line_coverage_pct"] is not None]
    return {"programs": sum(1 for r in rows if r["fn_exec_status"] is not None),
            "program_status": _counts(r["fn_exec_status"] for r in rows if r["fn_exec_status"] is not None),
            "functions": len(fn_rows), "functions_fuzzed": len(fuzzed),
            "not_fuzzable_by_reason": _counts(f["not_fuzzable_reason"] for f in fn_rows if not f["fuzzable"]),
            "skipped_cap": sum(1 for f in fn_rows if f["exec_status"] == "SKIPPED_CAP"),
            "functions_crashed": sum(1 for f in fuzzed if f["exec_status"] == "CRASH"),
            "functions_crashed_with_sanitizer_report": sum(1 for f in fuzzed if f["sanitizer_crash"] == 1),
            "function_status": _counts(f["exec_status"] for f in fuzzed),
            "function_line_coverage": {"n": len(cov), "mean_pct": round(sum(cov) / len(cov), 2) if cov else None}}


def summarize(db_path, run_id=None):
    conn = config.connect(db_path, read_only=True)
    conn.row_factory = sqlite3.Row
    run_id = dc.select_run(conn, run_id)
    fc.require_view(conn, config.ANALYSIS_SET)
    model_verification.unverified_ids(conn)          # exits when the view predates model_verified
    run = dict(conn.execute("SELECT * FROM dynamic_runs WHERE run_id=?", (run_id,)).fetchone())
    rows = [dict(r) for r in conn.execute(
        f"SELECT d.*, a.attributed_tool, a.model_verified FROM dynamic_results d LEFT JOIN {config.ANALYSIS_SET} a "
        f"ON a.program_id = d.program_id WHERE d.run_id = ? ORDER BY d.program_id", (run_id,))]
    in_set = dict(conn.execute(f"SELECT language, COUNT(*) FROM {config.ANALYSIS_SET} GROUP BY language").fetchall())
    in_run = {}
    for r in rows:
        in_run[r["language"]] = in_run.get(r["language"], 0) + 1
    # Phase 12: C exec_status per build tier of the fuzzing toolchain (config.C_TIER_USES "fuzz")
    c_by_tier = c_build.breakdown(conn, {r["program_id"]: r["exec_status"] for r in rows if r["language"] == "C"},
                                  config.C_TIER_USES["fuzz"][0])
    fn_rows = [dict(r) for r in conn.execute("SELECT * FROM dynamic_function_results WHERE run_id = ?", (run_id,))]
    conn.close()

    languages = sorted({r["language"] for r in rows} | set(json.loads(run["languages"])))
    summary = {"run_id": run_id, "run": run, "languages": {}}
    for lang in languages:
        lrows = [r for r in rows if r["language"] == lang]
        b = block(lrows, lang)
        b["analysis_set_programs"] = in_set.get(lang, 0)
        b["analysis_set_programs_not_in_run"] = in_set.get(lang, 0) - sum(
            1 for r in lrows if r["attributed_tool"] is not None)
        mrows = [r for r in lrows if r["model_verified"] != 0]
        b["model_unverified_excluded"] = len(lrows) - len(mrows)
        b["by_attributed_tool"] = {str(t): block([r for r in mrows if r["attributed_tool"] == t], lang)
                                   for t in sorted({r["attributed_tool"] for r in mrows}, key=str)}
        if lang == "C":
            b["exec_status_by_build_tier"] = c_by_tier
            b["function_level"] = function_level(lrows, fn_rows)
        summary["languages"][lang] = b
    summary["model_unverified_excluded"] = sum(b["model_unverified_excluded"] for b in summary["languages"].values())
    return summary


def write_outputs(summary):
    run_dir = config.dynamic_run_dir(summary["run_id"])
    os.makedirs(run_dir, exist_ok=True)
    paths = {}
    p = os.path.join(run_dir, "dynamic_summary.json")
    with open(p, "w") as f:
        json.dump(summary, f, indent=2)
    paths["dynamic_summary.json"] = p

    p = os.path.join(run_dir, "dynamic_summary.csv")
    with open(p, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["run_id", "language", "attributed_tool", "programs", "executed", "crashed", "crash_rate_pct",
                    "timed_out", "timeout_rate_pct", "not_runnable", "status_counts",
                    "coverage_kind", "coverage_n", "coverage_mean_pct", "coverage_median_pct",
                    "branch_coverage_n", "branch_coverage_mean_pct",
                    "fuzzer_map_entries_n", "fuzzer_map_entries_mean_pct"])
        for lang, b in summary["languages"].items():
            kind = {"C": "line (llvm-cov)", "Python": "line (coverage.py)"}.get(lang)
            for tool, tb in [("ALL", b)] + list(b["by_attributed_tool"].items()):
                cov = tb.get("line_coverage_pct") or {}
                br = tb.get("branch_coverage_pct") or {}
                fm = tb.get("fuzzer_map_entries_pct") or {}
                w.writerow([summary["run_id"], lang, tool, tb["programs"], tb["executed"], tb["crashed"],
                            _na(tb["crash_rate_pct"]), tb["timed_out"], _na(tb["timeout_rate_pct"]),
                            tb["not_runnable"], json.dumps(tb["status_counts"]), kind or "NOT MEASURED",
                            cov.get("n", 0), _na(cov.get("mean")), _na(cov.get("median")),
                            br.get("n", 0) if lang == "C" else "", _na(br.get("mean")) if lang == "C" else "",
                            fm.get("n", 0) if lang == "C" else "", _na(fm.get("mean")) if lang == "C" else ""])
    paths["dynamic_summary.csv"] = p

    p = os.path.join(run_dir, "dynamic_cwe_breakdown.csv")
    with open(p, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["run_id", "language", "cwe", "crashing_programs", "crashing_programs_total"])
        for lang, b in summary["languages"].items():
            for cwe, n in b.get("cwe_programs", {}).items():
                w.writerow([summary["run_id"], lang, cwe, n, b["crashed"]])
    paths["dynamic_cwe_breakdown.csv"] = p

    for name, src in paths.items():
        shutil.copyfile(src, config.results_path(name))
    return paths


def _na(v):
    return "NOT MEASURED" if v is None else v


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--db", default=config.CORPUS_DB)
    ap.add_argument("--run-id", help="default: newest complete dynamic run")
    a = ap.parse_args(argv)
    s = summarize(a.db, a.run_id)
    paths = write_outputs(s)
    print(f"Dynamic run {s['run_id']} (complete: {'yes' if s['run']['complete'] else 'no'})")
    print("  " + model_verification.note(s["model_unverified_excluded"], "per attributed tool numbers"))
    for lang, b in s["languages"].items():
        print(f"  {lang}: executed {b['executed']} of {b['programs']}; crash {b['crashed']} "
              f"({_na(b['crash_rate_pct'])}%), timeout {b['timed_out']}; NOT_RUNNABLE {b['not_runnable']}; "
              + (f"ENV_ERROR (not executed) {b['env_error_not_executed']}; " if lang == "Python" else "")
              + f"statuses {b['status_counts']}")
        if lang == "Python" and b.get("env_error"):
            print("    ENV_ERROR subtypes: " + ", ".join(f"{k} {v}" for k, v in b["env_error_subtype_programs"].items())
                  + (f"; MISSING_THIRD_PARTY checked against: {b['missing_third_party_local_check']}"
                     if b["missing_third_party_local_check"] else ""))
        fl = b.get("function_level")
        if fl and fl["programs"]:
            print(f"    function-level fuzzing (programs without main; view with functions only): {fl['programs']} "
                  f"program(s), {fl['functions']} function(s): fuzzed {fl['functions_fuzzed']}, crashed "
                  f"{fl['functions_crashed']} ({fl['functions_crashed_with_sanitizer_report']} with a sanitizer "
                  f"report), skipped over the cap {fl['skipped_cap']}, NOT_FUZZABLE {fl['not_fuzzable_by_reason']}; "
                  f"mean function line coverage {_na(fl['function_line_coverage']['mean_pct'])}% "
                  f"(n={fl['function_line_coverage']['n']})")
    for name, p in paths.items():
        print(f"  {name}: {p}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
