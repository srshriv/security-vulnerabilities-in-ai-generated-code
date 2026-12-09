#!/usr/bin/env python3
"""
run_cbmc_batch.py - CBMC on every C program of the analysis set (formal pillar, step 1).

  python3 scripts/run_cbmc_batch.py [--db PATH] [--limit N] [--workers N] [--run-id ID]

Steps
  1. Preflight: Docker and the image config.FORMAL_SANDBOX_IMAGE must be available
     (cbmc, clang and gcc versions are read inside it). Otherwise exit 2; nothing runs.
  2. For each program of analysis_set_c_runnable, in the sandbox:
       cbmc prog.c --xml-ui --trace --unwind N --unwinding-assertions <config.CBMC_CHECKS>
     with a wall-clock limit of config.CBMC_TIMEOUT_SECONDS. No --timeout flag.
     The status comes from parse_cbmc_xml.classify (<cprover-status>, <result> elements
     and CBMC's error messages); the error text is kept.
  3. A program for which CBMC reports "no entry point": clang lists the functions the
     file defines (clang -Xclang -ast-dump=json, in the sandbox) and CBMC runs once per
     function with --function <name>. Results per function go to
     formal_function_results; the program is SAT if any function is SAT, and
     NO_ENTRY_POINT if it defines no function. (With --function, CBMC gives the
     parameters unconstrained values; cbmc_entry = 'functions' marks these programs,
     and their SAT sets formal_function_flag, never formal_flag.)
     A failing user assertion (class 'assertion') is stored but does not make a
     program SAT: with no other failure the status is ASSERTION_ONLY. CWEs of failures
     come from cbmc_cwe_map.json (cwe_source 'author_mapping'), else UNMAPPED.
  4. Raw output: results/formal/<run_id>/cbmc/<program_id>.xml and
     .../cbmc/<program_id>/<function>.xml; .stderr files next to them when CBMC wrote
     to stderr.
  5. One transaction replaces formal_results and formal_function_results with this
     run: one formal_results row per C program of analysis_set; C programs that are
     not in analysis_set_c_runnable get cbmc_status NOT_RUN. KLEE and replay columns
     start NULL (klee_runner.py, replay_cbmc.py fill them).
  6. results/formal/<run_id>/manifest.json: tool versions, configuration, counts.

Exit status: 0; 1 when the sandbox itself failed for some program (stored as
TOOL_ERROR with the sandbox message); 2 on preflight errors.
"""
import argparse
import json
import os
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

import config
import formal_common as fc
import sandbox
from c_functions import functions_from_ast
from parse_cbmc_xml import aggregate_functions, classify

AST_TIMEOUT_SECONDS = 120


def cbmc_command(src="prog.c", function=None):
    cmd = ["cbmc", src, "--xml-ui", "--trace", "--unwind", str(config.CBMC_UNWIND),
           "--unwinding-assertions", *config.CBMC_CHECKS]
    if function:
        cmd += ["--function", function]
    return cmd


def _save(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(text or "")


def run_cbmc_once(source, raw_xml, function=None, image=None):
    """One CBMC invocation in the sandbox. Returns (classify-dict, exit code, sandbox error)."""
    r = sandbox.run(image or config.FORMAL_SANDBOX_IMAGE, cbmc_command(function=function),
                    {"prog.c": source}, timeout=config.CBMC_TIMEOUT_SECONDS)
    if r.error and not r.timed_out:
        res = classify("", "", None, False)
        res.update(status="TOOL_ERROR", error_text=f"sandbox: {r.error}")
        return res, None, r.error
    _save(raw_xml, r.stdout)
    if r.stderr.strip():
        _save(raw_xml[:-4] + ".stderr", r.stderr)
    return classify(r.stdout, r.stderr, r.returncode, r.timed_out), r.returncode, None


def list_functions(source, image=None):
    """(functions, error) from clang's JSON AST, run in the sandbox."""
    r = sandbox.run(image or config.FORMAL_SANDBOX_IMAGE,
                    ["clang", "-Xclang", "-ast-dump=json", "-fsyntax-only", "-w", "prog.c"],
                    {"prog.c": source}, timeout=AST_TIMEOUT_SECONDS)
    if r.error or r.timed_out:
        return None, f"function listing failed: {r.error or 'timed out'}"
    try:
        return functions_from_ast(r.stdout), None
    except ValueError as e:
        tail = (r.stderr or "").strip()[-1500:]
        return None, f"function listing failed (clang exit {r.returncode}): {e}; {tail}"


def analyse_program(pid, source, cbmc_dir, image=None):
    """CBMC result of one program: {'program': {...}, 'functions': [...], 'sandbox_errors': n}."""
    raw = os.path.join(cbmc_dir, f"{pid}.xml")
    res, rc, sb_err = run_cbmc_once(source, raw, image=image)
    prog = {"program_id": pid, "cbmc_entry": "main", "cbmc_status": res["status"],
            "cbmc_unwinding_complete": res["unwinding_complete"],
            "cbmc_failed_properties": res["failed_properties"] or None,
            "property_type": res["property_classes"] or None,
            "counterexample": res["counterexample"],
            "failures": res["failures"] or None, "cwes": res["cwes"] or None, "cwe": res["cwe"],
            "no_body_functions": res["no_body_functions"] or None,
            "cbmc_exit_code": rc, "cbmc_error": res["error_text"],
            "cbmc_raw_path": fc.rel_results(raw) if sb_err is None else None,
            "cbmc_functions_total": None, "cbmc_functions_sat": None}
    out = {"program": prog, "functions": [], "sandbox_errors": int(sb_err is not None)}
    if res["status"] != "NO_ENTRY_POINT":
        return out

    functions, err = list_functions(source, image=image)
    prog["cbmc_entry"] = "functions"
    if functions is None:
        prog.update(cbmc_status="TOOL_ERROR", cbmc_error=err)
        return out
    per_fn = []
    for fn in functions:
        fraw = os.path.join(cbmc_dir, pid, f"{fn['name']}.xml")
        fres, frc, ferr = run_cbmc_once(source, fraw, function=fn["name"], image=image)
        out["sandbox_errors"] += int(ferr is not None)
        per_fn.append((fn, fres))
        ce = fres["counterexample"]
        if ce is not None:
            ce = dict(ce, function=fn["name"])
        out["functions"].append({
            "function": fn["name"], "params": fn["params"], "cbmc_status": fres["status"],
            "cbmc_unwinding_complete": fres["unwinding_complete"],
            "cbmc_failed_properties": fres["failed_properties"] or None,
            "property_type": fres["property_classes"] or None, "counterexample": ce,
            "failures": fres["failures"] or None, "cwes": fres["cwes"] or None, "cwe": fres["cwe"],
            "no_body_functions": fres["no_body_functions"] or None,
            "cbmc_exit_code": frc, "cbmc_error": fres["error_text"],
            "cbmc_raw_path": fc.rel_results(fraw) if ferr is None else None})
    status, unwinding = aggregate_functions([(fn["name"], r) for fn, r in per_fn])
    sat = [f for f in out["functions"] if f["cbmc_status"] == "SAT"]
    failing = [f for f in out["functions"] if f["cbmc_status"] in ("SAT", "ASSERTION_ONLY")]
    ce_from = sat[0] if sat else (failing[0] if failing else None)
    prog.update(
        cbmc_status=status, cbmc_unwinding_complete=unwinding,
        cbmc_functions_total=len(functions), cbmc_functions_sat=len(sat),
        cbmc_failed_properties=sorted({p for f in failing for p in f["cbmc_failed_properties"]}) or None,
        property_type=sorted({c for f in failing for c in f["property_type"]}) or None,
        counterexample=ce_from["counterexample"] if ce_from else None,
        failures=[dict(x, function=f["function"]) for f in failing for x in f["failures"]] or None,
        cwes=sorted({c for f in sat for c in (f["cwes"] or [])}) or None,
        cwe=ce_from["cwe"] if ce_from else None,
        no_body_functions=sorted({n for f in out["functions"] for n in (f["no_body_functions"] or [])}) or None,
        cbmc_exit_code=None,
        cbmc_error=None if status in ("SAT", "ASSERTION_ONLY", "UNSAT_BOUNDED") else (
            "no function definitions" if not functions else
            "; ".join(f"{f['function']}: {f['cbmc_status']}: {(f['cbmc_error'] or '')[:300]}"
                      for f in out["functions"]
                      if f["cbmc_status"] not in ("SAT", "ASSERTION_ONLY", "UNSAT_BOUNDED"))[:4000]),
        cbmc_raw_path=fc.rel_results(os.path.join(cbmc_dir, pid)))
    return out


def formal_flags(status, entry):
    """(formal_flag, formal_function_flag): SAT of a whole-program run sets the first,
    SAT of --function runs (file without main) the second; NOT_RUN -> (None, None)."""
    if status == "NOT_RUN":
        return None, None
    sat = int(status == "SAT")
    return (0, sat) if entry == "functions" else (sat, 0)


def load_programs(db_path, limit):
    conn = config.connect(db_path, read_only=True)
    fc.require_view(conn, config.ANALYSIS_SET)
    runnable = fc.runnable_sources(conn, limit)
    others = conn.execute(
        f"SELECT program_id, compile_status FROM {config.ANALYSIS_SET} WHERE language = 'C' AND program_id "
        f"NOT IN (SELECT program_id FROM {config.ANALYSIS_SET_C_RUNNABLE}) ORDER BY program_id").fetchall()
    conn.close()
    if limit:
        others = []          # a smoke test covers runnable programs only
    return runnable, others


def ingest(db_path, run_id, results, not_run):
    conn = config.connect(db_path)
    fc.require_columns(conn)
    conn.isolation_level = None
    conn.execute("BEGIN IMMEDIATE")
    try:
        conn.execute("DELETE FROM formal_function_results")
        conn.execute("DELETE FROM formal_results")
        for res in results:
            p = res["program"]
            conn.execute(
                "INSERT INTO formal_results (program_id, run_id, cbmc_status, cbmc_entry, cbmc_unwinding_complete, "
                "cbmc_failed_properties, property_type, cwe, counterexample_json, cbmc_no_body_functions, "
                "cbmc_functions_total, cbmc_functions_sat, cbmc_exit_code, cbmc_error, cbmc_raw_path, "
                "cbmc_failures, cbmc_cwes, cwe_source, formal_flag, formal_function_flag, "
                "cbmc_result, klee_direct_crash, klee_seeding) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,NULL,NULL,NULL)",
                (p["program_id"], run_id, p["cbmc_status"], p["cbmc_entry"], p["cbmc_unwinding_complete"],
                 fc.dumps(p["cbmc_failed_properties"]), fc.dumps(p["property_type"]), p["cwe"],
                 fc.dumps(p["counterexample"]), fc.dumps(p["no_body_functions"]),
                 p["cbmc_functions_total"], p["cbmc_functions_sat"], p["cbmc_exit_code"], p["cbmc_error"],
                 p["cbmc_raw_path"], fc.dumps(p["failures"]), fc.dumps(p["cwes"]),
                 "author_mapping" if p["cwe"] not in (None, config.UNMAPPED_CWE) else None,
                 *formal_flags(p["cbmc_status"], p["cbmc_entry"])))
            for f in res["functions"]:
                conn.execute(
                    "INSERT INTO formal_function_results (run_id, program_id, function, params_json, cbmc_status, "
                    "cbmc_unwinding_complete, cbmc_failed_properties, property_type, counterexample_json, "
                    "no_body_functions, cbmc_exit_code, cbmc_error, cbmc_raw_path, cbmc_failures, cbmc_cwes) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (run_id, p["program_id"], f["function"], fc.dumps(f["params"]), f["cbmc_status"],
                     f["cbmc_unwinding_complete"], fc.dumps(f["cbmc_failed_properties"]),
                     fc.dumps(f["property_type"]), fc.dumps(f["counterexample"]),
                     fc.dumps(f["no_body_functions"]), f["cbmc_exit_code"], f["cbmc_error"], f["cbmc_raw_path"],
                     fc.dumps(f["failures"]), fc.dumps(f["cwes"])))
        for pid, compile_status in not_run:
            conn.execute(
                "INSERT INTO formal_results (program_id, run_id, cbmc_status, cbmc_error, klee_status, "
                "cbmc_result, klee_direct_crash, klee_seeding) VALUES (?,?,'NOT_RUN',?,'NOT_RUN',NULL,NULL,NULL)",
                (pid, run_id, f"not in {config.ANALYSIS_SET_C_RUNNABLE} (compile_status={compile_status})"))
        conn.execute("COMMIT")
    except BaseException:
        conn.execute("ROLLBACK")
        raise
    finally:
        conn.close()


def preflight(image=None):
    image = image or config.FORMAL_SANDBOX_IMAGE
    ok, reason = sandbox.check(image)
    if not ok:
        print(f"ERROR: sandbox unavailable ({reason}). Corpus code is never compiled or run outside the "
              f"sandbox; nothing was run.", file=sys.stderr)
        sys.exit(2)
    return {"image": image, "base_image": (sandbox.image_info(image) or {}).get("base_image"),
            "cbmc": sandbox.tool_version(image, ["cbmc", "--version"]),
            "clang": sandbox.tool_version(image, ["clang", "--version"]),
            "gcc": sandbox.tool_version(image, ["gcc", "--version"])}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--db", default=config.CORPUS_DB)
    ap.add_argument("--limit", type=int, help="first N runnable programs by program_id (smoke test)")
    ap.add_argument("--workers", type=int, default=2, help="programs analysed in parallel")
    ap.add_argument("--run-id", help="default: UTC start time, e.g. 20261208T101500Z")
    a = ap.parse_args(argv)
    sandbox.reset_stats()

    started = datetime.now(timezone.utc)
    run_id = a.run_id or started.strftime("%Y%m%dT%H%M%SZ")
    runnable, not_run = load_programs(a.db, a.limit)
    if not runnable and not not_run:
        sys.exit(f"ERROR: no C programs in {config.ANALYSIS_SET}.")
    tools = preflight()
    run_dir = config.formal_run_dir(run_id)
    if os.path.exists(run_dir):
        sys.exit(f"ERROR: {run_dir} already exists; choose another --run-id.")
    cbmc_dir = os.path.join(run_dir, "cbmc")
    os.makedirs(cbmc_dir)
    print(f"Formal run {run_id}: CBMC on {len(runnable)} C programs "
          f"({len(not_run)} more not runnable -> NOT_RUN); unwind {config.CBMC_UNWIND}, "
          f"{config.CBMC_TIMEOUT_SECONDS} s per run")
    for k, v in tools.items():
        print(f"  {k:<6} {v}")

    with ThreadPoolExecutor(max_workers=max(1, a.workers)) as ex:
        results = list(ex.map(lambda row: analyse_program(row[0], row[1] or "", cbmc_dir), runnable))
    ingest(a.db, run_id, results, not_run)

    counts = {}
    for r in results:
        counts[r["program"]["cbmc_status"]] = counts.get(r["program"]["cbmc_status"], 0) + 1
    if not_run:
        counts["NOT_RUN"] = len(not_run)
    sandbox_errors = sum(r["sandbox_errors"] for r in results)
    budget = sandbox.report_budget("cbmc")
    manifest = {
        "run_id": run_id, "step": "cbmc", "database": os.path.abspath(a.db),
        "started_at": started.isoformat(), "finished_at": datetime.now(timezone.utc).isoformat(),
        "limit": a.limit, "programs_runnable": len(runnable), "programs_not_run": len(not_run),
        "tools": tools, "status_counts": counts, "sandbox_errors": sandbox_errors, "sandbox": budget,
        "programs_analysed_per_function": sum(1 for r in results if r["program"]["cbmc_entry"] == "functions"),
        "config": {"CBMC_UNWIND": config.CBMC_UNWIND, "CBMC_TIMEOUT_SECONDS": config.CBMC_TIMEOUT_SECONDS,
                   "CBMC_CHECKS": config.CBMC_CHECKS, "command": cbmc_command(),
                   "SANDBOX_LIMITS": config.SANDBOX_LIMITS, "SANDBOX_USER": config.SANDBOX_USER},
    }
    with open(os.path.join(run_dir, "manifest.json"), "w") as f:
        json.dump(manifest, f, indent=2)
    print("CBMC status: " + ", ".join(f"{k}={v}" for k, v in sorted(counts.items())))
    print(f"Manifest: {os.path.join(run_dir, 'manifest.json')}")
    if sandbox_errors:
        print(f"The sandbox failed {sandbox_errors} time(s) after a retry; those runs are stored as TOOL_ERROR.",
              file=sys.stderr)
    return 0 if budget["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
