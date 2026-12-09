#!/usr/bin/env python3
"""
run_calibration.py - CBMC on the calibration set of known-vulnerable C files.

  python3 scripts/run_calibration.py [--dir DIR] [--run-id ID]

Reads config.CALIBRATION_DIR (calibration_set/ by default, or --dir): the *.c files
and manifest.csv with one row per file (columns: file, cve, cwe). Every file must be
listed and every listed file must exist.

Each file is analysed exactly like a corpus program (run_cbmc_batch.analyse_program:
same CBMC flags, unwind bound, time limit and sandbox; files without main are analysed
per function). Output, under results/calibration/<run_id>/:
  cbmc/          raw CBMC XML
  results.csv    file, cve, cwe, cbmc_status, entry, functions, failing property classes,
                 mapped CWEs (cbmc_cwe_map.json), whether the manifest CWE is among them
                 (exact), whether it shares a CWE family with one of them (cwe_families.json,
                 author mapping: a manifest CWE-787 matches a CBMC CWE-119), error
  summary.json   counts per status; formally flagged files whole-program only and
                 whole-program plus per-function (Big-Vul files often have no main); files
                 whose manifest CWE matches a mapped CBMC CWE, exact and by family, for both
Nothing is written to the database.

With no .c files and no manifest rows it prints "NOT RUN: add files" and exits 0.
Exits 1 on an inconsistent manifest, 2 when the sandbox is unavailable.
"""
import argparse
import csv
import glob
import json
import os
import sys
from datetime import datetime, timezone

import config
import cwe_families
import run_cbmc_batch
import sandbox


def read_manifest(directory):
    """(rows, problems). rows: [{'file', 'cve', 'cwe'}]."""
    path = os.path.join(directory, config.CALIBRATION_MANIFEST)
    c_files = sorted(os.path.basename(p) for p in glob.glob(os.path.join(directory, "*.c")))
    rows = []
    if os.path.exists(path):
        with open(path, newline="", encoding="utf-8") as f:
            reader = csv.DictReader(f)
            missing_cols = {"file", "cve", "cwe"} - set(reader.fieldnames or [])
            if missing_cols:
                return [], [f"{path}: missing column(s) {', '.join(sorted(missing_cols))}"]
            rows = [{k: (r.get(k) or "").strip() for k in ("file", "cve", "cwe")} for r in reader]
            rows = [r for r in rows if any(r.values())]
    problems = []
    if c_files and not os.path.exists(path):
        problems.append(f"{path} is missing; list every calibration file with its cve and cwe")
    listed = [r["file"] for r in rows]
    problems += [f"listed in manifest but not found: {f}" for f in listed if f not in c_files]
    problems += [f"not listed in manifest: {f}" for f in c_files if f not in listed]
    problems += [f"listed more than once: {f}" for f in sorted({f for f in listed if listed.count(f) > 1})]
    problems += [f"manifest row for {r['file'] or '?'} lacks cve or cwe" for r in rows if not (r["cve"] and r["cwe"])]
    return rows, problems


def cwe_match(manifest_cwe, mapped):
    """(exact, family): 1 when the manifest CWE is among the mapped CBMC CWEs / shares a CWE
    family with one of them (cwe_families.json). The manifest cell may list several CWEs
    separated by ';' or ','; any of them counts."""
    wanted = [c.strip() for c in manifest_cwe.replace(",", ";").split(";") if c.strip()]
    mapped = mapped or []
    exact = int(any(c in mapped for c in wanted))
    family = int(any(cwe_families.same_family(c, m) for c in wanted for m in mapped))
    return exact, family


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dir", default=config.CALIBRATION_DIR)
    ap.add_argument("--run-id")
    a = ap.parse_args(argv)

    rows, problems = read_manifest(a.dir)
    if not rows and not problems:
        print(f"NOT RUN: add files. {a.dir} holds no .c files and no manifest rows "
              f"(see calibration_set/README.md).")
        return 0
    if problems:
        print("ERROR: calibration set is inconsistent; nothing was run.\n  " + "\n  ".join(problems), file=sys.stderr)
        return 1

    sandbox.reset_stats()
    tools = run_cbmc_batch.preflight()
    started = datetime.now(timezone.utc)
    run_id = a.run_id or started.strftime("%Y%m%dT%H%M%SZ")
    out = os.path.join(config.RESULTS_DIR, "calibration", run_id)
    if os.path.exists(out):
        sys.exit(f"ERROR: {out} already exists; choose another --run-id.")
    cbmc_dir = os.path.join(out, "cbmc")
    os.makedirs(cbmc_dir)

    table, counts, sandbox_errors = [], {}, 0
    flags = {"whole_program": 0, "whole_program_plus_functions": 0}
    matched = {v: {"exact": 0, "family": 0} for v in config.FORMAL_VARIANTS}
    for r in rows:
        with open(os.path.join(a.dir, r["file"]), encoding="utf-8", errors="replace") as f:
            source = f.read()
        res = run_cbmc_batch.analyse_program(os.path.splitext(r["file"])[0], source, cbmc_dir)
        p = res["program"]
        sandbox_errors += res["sandbox_errors"]
        counts[p["cbmc_status"]] = counts.get(p["cbmc_status"], 0) + 1
        exact, family = cwe_match(r["cwe"], p["cwes"])
        table.append([r["file"], r["cve"], r["cwe"], p["cbmc_status"], p["cbmc_entry"],
                      p["cbmc_functions_total"], p["cbmc_functions_sat"],
                      json.dumps(p["property_type"]) if p["property_type"] else "",
                      json.dumps(p["cwes"]) if p["cwes"] else "",
                      exact, family,
                      (p["cbmc_error"] or "")[:300]])
        flag, fn_flag = run_cbmc_batch.formal_flags(p["cbmc_status"], p["cbmc_entry"])
        flags["whole_program"] += flag
        flags["whole_program_plus_functions"] += flag or fn_flag
        for variant, on in (("whole_program", flag), ("whole_program_plus_functions", flag or fn_flag)):
            if on:
                matched[variant]["exact"] += exact
                matched[variant]["family"] += family
        print(f"  {r['file']:<50} {p['cbmc_status']}")

    with open(os.path.join(out, "results.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["file", "cve", "cwe", "cbmc_status", "cbmc_entry", "functions_total", "functions_sat",
                    "failing_property_classes", "mapped_cwes", "manifest_cwe_among_mapped", "manifest_cwe_family_match", "error"])
        w.writerows(table)
    summary = {"run_id": run_id, "directory": os.path.abspath(a.dir), "files": len(rows),
               "status_counts": counts, "sat_files": counts.get("SAT", 0),
               "formally_flagged_files": flags,
               "flagged_files_matching_manifest_cwe": matched,
               "cwe_families_file": config.CWE_FAMILIES_FILE, "tools": tools,
               "sandbox_errors": sandbox_errors,
               "config": {"CBMC_UNWIND": config.CBMC_UNWIND, "CBMC_TIMEOUT_SECONDS": config.CBMC_TIMEOUT_SECONDS,
                          "command": run_cbmc_batch.cbmc_command()},
               "started_at": started.isoformat(), "finished_at": datetime.now(timezone.utc).isoformat()}
    summary["sandbox"] = budget = sandbox.report_budget("calibration")
    with open(os.path.join(out, "summary.json"), "w") as f:
        json.dump(summary, f, indent=2)
    print(f"Formally flagged: {flags['whole_program']} of {len(rows)} files whole-program only, "
          f"{flags['whole_program_plus_functions']} of {len(rows)} including per-function SAT; "
          + ", ".join(f"{k}={v}" for k, v in sorted(counts.items())))
    for variant, m in matched.items():
        print(f"  [{variant}] flagged files whose manifest CWE matches: exact {m['exact']}, family {m['family']}")
    print(f"Results: {out}")
    return 0 if budget["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
