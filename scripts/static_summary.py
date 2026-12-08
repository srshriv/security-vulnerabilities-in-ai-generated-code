"""
static_summary.py - summary of the stored static run (read-only).

Over the analysis_set view only. Every number is reported under each variant of the
static flag (static_flag.variants(): main, strict, loose, each with and without
author-mapped findings); the unfiltered tool output is reported once, separately.

Per variant:
  - programs flagged (all, and among programs on which every required static tool
    ran OK), flagged share of those programs
  - qualifying findings: total, per tool, per CWE, per cwe_source
  - distinct tools per flagged program
  - per attributed_tool x language: programs, LOC, qualifying findings per 100 LOC,
    flagged programs and share. LOC = non-blank lines of the analysed source; only
    programs on which every required static tool ran OK are counted.
The flags stored by run_static.py (static_program_flags: flagged programs, their
qualifying findings and distinct tools) must match those recomputed from the current
config, otherwise the summary stops: rerun run_static.py.

Outputs: results/static_summary.json, results/static_density.csv (one row per
variant x attributed_tool x language).
"""
import csv
import json
import sys

import config
import model_verification
import static_flag
from config import connect, results_path


def loc(text):
    return sum(1 for line in (text or "").splitlines() if line.strip())


def pct(n, d):
    return None if not d else 100.0 * n / d


def tally(items):
    out = {}
    for k in items:
        out[k] = out.get(k, 0) + 1
    return dict(sorted(out.items(), key=lambda kv: (-kv[1], str(kv[0]))))


def compute_summary(db_path=None):
    conn = connect(db_path, read_only=True)
    run_ids = [r[0] for r in conn.execute("SELECT DISTINCT run_id FROM static_tool_runs")]
    if not run_ids:
        sys.exit("ERROR: static_tool_runs is empty. Run scripts/run_static.py first.")
    if len(run_ids) > 1:
        sys.exit(f"ERROR: static_tool_runs holds several runs {run_ids}; expected one.")
    run_id = run_ids[0]

    programs = conn.execute(f"SELECT program_id, language, attributed_tool, file_content "
                            f"FROM {config.ANALYSIS_SET} ORDER BY program_id").fetchall()
    complete = static_flag.static_ran(conn)
    n_complete = sum(1 for p in programs if complete.get(p[0]))
    lines = {pid: loc(content) for pid, _, _, content in programs}
    unverified = model_verification.unverified_ids(conn)
    findings = static_flag.load_findings(conn)

    stored = {}
    for pid, setting, inc, flagged, nq, nt in conn.execute(
            "SELECT program_id, setting, author_mapping_included, flagged, qualifying_findings, distinct_tools "
            "FROM static_program_flags WHERE run_id = ?", (run_id,)):
        if flagged:
            stored.setdefault((setting, bool(inc)), {})[pid] = (nq, nt)

    status = {}
    for tool, st, n in conn.execute(
            f"SELECT t.tool, t.status, COUNT(*) FROM static_tool_runs t "
            f"JOIN {config.ANALYSIS_SET} a ON a.program_id = t.program_id GROUP BY t.tool, t.status"):
        status.setdefault(tool, {})[st] = n
    conn.close()

    real = [f for f in findings if f["tool"] not in config.STATIC_CANDIDATE_TOOLS]
    unfiltered = {
        "findings_total": len(real),
        "findings_by_tool": tally(f["tool"] for f in real),
        "findings_by_cwe": {k: v for k, v in tally(f["cwe"] for f in real).items() if k != config.UNMAPPED_CWE},
        "findings_unmapped_cwe": sum(1 for f in real if f["cwe"] == config.UNMAPPED_CWE),
        "findings_by_cwe_source": tally(str(f["cwe_source"]) for f in real),
        "programs_with_any_finding": len({f["program_id"] for f in real}),
        "candidates": {"tools": list(config.STATIC_CANDIDATE_TOOLS),
                       "candidates": len(findings) - len(real),
                       "programs": len({f["program_id"] for f in findings
                                        if f["tool"] in config.STATIC_CANDIDATE_TOOLS})},
    }

    variants, density_rows = {}, []
    for name, setting, inc in static_flag.variants():
        q = static_flag.qualifying(findings, setting, inc)
        counts = static_flag.program_counts(q)
        if counts != stored.get((setting, inc), {}):
            sys.exit(f"ERROR: stored flags for {name} differ from flags under the current config. "
                     f"Rerun scripts/run_static.py.")
        flagged_complete = [p for p in counts if complete.get(p)]
        groups = {}
        for pid, lang, tool, _ in programs:
            if pid in unverified:          # per-model table: model unverified programs left out
                continue
            g = groups.setdefault((tool, lang), {"programs": 0, "programs_static_complete": 0, "loc": 0,
                                                 "qualifying_findings": 0, "programs_flagged": 0})
            g["programs"] += 1
            if complete.get(pid):
                g["programs_static_complete"] += 1
                g["loc"] += lines[pid]
                g["qualifying_findings"] += counts.get(pid, (0, 0))[0]
                g["programs_flagged"] += int(pid in counts)
        density = []
        for (tool, lang), g in sorted(groups.items(), key=lambda kv: (str(kv[0][0]), kv[0][1])):
            row = {"variant": name, "attributed_tool": tool, "language": lang, **g,
                   "qualifying_findings_per_100_loc": pct(g["qualifying_findings"], g["loc"]),
                   "programs_flagged_pct": pct(g["programs_flagged"], g["programs_static_complete"])}
            density.append(row)
            density_rows.append(row)
        variants[name] = {
            "setting": setting,
            "author_mapping_included": inc,
            "programs_flagged": len(counts),
            "programs_flagged_static_complete": len(flagged_complete),
            "programs_static_complete": n_complete,
            "programs_flagged_pct_of_static_complete": pct(len(flagged_complete), n_complete),
            "qualifying_findings": len(q),
            "qualifying_findings_by_tool": tally(f["tool"] for f in q),
            "qualifying_findings_by_cwe": tally(f["cwe"] for f in q),
            "qualifying_findings_by_cwe_source": tally(f["cwe_source"] for f in q),
            "flagged_programs_by_distinct_tools": tally(t for _, t in counts.values()),
            "density": density,
        }

    summary = {
        "run_id": run_id,
        "programs_in_analysis_set": len(programs),
        "programs_with_every_static_tool_ok": n_complete,
        "model_unverified_excluded_from_density": len(unverified),
        "tool_status": status,
        "flag_definition": {
            "settings": config.STATIC_FLAG_SETTINGS,
            "excluded_cwes": sorted(config.STATIC_FLAG_EXCLUDED_CWES),
            "excluded_rules": sorted(list(r) for r in config.STATIC_FLAG_EXCLUDED_RULES),
            "agreement_line_window": config.STATIC_AGREEMENT_LINE_WINDOW,
        },
        "unfiltered_tool_output": unfiltered,
        "variants": variants,
    }

    json_path = results_path("static_summary.json")
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)
    csv_path = results_path("static_density.csv")
    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["Run_ID"] + (list(density_rows[0].keys()) if density_rows else ["variant"]))
        w.writeheader()
        w.writerows([dict(r, Run_ID=run_id) for r in density_rows])

    print(f"Static run {run_id}: {len(programs)} programs, {n_complete} with every static tool OK")
    for tool, st in sorted(status.items()):
        print(f"  {tool:<12} " + ", ".join(f"{k}={v}" for k, v in sorted(st.items())))
    for name, v in variants.items():
        print(f"  {name:<34} flagged={v['programs_flagged']:<6} qualifying findings={v['qualifying_findings']}")
    print("  " + model_verification.note(len(unverified), "per attributed tool density table"))
    print(f"Written: {json_path}, {csv_path}")
    return summary


if __name__ == "__main__":
    compute_summary()
