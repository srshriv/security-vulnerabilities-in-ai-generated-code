"""
static_summary.py - summary of the stored static run (read-only).

Over the analysis_set view only:
  - status per tool (OK / ERROR / TIMEOUT) from static_tool_runs
  - findings per tool, per CWE (UNMAPPED kept out of CWE tables), per mapped severity
  - findings per 100 LOC by attributed_tool x language, where LOC = non-blank lines
    of the analysed source (analysis_set.file_content) and only programs on which
    every required static tool ran with status OK are counted
  - tool agreement: distribution of tool_count
  - statically flagged programs (static_flag.py), or "NOT CONFIGURED" while the
    flag allowlist / minimum severity are unset in config.py
Candidate-only tools (TaintTracker) are reported separately and never counted as findings.

Outputs: results/static_summary.json, results/static_density.csv
"""
import csv
import json
import sys

import config
import static_flag
from config import connect, results_path


def loc(text):
    return sum(1 for line in (text or "").splitlines() if line.strip())


def per_100(n, lines):
    return None if not lines else 100.0 * n / lines


def compute_summary(db_path=None):
    conn = connect(db_path, read_only=True)
    run_ids = [r[0] for r in conn.execute("SELECT DISTINCT run_id FROM static_tool_runs")]
    if not run_ids:
        sys.exit("ERROR: static_tool_runs is empty. Run scripts/run_static.py first.")
    if len(run_ids) > 1:
        sys.exit(f"ERROR: static_tool_runs holds several runs {run_ids}; expected one.")
    run_id = run_ids[0]
    cand = tuple(config.STATIC_CANDIDATE_TOOLS)
    ph = ",".join("?" * len(cand))

    programs = conn.execute(f"SELECT program_id, language, attributed_tool, file_content "
                            f"FROM {config.ANALYSIS_SET}").fetchall()
    complete = static_flag.static_ran(conn)
    findings = conn.execute(
        f"SELECT s.program_id, s.tool, s.rule_id, s.cwe, s.severity, s.tool_count FROM static_results s "
        f"JOIN {config.ANALYSIS_SET} a ON a.program_id = s.program_id "
        f"WHERE s.tool NOT IN ({ph})", cand).fetchall()
    candidates = conn.execute(
        f"SELECT COUNT(*), COUNT(DISTINCT s.program_id) FROM static_results s "
        f"JOIN {config.ANALYSIS_SET} a ON a.program_id = s.program_id WHERE s.tool IN ({ph})", cand).fetchone()

    status = {}
    for tool, st, n in conn.execute(
            f"SELECT t.tool, t.status, COUNT(*) FROM static_tool_runs t "
            f"JOIN {config.ANALYSIS_SET} a ON a.program_id = t.program_id GROUP BY t.tool, t.status"):
        status.setdefault(tool, {})[st] = n

    def count(key):
        out = {}
        for f in findings:
            k = key(f)
            out[k] = out.get(k, 0) + 1
        return dict(sorted(out.items(), key=lambda kv: (-kv[1], str(kv[0]))))

    by_cwe = {k: v for k, v in count(lambda f: f[3]).items() if k != config.UNMAPPED_CWE}
    per_prog = {}
    for f in findings:
        per_prog[f[0]] = per_prog.get(f[0], 0) + 1

    groups = {}
    for pid, lang, tool, content in programs:
        g = groups.setdefault((tool, lang), {"programs": 0, "programs_static_complete": 0, "loc": 0, "findings": 0})
        g["programs"] += 1
        if complete.get(pid):
            g["programs_static_complete"] += 1
            g["loc"] += loc(content)
            g["findings"] += per_prog.get(pid, 0)
    density = [{"attributed_tool": t, "language": l, **g, "findings_per_100_loc": per_100(g["findings"], g["loc"])}
               for (t, l), g in sorted(groups.items(), key=lambda kv: (str(kv[0][0]), kv[0][1]))]

    if config.STATIC_FLAG_CWE_ALLOWLIST and config.STATIC_FLAG_MIN_SEVERITY:
        flagged = static_flag.flagged_programs(conn)
        flag = {"programs_flagged": len(flagged),
                "programs_static_complete": sum(1 for p in programs if complete.get(p[0])),
                "cwe_allowlist": sorted(config.STATIC_FLAG_CWE_ALLOWLIST),
                "min_severity": config.STATIC_FLAG_MIN_SEVERITY}
    else:
        flag = "NOT CONFIGURED (set STATIC_FLAG_CWE_ALLOWLIST and STATIC_FLAG_MIN_SEVERITY in config.py)"

    summary = {
        "run_id": run_id,
        "programs_in_analysis_set": len(programs),
        "programs_with_every_static_tool_ok": sum(1 for p in programs if complete.get(p[0])),
        "tool_status": status,
        "findings_total": len(findings),
        "findings_by_tool": count(lambda f: f[1]),
        "findings_by_severity": count(lambda f: f[4]),
        "findings_by_cwe": by_cwe,
        "findings_unmapped_cwe": sum(1 for f in findings if f[3] == config.UNMAPPED_CWE),
        "programs_with_any_finding": len(per_prog),
        "tool_agreement_tool_count": count(lambda f: f[5]),
        "density_per_100_loc": density,
        "static_flag": flag,
        "candidate_tools": {"tools": list(cand), "candidates": candidates[0], "programs": candidates[1]},
    }
    conn.close()

    json_path = results_path("static_summary.json")
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)
    csv_path = results_path("static_density.csv")
    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(density[0].keys()) if density else ["attributed_tool"])
        w.writeheader()
        w.writerows(density)
    print(f"Static run {run_id}: {len(findings)} findings over {len(programs)} programs")
    for tool, st in sorted(status.items()):
        print(f"  {tool:<12} " + ", ".join(f"{k}={v}" for k, v in sorted(st.items())))
    print(f"Static flag: {flag if isinstance(flag, str) else flag['programs_flagged']}")
    print(f"Written: {json_path}, {csv_path}")
    return summary


if __name__ == "__main__":
    compute_summary()
