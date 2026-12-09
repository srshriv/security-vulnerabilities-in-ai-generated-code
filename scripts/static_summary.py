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

C tool agreement (Phase 11.6; c_tool_agreement): for every variant and every pair of the C
tools (config.STATIC_TOOLS["C"]), over the C programs on which both tools ran OK: programs
flagged by both / only one / neither (a tool flags a program when it has a qualifying finding
there), Jaccard index and Cohen's kappa (None when undefined); and finding level: qualifying
findings of each tool that another C tool confirms (same program and CWE within
config.STATIC_AGREEMENT_LINE_WINDOW lines).

Outputs: results/static_summary.json, results/static_density.csv (one row per
variant x attributed_tool x language).
"""
import itertools
import csv
import json
import sys

import c_build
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


def binary_kappa(a, b, n):
    """Cohen's kappa of two yes/no raters: a, b = sets of 'yes' items among n items; None when
    undefined (n == 0 or expected agreement 1)."""
    if not n:
        return None
    both, only_a, only_b = len(a & b), len(a - b), len(b - a)
    neither = n - both - only_a - only_b
    po = (both + neither) / n
    pa, pb = len(a) / n, len(b) / n
    pe = pa * pb + (1 - pa) * (1 - pb)
    return None if pe == 1 else (po - pe) / (1 - pe)


def c_tool_agreement(qualified, ok_by_tool, c_programs):
    """Agreement between the C tools for one variant. qualified: qualifying findings;
    ok_by_tool: {tool: set of C programs on which it ran OK}; c_programs: set of C program ids."""
    tools = list(config.STATIC_TOOLS["C"])
    q = [f for f in qualified if f["program_id"] in c_programs and f["tool"] in tools]
    flagged = {t: {f["program_id"] for f in q if f["tool"] == t} for t in tools}
    pairs = {}
    for a, b in itertools.combinations(tools, 2):
        base = ok_by_tool.get(a, set()) & ok_by_tool.get(b, set()) & c_programs
        fa, fb = flagged[a] & base, flagged[b] & base
        union = fa | fb
        pairs[f"{a}+{b}"] = {"programs_both_ok": len(base), "both": len(fa & fb), f"only_{a}": len(fa - fb),
                             f"only_{b}": len(fb - fa), "neither": len(base) - len(union),
                             "jaccard": (len(fa & fb) / len(union)) if union else None,
                             "kappa": binary_kappa(fa, fb, len(base))}
    window = config.STATIC_AGREEMENT_LINE_WINDOW
    by_key = {}
    for f in q:
        by_key.setdefault((f["program_id"], f["cwe"]), []).append(f)
    confirmed = {t: {"qualifying_findings": 0, "confirmed_by_another_c_tool": 0} for t in tools}
    for f in q:
        confirmed[f["tool"]]["qualifying_findings"] += 1
        if f["line_number"] is not None and any(
                g["tool"] != f["tool"] and g["line_number"] is not None
                and abs(g["line_number"] - f["line_number"]) <= window for g in by_key[(f["program_id"], f["cwe"])]):
            confirmed[f["tool"]]["confirmed_by_another_c_tool"] += 1
    return {"programs_flagged_by_tool": {t: len(v) for t, v in flagged.items()},
            "programs_ok_by_tool": {t: len(ok_by_tool.get(t, set()) & c_programs) for t in tools},
            "pairs": pairs, "findings": confirmed}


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

    ok_by_tool = {}
    for pid, tool in conn.execute(f"SELECT t.program_id, t.tool FROM static_tool_runs t JOIN {config.ANALYSIS_SET} a "
                                  f"ON a.program_id = t.program_id WHERE a.language = 'C' AND t.status = 'OK'"):
        ok_by_tool.setdefault(tool, set()).add(pid)
    c_programs = {pid for pid, lang, _, _ in programs if lang == "C"}

    status = {}
    for tool, st, n in conn.execute(
            f"SELECT t.tool, t.status, COUNT(*) FROM static_tool_runs t "
            f"JOIN {config.ANALYSIS_SET} a ON a.program_id = t.program_id GROUP BY t.tool, t.status"):
        status.setdefault(tool, {})[st] = n
    main_flags = stored.get((config.STATIC_FLAG_MAIN_SETTING, True), {})
    # Phase 12: C programs flagged under the main setting, per build tier (reference toolchain);
    # Cppcheck ran with project headers for the programs counted in cppcheck_with_headers.
    by_tier = c_build.breakdown(conn, {pid: ("FLAGGED" if pid in main_flags else
                                             "NOT_FLAGGED" if complete.get(pid) else "NOT_RUN")
                                       for pid in c_programs})
    with_headers = {pid for (pid, n) in conn.execute("SELECT program_id, build_headers FROM filtered_files "
                                                     "WHERE language = 'C' AND build_headers > 0")} \
        if "build_headers" in {r[1] for r in conn.execute("PRAGMA table_info(filtered_files)")} else set()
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
            "c_tool_agreement": c_tool_agreement(q, ok_by_tool, c_programs) if c_programs else None,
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
        "c_main_flag_by_build_tier": by_tier,
        "c_cppcheck_with_headers": len(with_headers & c_programs),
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
    main = variants.get(config.STATIC_FLAG_MAIN_SETTING) or next(iter(variants.values()), {})
    if main.get("c_tool_agreement"):
        print("  C tool agreement (main): " + "; ".join(
            f"{k} both={v['both']} of {v['programs_both_ok']}, kappa="
            f"{'n/a' if v['kappa'] is None else round(v['kappa'], 3)}" for k, v in main["c_tool_agreement"]["pairs"].items()))
    print("  " + model_verification.note(len(unverified), "per attributed tool density table"))
    print(f"Written: {json_path}, {csv_path}")
    return summary


if __name__ == "__main__":
    compute_summary()
