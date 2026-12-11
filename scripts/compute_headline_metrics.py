"""
compute_headline_metrics.py
---------------------------
Headline metrics from pillar_matrix (one run of build_pillar_matrix.py), per language and
per formal variant (config.FORMAL_VARIANTS). A metric of a pillar that does not exist for a
language is "NOT_APPLICABLE"; a value that cannot be computed (no data, zero denominator)
is null. Every rate is given with its numerator and denominator.

Per language:
  pillar_states            programs per state (FLAGGED / NOT_FLAGGED / NOT_RUN /
                           NOT_APPLICABLE) for each pillar
  dynamic                  C: crash rate (AFL++); Python: runtime-failure rate of scripted
                           execution (exec_status CRASH; robustness, not a vulnerability);
                           both over programs executed (metrics.crash_rate, the same
                           function as dynamic_summary.py)
  coverage                 C: mean source line coverage (llvm-cov), with mean branch
                           coverage beside it and the mean AFL++ edge coverage as a
                           secondary value labelled fuzzer map entries; Python: mean line
                           coverage
  per formal variant:
    cells                  cell_label counts (INCOMPLETE = a pillar of the language NOT_RUN)
    classification         classification counts
    confirmed (C only)     CONFIRMED programs over C programs
    novel_static_false_positive (C only, FIX_PLAN 6.6 / 6.7): static FLAGGED AND
                           cbmc_status UNSAT_BOUNDED (whole-program variant: whole-program
                           run) AND dynamic NO_CRASH AND line coverage >=
                           config.CLEARED_MIN_LINE_COVERAGE_PCT (main setting); over
                           statically flagged C programs (and over those with a formal and
                           a dynamic result)
    coverage_sensitivity (C only): CLEARED and the novel static false positive recomputed
                           at each threshold of config.COVERAGE_SENSITIVITY_PCT (sensitivity
                           result; the main numbers use the main threshold)
    pillar_agreement       programs with two or more flagged pillars, and how many of them
                           agree on a CWE family (cwe_families.json)
  by_attributed_tool       the same per attributed tool
  build_tiers (C only, Phase 12): C programs per build tier (pillar_matrix.build_tier, reference
                           toolchain) and per toolchain; "permissive": programs whose tier needed
                           config.C_PERMISSIVE_FLAGS, per toolchain
  sensitivity_build_tiers (C only): the whole C block recomputed on the programs whose build tier
                           is in config.C_SENSITIVITY_TIERS (ALONE, ALONE_GNU: no project headers,
                           links by itself), a sensitivity check of the main results; programs
                           whose build needed config.C_PERMISSIVE_FLAGS are left out too
                           (programs_left_out_permissive)
LLM security review (llm_review): newest complete review run, per reviewer model: asked /
answered / parsed, and per ground-truth level overconfidence, ECE and Brier, overall and by
vendor relation (metrics.review_by_reviewer, the same definitions as llm_review_summary.py).
"NOT RUN" when there is no complete review run.

full_run (headline_metrics.json, per_model_summary.json): true only when every input comes from
one full pipeline run (run_manifest.full_run_status); otherwise false with the reasons, and a
warning is printed. Numbers for the paper may only come from a full run.

Outputs (each records the matrix run ID): results/headline_metrics.json,
results/per_model_summary.json, results/per_model_table.csv.
"""

import csv
import json
import os
import sys

import config
import metrics
import model_verification
import run_manifest
from build_pillar_matrix import VARIANT_SUFFIX, cleared, over_function_cap
from config import RESULTS_DIR, connect

NA = "NOT_APPLICABLE"


def _count(values):
    out = {}
    for v in values:
        key = "NULL" if v is None else v
        out[key] = out.get(key, 0) + 1
    return dict(sorted(out.items()))


def applicable(language, pillar):
    return pillar in config.PILLARS_BY_LANGUAGE.get(language, ())


def ratio(num, den):
    return {"numerator": num, "denominator": den, "rate_pct": metrics.rate(num, den)}


def is_cleared(r, variant, threshold):
    return cleared(r["cbmc_status"], r["cbmc_entry"], r["dynamic_exec_status"], r["line_coverage_pct"],
                   variant, threshold, r.get("fn_over_cap", False))


def cleared_ratio(rows, variant, threshold):
    """C programs cleared at `threshold` over C programs (build_pillar_matrix.cleared)."""
    return ratio(sum(1 for r in rows if is_cleared(r, variant, threshold)), len(rows))


def novel_static_fp(rows, variant, threshold=None):
    """Strict novel static false positives of C rows (FIX_PLAN 6.6): statically flagged and
    cleared at `threshold` (default config.CLEARED_MIN_LINE_COVERAGE_PCT). None for no rows."""
    if not rows:
        return None
    if threshold is None:
        threshold = config.CLEARED_MIN_LINE_COVERAGE_PCT
    sfx = VARIANT_SUFFIX[variant]
    flagged = [r for r in rows if r["static_state"] == "FLAGGED"]
    hits = [r for r in flagged if is_cleared(r, variant, threshold)]
    with_results = [r for r in flagged if r[f"formal_state{sfx}"] != "NOT_RUN" and r[f"dynamic_state{sfx}"] != "NOT_RUN"]
    return {"numerator": len(hits),
            "denominator_static_flagged": len(flagged),
            "rate_pct": metrics.rate(len(hits), len(flagged)),
            "denominator_static_flagged_with_formal_and_dynamic_result": len(with_results),
            "rate_pct_of_those_with_formal_and_dynamic_result": metrics.rate(len(hits), len(with_results)),
            "coverage_threshold_pct": threshold}


def pillar_agreement(rows, variant):
    sfx = VARIANT_SUFFIX[variant]
    multi = [r for r in rows if (r[f"pillars_flagged{sfx}"] or 0) > 1]
    status = _count(r[f"cwe_family_agreement_status{sfx}"] for r in multi)
    return {"programs_two_or_more_pillars_flagged": len(multi),
            "cwe_family_status": status,
            "cwe_family_agree": ratio(status.get("AGREE", 0), len(multi))}


def language_block(rows, language):
    """Metrics of the rows of one language."""
    n = len(rows)
    out = {"programs": n, "pillars": list(config.PILLARS_BY_LANGUAGE.get(language, ())),
           "pillar_states": {}}
    for p in config.PILLARS:
        if p == "formal":
            for variant in config.FORMAL_VARIANTS:
                col = f"formal_state{VARIANT_SUFFIX[variant]}"
                out["pillar_states"][f"formal[{variant}]"] = _count(r[col] for r in rows)
        else:
            out["pillar_states"][p] = _count(r[f"{p}_state"] for r in rows)
    if language == "C":
        # Phase 13 A: the dynamic pillar of the view with functions (function-level fuzzing)
        out["pillar_states"]["dynamic[whole_program_plus_functions]"] = _count(
            r["dynamic_state_incl_functions"] for r in rows)

    if applicable(language, "dynamic"):
        cr = metrics.crash_rate([r["dynamic_exec_status"] for r in rows], language)
        key = "runtime_failure" if language == "Python" else "crash"
        out["dynamic"] = {"method": config.DYNAMIC_METHOD_BY_LANGUAGE.get(language),
                          key: cr, "exec_status": _count(r["dynamic_exec_status"] for r in rows)}
        if language == "C":
            def mean_of(col):
                vals = [r[col] for r in rows if r[col] is not None]
                return {"n": len(vals), "mean_pct": metrics.mean(vals)}
            line = mean_of("line_coverage_pct")
            out["coverage"] = {"kind": "line", "n": line["n"], "mean_pct": line["mean_pct"],
                               "branch": mean_of("branch_coverage_pct"),
                               "fuzzer_map_entries": mean_of("edge_coverage_pct")}
        elif language == "Python":
            vals = [r["line_coverage_pct"] for r in rows if r["line_coverage_pct"] is not None]
            out["coverage"] = {"kind": "line", "n": len(vals), "mean_pct": metrics.mean(vals)}
    else:
        out["dynamic"] = NA
        out["coverage"] = NA

    out["variants"] = {}
    for variant in config.FORMAL_VARIANTS:
        sfx = VARIANT_SUFFIX[variant]
        cls = _count(r[f"classification{sfx}"] for r in rows)
        v = {"cells": _count(r[f"cell_label{sfx}"] for r in rows),
             "classification": cls,
             "pillar_agreement": pillar_agreement(rows, variant)}
        if language == "C":
            v["confirmed"] = ratio(cls.get("CONFIRMED", 0), n)
            v["cleared"] = ratio(cls.get("CLEARED", 0), n)
            v["novel_static_false_positive"] = novel_static_fp(rows, variant)
            v["coverage_sensitivity"] = {
                str(t): {"coverage_threshold_pct": t,
                         "cleared": cleared_ratio(rows, variant, t),
                         "novel_static_false_positive": novel_static_fp(rows, variant, t)}
                for t in config.COVERAGE_SENSITIVITY_PCT}
        else:
            v["confirmed"] = NA
            v["cleared"] = NA
            v["novel_static_false_positive"] = NA
            v["coverage_sensitivity"] = NA
        if not applicable(language, "formal"):
            v["note"] = "formal pillar NOT_APPLICABLE; both formal variants are identical"
        v["static_flagged"] = ratio(sum(1 for r in rows if r["static_state"] == "FLAGGED"), n)
        out["variants"][variant] = v
    return out


def c_build_tiers(rows):
    """{"reference": {tier: n}, toolchain: {tier: n}} of C rows (NOT_CHECKED: no tier)."""
    out = {"reference_toolchain": config.C_REFERENCE_TOOLCHAIN,
           "reference": _count(r.get("build_tier") or "NOT_CHECKED" for r in rows)}
    for tc in config.C_TOOLCHAINS:
        out[tc] = _count((json.loads(r["build_tiers"]).get(tc) if r.get("build_tiers") else None) or "NOT_CHECKED"
                         for r in rows)
    out["permissive"] = {tc: sum(1 for r in rows if needs_permissive(r, tc)) for tc in config.C_PERMISSIVE_TOOLCHAINS}
    return out


def needs_permissive(row, toolchain=None):
    """The program's build needed config.C_PERMISSIVE_FLAGS (for `toolchain`, or any toolchain)."""
    tcs = json.loads(row.get("build_permissive") or "[]")
    return bool(tcs) if toolchain is None else toolchain in tcs


def sensitivity_block(rows):
    """The C language block restricted to build tiers config.C_SENSITIVITY_TIERS, without the
    programs whose build needed config.C_PERMISSIVE_FLAGS (Phase 13 decision)."""
    tiered = [r for r in rows if r.get("build_tier") in config.C_SENSITIVITY_TIERS]
    sub = [r for r in tiered if not needs_permissive(r)]
    return {"tiers": list(config.C_SENSITIVITY_TIERS), "programs": len(sub), "programs_left_out": len(rows) - len(sub),
            "programs_left_out_permissive": len(tiered) - len(sub),
            "block": language_block(sub, "C") if sub else NA_EMPTY}


NA_EMPTY = "NO_PROGRAMS"


def compute(rows, unverified=frozenset()):
    """{language: block} with by_attributed_tool, from pillar_matrix rows (dicts). Programs in
    `unverified` (model unverified synthetic programs) count in the language block but are
    left out of by_attributed_tool (model_unverified_excluded says how many)."""
    out = {}
    for lang in sorted({r["language"] for r in rows}):
        lrows = [r for r in rows if r["language"] == lang]
        b = language_block(lrows, lang)
        mrows, n_out = model_verification.split(lrows, unverified)
        b["model_unverified_excluded"] = n_out
        b["by_attributed_tool"] = {str(t): language_block([r for r in mrows if r["model"] == t], lang)
                                   for t in sorted({r["model"] for r in mrows}, key=str)}
        if lang == "C":
            b["build_tiers"] = c_build_tiers(lrows)
            b["sensitivity_build_tiers"] = sensitivity_block(lrows)
        out[lang] = b
    return out


def table_rows(run_id, languages):
    """per_model_table.csv rows: attributed tool x language x formal variant."""
    out = []
    for lang, b in languages.items():
        for tool, tb in b["by_attributed_tool"].items():
            for variant in config.FORMAL_VARIANTS:
                v = tb["variants"][variant]
                states = tb["pillar_states"]
                fkey = f"formal[{variant}]"
                formal_flagged = states[fkey].get("FLAGGED", 0) if applicable(lang, "formal") else NA
                dyn_flagged = states["dynamic"].get("FLAGGED", 0) if applicable(lang, "dynamic") else NA
                conf = v["confirmed"]["numerator"] if isinstance(v["confirmed"], dict) else NA
                runtime = (states["dynamic"].get("FLAGGED", 0) if lang == "Python" else NA)
                out.append([run_id, tool, lang, variant, tb["programs"], v["static_flagged"]["numerator"],
                            _fmt(v["static_flagged"]["rate_pct"]), formal_flagged, dyn_flagged, conf, runtime,
                            v["cells"].get("INCOMPLETE", 0)])
    return out


def _fmt(x):
    return "NOT MEASURED" if x is None else x


def compute_headline_metrics():
    print("=" * 100)
    print("COMPUTING HEADLINE METRICS")
    print("=" * 100)
    manifest = run_manifest.load()
    conn = connect(read_only=True)
    run_manifest.require_matrix_run(conn, manifest)
    run_id = manifest["matrix_run_id"]
    cur = conn.execute("SELECT * FROM pillar_matrix ORDER BY program_id")
    cols = [d[0] for d in cur.description]
    rows = [dict(zip(cols, r)) for r in cur.fetchall()]
    if not rows:
        conn.close()
        raise SystemExit("ERROR: pillar_matrix is empty. Run build_pillar_matrix.py first.")
    capped = over_function_cap(conn)            # never CLEARED in the plus-functions view
    for r in rows:
        r["fn_over_cap"] = r["program_id"] in capped
    unverified = model_verification.unverified_ids(conn)
    languages = compute(rows, unverified)
    n_unverified = sum(b["model_unverified_excluded"] for b in languages.values())
    review_run = metrics.select_review_run(conn)
    review = ({"review_run_id": review_run, "mode": config.REVIEW_MODE,
               "by_reviewer": metrics.review_by_reviewer(metrics.load_review_rows(conn, review_run), unverified)}
              if review_run else "NOT RUN")
    conn.close()
    full_run, full_run_source, full_run_reasons = run_manifest.full_run_status(manifest, review_run)
    if not full_run:
        print(run_manifest.full_run_warning(full_run_reasons), file=sys.stderr)

    headline = {
        "run_id": run_id,
        "full_run": full_run,
        "full_run_pipeline_run": full_run_source,
        "full_run_reasons": full_run_reasons,
        "analysis_source": manifest.get("analysis_source"),
        "model_unverified_excluded_from_per_model": n_unverified,
        "input_runs": manifest["input_runs"],
        "programs": len(rows),
        "formal_variants": list(config.FORMAL_VARIANTS),
        "pillars_by_language": config.PILLARS_BY_LANGUAGE,
        "languages": languages,
        "llm_review": review,
    }
    per_model = {"run_id": run_id, "full_run": full_run, "full_run_reasons": full_run_reasons,
                 "model_unverified_excluded": n_unverified,
                 "by_language": {lang: b["by_attributed_tool"] for lang, b in languages.items()}}

    json_path = os.path.join(RESULTS_DIR, "headline_metrics.json")
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(headline, f, indent=1)
    model_path = os.path.join(RESULTS_DIR, "per_model_summary.json")
    with open(model_path, "w", encoding="utf-8") as f:
        json.dump(per_model, f, indent=1)
    csv_path = os.path.join(RESULTS_DIR, "per_model_table.csv")
    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["Run_ID", "Attributed_Tool", "Language", "Formal_Variant", "Programs", "Static_Flagged",
                    "Static_Flagged_Pct", "Formal_Flagged", "Dynamic_Flagged", "Confirmed_C",
                    "Runtime_Failures_Python", "Incomplete"])
        w.writerows(table_rows(run_id, languages))

    print(f"Run {run_id}: {len(rows)} programs; full run: {'YES' if full_run else 'NO (see warning)'}")
    for lang, b in languages.items():
        print(f"\n{lang}: {b['programs']} programs, pillars {', '.join(b['pillars'])}")
        for variant, v in b["variants"].items():
            print(f"  [{variant}] classification {v['classification']}")
        if lang == "C":
            sb = b["sensitivity_build_tiers"]
            print(f"  build tiers ({config.C_REFERENCE_TOOLCHAIN}): {b['build_tiers']['reference']}")
            print(f"  sensitivity (tiers {', '.join(sb['tiers'])} only): {sb['programs']} programs"
                  + (f", classification {sb['block']['variants']['whole_program']['classification']}"
                     if isinstance(sb["block"], dict) else ""))
    print(model_verification.note(n_unverified, "per attributed tool numbers and vendor-relation groups"))
    print(f"\nSaved {json_path}\n      {model_path}\n      {csv_path}")
    print("=" * 100)


if __name__ == "__main__":
    compute_headline_metrics()
