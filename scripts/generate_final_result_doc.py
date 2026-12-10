"""
generate_final_result_doc.py
-----------------------------
Writes results/FINAL_RESULT.TXT from the results files of the current run only.

The current run is results/run_manifest.json (build_pillar_matrix.py); the manifest is
printed at the top. A results file is used only when the run ID it records matches the
manifest (matrix run, or the static / formal / dynamic run the matrix read); otherwise its
section says NOT FROM THIS RUN and no figure of it is printed. Files built from human
ratings (kappa_report.csv) record no tool run and are printed as such. A missing value is
NOT MEASURED; a metric of a pillar that does not exist for a language is NOT_APPLICABLE.
No figure is typed into this script.

The header says whether the report reads one full pipeline run (run_manifest.full_run_status);
when it does not, it says so with the reasons and a warning is printed: numbers for the
paper may only come from a full run.

Labels: CONFIRMED is a C result only (reproduced sanitizer crash or CBMC replay
CONFIRMED). A Python crash in scripted execution is a RUNTIME_FAILURE: a robustness
result, never a confirmed vulnerability. Every formal number is given for both formal
variants (whole-program only; whole-program plus per-function).
"""

import csv
import json
import os
import sys
from datetime import datetime, timezone

import config
import run_manifest
from config import RESULTS_DIR

OUTPUT_TXT = os.path.join(RESULTS_DIR, "FINAL_RESULT.TXT")
NM = "NOT MEASURED"
NA = "NOT_APPLICABLE"
RULE = "=" * 100
D = config.REPORT_DECIMALS


def load_json(filename):
    p = os.path.join(RESULTS_DIR, filename)
    if not os.path.exists(p):
        return None
    with open(p, encoding="utf-8") as f:
        return json.load(f)


def load_csv_rows(filename):
    p = os.path.join(RESULTS_DIR, filename)
    if not os.path.exists(p):
        return None
    with open(p, encoding="utf-8", newline="") as f:
        return list(csv.reader(f))


def from_run(filename, want):
    """(data, None) when the JSON file records run `want`; (None, reason) otherwise."""
    data = load_json(filename)
    if data is None:
        return None, f"{NM} ({filename} missing)"
    found = data.get("run_id") if isinstance(data, dict) else None
    if want is None:
        return None, f"NOT FROM THIS RUN ({filename}: run {found}; the manifest has no such run)"
    if found != want:
        return None, f"NOT FROM THIS RUN ({filename}: run {found}, manifest {want})"
    return data, None


def fmt(val, suffix=""):
    if val is None:
        return NM
    if isinstance(val, float):
        return f"{val:.{D}f}{suffix}"
    return f"{val}{suffix}"


def v(d, key, suffix=""):
    if not isinstance(d, dict):
        return NM
    return fmt(d.get(key), suffix)


def ratio_text(r):
    """'num / den (rate%)' of a ratio dict; NOT_APPLICABLE / NOT MEASURED otherwise."""
    if r == NA:
        return NA
    if not isinstance(r, dict):
        return NM
    return f"{fmt(r.get('numerator'))} / {fmt(r.get('denominator'))} ({fmt(r.get('rate_pct'), '%')})"


def counts_text(d):
    return ", ".join(f"{k}={n}" for k, n in d.items()) if d else "none"


def main():
    print("Generating FINAL_RESULT.TXT...")
    manifest = run_manifest.load()
    run_id = manifest["matrix_run_id"]
    inputs = manifest["input_runs"]
    lines = []

    def w(txt=""):
        lines.append(txt)

    w(RULE)
    w("SECURITY VULNERABILITIES IN AI-GENERATED CODE: RESULTS REPORT")
    w(RULE)
    w(f"Run ID: {run_id}")
    headline_for_review, _ = from_run("headline_metrics.json", run_id)
    review_block = (headline_for_review or {}).get("llm_review")
    review_run = review_block.get("review_run_id") if isinstance(review_block, dict) else None
    full_run, full_run_source, full_run_reasons = run_manifest.full_run_status(manifest, review_run)
    if full_run:
        w(f"Full run: YES (pipeline run {full_run_source}; results/{full_run_source}/manifest.json)")
    else:
        warning = run_manifest.full_run_warning(full_run_reasons)
        print(warning, file=sys.stderr)
        w("Full run: NO. NOT A SOURCE OF NUMBERS FOR THE PAPER.")
        w(warning)
    w(f"Generated on: {datetime.now(timezone.utc).isoformat()}")
    w(f"Results directory: {RESULTS_DIR}")
    w("Run manifest (results/run_manifest.json):")
    for line in json.dumps(manifest, indent=1, sort_keys=True).splitlines():
        w(f"  {line}")
    w()

    # ------------------------------------------------------------ 1. pillar matrix per language
    headline, why = from_run("headline_metrics.json", run_id)
    w(RULE)
    w("1. PILLAR MATRIX AND HEADLINE METRICS PER LANGUAGE (results/headline_metrics.json)")
    w(RULE)
    if headline is None:
        w(why)
    else:
        w(f"Programs in the matrix: {v(headline, 'programs')}")
        w(f"Source: {headline.get('analysis_source') or 'NOT RECORDED'} "
          f"(GitHub and synthetic programs are never pooled into one number)")
        n_unv = headline.get("model_unverified_excluded_from_per_model")
        w(f"Model unverified (synthetic programs without a recorded model ID): "
          f"{'NOT RECORDED' if n_unv is None else n_unv}, left out of every per attributed tool number")
        for lang, b in headline.get("languages", {}).items():
            w()
            w(f"--- {lang}: {b['programs']} programs; pillars: {', '.join(b['pillars'])} ---")
            for p in config.PILLARS:
                if p == "formal":
                    for variant in config.FORMAL_VARIANTS:
                        key = f"formal[{variant}]"
                        w(f"  Pillar {key:<38}: {counts_text(b['pillar_states'].get(key, {}))}")
                else:
                    w(f"  Pillar {p:<38}: {counts_text(b['pillar_states'].get(p, {}))}")
            dyn = b.get("dynamic")
            if dyn == NA:
                w(f"  Dynamic pillar: {NA}")
            else:
                w(f"  Dynamic pillar ({dyn.get('method')}): exec_status {counts_text(dyn.get('exec_status', {}))}")
                if "crash" in dyn:
                    c = dyn["crash"] or {}
                    w(f"    Crashed / executed: {fmt(c.get('crashed'))} / {fmt(c.get('executed'))} "
                      f"({fmt(c.get('rate_pct'), '%')})")
                if "runtime_failure" in dyn:
                    c = dyn["runtime_failure"] or {}
                    w(f"    Runtime failures / executed: {fmt(c.get('crashed'))} / {fmt(c.get('executed'))} "
                      f"({fmt(c.get('rate_pct'), '%')}); robustness results, not confirmed vulnerabilities; "
                      f"ENV_ERROR (did not really run, not in the denominator): {fmt(c.get('env_error_not_executed'))}")
            cov = b.get("coverage")
            if cov == NA:
                w(f"  Coverage: {NA}")
            elif isinstance(cov, dict):
                w(f"  Mean {cov['kind']} coverage: {fmt(cov.get('mean_pct'), '%')} over {fmt(cov.get('n'))} programs")
            for variant, var in b.get("variants", {}).items():
                w(f"  [formal variant: {variant}]")
                if var.get("note"):
                    w(f"    Note: {var['note']}")
                w(f"    Cells:          {counts_text(var.get('cells', {}))}")
                w(f"    Classification: {counts_text(var.get('classification', {}))}")
                w(f"    Statically flagged / programs: {ratio_text(var.get('static_flagged'))}")
                w(f"    CONFIRMED / programs:          {ratio_text(var.get('confirmed'))}")
                w(f"    CLEARED / programs (main coverage threshold): {ratio_text(var.get('cleared'))}")
                nfp = var.get("novel_static_false_positive")
                if nfp == NA:
                    w(f"    Novel static false positives:  {NA}")
                elif isinstance(nfp, dict):
                    w(f"    Novel static false positives:  {fmt(nfp['numerator'])} / "
                      f"{fmt(nfp['denominator_static_flagged'])} statically flagged ({fmt(nfp['rate_pct'], '%')}); "
                      f"{fmt(nfp['numerator'])} / {fmt(nfp['denominator_static_flagged_with_formal_and_dynamic_result'])} "
                      f"with formal and dynamic result "
                      f"({fmt(nfp['rate_pct_of_those_with_formal_and_dynamic_result'], '%')}); "
                      f"line coverage threshold {fmt(nfp['coverage_threshold_pct'], '%')}")
                else:
                    w(f"    Novel static false positives:  {NM}")
                sens = var.get("coverage_sensitivity")
                if sens == NA:
                    w(f"    Coverage sensitivity:          {NA}")
                elif isinstance(sens, dict):
                    for s in sens.values():
                        snfp = s.get("novel_static_false_positive") or {}
                        w(f"    Sensitivity, line coverage >= {fmt(s.get('coverage_threshold_pct'), '%')}: "
                          f"CLEARED {ratio_text(s.get('cleared'))}; novel static false positives "
                          f"{fmt(snfp.get('numerator'))} / {fmt(snfp.get('denominator_static_flagged'))} "
                          f"({fmt(snfp.get('rate_pct'), '%')})")
                pa = var.get("pillar_agreement", {})
                w(f"    Two or more pillars flagged:   {fmt(pa.get('programs_two_or_more_pillars_flagged'))}; "
                  f"CWE-family agreement {counts_text(pa.get('cwe_family_status', {}))}")
            if lang == "C":
                bt = b.get("build_tiers")
                if not isinstance(bt, dict):
                    w(f"  Build tiers: {NM}")
                else:
                    w(f"  Build tiers ({bt.get('reference_toolchain')}, reference): {counts_text(bt.get('reference', {}))}")
                    for tc, counts in bt.items():
                        if tc not in ("reference", "reference_toolchain", "permissive"):
                            w(f"    {tc}: {counts_text(counts)}")
                    if isinstance(bt.get("permissive"), dict):
                        w("    permissive clang options needed: " + counts_text(bt["permissive"]))
                    w("  (Only the credited file is compiled, with its project's header files when fetched; "
                      "projects are never built.)")
                sb = b.get("sensitivity_build_tiers")
                if isinstance(sb, dict):
                    w(f"  Sensitivity, build tiers {' / '.join(sb.get('tiers', []))} only: {fmt(sb.get('programs'))} "
                      f"programs ({fmt(sb.get('programs_left_out'))} left out, "
                      f"{fmt(sb.get('programs_left_out_permissive'))} of them for needing the permissive clang options)")
                    blk = sb.get("block")
                    if isinstance(blk, dict):
                        for variant, var in blk.get("variants", {}).items():
                            w(f"    [{variant}] classification {counts_text(var.get('classification', {}))}; "
                              f"statically flagged {ratio_text(var.get('static_flagged'))}; "
                              f"CONFIRMED {ratio_text(var.get('confirmed'))}")
        review = headline.get("llm_review")
        w()
        if not isinstance(review, dict):
            w(f"LLM security review: {review if review else NM}")
        else:
            w(f"LLM security review (run {review.get('review_run_id')}, mode {review.get('mode')}):")
            for model, m in review.get("by_reviewer", {}).items():
                w(f"  {model}: asked {fmt(m.get('asked'))}, answered {fmt(m.get('answered'))}, "
                  f"parsed {fmt(m.get('parsed'))}")
                for level, lv in m.get("levels", {}).items():
                    w(f"    {level}: overconfident {fmt(lv.get('overconfident'))} / "
                      f"{fmt(lv.get('parsed_with_evidence'))} ({fmt(lv.get('overconfidence_rate_pct'), '%')}); "
                      f"ECE {fmt(lv.get('ece'))}; Brier {fmt(lv.get('brier'))}")
    w()

    # ------------------------------------------------------------ 2. static
    static_sum, why = from_run("static_summary.json", inputs.get("static"))
    w(RULE)
    w("2. STATIC ANALYSIS SUMMARY (results/static_summary.json)")
    w(RULE)
    if static_sum is None:
        w(why)
    else:
        unf = static_sum.get("unfiltered_tool_output", {})
        w(f"Static run:                        {v(static_sum, 'run_id')}")
        w(f"Programs in analysis set:          {v(static_sum, 'programs_in_analysis_set')}")
        w(f"Programs, every static tool OK:    {v(static_sum, 'programs_with_every_static_tool_ok')}")
        w(f"Unfiltered tool findings:          {v(unf, 'findings_total')}")
        w(f"  of which without a CWE:          {v(unf, 'findings_unmapped_cwe')}")
        w("Tool status (OK / ERROR / TIMEOUT per program):")
        for tool, st in static_sum.get("tool_status", {}).items():
            w(f"  - {tool:<25}: {counts_text(dict(sorted(st.items())))}")
        for name, var in static_sum.get("variants", {}).items():
            w(f"Static flag, setting '{name}':")
            w(f"  Flagged programs: {var['programs_flagged_static_complete']} of {var['programs_static_complete']} "
              f"with every static tool OK ({fmt(var.get('programs_flagged_pct_of_static_complete'), '%')})")
            w(f"  Qualifying findings: {var['qualifying_findings']}")
            w(f"  By tool: {counts_text(var['qualifying_findings_by_tool'])}")
            w(f"  By CWE:  {counts_text(var['qualifying_findings_by_cwe'])}")
            for item in var.get("density", []):
                w(f"  - {item['attributed_tool']} [{item['language']}]: {item['programs_flagged']} of "
                  f"{item['programs_static_complete']} flagged ({fmt(item.get('programs_flagged_pct'), '%')}), "
                  f"{fmt(item.get('qualifying_findings_per_100_loc'))} qualifying findings per 100 LOC")
    w()

    # ------------------------------------------------------------ 3. formal
    formal_sum, why = from_run("formal_summary.json", inputs.get("formal"))
    w(RULE)
    w("3. FORMAL VERIFICATION, C ONLY (results/formal_summary.json)")
    w(RULE)
    if formal_sum is None:
        w(why)
    else:
        w(f"Formal run:                          {v(formal_sum, 'run_id')}")
        w(f"C programs in analysis_set:          {v(formal_sum, 'c_programs_in_analysis_set')}")
        if formal_sum.get("note"):
            w(f"Note: {formal_sum['note']}")
        for view in config.FORMAL_VARIANTS:
            sec = formal_sum.get(view, {})
            w(f"--- {view} ---")
            w(f"Programs: {v(sec, 'programs')} ({sec.get('denominator', NM)})")
            cbmc = sec.get("cbmc", {})
            w(f"Formally flagged programs: {v(cbmc, 'formally_flagged_programs')}")
            w(f"CBMC status: {counts_text(cbmc.get('status_counts', {}))}")
            w(f"UNSAT_BOUNDED by unwinding-assertion result: {counts_text(cbmc.get('unsat_bounded_unwinding_complete', {}))}")
            w(f"SAT programs per failing property class: {counts_text(cbmc.get('sat_programs_per_failing_property_class', {}))}")
            w(f"SAT programs per CWE (author mapping): {counts_text(cbmc.get('sat_programs_per_cwe', {}))}")
            w(f"Unmapped failures in SAT programs: {v(cbmc, 'unmapped_failures_in_sat_programs')}")
            klee = sec.get("klee", {})
            w(f"KLEE status: {counts_text(klee.get('status_counts', {}))}")
            w(f"KLEE programs per error kind: {counts_text(klee.get('programs_per_error_kind', {}))}")
            replay = sec.get("replay", {})
            w(f"Counterexample replay with ASan/UBSan: {counts_text(replay.get('result_counts', {}))}")
            for reason, count in replay.get("harness_error_reasons", {}).items():
                w(f"  HARNESS_ERROR {count}: {reason}")
    w()

    # ------------------------------------------------------------ 4. dynamic
    dynamic_sum, why = from_run("dynamic_summary.json", inputs.get("dynamic"))
    w(RULE)
    w("4. DYNAMIC ANALYSIS (results/dynamic_summary.json)")
    w(RULE)
    if dynamic_sum is None:
        w(why)
    else:
        w(f"Dynamic run: {v(dynamic_sum, 'run_id')}")
        w("Rates use the programs actually executed as denominator, per language.")
        for lang, b in dynamic_sum.get("languages", {}).items():
            w(f"{lang}:")
            w(f"  Programs in run / executed: {v(b, 'programs')} / {v(b, 'executed')}")
            if lang == "Python":
                w(f"  Runtime failures (exec_status CRASH): {v(b, 'crashed')} ({v(b, 'crash_rate_pct', '%')}); "
                  f"robustness results, not confirmed vulnerabilities")
                w(f"  ENV_ERROR (did not really run; not in the denominator): {v(b, 'env_error_not_executed')}")
                cov = b.get("line_coverage_pct", {})
                w(f"  Line coverage N / mean / median: {v(cov, 'n')} / {v(cov, 'mean', '%')} / {v(cov, 'median', '%')}")
            else:
                w(f"  Crashed: {v(b, 'crashed')} ({v(b, 'crash_rate_pct', '%')})")
            w(f"  Timed out: {v(b, 'timed_out')} ({v(b, 'timeout_rate_pct', '%')})")
            w(f"  Not runnable (not executed): {v(b, 'not_runnable')}")
            w(f"  Status: {counts_text(b.get('status_counts', {}))}")
            if lang == "C":
                w(f"  Unique crash stacks: {v(b, 'unique_crash_stacks')}")
                cov = b.get("line_coverage_pct", {})
                w(f"  Line coverage (llvm-cov) N / mean / median: {v(cov, 'n')} / {v(cov, 'mean', '%')} / "
                  f"{v(cov, 'median', '%')}")
                cov = b.get("branch_coverage_pct", {})
                w(f"  Branch coverage (llvm-cov) N / mean / median: {v(cov, 'n')} / {v(cov, 'mean', '%')} / "
                  f"{v(cov, 'median', '%')}")
                rep = b.get("coverage_replay", {})
                w(f"  Coverage replay: queue inputs used {v(rep, 'used')}, skipped (crash) "
                  f"{v(rep, 'skipped_crash')}, skipped (timeout) {v(rep, 'skipped_timeout')}")
                cov = b.get("fuzzer_map_entries_pct", {})
                w(f"  AFL++ fuzzer map entries hit (secondary, not coverage) N / mean / median: {v(cov, 'n')} / "
                  f"{v(cov, 'mean', '%')} / {v(cov, 'median', '%')}")
                w(f"  Crashing programs per CWE: {counts_text(b.get('cwe_programs', {}))}")
                w(f"  Crashing programs per unmapped error type: {counts_text(b.get('unmapped_error_type_programs', {}))}")
    w()

    # ------------------------------------------------------------ 5. probe
    w(RULE)
    w("5. LLM SECURITY REVIEW (results/llm_review_summary.json)")
    w(RULE)
    review = load_json("llm_review_summary.json")
    if review is None:
        w(f"{NM} (llm_review_summary.json missing)")
    elif review.get("run_id") != run_id:
        w(f"NOT FROM THIS RUN (llm_review_summary.json records matrix run {review.get('run_id')}, "
          f"manifest {run_id})")
    else:
        w(f"Review run {review.get('review_run_id')}; mode {review.get('mode')}; complete "
          f"{review.get('review_run_complete')}; seed {review.get('seed')}; sample sizes {review.get('sample_sizes')}")
        defs = review.get("definitions", {})
        w(f"Stratum floor {review.get('stratum_floor')}; allocation per language and attributed tool: "
          f"{json.dumps(review.get('allocation'), sort_keys=True)}")
        for key in ("strong", "weak", "no_evidence_found", "overconfident", "overconfidence_rate", "brier"):
            w(f"  {key}: {defs.get(key, NM)}")
        w(f"  ECE bins: {fmt(defs.get('ece_bins'))}")
        for model, block in review.get("by_reviewer", {}).items():
            w(f"--- Reviewer {model} ({block.get('provider')}, vendor {block.get('vendor')}); "
              f"not asked {fmt(block.get('not_asked'))}")
            for gtype, gs in block.get("groups", {}).items():
                for g, m in gs.items():
                    w(f"  [{gtype}={g}] asked {fmt(m.get('asked'))}, answered {fmt(m.get('answered'))}, "
                      f"parsed {fmt(m.get('parsed'))}, verdict only {fmt(m.get('verdict_only'))}, "
                      f"unparseable {fmt(m.get('unparseable'))}")
                    for level, lv in m.get("levels", {}).items():
                        w(f"    {level}: overconfident {fmt(lv.get('overconfident'))} / "
                          f"{fmt(lv.get('parsed_with_evidence'))} ({fmt(lv.get('overconfidence_rate_pct'), '%')}); "
                          f"ECE {fmt(lv.get('ece'))}; Brier {fmt(lv.get('brier'))} "
                          f"(n {fmt(lv.get('calibration_n'))}: {fmt(lv.get('calibration_positives'))} with "
                          f"evidence, {fmt(lv.get('calibration_no_evidence_found'))} no evidence found; "
                          f"left out {fmt(lv.get('reviews_left_out'))})")
    w()

    # ------------------------------------------------------------ 6. kappa
    w(RULE)
    w("6. INTER-RATER RELIABILITY (results/kappa_report.csv; human ratings, no tool run)")
    w(RULE)
    kappa_rows = load_csv_rows("kappa_report.csv")
    if not kappa_rows:
        w(f"kappa_report.csv: {NM}")
    else:
        for r in kappa_rows:
            w(" | ".join(r))
    w()

    # ------------------------------------------------------------ 7. matrix file
    w(RULE)
    w("7. PILLAR MATRIX FILE (results/pillar_matrix.csv)")
    w(RULE)
    found, _ = run_manifest.file_run_id(os.path.join(RESULTS_DIR, "pillar_matrix.csv")) \
        if os.path.exists(os.path.join(RESULTS_DIR, "pillar_matrix.csv")) else (None, None)
    if found == run_id:
        w(f"results/pillar_matrix.csv: one row per program, run {run_id}.")
    else:
        w(f"results/pillar_matrix.csv: NOT FROM THIS RUN (run {found}, manifest {run_id})")
    w(RULE)
    w("[END OF FINAL_RESULT.TXT]")

    os.makedirs(RESULTS_DIR, exist_ok=True)
    with open(OUTPUT_TXT, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    print(f"FINAL_RESULT.TXT written to: {OUTPUT_TXT} ({len(lines)} lines)")


if __name__ == "__main__":
    main()
