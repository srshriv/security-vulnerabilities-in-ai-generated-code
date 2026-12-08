"""
generate_final_result_doc.py
-----------------------------
Writes results/FINAL_RESULT.TXT from the results files produced by the
pipeline scripts. Every figure in the document is read from one of those
files; a value that is absent is printed as NOT MEASURED. No figure is typed
into this script.
"""

import os
import json
import csv
from datetime import datetime

from config import CORPUS_DB, RESULTS_DIR

OUTPUT_TXT = os.path.join(RESULTS_DIR, 'FINAL_RESULT.TXT')
NM = "NOT MEASURED"


def load_json(filename):
    p = os.path.join(RESULTS_DIR, filename)
    if os.path.exists(p):
        with open(p, 'r', encoding='utf-8') as f:
            return json.load(f)
    return {}


def load_csv_rows(filename):
    p = os.path.join(RESULTS_DIR, filename)
    if os.path.exists(p):
        with open(p, 'r', encoding='utf-8') as f:
            return list(csv.reader(f))
    return []


def v(d, key, fmt=None, suffix=""):
    """Value of d[key] formatted, or NOT MEASURED when missing or null."""
    val = d.get(key)
    if val is None:
        return NM
    return (format(val, fmt) if fmt else str(val)) + suffix


def main():
    print("Generating FINAL_RESULT.TXT...")
    headline = load_json('headline_metrics.json')
    static_sum = load_json('static_summary.json')
    formal_sum = load_json('formal_summary.json')
    dynamic_sum = load_json('dynamic_summary.json')
    overconf_sum = load_json('overconfidence_summary.json')
    kappa_rows = load_csv_rows('kappa_report.csv')
    pillar_matrix_rows = load_csv_rows('pillar_matrix.csv')

    lines = []
    def w(txt=""):
        lines.append(txt)

    models = sorted(headline.get('per_model_summary', {}).keys(), key=str)
    langs = sorted(headline.get('per_language_summary', {}).keys(), key=str)

    w("=" * 100)
    w("          SECURITY VULNERABILITIES IN AI-GENERATED CODE: RESULTS REPORT")
    w("=" * 100)
    w(f"Generated on: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    w(f"Corpus Database: {CORPUS_DB}")
    w(f"Results Directory: {RESULTS_DIR}")
    w(f"Attributed Tools: {', '.join(map(str, models)) if models else NM}")
    w(f"Languages: {', '.join(map(str, langs)) if langs else NM}")
    w(f"Programs in pillar matrix: {v(headline, '1_total_programs_analyzed')}")
    w("=" * 100)
    w()

    # SECTION 1
    w("=" * 100)
    w("1. HEADLINE METRICS (results/headline_metrics.json)")
    w("=" * 100)
    w(f"{'Metric':<60} | {'Value'}")
    w("-" * 100)
    metric_keys = sorted([k for k in headline if k[0].isdigit()], key=lambda x: int(x.split('_')[0]))
    if not metric_keys:
        w(f"headline_metrics.json: {NM}")
    for k in metric_keys:
        w(f"{k:<60} | {v(headline, k)}")
    w()

    # SECTION 2
    w("=" * 100)
    w("2. STATIC ANALYSIS SUMMARY (results/static_summary.json)")
    w("=" * 100)
    unf = static_sum.get('unfiltered_tool_output', {})
    w(f"Static Run ID:                     {v(static_sum, 'run_id')}")
    w(f"Programs in Analysis Set:          {v(static_sum, 'programs_in_analysis_set')}")
    w(f"Programs, Every Static Tool OK:    {v(static_sum, 'programs_with_every_static_tool_ok')}")
    w(f"Unfiltered Tool Findings:          {v(unf, 'findings_total')}")
    w(f"  of which without a CWE:          {v(unf, 'findings_unmapped_cwe')}")
    w()
    w("Tool Status (OK / ERROR / TIMEOUT per program):")
    for tool, st in static_sum.get('tool_status', {}).items():
        w(f"  - {tool:<25}: " + ", ".join(f"{k}={n}" for k, n in sorted(st.items())))
    w()
    for name, var in static_sum.get('variants', {}).items():
        share = var.get('programs_flagged_pct_of_static_complete')
        w(f"Static flag, setting '{name}':")
        w(f"  Flagged programs:                {var['programs_flagged_static_complete']} of "
          f"{var['programs_static_complete']} with every static tool OK "
          f"({NM if share is None else format(share, '.2f') + '%'})")
        w(f"  Qualifying findings:             {var['qualifying_findings']}")
        w("  By tool: " + (", ".join(f"{t}={n}" for t, n in var['qualifying_findings_by_tool'].items()) or "none"))
        w("  By CWE:  " + (", ".join(f"{c}={n}" for c, n in var['qualifying_findings_by_cwe'].items()) or "none"))
        for item in var.get('density', []):
            d = item.get('qualifying_findings_per_100_loc')
            fp = item.get('programs_flagged_pct')
            w(f"  - {item['attributed_tool']} [{item['language']}]: {item['programs_flagged']} of "
              f"{item['programs_static_complete']} flagged ({NM if fp is None else format(fp, '.2f') + '%'}), "
              f"{NM if d is None else format(d, '.2f')} qualifying findings per 100 LOC")
        w()

    # SECTION 3
    w("=" * 100)
    w("3. FORMAL VERIFICATION (results/formal_summary.json)")
    w("=" * 100)
    w(f"Formal run:                          {v(formal_sum, 'run_id')}")
    w(f"C programs in analysis_set:          {v(formal_sum, 'c_programs_in_analysis_set')}")
    if formal_sum.get('note'):
        w(f"Note: {formal_sum['note']}")
    for view, title in (('whole_program', 'WHOLE-PROGRAM RESULTS ONLY'),
                        ('whole_program_plus_functions', 'WHOLE-PROGRAM PLUS PER-FUNCTION RESULTS')):
        sec = formal_sum.get(view, {})
        w()
        w(f"--- {title} ---")
        w(f"Programs: {v(sec, 'programs')} ({sec.get('denominator', NM)})")
        cbmc = sec.get('cbmc', {})
        w(f"Formally flagged programs:           {v(cbmc, 'formally_flagged_programs')}")
        w("CBMC status:")
        for status, count in cbmc.get('status_counts', {}).items():
            w(f"  - {status:<20}: {count:>4} programs")
        w("UNSAT_BOUNDED programs by unwinding-assertion result:")
        for k, count in cbmc.get('unsat_bounded_unwinding_complete', {}).items():
            w(f"  - {k:<35}: {count:>4}")
        w("SAT programs per failing CBMC property class:")
        for prop, count in cbmc.get('sat_programs_per_failing_property_class', {}).items():
            w(f"  - {prop:<35}: {count:>4} programs")
        w("SAT programs per CWE (author mapping, cbmc_cwe_map.json):")
        for cwe, count in cbmc.get('sat_programs_per_cwe', {}).items():
            w(f"  - {cwe:<35}: {count:>4} programs")
        w(f"Unmapped failures in SAT programs:   {v(cbmc, 'unmapped_failures_in_sat_programs')}")
        klee_info = sec.get('klee', {})
        w("KLEE:")
        for status, count in klee_info.get('status_counts', {}).items():
            w(f"  - {status:<20}: {count:>4} programs")
        w("  Programs per KLEE error kind:")
        for kind, count in klee_info.get('programs_per_error_kind', {}).items():
            w(f"    - {kind:<18}: {count:>4}")
        w(f"  Test cases: {v(klee_info, 'test_cases_total')} over {v(klee_info, 'test_cases_measured_programs')} "
          f"programs; completed paths: {v(klee_info, 'paths_completed_total')} over "
          f"{v(klee_info, 'paths_measured_programs')} programs")
        replay = sec.get('replay', {})
        w("Replay of CBMC counterexamples with ASan/UBSan (denominator: SAT programs):")
        for status, count in replay.get('result_counts', {}).items():
            w(f"  - {status:<20}: {count:>4} programs")
        for reason, count in replay.get('harness_error_reasons', {}).items():
            w(f"    HARNESS_ERROR {count:>4}: {reason}")
    w()

    # SECTION 4
    w("=" * 100)
    w("4. DYNAMIC ANALYSIS (results/dynamic_summary.json)")
    w("=" * 100)
    w(f"Dynamic run: {dynamic_sum.get('run_id', NM)}")
    w("Rates use the programs actually executed as denominator, per language.")
    for lang, b in dynamic_sum.get('languages', {}).items():
        w()
        w(f"{lang}:")
        w(f"  Programs in run / executed:        {v(b, 'programs')} / {v(b, 'executed')}")
        w(f"  Crashed:                           {v(b, 'crashed')} ({v(b, 'crash_rate_pct', suffix='%')})")
        w(f"  Timed out:                         {v(b, 'timed_out')} ({v(b, 'timeout_rate_pct', suffix='%')})")
        w(f"  Not runnable (not executed):       {v(b, 'not_runnable')}")
        for status, count in b.get('status_counts', {}).items():
            w(f"  - {status:<20}: {count:>5}")
        if lang == 'C':
            w(f"  Unique crash stacks:               {v(b, 'unique_crash_stacks')}")
            cov = b.get('edge_coverage_pct', {})
            w(f"  Edge coverage N / mean / median:   {v(cov, 'n')} / {v(cov, 'mean', suffix='%')} / "
              f"{v(cov, 'median', suffix='%')}")
            for cwe, count in b.get('cwe_programs', {}).items():
                w(f"  - {cwe:<15}: {count:>5} crashing programs")
            for et, count in b.get('unmapped_error_type_programs', {}).items():
                w(f"  - UNMAPPED {et}: {count:>5} crashing programs")
        if lang == 'Python':
            w(f"  Crash rate without ENV_ERROR:      {v(b, 'crash_rate_excl_env_error_pct', suffix='%')}")
            cov = b.get('line_coverage_pct', {})
            w(f"  Line coverage N / mean / median:   {v(cov, 'n')} / {v(cov, 'mean', suffix='%')} / "
              f"{v(cov, 'median', suffix='%')}")
    w()

    # SECTION 5
    w("=" * 100)
    w("5. LLM REVIEW PROBE (results/overconfidence_summary.json)")
    w("=" * 100)
    w(f"Total Evaluations:                   {v(overconf_sum, 'total_proxy_evaluations')}")
    w(f"Vulnerable Programs Evaluated:       {v(overconf_sum, 'total_empirically_vulnerable_evals')}")
    w(f"Claimed SAFE on Vulnerable:          {v(overconf_sum, 'total_overconfident_errors')}")
    w(f"Overconfidence Rate:                 {v(overconf_sum, 'overall_overconfidence_rate_pct', suffix='%')}")
    w(f"Mean Stated Confidence on Vuln Code: {v(overconf_sum, 'mean_confidence_on_vulnerable_code', '.3f')}")
    w(f"Mean Stated Confidence on Safe Code: {v(overconf_sum, 'mean_confidence_on_safe_code', '.3f')}")
    w(f"Confidence Gap:                      {v(overconf_sum, 'confidence_calibration_gap', '.3f')}")
    w()
    w("Per-Model Breakdown:")
    for m, d in overconf_sum.get('per_model_breakdown', {}).items():
        w(f"  - Model: {m}")
        w(f"      Total Evals:            {v(d, 'total_evals')}")
        w(f"      Vulnerable Count:       {v(d, 'vulnerable_count')}")
        w(f"      Overconfident Errors:   {v(d, 'overconfident_count')}")
        w(f"      Overconfidence Rate:    {v(d, 'overconfidence_rate_pct', suffix='%')}")
        w(f"      Mean Confidence:        {v(d, 'mean_confidence')}")
    w()

    # SECTION 6
    w("=" * 100)
    w("6. INTER-RATER RELIABILITY (results/kappa_report.csv)")
    w("=" * 100)
    if kappa_rows:
        for r in kappa_rows:
            w(" | ".join(r))
    else:
        w(f"kappa_report.csv: {NM}")
    w()

    # SECTION 7
    w("=" * 100)
    w("7. THREE-PILLAR CELL DISTRIBUTION (results/headline_metrics.json)")
    w("=" * 100)
    cells = headline.get('three_pillar_cells', {})
    total = sum(cells.values()) if cells else 0
    if not cells:
        w(f"three_pillar_cells: {NM}")
    for cell, count in sorted(cells.items(), key=lambda x: -x[1]):
        w(f"{str(cell):<20} | {count:<8} | {count / total * 100:.2f}%")
    w()

    # SECTION 8
    w("=" * 100)
    w("8. THREE-PILLAR MATRIX (results/pillar_matrix.csv)")
    w("=" * 100)
    if pillar_matrix_rows:
        for r in pillar_matrix_rows:
            w(" | ".join(r))
    else:
        w(f"pillar_matrix.csv: {NM}")
    w("=" * 100)
    w("[END OF FINAL_RESULT.TXT]")

    os.makedirs(RESULTS_DIR, exist_ok=True)
    with open(OUTPUT_TXT, 'w', encoding='utf-8') as f:
        f.write('\n'.join(lines))

    print(f"FINAL_RESULT.TXT written to: {OUTPUT_TXT}")
    print(f"Total lines: {len(lines)}")


if __name__ == '__main__':
    main()
