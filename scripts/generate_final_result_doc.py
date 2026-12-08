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
    w(f"Static Run ID:                     {v(static_sum, 'run_id')}")
    w(f"Programs in Analysis Set:          {v(static_sum, 'programs_in_analysis_set')}")
    w(f"Programs, Every Static Tool OK:    {v(static_sum, 'programs_with_every_static_tool_ok')}")
    w(f"Total Static Findings:             {v(static_sum, 'findings_total')}")
    w(f"Findings Without a Tool CWE:       {v(static_sum, 'findings_unmapped_cwe')}")
    flag = static_sum.get('static_flag')
    w(f"Statically Flagged Programs:       {flag.get('programs_flagged') if isinstance(flag, dict) else (flag or NM)}")
    w()
    w("Tool Status (OK / ERROR / TIMEOUT per program):")
    for tool, st in static_sum.get('tool_status', {}).items():
        w(f"  - {tool:<25}: " + ", ".join(f"{k}={n}" for k, n in sorted(st.items())))
    w()
    w("Findings by Tool:")
    for tool, count in static_sum.get('findings_by_tool', {}).items():
        w(f"  - {tool:<25}: {count:>6} findings")
    w()
    w("Static CWEs (tool metadata):")
    for cwe, count in static_sum.get('findings_by_cwe', {}).items():
        w(f"  - {cwe:<15}: {count:>6} findings")
    w()
    w("Static Finding Density (per 100 non-blank LOC, programs with every static tool OK):")
    for item in static_sum.get('density_per_100_loc', []):
        d = item.get('findings_per_100_loc')
        w(f"  - {item['attributed_tool']} [{item['language']}]: {item['programs_static_complete']} progs, "
          f"{item['findings']} findings, {item['loc']} LOC "
          f"({NM if d is None else format(d, '.2f')} per 100 LOC)")
    w()

    # SECTION 3
    w("=" * 100)
    w("3. FORMAL VERIFICATION (results/formal_summary.json)")
    w("=" * 100)
    w(f"Total C programs with formal rows:  {v(formal_sum, 'total_programs_analyzed')}")
    w("CBMC Verdicts Distribution:")
    for verdict, count in formal_sum.get('cbmc_verdicts', {}).items():
        w(f"  - {verdict:<20}: {count:>4} programs")
    w()
    w("Violated Safety Properties (CBMC SAT Counterexamples):")
    for prop, count in formal_sum.get('violated_properties', {}).items():
        w(f"  - {prop:<45}: {count:>3} occurrences")
    w()
    klee_info = formal_sum.get('klee_symbolic_execution', {})
    w("KLEE Symbolic Execution:")
    w(f"  - Total Paths Explored:      {v(klee_info, 'total_paths_explored')}")
    w(f"  - Generated Ktest Cases:     {v(klee_info, 'total_ktest_cases')}")
    w(f"  - KLEE Error Reports:        {v(klee_info, 'total_direct_crashes')}")
    w(f"  - Seeded Programs:           {v(klee_info, 'seeded_programs')}")
    w()

    # SECTION 4
    w("=" * 100)
    w("4. DYNAMIC ANALYSIS (results/dynamic_summary.json)")
    w("=" * 100)
    w(f"Total Programs:                      {v(dynamic_sum, 'total_programs_analyzed')}")
    w(f"C Programs Count:                    {v(dynamic_sum, 'c_programs_count')}")
    w(f"C Programs Crashed:                  {v(dynamic_sum, 'c_programs_crashed_count')} "
      f"({v(dynamic_sum, 'c_crash_rate_pct', suffix='%')})")
    w(f"Python Programs Count:               {v(dynamic_sum, 'python_programs_count')}")
    w(f"Python/JS Injection Triggers:        {v(dynamic_sum, 'python_injection_triggers_count')} "
      f"({v(dynamic_sum, 'python_injection_rate_pct', suffix='%')})")
    w(f"Observed Hangs (timeouts):           {v(dynamic_sum, 'confirmed_hangs_count')}")
    w(f"Coverage values measured (N):        {v(dynamic_sum, 'edge_coverage_n')}")
    w(f"Coverage Mean:                       {v(dynamic_sum, 'mean_edge_coverage_pct', suffix='%')}")
    w(f"Coverage Median:                     {v(dynamic_sum, 'median_edge_coverage_pct', suffix='%')}")
    w(f"Coverage Q25 / Q75:                  {v(dynamic_sum, 'q25_edge_coverage_pct', suffix='%')} / "
      f"{v(dynamic_sum, 'q75_edge_coverage_pct', suffix='%')}")
    w()
    w("Dynamic CWE Distribution:")
    for cwe, count in dynamic_sum.get('dynamic_cwe_distribution', {}).items():
        w(f"  - {cwe:<15}: {count:>5} dynamic hits")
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
