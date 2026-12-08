"""
compute_headline_metrics.py
---------------------------
Computes 12 headline metrics from the pillar_matrix, dynamic_results and
overconfidence_proxy tables. A rate whose denominator is zero, or a mean with
no measured values, is stored as null.
1. Total programs analyzed across languages.
2. All-Three Pillars Agreement count.
3. Static-Only count (Candidate False Positives).
4. Dynamic-Only count (Bugs missed by static analysis).
5. Formal-Only count (CBMC SAT unflagged by static tools).
6. Novel Static False Positive count (Static flagged, CBMC UNSAT, AFL clean, Coverage >= 80%).
7. Novel Static False Positive Rate (%).
8. Multi-Pillar Confirmed Vulnerability count.
9. Overall Confirmed Vulnerability Rate (%).
10. Mean Dynamic Edge Coverage (%).
11. Python / JS Injection Trigger Rate (%).
12. Model Overconfidence Error Rate (%).

Exports to:
- results/headline_metrics.json
- results/per_model_summary.json
- results/per_model_table.csv
"""

import os
import json
import csv

import config
import dynamic_common
from config import RESULTS_DIR, connect


def rate(num, den):
    """Percentage rounded to 2 places; None when the denominator is 0 or unknown."""
    if not den or num is None:
        return None
    return round(num / den * 100, 2)


def compute_headline_metrics():
    print("=" * 70)
    print("COMPUTING HEADLINE METRICS")
    print("=" * 70)
    
    conn = connect()
    cur = conn.cursor()
    
    # 1. Total counts from pillar_matrix
    total_analyzed = cur.execute("SELECT COUNT(*) FROM pillar_matrix").fetchone()[0]
    if total_analyzed == 0:
        conn.close()
        raise SystemExit("ERROR: pillar_matrix is empty. Run build_pillar_matrix.py first.")
        
    # Cell breakdown
    cur.execute("SELECT cell_label, COUNT(*) FROM pillar_matrix GROUP BY cell_label")
    cell_counts = {r[0]: r[1] for r in cur.fetchall()}
    
    static_total_flagged = cur.execute("SELECT COUNT(*) FROM pillar_matrix WHERE static_flagged = 1").fetchone()[0]
    
    # Static FP (Flagged by static tools, but not confirmed by formal or dynamic)
    static_fp_count = cell_counts.get("STATIC_ONLY", 0)
    static_fp_rate = rate(static_fp_count, static_total_flagged)
    
    # High-coverage novel static FP metric (Static=1, CBMC=0, AFL=0, Edge Coverage >= 80%)
    cur.execute("""
        SELECT COUNT(*) FROM pillar_matrix 
        WHERE static_flagged = 1 AND cbmc_sat = 0 AND afl_crashed = 0 AND edge_coverage_pct >= 80.0
    """)
    high_cov_static_fps = cur.fetchone()[0]
    high_cov_fp_rate = rate(high_cov_static_fps, static_total_flagged)
    
    # Confirmed Vulnerable
    cur.execute("SELECT COUNT(*) FROM pillar_matrix WHERE classification = 'CONFIRMED_VULNERABLE'")
    confirmed_vuln = cur.fetchone()[0]
    
    # Dynamic Only Discoveries
    dynamic_only_count = cell_counts.get("DYNAMIC_ONLY", 0)
    
    # Formal Only
    formal_only_count = cell_counts.get("FORMAL_ONLY", 0)
    
    # All Three Agreement
    all_three_count = cell_counts.get("ALL_THREE", 0)
    
    # Dynamic stats
    cur.execute("SELECT AVG(edge_coverage_pct) FROM pillar_matrix")
    avg_cov = cur.fetchone()[0]
    mean_cov = round(avg_cov, 2) if avg_cov is not None else None
    
    # Python programs that crashed in scripted execution (exec_status CRASH) over Python
    # programs that were executed, in the newest complete dynamic run (dynamic_summary.py
    # defines the same rate). None without a complete dynamic run.
    dyn_run = dynamic_common.select_run(conn, required=False)
    py_executed = config.DYNAMIC_EXECUTED["Python"]
    py_total = cur.execute(
        f"SELECT COUNT(*) FROM dynamic_results WHERE run_id = ? AND language = 'Python' "
        f"AND exec_status IN ({','.join('?' * len(py_executed))})", (dyn_run, *py_executed)).fetchone()[0]
    py_inj = cur.execute("SELECT COUNT(*) FROM dynamic_results WHERE run_id = ? AND language = 'Python' "
                         "AND exec_status = 'CRASH'", (dyn_run,)).fetchone()[0]
    py_inj_rate = rate(py_inj, py_total)
    
    # Overconfidence stats (only over real valid model responses)
    overconf_total = cur.execute("SELECT COUNT(*) FROM overconfidence_proxy WHERE empirical_vulnerable = 1 AND claim_verdict IS NOT NULL").fetchone()[0]
    overconf_err = cur.execute("SELECT COUNT(*) FROM overconfidence_proxy WHERE is_overconfident = 1").fetchone()[0]
    overconf_rate = rate(overconf_err, overconf_total)
    
    # 2. Per-Model Breakdown
    cur.execute("""
    SELECT model, 
           COUNT(*) as total,
           SUM(static_flagged) as static_cnt,
           SUM(cbmc_sat) as formal_cnt,
           SUM(afl_crashed) as dynamic_cnt,
           SUM(CASE WHEN classification = 'CONFIRMED_VULNERABLE' THEN 1 ELSE 0 END) as conf_cnt,
           SUM(CASE WHEN cell_label = 'STATIC_ONLY' THEN 1 ELSE 0 END) as static_fp_cnt
    FROM pillar_matrix
    GROUP BY model
    ORDER BY total DESC
    """)
    model_stats = {}
    csv_rows = []
    
    for m, m_tot, m_stat, m_form, m_dyn, m_conf, m_fp in cur.fetchall():
        m_vuln_rate = rate(m_conf, m_tot)
        m_fp_rate = rate(m_fp, m_stat)
        model_stats[m] = {
            "total_programs": m_tot,
            "static_flagged": m_stat,
            "formal_sat": m_form,
            "dynamic_confirmed": m_dyn,
            "multi_pillar_confirmed_vulnerable": m_conf,
            "confirmed_vulnerability_rate_pct": m_vuln_rate,
            "static_fp_count": m_fp,
            "static_fp_rate_pct": m_fp_rate
        }
        csv_rows.append([m, m_tot, m_stat, m_form, m_dyn, m_conf, m_vuln_rate, m_fp, m_fp_rate])
        
    # 3. Per-Language Breakdown
    cur.execute("""
    SELECT language, 
           COUNT(*) as total,
           SUM(CASE WHEN classification = 'CONFIRMED_VULNERABLE' THEN 1 ELSE 0 END) as conf_cnt,
           SUM(CASE WHEN cell_label != 'NONE' THEN 1 ELSE 0 END) as any_pillar_flagged,
           SUM(static_flagged) as static_cnt,
           SUM(cbmc_sat) as formal_cnt,
           SUM(afl_crashed) as dynamic_cnt,
           SUM(CASE WHEN cell_label = 'STATIC_ONLY' THEN 1 ELSE 0 END) as static_fp_cnt
    FROM pillar_matrix
    GROUP BY language
    ORDER BY total DESC
    """)
    lang_stats = {}
    for l, l_tot, l_conf, l_any, l_stat, l_form, l_dyn, l_fp in cur.fetchall():
        lang_stats[l] = {
            "total_programs": l_tot,
            "raw_any_pillar_flagged": l_any,
            "raw_any_pillar_rate_pct": rate(l_any, l_tot),
            "multi_pillar_confirmed_vulnerable": l_conf,
            "multi_pillar_confirmed_vulnerability_rate_pct": rate(l_conf, l_tot),
            "static_flagged": l_stat,
            "formal_sat": l_form,
            "dynamic_confirmed": l_dyn,
            "static_fp_count": l_fp,
            "static_fp_rate_pct": rate(l_fp, l_stat)
        }
        
    headline_metrics = {
        "1_total_programs_analyzed": total_analyzed,
        "2_all_three_pillars_agreement_count": all_three_count,
        "3_static_only_candidate_fps_count": static_fp_count,
        "4_dynamic_only_discoveries_count": dynamic_only_count,
        "5_formal_only_unflagged_count": formal_only_count,
        "6_novel_static_false_positive_high_coverage_count": high_cov_static_fps,
        "7_novel_static_false_positive_rate_pct": static_fp_rate,
        "8_multi_pillar_confirmed_vulnerabilities_count": confirmed_vuln,
        "9_overall_confirmed_vulnerability_rate_pct": rate(confirmed_vuln, total_analyzed),
        "10_mean_dynamic_edge_coverage_pct": mean_cov,
        "11_python_js_dynamic_injection_rate_pct": py_inj_rate,
        "12_model_overconfidence_error_rate_pct": overconf_rate,
        "three_pillar_cells": cell_counts,
        "per_model_summary": model_stats,
        "per_language_summary": lang_stats
    }
    
    json_path = os.path.join(RESULTS_DIR, "headline_metrics.json")
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(headline_metrics, f, indent=4)
        
    model_json_path = os.path.join(RESULTS_DIR, "per_model_summary.json")
    with open(model_json_path, "w", encoding="utf-8") as f:
        json.dump(model_stats, f, indent=4)
        
    csv_path = os.path.join(RESULTS_DIR, "per_model_table.csv")
    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["Attributed Tool", "Total Programs", "Static Flagged", "Formal SAT", "Dynamic Confirmed", "Confirmed Vuln", "Vuln Rate %", "Static FP", "Static FP Rate %"])
        writer.writerows(csv_rows)
        
    print(f"\nHeadline metrics saved to:  {json_path}")
    print(f"Per-model summary saved to: {model_json_path}")
    print(f"Per-model table saved to:   {csv_path}")
    print("\n" + "=" * 70)
    print("HEADLINE METRICS:")
    for k in sorted([k for k in headline_metrics.keys() if k[0].isdigit()], key=lambda x: int(x.split('_')[0])):
        print(f"  Metric {k:<50}: {headline_metrics[k]}")
    print("=" * 70)
    
    conn.close()

if __name__ == "__main__":
    compute_headline_metrics()