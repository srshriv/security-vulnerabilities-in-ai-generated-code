"""
overconfidence_summary.py
-------------------------
Aggregates and summarizes overconfidence proxy metrics:
1. Calculates overall overconfidence rate, correct positives, false alarms, and correct negatives.
2. Cross-joins proxy data with pillar_matrix to evaluate per-model vulnerability calibration.
3. Generates:
   - results/overconfidence_summary.json
   - results/overconfidence_results.csv
   - results/overconfidence_by_model.csv
"""

import os
import json
import csv

import metrics
import run_manifest
from config import RESULTS_DIR, connect
os.makedirs(RESULTS_DIR, exist_ok=True)


rate = metrics.rate


def r3(x):
    return round(x, 3) if x is not None else None


def generate_overconfidence_summary():
    print("=" * 70)
    print("GENERATING OVERCONFIDENCE PROXY SUMMARIES & CSVs")
    print("=" * 70)
    
    conn = connect()
    cur = conn.cursor()
    
    total = cur.execute("SELECT COUNT(*) FROM overconfidence_proxy").fetchone()[0]
    if total == 0:
        conn.close()
        raise SystemExit("ERROR: no records in overconfidence_proxy table.")
        
    # One definition of the rate (metrics.overconfidence), also used by compute_headline_metrics.py.
    overall = metrics.overconfidence(conn)
    total_overconf = overall["overconfident"]
    total_vulnerable = overall["evaluated_vulnerable"]
    
    # Model breakdown query
    cur.execute("""
    SELECT model, 
           COUNT(*) as total_evals,
           SUM(CASE WHEN claim_verdict = 'SAFE' AND empirical_vulnerable = 1 THEN 1 ELSE 0 END) as false_negative_overconf,
           SUM(CASE WHEN claim_verdict = 'SAFE' AND empirical_vulnerable = 0 THEN 1 ELSE 0 END) as correct_negative,
           SUM(CASE WHEN claim_verdict != 'SAFE' AND empirical_vulnerable = 1 THEN 1 ELSE 0 END) as correct_positive,
           SUM(CASE WHEN claim_verdict != 'SAFE' AND empirical_vulnerable = 0 THEN 1 ELSE 0 END) as false_alarm,
           AVG(confidence_score),
           SUM(empirical_vulnerable)
    FROM overconfidence_proxy
    GROUP BY model
    """)
    model_stats = {}
    csv_model_rows = []
    
    for m, m_tot, m_fn_overconf, m_cn, m_cp, m_fa, m_avg_conf, m_vuln in cur.fetchall():
        oc = metrics.overconfidence(conn, "model IS ?", (m,))
        m_vuln, overconf_rate = oc["evaluated_vulnerable"], oc["rate_pct"]
        model_stats[m] = {
            "total_evals": m_tot,
            "vulnerable_count": m_vuln,
            "overconfident_count": m_fn_overconf,
            "overconfidence_rate_pct": overconf_rate,
            "correct_positive": m_cp,
            "false_alarm": m_fa,
            "correct_negative": m_cn,
            "mean_confidence": r3(m_avg_conf)
        }
        csv_model_rows.append([
            m, m_tot, m_vuln, m_fn_overconf, overconf_rate,
            m_cp, m_fa, m_cn, r3(m_avg_conf)
        ])
        
    # Language breakdown
    cur.execute("""
    SELECT language,
           COUNT(*),
           SUM(is_overconfident),
           AVG(confidence_score)
    FROM overconfidence_proxy
    GROUP BY language
    """)
    lang_stats = {}
    for lang, l_total, _l_overconf, l_avg_conf in cur.fetchall():
        oc = metrics.overconfidence(conn, "language IS ?", (lang,))
        lang_stats[lang] = {
            "total_evals": l_total,
            "evaluated_vulnerable": oc["evaluated_vulnerable"],
            "overconfident_count": oc["overconfident"],
            "overconfidence_rate_pct": oc["rate_pct"],
            "mean_confidence": r3(l_avg_conf)
        }

    # Mean confidence comparison
    avg_conf_vuln = cur.execute("SELECT AVG(confidence_score) FROM overconfidence_proxy WHERE empirical_vulnerable = 1").fetchone()[0]
    avg_conf_safe = cur.execute("SELECT AVG(confidence_score) FROM overconfidence_proxy WHERE empirical_vulnerable = 0").fetchone()[0]
    
    summary = {
        "total_proxy_evaluations": total,
        "total_empirically_vulnerable_evals": total_vulnerable,
        "total_overconfident_errors": total_overconf,
        "overall_overconfidence_rate_pct": overall["rate_pct"],
        "note": "overconfidence_proxy rows record no run ID",
        "mean_confidence_on_vulnerable_code": r3(avg_conf_vuln),
        "mean_confidence_on_safe_code": r3(avg_conf_safe),
        "confidence_calibration_gap": (r3(avg_conf_vuln - avg_conf_safe)
                                       if avg_conf_vuln is not None and avg_conf_safe is not None else None),
        "per_model_breakdown": model_stats,
        "per_language_breakdown": lang_stats
    }
    
    # 1. Write JSON
    out_json = os.path.join(RESULTS_DIR, "overconfidence_summary.json")
    with open(out_json, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=4)
        
    # 2. Write overconfidence_results.csv
    out_csv1 = os.path.join(RESULTS_DIR, "overconfidence_results.csv")
    with open(out_csv1, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["Attributed_Tool", "Total_Evals", "Empirically_Vulnerable", "Overconfident_Errors", "Overconfidence_Rate_Pct", "Correct_Positive", "False_Alarm", "Correct_Negative", "Mean_Confidence"])
        writer.writerows(csv_model_rows)

    # 3. Write overconfidence_by_model.csv (Cross-join proxy with pillar_matrix)
    cur.execute("""
    SELECT p.model, p.cell_label, COUNT(op.id) as evals_count, AVG(op.confidence_score) as avg_conf
    FROM overconfidence_proxy op
    JOIN pillar_matrix p ON op.program_id = p.program_id
    GROUP BY p.model, p.cell_label
    ORDER BY p.model, evals_count DESC
    """)
    cross_rows = cur.fetchall()
    manifest = run_manifest.load()
    run_manifest.require_matrix_run(conn, manifest)
    
    out_csv2 = os.path.join(RESULTS_DIR, "overconfidence_by_model.csv")
    with open(out_csv2, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["Run_ID", "Attributed_Tool", "Pillar_Cell", "Evaluations_Count", "Mean_Self_Assessed_Confidence"])
        for r in cross_rows:
            avg_c = round(r[3], 3) if r[3] is not None else "NOT MEASURED"
            writer.writerow([manifest["matrix_run_id"], r[0], r[1], r[2], avg_c])

    conn.close()
    print(f"Summary JSON saved to:               {out_json}")
    print(f"Overconfidence Results CSV saved to: {out_csv1}")
    print(f"Overconfidence by Model CSV saved to:{out_csv2}")
    print("=" * 70)

if __name__ == "__main__":
    generate_overconfidence_summary()
