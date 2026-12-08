"""
dynamic_summary.py
------------------
Dynamic analysis ingester and summary generator:
1. Ingests AFL crashes, scripted Python execution results, taint tracking and
   hang logs (observed timeouts only).
2. Updates `dynamic_results` table in `corpus.db`.
3. Computes:
   - Dynamic crash rate (C)
   - Dynamic injection / exception rate (Python & JS)
   - Dynamic CWE distribution
   - Mean/quartiles edge coverage
4. Generates:
   - results/dynamic_summary.json
   - results/dynamic_summary.csv
   - results/dynamic_cwe_breakdown.csv
   - results/python_injection_rate.csv
   - results/pillar_matrix.csv
"""

import os
import sys
import json
import csv
import numpy as np

from config import RESULTS_DIR, UNMAPPED_CWE, connect
os.makedirs(RESULTS_DIR, exist_ok=True)

# Import submodule functions
from run_afl_batches import run_afl_batches
from deduplicate_crashes import deduplicate_all_crashes
from edge_coverage import compute_edge_coverage
from hang_detection import analyze_hangs
from run_atheris_fuzzing import run_python_fuzzing
from taint_tracker import analyze_taint

def run_dynamic_pipeline_and_summary(limit=None):
    print("=" * 70)
    print("DYNAMIC ANALYSIS PIPELINE & CSV GENERATION")
    print("=" * 70)
    
    # Run submodules
    crashed_pids, hang_pids = run_afl_batches(limit)
    crashes_summary = deduplicate_all_crashes(limit)
    coverage_map = compute_edge_coverage(limit)
    hang_map = analyze_hangs(limit)
    py_fuzz_map = run_python_fuzzing(limit)
    taint_map = analyze_taint(limit)

    conn = connect()
    cur = conn.cursor()
    
    cur.execute("DELETE FROM dynamic_results")
    conn.commit()
    
    # Programs of the analysis set (view built by build_analysis_set.py)
    cur.execute("""
    SELECT program_id, language, attributed_tool
    FROM analysis_set
    ORDER BY id ASC
    """)
    rows = cur.fetchall()
    print(f"\nPopulating dynamic_results table for {len(rows)} programs...")
    
    cwe_dist = {}
    total_c_crashes = 0
    total_py_injections = 0
    total_hangs = 0
    
    model_dynamic_stats = {}
    py_injection_by_sink = {}

    for pid, lang, model in rows:
        afl_c = 1 if pid in crashed_pids or (pid in crashes_summary and crashes_summary[pid].get("crashed")) else 0
        crash_info = crashes_summary.get(pid, {})
        conf_count = crash_info.get("confirmed_count")
        u_hashes = json.dumps(crash_info.get("unique_hashes", [])) if crash_info.get("unique_hashes") else None
        dynamic_cwe = crash_info.get("dynamic_cwe")
        if afl_c and not dynamic_cwe:
            dynamic_cwe = UNMAPPED_CWE
        
        h_info = hang_map.get(pid, {})
        afl_h = h_info.get("afl_hang", 0)
        h_conf = h_info.get("hang_confirmed", 0)
        h_cwe = h_info.get("hang_cwe")
        
        cov_pct = coverage_map.get(pid)

        
        py_info = py_fuzz_map.get(pid, {})
        ath_crashed = py_info.get("atheris_crashed", 0)
        ath_exc = py_info.get("atheris_exception_type")
        
        t_info = taint_map.get(pid, {})
        t_flows = t_info.get("taint_flows")
        inj_conf = t_info.get("final_injection_confirmed", 0)
        
        if lang in ('Python', 'JavaScript'):
            if inj_conf or ath_crashed:
                total_py_injections += 1
                if not dynamic_cwe:
                    dynamic_cwe = UNMAPPED_CWE
                    if t_flows:
                        flows_list = json.loads(t_flows)
                        if flows_list and flows_list[0].get("cwe"):
                            dynamic_cwe = flows_list[0]["cwe"]
                        for fl in flows_list:
                            sink_name = fl.get("sink", "unknown")
                            py_injection_by_sink[sink_name] = py_injection_by_sink.get(sink_name, 0) + 1
        else:
            # A hang is reported separately and is not a crash.
            if afl_c:
                total_c_crashes += 1
                
        if h_conf:
            total_hangs += 1

        if dynamic_cwe and dynamic_cwe != UNMAPPED_CWE:
            cwe_dist[dynamic_cwe] = cwe_dist.get(dynamic_cwe, 0) + 1
            
        classification = "DYNAMIC_CONFIRMED" if (afl_c or inj_conf or ath_crashed) else "DYNAMIC_CLEAN"

        cur.execute("""
        INSERT INTO dynamic_results
        (program_id, afl_crashed, afl_hang, confirmed_crash_count, unique_crash_hashes,
         dynamic_cwe, hang_cwe, hang_confirmed, edge_coverage_pct,
         atheris_crashed, atheris_exception_type, taint_flows, final_injection_confirmed,
         classification)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (pid, afl_c, afl_h, conf_count, u_hashes, dynamic_cwe, h_cwe, h_conf, cov_pct,
              ath_crashed, ath_exc, t_flows, inj_conf, classification))
              
        # Model stats accumulator
        m_stat = model_dynamic_stats.setdefault(model, {"total": 0, "crashed": 0, "hung": 0, "injected": 0, "cov": []})
        m_stat["total"] += 1
        if afl_c: m_stat["crashed"] += 1
        if h_conf: m_stat["hung"] += 1
        if inj_conf or ath_crashed: m_stat["injected"] += 1
        m_stat["cov"].append(cov_pct)

    conn.commit()
    
    # Calculate summary metrics
    total_programs = len(rows)
    c_count = len([r for r in rows if r[1] == 'C'])
    py_count = len([r for r in rows if r[1] == 'Python'])
    all_covs = [v for v in coverage_map.values() if v is not None]

    def _stat(fn, values, *a):
        return round(float(fn(values, *a)), 2) if values else None

    def _rate(num, den):
        return round(num / den * 100, 2) if den else None

    summary = {
        "total_programs_analyzed": total_programs,
        "c_programs_count": c_count,
        "python_programs_count": py_count,
        "c_programs_crashed_count": total_c_crashes,
        "c_crash_rate_pct": _rate(total_c_crashes, c_count),
        "python_injection_triggers_count": total_py_injections,
        "python_injection_rate_pct": _rate(total_py_injections, py_count),
        "confirmed_hangs_count": total_hangs,
        "edge_coverage_n": len(all_covs),
        "mean_edge_coverage_pct": _stat(np.mean, all_covs),
        "median_edge_coverage_pct": _stat(np.median, all_covs),
        "q25_edge_coverage_pct": _stat(np.percentile, all_covs, 25),
        "q75_edge_coverage_pct": _stat(np.percentile, all_covs, 75),
        "dynamic_cwe_distribution": cwe_dist
    }
    
    # 1. Write results/dynamic_summary.json
    out_json = os.path.join(RESULTS_DIR, "dynamic_summary.json")
    with open(out_json, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=4)
        
    # 2. Write results/dynamic_summary.csv
    csv_summary_path = os.path.join(RESULTS_DIR, "dynamic_summary.csv")
    with open(csv_summary_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["Attributed_Tool", "Total_Analyzed", "C_Crashes", "Hangs", "Python_JS_Injections", "Mean_Edge_Coverage", "Median_Coverage", "Q25_Coverage", "Q75_Coverage"])
        for m, s in model_dynamic_stats.items():
            covs = [c for c in s["cov"] if c is not None]
            def _fmt(v):
                return "NOT MEASURED" if v is None else f"{v:.1f}%"
            writer.writerow([
                m, s["total"], s["crashed"], s["hung"], s["injected"],
                _fmt(_stat(np.mean, covs)), _fmt(_stat(np.median, covs)),
                _fmt(_stat(np.percentile, covs, 25)), _fmt(_stat(np.percentile, covs, 75))
            ])

            
    # 3. Write results/dynamic_cwe_breakdown.csv
    csv_cwe_path = os.path.join(RESULTS_DIR, "dynamic_cwe_breakdown.csv")
    with open(csv_cwe_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["CWE_Identifier", "Finding_Count", "Percentage_Of_Dynamic_Findings"])
        total_dyn = sum(cwe_dist.values())
        for cwe, cnt in sorted(cwe_dist.items(), key=lambda x: x[1], reverse=True):
            writer.writerow([cwe, cnt, f"{cnt/max(total_dyn, 1)*100:.1f}%"])

    # 4. Write results/python_injection_rate.csv
    csv_py_path = os.path.join(RESULTS_DIR, "python_injection_rate.csv")
    with open(csv_py_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["Sink_Category", "Trigger_Count", "Description"])
        sink_desc = {
            "execute": "SQL Injection (CWE-89)",
            "executemany": "SQL Injection (CWE-89)",
            "system": "Command Injection (CWE-78)",
            "popen": "Command Injection (CWE-78)",
            "run": "Command Injection (CWE-78)",
            "eval": "Code / Eval Injection (CWE-95)",
            "exec": "Code Execution (CWE-94)",
            "loads": "Unsafe Deserialization (CWE-502)",
            "load": "Unsafe Deserialization (CWE-502)",
            "open": "Path Traversal (CWE-22)"
        }
        for sink, cnt in sorted(py_injection_by_sink.items(), key=lambda x: x[1], reverse=True):
            writer.writerow([sink, cnt, sink_desc.get(sink, "Injection Sink")])

    conn.close()
    
    print("\n" + "=" * 70)
    print("DYNAMIC SUMMARY & CSV EXPORTS COMPLETE:")
    print(f"  dynamic_summary.json:        {out_json}")
    print(f"  dynamic_summary.csv:         {csv_summary_path}")
    print(f"  dynamic_cwe_breakdown.csv:   {csv_cwe_path}")
    print(f"  python_injection_rate.csv:   {csv_py_path}")
    print("=" * 70)
    return summary

if __name__ == "__main__":
    run_dynamic_pipeline_and_summary()
