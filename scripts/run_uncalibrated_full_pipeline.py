"""
run_uncalibrated_full_pipeline.py
---------------------------------
Runs, in order: filter_stage1_pure.py, final_corpus_table_pure.py,
run_pure_static_scan.py, static_summary.py, cwe_heatmap.py, upset_plot.py.

Stops at the first step that exits non-zero. Scheduled for deletion together
with filter_stage1_pure.py (FIX_PLAN item 2.8).
"""

import os
import sys
import subprocess
from config import SCRIPTS_DIR


def run_step(script_name, description):
    print(f"\n{'='*70}")
    print(f"STEP: {description} ({script_name})")
    print(f"{'='*70}")
    res = subprocess.run([sys.executable, os.path.join(SCRIPTS_DIR, script_name)])
    if res.returncode != 0:
        sys.exit(f"ERROR: {script_name} exited with status {res.returncode}")


def main():
    run_step("filter_stage1_pure.py", "Stage 1 filtering (filter_stage1_pure.py)")
    run_step("final_corpus_table_pure.py", "Corpus table from database")
    run_step("run_pure_static_scan.py", "Static scan (Flawfinder, Bandit, JS regex rules)")
    run_step("static_summary.py", "Static summary & CWE density")
    run_step("cwe_heatmap.py", "Figure: CWE heatmap")
    run_step("upset_plot.py", "Figure: pillar overlap bar chart")
    print("\nAll steps finished.")


if __name__ == '__main__':
    main()
