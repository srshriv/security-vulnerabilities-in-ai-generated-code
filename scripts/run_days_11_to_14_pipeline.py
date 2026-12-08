"""
run_days_11_to_14_pipeline.py
------------------------------
Runs the dynamic, matrix, metrics, kappa and figure scripts in order:
run_dynamic.py (AFL++ on C, scripted Python execution, in the Docker sandbox),
dynamic summary, LLM security review and its summary, pillar matrix, headline
metrics, kappa report, figures, output check. With --limit the dynamic run is not
complete and dynamic_summary.py stops (it reads complete runs only).

Stops at the first step that exits non-zero. Scheduled for replacement by a
single runner (FIX_PLAN item 8.1).
"""

import os
import sys
import subprocess
import argparse
from config import SCRIPTS_DIR


def run_step(script_name, description, extra_args=None):
    print(f"\n{'='*75}")
    print(f"Executing: {description} ({script_name})")
    print(f"{'='*75}")

    cmd = [sys.executable, os.path.join(SCRIPTS_DIR, script_name)]
    if extra_args:
        cmd.extend(extra_args)

    res = subprocess.run(cmd)
    if res.returncode != 0:
        sys.exit(f"ERROR: {script_name} exited with status {res.returncode}")


def run_all(limit=None):
    limit_args = ['--limit', str(limit)] if limit else []

    run_step("run_dynamic.py", "Dynamic pillar: AFL++ (C), scripted execution (Python), in the sandbox",
             limit_args)
    run_step("dynamic_summary.py", "Dynamic summary & CSV exports (newest complete dynamic run)")
    run_step("build_pillar_matrix.py", "Pillar matrix per language & CSV; run manifest")
    run_step("run_llm_review.py", "LLM security review (fixed-reviewer)")
    run_step("llm_review_summary.py", "LLM security review summary against the matrix run")
    run_step("compute_headline_metrics.py", "Headline metrics per language and formal variant")
    run_step("kappa_report.py", "Kappa report from human ratings")
    run_step("coverage_violin.py", "Figure: coverage violin plot")
    run_step("upset_plot.py", "Figure: UpSet plots of pillar agreement per language")
    run_step("cwe_heatmap.py", "Figure: CWE heatmap per 100 programs")
    run_step("static_overlap.py", "Figure: static tool overlap")
    run_step("generate_final_result_doc.py", "FINAL_RESULT.TXT from this run's files")
    run_step("list_all_outputs.py", "Check outputs exist and match the run manifest")

    print("\nAll steps finished.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--limit", type=int, default=None, help="Sample limit for intensive steps")
    args = parser.parse_args()
    run_all(limit=args.limit)
