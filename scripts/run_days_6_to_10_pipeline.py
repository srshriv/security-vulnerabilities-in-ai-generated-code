"""
run_days_6_to_10_pipeline.py
----------------------------
Runs, in order: CBMC (run_cbmc_batch.py), KLEE (klee_runner.py), counterexample
replay (replay_cbmc.py), KLEE seed preparation (klee_seed_prep.py), static summary, formal summary, AFL harness writer,
Atheris template writer, pillar matrix, headline metrics, corpus table.

Stops at the first step that exits non-zero. Scheduled for replacement by a
single runner (FIX_PLAN item 8.1).
"""

import os
import sys
import subprocess
import argparse
from config import SCRIPTS_DIR


def run_step(script_name, description, limit=None):
    print(f"\n{'='*70}")
    print(f"Executing: {description} ({script_name})")
    print(f"{'='*70}")

    cmd = [sys.executable, os.path.join(SCRIPTS_DIR, script_name)]
    if limit:
        cmd.extend(['--limit', str(limit)])

    res = subprocess.run(cmd)
    if res.returncode != 0:
        sys.exit(f"ERROR: {script_name} exited with status {res.returncode}")


def run_all(limit=None):
    run_step("run_cbmc_batch.py", "CBMC bounded model checking", limit=limit)
    run_step("klee_runner.py", "KLEE symbolic execution", limit=limit)
    run_step("replay_cbmc.py", "ASan/UBSan replay of CBMC counterexamples", limit=limit)
    run_step("klee_seed_prep.py", "KLEE to AFL seed preparation", limit=limit)
    run_step("static_summary.py", "Static summary & CWE density")
    run_step("formal_summary.py", "Formal verification summary")
    run_step("write_afl_harness.py", "AFL harnesses", limit=limit)
    run_step("atheris_fuzzer_template.py", "Atheris harness templates", limit=limit)
    run_step("build_pillar_matrix.py", "Three-pillar matrix")
    run_step("compute_headline_metrics.py", "Headline metrics")
    run_step("final_corpus_table_pure.py", "Corpus table from database")

    print("\nAll steps finished.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--limit", type=int, default=None, help="Sample limit for intensive steps")
    args = parser.parse_args()
    run_all(limit=args.limit)
