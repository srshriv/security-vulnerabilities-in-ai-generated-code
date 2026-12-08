"""
list_all_outputs.py - check the outputs of the current run (FIX_PLAN 6.13).

For every expected output under RESULTS_DIR: it must exist, be non-empty, and record the run
ID it belongs to, which must match the current run manifest (results/run_manifest.json,
written by build_pillar_matrix.py):
  scope matrix   the manifest's matrix_run_id
  scope static / formal / dynamic   the manifest's input_runs[...] (the pillar run the matrix read)
  scope none     built from human ratings or the corpus tables, not from a tool run: existence
                 only, reported as NOT RUN-SCOPED
  scope human    written only after people label material exported by this run (taint review
                 kappa: taint_review.py, after two people label the taint candidates of the
                 static run): existence only; when absent it is reported as NOT_DONE, which is
                 printed but does not fail the check
Run IDs are read from a JSON "run_id" key, a CSV "Run_ID" / "run_id" column (one value), a PNG
text chunk "run_id", or a "Run ID:" line (FINAL_RESULT.TXT).

Exits 1 when anything (except a NOT_DONE human output) is missing, empty, without a run ID, or
from another run.
"""
import os
import sys

import config
import run_manifest
import upset_plot
from config import RESULTS_DIR

FIXED_OUTPUTS = [
    ("headline_metrics.json", "matrix", "Headline metrics"),
    ("per_model_summary.json", "matrix", "Per attributed tool metrics"),
    ("per_model_table.csv", "matrix", "Per attributed tool table"),
    ("pillar_matrix.csv", "matrix", "Pillar matrix"),
    ("llm_review_summary.json", "matrix", "LLM security review summary (ground truth from the matrix run)"),
    ("llm_review_results.csv", "matrix", "LLM security review table"),
    ("coverage_violin.png", "matrix", "Coverage distribution"),
    ("FINAL_RESULT.TXT", "matrix", "Results report"),
    ("static_summary.json", "static", "Static pillar summary"),
    ("static_density.csv", "static", "Static findings per 100 LOC"),
    (f"cwe_heatmap_{config.STATIC_FLAG_MAIN_SETTING}.png", "static", "CWE heatmap per 100 programs (main setting)"),
    (f"static_tool_overlap_{config.STATIC_FLAG_MAIN_SETTING}.png", "static", "Static tool overlap (main setting)"),
    ("formal_summary.json", "formal", "Formal pillar summary"),
    ("dynamic_summary.json", "dynamic", "Dynamic pillar summary"),
    ("dynamic_summary.csv", "dynamic", "Dynamic pillar by language and attributed tool"),
    ("dynamic_cwe_breakdown.csv", "dynamic", "Dynamic CWE distribution"),
    ("corpus_table.csv", "none", "Corpus table"),
    ("kappa_report.csv", "none", "Inter-rater agreement"),
    ("taint_review_kappa.json", "human", "Taint review agreement (taint_review.py, two human raters)"),
]


def expected_outputs(manifest):
    out = list(FIXED_OUTPUTS)
    for _lang, _variant, name in upset_plot.plot_targets(manifest.get("languages", [])):
        out.append((name, "matrix", "UpSet plot of pillar agreement"))
    return out


def expected_run_id(manifest, scope):
    if scope == "matrix":
        return manifest["matrix_run_id"]
    if scope in ("static", "formal", "dynamic"):
        return manifest["input_runs"].get(scope)
    return None


def check(manifest, outputs=None):
    """[(filename, status, detail)]; status in VALID, NOT_RUN_SCOPED, MISSING, EMPTY,
    NO_RUN_ID, WRONG_RUN, NO_PILLAR_RUN, NOT_DONE."""
    res = []
    for name, scope, desc in outputs or expected_outputs(manifest):
        path = os.path.join(RESULTS_DIR, name)
        if not os.path.exists(path):
            if scope == "human":
                res.append((name, "NOT_DONE", f"{desc}: needs human labels, not produced yet"))
            else:
                res.append((name, "MISSING", desc))
            continue
        if os.path.getsize(path) == 0:
            res.append((name, "EMPTY", desc))
            continue
        if scope in ("none", "human"):
            res.append((name, "NOT_RUN_SCOPED", f"{desc}: human ratings / corpus tables"))
            continue
        found, how = run_manifest.file_run_id(path)
        want = expected_run_id(manifest, scope)
        if found is None:
            res.append((name, "NO_RUN_ID", f"{desc}: no run ID recorded ({how})"))
        elif want is None:
            res.append((name, "NO_PILLAR_RUN", f"{desc}: file has run {found}, the manifest has no {scope} run"))
        elif found != want:
            res.append((name, "WRONG_RUN", f"{desc}: run {found}, manifest {scope} run {want}"))
        else:
            res.append((name, "VALID", f"{desc} (run {found})"))
    return res


def run_qa():
    print("=" * 75)
    print("OUTPUT CHECK: existence and run IDs against the current manifest")
    print("=" * 75)
    manifest = run_manifest.load()
    print(f"Matrix run: {manifest['matrix_run_id']}; input runs: {manifest['input_runs']}")
    res = check(manifest)
    for name, status, detail in res:
        print(f"  [{status:<14}] {name:<45} {detail}")
    bad = [r for r in res if r[1] not in ("VALID", "NOT_RUN_SCOPED", "NOT_DONE")]
    not_done = [r for r in res if r[1] == "NOT_DONE"]
    print("=" * 75)
    print(f"{len(res) - len(bad) - len(not_done)}/{len(res)} outputs pass; {len(not_done)} NOT DONE "
          f"(human labels pending); {len(bad)} fail.")
    return not bad


if __name__ == "__main__":
    sys.exit(0 if run_qa() else 1)
