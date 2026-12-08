#!/usr/bin/env bash
set -e

cd "$(dirname "$0")/.."
export PYTHONUNBUFFERED=1

echo "==========================================================================="
echo "STEP 1: Dynamic pillar smoke test on the fixture database (never the corpus)"
echo "==========================================================================="
SMOKE_DIR=$(mktemp -d)
python3 tests/make_fixture_db.py "$SMOKE_DIR/test_corpus.db"
python3 scripts/build_analysis_set.py --db "$SMOKE_DIR/test_corpus.db"
RESULTS_DIR="$SMOKE_DIR/results" python3 scripts/run_dynamic.py --db "$SMOKE_DIR/test_corpus.db" --fuzz-seconds 10

echo "==========================================================================="
echo "STEP 2: LLM security review smoke test on the fixture database (never the corpus)"
echo "==========================================================================="
echo "[2a] LLM security review, 5 requests (needs the reviewer API keys)..."
RESULTS_DIR="$SMOKE_DIR/results" python3 scripts/run_llm_review.py --db "$SMOKE_DIR/test_corpus.db" --limit 5

echo "==========================================================================="
echo "STEP 3: Full Dynamic Runs"
echo "==========================================================================="
echo "[3a] Dynamic pillar on the corpus (AFL++ on C, scripted Python execution, in the sandbox)..."
python3 scripts/run_dynamic.py

echo "[3c] LLM security review (fixed-reviewer, config.REVIEWER_MODELS; continue a stopped run with --resume RUN_ID)..."
python3 scripts/run_llm_review.py

echo "[3d] Dynamic summary & CSV generation..."
python3 scripts/dynamic_summary.py

echo "==========================================================================="
echo "STEP 4: Pillar Matrix & Headline Metrics Calculation"
echo "==========================================================================="
echo "[4a] Building the pillar matrix per language (writes results/run_manifest.json)..."
python3 scripts/build_pillar_matrix.py

echo "[4b] LLM security review summary (ground truth from this matrix run)..."
python3 scripts/llm_review_summary.py

echo "[4c] Computing Headline Metrics..."
python3 scripts/compute_headline_metrics.py

echo "==========================================================================="
echo "STEP 5: Kappa report and figures"
echo "==========================================================================="
echo "[5a] Kappa report (human ratings only)..."
python3 scripts/kappa_report.py

echo "[5b] Coverage violin plot..."
python3 scripts/coverage_violin.py

echo "[5c] UpSet plots of pillar agreement per language..."
python3 scripts/upset_plot.py

echo "[5d] CWE heatmap (findings per 100 programs)..."
python3 scripts/cwe_heatmap.py

echo "[5e] Static overlap plot..."
python3 scripts/static_overlap.py

echo "[5f] FINAL_RESULT.TXT from this run's files..."
python3 scripts/generate_final_result_doc.py

echo "==========================================================================="
echo "STEP 6: Check that outputs exist and match the run manifest"
echo "==========================================================================="
python3 scripts/list_all_outputs.py

echo "==========================================================================="
echo "ALL STEPS FINISHED"
echo "==========================================================================="
