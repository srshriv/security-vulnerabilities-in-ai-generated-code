#!/usr/bin/env bash
set -e

cd "$(dirname "$0")/.."
export PYTHONUNBUFFERED=1

echo "==========================================================================="
echo "STEP 1: Checking Python coverage package"
echo "==========================================================================="
python3 -c "import coverage; print('coverage version:', coverage.__version__)"

echo "==========================================================================="
echo "STEP 2: Initial Quick Smoke Tests (limit/calls)"
echo "==========================================================================="
echo "[2a] Testing overconfidence proxy (20 calls)..."
python3 scripts/run_overconfidence_proxy.py --calls 20

echo "[2b] Testing atheris fuzzing (50 programs)..."
python3 scripts/run_atheris_fuzzing.py --limit 50

echo "[2c] Testing edge coverage (50 programs)..."
python3 scripts/edge_coverage.py --limit 50

echo "==========================================================================="
echo "STEP 3: Full Dynamic Runs"
echo "==========================================================================="
echo "[3a] Running full Atheris fuzzing on Python corpus..."
python3 scripts/run_atheris_fuzzing.py

echo "[3b] Running full Edge Coverage measurement..."
python3 scripts/edge_coverage.py

echo "[3c] Running Overconfidence Proxy..."
python3 scripts/run_overconfidence_proxy.py --calls 1000

echo "[3d] Running dynamic summary & CSV generation..."
python3 scripts/dynamic_summary.py

echo "==========================================================================="
echo "STEP 4: Pillar Matrix & Headline Metrics Calculation"
echo "==========================================================================="
echo "[4a] Building 3-Pillar Matrix..."
python3 scripts/build_pillar_matrix.py

echo "[4b] Computing Headline Metrics..."
python3 scripts/compute_headline_metrics.py

echo "==========================================================================="
echo "STEP 5: Kappa report and figures"
echo "==========================================================================="
echo "[5a] Kappa report (human ratings only)..."
python3 scripts/kappa_report.py

echo "[5b] Coverage violin plot..."
python3 scripts/coverage_violin.py

echo "[5c] Pillar overlap bar chart..."
python3 scripts/upset_plot.py

echo "[5d] CWE heatmap..."
python3 scripts/cwe_heatmap.py

echo "[5e] Static overlap plot..."
python3 scripts/static_overlap.py

echo "==========================================================================="
echo "STEP 6: Check that output files exist"
echo "==========================================================================="
python3 scripts/list_all_outputs.py

echo "==========================================================================="
echo "ALL STEPS FINISHED"
echo "==========================================================================="
