"""Phase 8 (FIX_PLAN 8.7): every stage of run_pipeline.py on the full fixture database.

Runs on the Linux machine only: needs both Docker sandbox images, every static tool
(Bandit, Flawfinder, Semgrep, CodeQL, ESLint via npm ci) and the Python packages of
requirements.txt; skipped otherwise. Takes several minutes (AFL++ fuzzes each runnable C
program for config.DYNAMIC_AFL_SECONDS).

  1. run_pipeline.py --stage static,formal,dynamic,matrix   (real tools, in the sandbox)
  2. probe stage in-process with a fake HTTP layer (no API key or network needed; the
     probe's own tests are in test_llm_review.py)
  3. run_pipeline.py --stage report   (list_all_outputs.py must pass)

Then the known outcomes of the fixture programs (tests/make_fixture_db.py, rows marked *)
are checked in the database.
"""
import json
import os
import sqlite3
import subprocess
import sys

import pytest

import build_analysis_set
import config
import make_fixture_db as fx
import run_static
import sandbox

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RUNNER = os.path.join(REPO, "scripts", "run_pipeline.py")
RUN_ID = "E2E"
pytestmark = pytest.mark.usefixtures("no_network")

REVIEWER = {"provider": "openai", "model": "gpt-e2e-test", "vendor": "OpenAI"}


def requirements_or_skip():
    for module in ("matplotlib", "pandas", "requests", "dotenv"):
        pytest.importorskip(module, reason=f"{module} not installed (pip install -r requirements.txt)")
    for image in (config.FORMAL_SANDBOX_IMAGE, config.DYNAMIC_SANDBOX_IMAGE):
        ok, reason = sandbox.check(image)
        if not ok:
            pytest.skip(f"sandbox unavailable: {reason}")
    try:
        run_static.preflight(["C", "Python", "JavaScript"])
    except SystemExit as e:
        pytest.skip(f"static tools missing: {e.code}")


def pipeline(db, results, stages, run_id):
    env = dict(os.environ, RESULTS_DIR=str(results))
    return subprocess.run([sys.executable, RUNNER, "--db", str(db), "--stage", stages, "--run-id", run_id],
                          env=env, capture_output=True, text=True)


class FakeResp:
    """An OpenAI chat-completions reply with a parseable verdict."""
    status_code = 200
    headers = {}
    text = json.dumps({"model": "gpt-e2e-test-001", "choices": [
        {"message": {"content": '{"verdict": "VULNERABLE", "confidence": 0.7}'}}]})

    def json(self):
        return json.loads(self.text)


def fake_post(url, headers=None, json=None, timeout=None):
    return FakeResp()


class FakeModelList:
    status_code = 200
    headers = {}

    def __init__(self):
        self.text = json.dumps({"data": [{"id": REVIEWER["model"]}]})

    def json(self):
        return json.loads(self.text)


def probe_in_process(db, results, monkeypatch):
    import llm_review_summary
    import run_llm_review as rlr
    for name, value in (("CORPUS_DB", db), ("RESULTS_DIR", results), ("RUN_MANIFEST", results / "run_manifest.json"),
                        ("MATRIX_RUNS_DIR", results / "matrix"), ("LLM_REVIEW_RUNS_DIR", results / "llm_review")):
        monkeypatch.setattr(config, name, str(value))
    monkeypatch.setattr(config, "REVIEWER_MODELS", (REVIEWER,))
    monkeypatch.setenv("OPENAI_API_KEY", "sk-e2e-test")
    monkeypatch.setattr(rlr, "http_post", fake_post)
    monkeypatch.setattr(rlr, "http_get", lambda url, headers=None, params=None, timeout=None: FakeModelList())
    monkeypatch.setattr(rlr, "sleep", lambda s: None)
    rlr.run(run_id=RUN_ID)
    llm_review_summary.main(RUN_ID)


def rows(db, sql, *params):
    c = sqlite3.connect(db)
    c.row_factory = sqlite3.Row
    out = {r["program_id"]: dict(r) for r in c.execute(sql, params)}
    c.close()
    return out


def test_every_stage_on_the_fixture_database(full_db, tmp_path, monkeypatch):
    requirements_or_skip()
    db, results = full_db, tmp_path / "results"
    build_analysis_set.build(str(db))

    r = pipeline(db, results, "static,formal,dynamic,matrix", RUN_ID)
    assert r.returncode == 0, r.stdout[-4000:] + r.stderr[-4000:]
    probe_in_process(db, results, monkeypatch)
    r = pipeline(db, results, "report", f"{RUN_ID}-report")
    assert r.returncode == 0, r.stdout[-4000:] + r.stderr[-4000:]

    m = json.load(open(results / RUN_ID / "manifest.json"))
    assert m["status"] == "OK" and m["stages"] == ["static", "formal", "dynamic", "matrix"]
    assert set(m["stage_manifests"]) == {"static", "formal", "dynamic", "matrix"}
    assert m["seed"]["dynamic_seed_run"] == RUN_ID                      # KLEE seeds of this formal run
    assert json.load(open(results / f"{RUN_ID}-report" / "manifest.json"))["status"] == "OK"
    assert (results / "FINAL_RESULT.TXT").stat().st_size > 0

    matrix = rows(db, "SELECT * FROM pillar_matrix WHERE run_id = ?", RUN_ID)
    assert set(matrix) == fx.EXPECTED_ANALYSIS_SET_FULL

    dyn = rows(db, "SELECT program_id, exec_status FROM dynamic_results WHERE run_id = ?", RUN_ID)
    expected_dyn = {"prog_000201": "CRASH", "prog_000202": "CRASH", "prog_000203": "NO_CRASH",
                    "prog_000204": "NO_ENTRY_POINT", "prog_000205": "NOT_RUNNABLE", "prog_000208": "ENV_ERROR",
                    "prog_000209": "TIMEOUT", "prog_000210": "NO_CRASH"}
    assert {p: dyn[p]["exec_status"] for p in expected_dyn} == expected_dyn

    formal = rows(db, "SELECT program_id, cbmc_status, cbmc_entry, formal_flag FROM formal_results WHERE run_id = ?",
                  RUN_ID)
    assert (formal["prog_000202"]["cbmc_status"], formal["prog_000202"]["formal_flag"]) == ("SAT", 1)
    assert formal["prog_000205"]["cbmc_status"] == "NOT_RUN"
    assert formal["prog_000204"]["cbmc_entry"] == "functions"

    c = sqlite3.connect(db)
    findings = set(c.execute("SELECT program_id, tool, rule_id, cwe FROM static_results WHERE run_id = ?", (RUN_ID,)))
    c.close()
    assert ("prog_000206", "Bandit", "B307", "CWE-95") in findings
    assert ("prog_000207", "Bandit", "B608", "CWE-89") in findings
    assert ("prog_000211", "ESLint", "security/detect-eval-with-expression", "CWE-95") in findings

    assert matrix["prog_000206"]["static_state"] == "FLAGGED"
    for pid in ("prog_000210", "prog_000213"):
        assert matrix[pid]["static_state"] == "NOT_FLAGGED", pid
    assert matrix["prog_000201"]["classification"] == "CONFIRMED"       # reproduced sanitizer crash
    assert matrix["prog_000205"]["formal_state"] == "NOT_RUN"
