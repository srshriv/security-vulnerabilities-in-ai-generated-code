"""Phase 8 decision 1: "full_run". Paper numbers may only come from one full pipeline run.

full_run is true only when --stage all ran every stage in one run without --limit and the
report read only that run's results. A limited run or mixed run IDs give full_run false,
with the reasons, and a warning.
"""
import json
import os
import sqlite3

import pytest

import build_pillar_matrix as bpm
import compute_headline_metrics as chm
import config
import generate_final_result_doc
import run_manifest
import run_pipeline as rp
import test_matrix

R = "20261208T120000Z"
env = test_matrix.env          # the matrix fixture (populated database, results in tmp)


def pipeline_manifest(results, run_id=R, **over):
    m = {"run_id": run_id, "status": "OK", "stages": list(config.PIPELINE_STAGES), "limit": None,
         "steps": [{"stage": s, "script": "x.py", "exit_code": 0} for s in config.PIPELINE_STAGES]}
    m.update(over)
    os.makedirs(results / run_id, exist_ok=True)
    (results / run_id / "manifest.json").write_text(json.dumps(m))
    return m


def matrix_manifest(matrix=R, static=R, formal=R, dynamic=R):
    return {"matrix_run_id": matrix, "input_runs": {"static": static, "formal": formal, "dynamic": dynamic}}


@pytest.fixture
def results(tmp_path, monkeypatch):
    r = tmp_path / "results"
    monkeypatch.setattr(config, "RESULTS_DIR", str(r))
    monkeypatch.delenv(config.PIPELINE_RUN_ID_ENV, raising=False)
    return r


# ---------------------------------------------------------------- the definition

def test_full_run_when_every_result_is_from_one_full_pipeline_run(results):
    pipeline_manifest(results)
    assert run_manifest.full_run_status(matrix_manifest(), R) == (True, R, [])


def test_limited_run_is_not_full(results):
    pipeline_manifest(results, limit=20)
    ok, _, reasons = run_manifest.full_run_status(matrix_manifest(), R)
    assert not ok and any("limited run (--limit 20)" in r for r in reasons)


@pytest.mark.parametrize("ids,review,expect", [
    (dict(dynamic="20261101T000000Z"), R, "mixed run IDs"),
    (dict(static="S1", formal="F1"), R, "mixed run IDs"),
    ({}, "review-older", "mixed run IDs"),
    ({}, None, "no llm_review run"),
    (dict(formal=None), R, "no formal run"),
])
def test_mixed_or_missing_run_ids_are_not_full(results, ids, review, expect):
    pipeline_manifest(results)
    ok, source, reasons = run_manifest.full_run_status(matrix_manifest(**ids), review)
    assert not ok and source is None and any(expect in r for r in reasons), reasons


def test_partial_failed_or_foreign_runs_are_not_full(results, monkeypatch):
    m = matrix_manifest()
    pipeline_manifest(results, stages=["static", "matrix", "report"])
    assert "not every stage" in " ".join(run_manifest.full_run_status(m, R)[2])
    pipeline_manifest(results, status="FAILED", failed_step="dynamic: run_dynamic.py (exit 1)")
    assert "failed step" in " ".join(run_manifest.full_run_status(m, R)[2])
    os.remove(results / R / "manifest.json")
    assert "not made by run_pipeline.py" in run_manifest.full_run_status(m, R)[2][0]


def test_running_run_is_full_only_for_its_own_report_step(results, monkeypatch):
    pipeline_manifest(results, status="RUNNING")
    assert not run_manifest.full_run_status(matrix_manifest(), R)[0]
    monkeypatch.setenv(config.PIPELINE_RUN_ID_ENV, R)
    assert run_manifest.full_run_status(matrix_manifest(), R)[0]
    monkeypatch.setenv(config.PIPELINE_RUN_ID_ENV, "another-run")
    assert not run_manifest.full_run_status(matrix_manifest(), R)[0]


# ---------------------------------------------------------------- the pipeline manifest

def test_pipeline_full_run_needs_all_stages_no_limit_ok_and_full_report_inputs(monkeypatch):
    monkeypatch.setattr(rp, "report_inputs_status", lambda: {"full_run": True, "pipeline_run": R, "reasons": []})
    assert rp.full_run_record(list(rp.STAGES), None, "OK", R)[0] is True
    assert rp.full_run_record(list(rp.STAGES), 5, "OK", R)[0] is False
    assert rp.full_run_record(["static", "matrix"], None, "OK", R)[0] is False
    assert rp.full_run_record(list(rp.STAGES), None, "FAILED", R)[0] is False
    assert rp.full_run_record(list(rp.STAGES), None, "OK", "other-run")[0] is False
    monkeypatch.setattr(rp, "report_inputs_status",
                        lambda: {"full_run": False, "pipeline_run": None, "reasons": ["mixed run IDs: x"]})
    ok, reasons, inputs = rp.full_run_record(list(rp.STAGES), None, "OK", R)
    assert not ok and "mixed run IDs" in reasons[0] and inputs["full_run"] is False


# ---------------------------------------------------------------- the report stage

def test_report_on_mixed_runs_warns_and_writes_full_run_false(env, capsys):
    db, results = env
    bpm.build_matrix(run_id="M1")                  # inputs S1 / F1 / D1: mixed run IDs
    chm.compute_headline_metrics()
    generate_final_result_doc.main()
    err = capsys.readouterr().err
    assert "WARNING: NOT A FULL RUN" in err and "mixed run IDs" in err
    for name in ("headline_metrics.json", "per_model_summary.json"):
        d = json.load(open(results / name))
        assert d["full_run"] is False and any("mixed run IDs" in r for r in d["full_run_reasons"]), name
    text = (results / "FINAL_RESULT.TXT").read_text()
    assert "Full run: NO. NOT A SOURCE OF NUMBERS FOR THE PAPER." in text


def test_report_on_one_full_run_writes_full_run_true(env, capsys):
    db, results = env
    c = sqlite3.connect(db)
    for table in ("static_results", "static_tool_runs", "formal_results", "dynamic_results", "dynamic_runs"):
        c.execute(f"UPDATE {table} SET run_id = ?", (R,))
    c.execute("INSERT INTO llm_review_runs (run_id, started_at, mode, reviewer_models, seed, sample_sizes, "
              "prompt_sha256, config_json, complete) VALUES (?, 't', 'fixed-reviewer', '[]', 42, '{}', 'x', '{}', 1)",
              (R,))
    c.commit()
    c.close()
    pipeline_manifest(results)
    bpm.build_matrix(run_id=R)
    chm.compute_headline_metrics()
    generate_final_result_doc.main()
    assert "NOT A FULL RUN" not in capsys.readouterr().err
    d = json.load(open(results / "headline_metrics.json"))
    assert (d["full_run"], d["full_run_pipeline_run"], d["full_run_reasons"]) == (True, R, [])
    assert f"Full run: YES (pipeline run {R}" in (results / "FINAL_RESULT.TXT").read_text()
