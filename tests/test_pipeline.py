"""Phase 8: the one runner (run_pipeline.py), its refusals and manifest, and reset_results.py.

Tool-free: Docker and the static tools are replaced where a refusal is tested; the stage
run here (matrix) needs no tool.
"""
import json
import os
import sqlite3
import subprocess
import sys

import pytest

import build_analysis_set
import config
import make_fixture_db
import reset_results
import run_pipeline as rp
import run_static
import sandbox
from test_matrix import populate

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(REPO, "scripts")
FINAL = ({"provider": "openai", "model": "gpt-test-1", "vendor": "OpenAI"},)


def human_snapshot(db):
    c = sqlite3.connect(db)
    out = {t: sorted(c.execute(f"SELECT * FROM {t}").fetchall(), key=repr) for t in config.HUMAN_TABLES}
    c.close()
    return out


@pytest.fixture
def ready(full_db, tmp_path, monkeypatch):
    """Full fixture database with the analysis_set views; results in tmp; every external
    check passes (images present, static tools present, final reviewer list, API key)."""
    build_analysis_set.build(str(full_db))
    results = tmp_path / "results"
    for name, value in (("RESULTS_DIR", results), ("MATRIX_RUNS_DIR", results / "matrix"),
                        ("RUN_MANIFEST", results / "run_manifest.json"),
                        ("STATIC_RUNS_DIR", results / "static"), ("FORMAL_RUNS_DIR", results / "formal"),
                        ("DYNAMIC_RUNS_DIR", results / "dynamic"), ("LLM_REVIEW_RUNS_DIR", results / "llm_review")):
        monkeypatch.setattr(config, name, str(value))
    monkeypatch.setattr(sandbox, "check", lambda image: (True, None))
    monkeypatch.setattr(sandbox, "sanitizer_self_test", lambda stage: {"stage": stage, "ok": True})
    monkeypatch.setattr(run_static, "preflight", lambda languages: {})
    monkeypatch.setattr(config, "REVIEWER_MODELS", FINAL)
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test")
    monkeypatch.setattr(rp, "host_tool_versions", lambda: {"python": "test"})
    return full_db, results


# ---------------------------------------------------------------- stages

def test_stage_parsing_keeps_canonical_order():
    assert rp.parse_stages("all") == list(rp.STAGES)
    assert rp.parse_stages("report,static") == ["static", "report"]
    with pytest.raises(SystemExit, match="unknown stage"):
        rp.parse_stages("static,fuzz")


def test_every_step_script_exists_and_run_ids_are_passed():
    for stage in rp.STAGES:
        for script, args in rp.steps_for(stage, "R9", 5, seed_run="F1", dynamic_run="R9"):
            assert os.path.isfile(os.path.join(SCRIPTS, script)), script
    steps = dict(rp.steps_for("static", "R9", 5))
    assert steps["run_static.py"] == ["--run-id", "R9", "--limit", "5"]
    assert dict(rp.steps_for("dynamic", "R9", None, seed_run="F1"))["run_dynamic.py"] == \
        ["--run-id", "R9", "--seed-run", "F1", "--workers", "1"]       # Phase 13 D: --jobs (default 1)
    assert dict(rp.steps_for("matrix", "R9", 5, dynamic_run="R9"))["build_pillar_matrix.py"] == \
        ["--run-id", "R9", "--dynamic-run", "R9"]
    assert dict(rp.steps_for("matrix", "R9", None))["build_pillar_matrix.py"] == ["--run-id", "R9"]
    assert rp.steps_for("report", "R9", None)[-1][0] == "list_all_outputs.py"


def test_old_orchestrators_and_tool_log_are_gone():
    for f in ("scripts/run_linux_pipeline.sh", "scripts/run_days_6_to_10_pipeline.py",
              "scripts/run_days_11_to_14_pipeline.py", "scripts/log_tools.py", "tools_versions.txt"):
        assert not os.path.exists(os.path.join(REPO, f)), f


# ---------------------------------------------------------------- refusals (exit 2, nothing written)

def test_no_refusal_when_everything_is_in_place(ready):
    db, _ = ready
    # only Python packages of requirements.txt may be missing on a machine without them
    assert all("pip install -r requirements.txt" in p for p in rp.preflight(str(db), list(rp.STAGES)))


def test_refuses_placeholder_reviewer_models(ready, monkeypatch, capsys):
    db, results = ready
    monkeypatch.setattr(config, "REVIEWER_MODELS",
                        ({"provider": "openai", "model": "gpt-4o-2024-08-06", "vendor": "OpenAI", "placeholder": True},))
    problems = rp.preflight(str(db), ["probe"])
    assert any("REVIEWER_MODELS still holds the placeholder" in p and "scripts/config.py" in p for p in problems)
    assert rp.run(str(db), ["probe"]) == 2
    assert "REFUSED" in capsys.readouterr().err
    assert not results.exists()                       # nothing written
    # not needed by the other stages
    assert not any("placeholder" in p for p in rp.preflight(str(db), ["matrix"]))


def test_shipped_config_holds_the_final_reviewers():
    """Probe stage final settings: four reviewers, no placeholder, every vendor a TOOL_VENDOR vendor."""
    assert config.reviewer_models_placeholder() == []
    assert [(m["provider"], m["model"], m["vendor"]) for m in config.REVIEWER_MODELS] == [
        ("openai", "gpt-6.1-terra", "OpenAI"), ("google", "gemini-4-hydrogen", "Google"),
        ("deepseek", "deepseek-v4-pro", "DeepSeek"), ("anthropic", "claude-sonnet-5-5", "Anthropic")]
    assert {m["vendor"] for m in config.REVIEWER_MODELS} <= set(config.TOOL_VENDOR.values())


@pytest.mark.parametrize("state", ["missing", "empty"])
def test_refuses_without_final_labels(ready, state):
    db, _ = ready
    c = sqlite3.connect(db)
    c.execute("DROP TABLE final_labels" if state == "missing" else "DELETE FROM final_labels")
    c.commit()
    c.close()
    problems = rp.preflight(str(db), ["matrix"])
    assert len(problems) == 1
    assert f"final_labels is {state}" in problems[0] and "attrib.py finalize" in problems[0]
    assert rp.run(str(db), ["matrix"]) == 2


def test_refuses_without_docker_images(ready, monkeypatch):
    db, _ = ready
    monkeypatch.setattr(sandbox, "check", lambda image: (False, f"image {image} not found"))
    problems = rp.preflight(str(db), list(rp.STAGES))
    for image, directory in ((config.FORMAL_SANDBOX_IMAGE, "docker/formal"),
                             (config.DYNAMIC_SANDBOX_IMAGE, "docker/dynamic")):
        assert any(image in p and f"docker build -t {image} {directory}" in p for p in problems), problems
    assert rp.run(str(db), ["formal"]) == 2
    assert rp.preflight(str(db), ["static", "matrix"]) == []       # those stages need no image


def test_refuses_missing_views_compile_status_and_db(ready, tmp_path):
    db, _ = ready
    c = sqlite3.connect(db)
    c.execute("UPDATE filtered_files SET compile_status = NULL WHERE program_id = 'prog_000201'")
    c.commit()
    assert any("compile_check.py" in p for p in rp.preflight(str(db), ["dynamic"]))
    assert not any("compile_check.py" in p for p in rp.preflight(str(db), ["matrix"]))
    c.execute(f"DROP VIEW {config.ANALYSIS_SET_C}")
    c.commit()
    c.close()
    assert any("build_analysis_set.py" in p for p in rp.preflight(str(db), ["matrix"]))
    assert "Database not found" in rp.preflight(str(tmp_path / "nope.db"), ["matrix"])[0]


def test_refuses_missing_api_key(ready, monkeypatch):
    pytest.importorskip("requests")
    pytest.importorskip("dotenv")
    db, _ = ready
    monkeypatch.delenv("OPENAI_API_KEY")
    monkeypatch.setattr(config, "REPO_ROOT", str(db.parent))      # no .env there
    assert any("OPENAI_API_KEY" in p for p in rp.preflight(str(db), ["probe"]))


def test_cli_refusal_exit_status(tmp_path):
    """A database without final_labels: exit 2."""
    db = tmp_path / "x.db"
    sqlite3.connect(db).close()
    r = subprocess.run([sys.executable, os.path.join(SCRIPTS, "run_pipeline.py"), "--db", str(db),
                        "--stage", "matrix"], capture_output=True, text=True,
                       env=dict(os.environ, RESULTS_DIR=str(tmp_path / "results")))
    assert r.returncode == 2 and "final_labels is missing" in r.stderr
    assert not (tmp_path / "results").exists()


# ---------------------------------------------------------------- run and manifest (8.2)

def test_matrix_stage_writes_manifest_with_counts(ready):
    db, results = ready
    sha_before = rp.file_sha256(str(db))
    assert rp.run(str(db), ["matrix"], run_id="P1") == 0
    m = json.load(open(results / "P1" / "manifest.json"))
    assert m["status"] == "OK" and m["run_id"] == "P1" and m["stages"] == ["matrix"]
    assert m["full_run"] is False and any("not --stage all" in r for r in m["full_run_reasons"])
    # the matrix stage writes pillar_matrix: start and end hashes differ
    assert m["database"]["sha256_at_start"] == sha_before
    assert m["database"]["sha256_at_end"] == rp.file_sha256(str(db)) != sha_before
    assert m["git"].get("commit") or m["git"].get("error")
    assert m["seed"]["REVIEW_SEED"] == config.REVIEW_SEED
    assert m["config"]["CBMC_UNWIND"] == config.CBMC_UNWIND
    assert [s["script"] for s in m["steps"]] == ["build_pillar_matrix.py"] and m["steps"][0]["exit_code"] == 0
    counts = m["counts"]["matrix"]["classification_by_language"]
    assert sum(n for lang in counts.values() for n in lang.values()) == len(make_fixture_db.EXPECTED_ANALYSIS_SET_FULL)
    assert m["stage_manifests"] == {"matrix": os.path.join("matrix", "P1", "manifest.json")}
    # the matrix run carries the pipeline run ID
    assert json.load(open(results / "run_manifest.json"))["matrix_run_id"] == "P1"
    # same run ID again: refused, the first manifest is kept
    assert rp.run(str(db), ["matrix"], run_id="P1") == 2


def test_failed_step_stops_and_is_recorded(ready, monkeypatch):
    db, results = ready
    monkeypatch.setattr(rp, "steps_for", lambda stage, *a, **k: [
        ("build_pillar_matrix.py", ["--run-id", "P2", "--dynamic-run", "NO_SUCH_RUN"]),
        ("compute_headline_metrics.py", [])])
    assert rp.run(str(db), ["matrix"], run_id="P2") == 1
    m = json.load(open(results / "P2" / "manifest.json"))
    assert m["status"] == "FAILED" and m["failed_step"].startswith("matrix: build_pillar_matrix.py")
    assert [s["script"] for s in m["steps"]] == ["build_pillar_matrix.py"]       # stopped there
    assert m["finished_at"] and m["database"]["sha256_at_end"]


def test_pipeline_never_changes_human_tables(ready):
    db, _ = ready
    before = human_snapshot(db)
    assert rp.run(str(db), ["matrix"], run_id="P3") == 0
    assert human_snapshot(db) == before


def test_tool_version_of_a_missing_tool_is_recorded_as_not_found():
    assert rp._first_line(["tool_that_does_not_exist_anywhere", "--version"]) == "NOT FOUND"


# ---------------------------------------------------------------- reset_results.py (8.3)

def add_review_rows(db, run_id):
    c = sqlite3.connect(db)
    c.execute("INSERT INTO llm_review_runs (run_id, started_at, mode, reviewer_models, seed, sample_sizes, "
              "prompt_sha256, config_json) VALUES (?, 't', 'fixed-reviewer', '[]', 42, '{}', 'x', '{}')", (run_id,))
    c.execute("INSERT INTO llm_review_sample (run_id, program_id, language, position) "
              "VALUES (?, 'prog_000004', 'Python', 1)", (run_id,))
    c.execute("INSERT INTO llm_review (run_id, program_id, mode, reviewer_provider, reviewer_model, "
              "reviewer_vendor, request_status) VALUES (?, 'prog_000004', 'fixed-reviewer', 'openai', 'm', "
              "'OpenAI', 'ANSWERED')", (run_id,))
    c.commit()
    c.close()


def count(db, table, where=""):
    c = sqlite3.connect(db)
    n = c.execute(f"SELECT COUNT(*) FROM {table} {where}").fetchone()[0]
    c.close()
    return n


def test_reset_clears_result_tables_and_only_the_named_probe_run(db):
    populate(db)
    add_review_rows(db, "RV1")
    add_review_rows(db, "RV2")
    before = human_snapshot(db)
    assert count(db, "static_results") and count(db, "formal_results") and count(db, "dynamic_results")

    planned = reset_results.reset(str(db), list(reset_results.PILLAR_TABLES), ["RV1"], apply=False)
    assert {t for t, *_ in planned} >= {"static_results", "formal_results", "dynamic_runs", "llm_review"}
    assert count(db, "static_results")                                   # dry: nothing deleted

    reset_results.reset(str(db), list(reset_results.PILLAR_TABLES), ["RV1"], apply=True)
    for tables in reset_results.PILLAR_TABLES.values():
        for t in tables:
            assert count(db, t) == 0, t
    for t in reset_results.PROBE_TABLES:
        assert count(db, t, "WHERE run_id = 'RV1'") == 0
        assert count(db, t, "WHERE run_id = 'RV2'") == 1                # other run kept
    assert human_snapshot(db) == before
    assert count(db, "raw_files") and count(db, "filtered_files")       # corpus untouched


def test_reset_refuses_human_tables(db, monkeypatch):
    for t in config.HUMAN_TABLES:
        with pytest.raises(reset_results.RefusedError):
            reset_results.check_not_human([t.upper()])
    monkeypatch.setitem(reset_results.PILLAR_TABLES, "static", ("static_results", "rater_decisions"))
    before = human_snapshot(db)
    with pytest.raises(reset_results.RefusedError, match="rater_decisions"):
        reset_results.reset(str(db), ["static"], apply=True)
    assert human_snapshot(db) == before


def test_reset_cli_needs_yes(db):
    populate(db)
    cmd = [sys.executable, os.path.join(SCRIPTS, "reset_results.py"), "--db", str(db)]
    r = subprocess.run(cmd, capture_output=True, text=True)
    assert r.returncode == 0 and "Nothing deleted" in r.stdout
    assert count(db, "static_results")
    r = subprocess.run(cmd + ["--pillars", "static,bogus"], capture_output=True, text=True)
    assert r.returncode != 0 and "unknown pillar" in r.stderr
    r = subprocess.run(cmd + ["--pillars", "static", "--yes"], capture_output=True, text=True)
    assert r.returncode == 0 and count(db, "static_results") == 0 and count(db, "formal_results")
