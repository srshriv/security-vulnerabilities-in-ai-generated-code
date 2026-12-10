"""Phase 13 E: the final run in sittings on one machine (static,formal then dynamic,matrix),
the review elsewhere (probe,report), and a stage that fails, is interrupted or sleeps.

Steps are small scripts (fake_steps of the trial-2 tests): the pipeline's bookkeeping is what
is tested here. The real stages run only on Linux.
"""
import json
import os
import signal
import subprocess
import sys
import time

import pytest

import config
import run_manifest
import run_pipeline as rp
from test_p11_trial2_decisions import fake_steps, on  # noqa: F401  (fixture)
from test_pipeline import ready  # noqa: F401  (fixture)

S1, S2, S3 = ["static", "formal"], ["dynamic", "matrix"], ["probe", "report"]


def manifest(results, run_id="R1"):
    return json.load(open(results / run_id / "manifest.json"))


def failing_step(tmp_path, monkeypatch, fail_stage, code=1, sleep=0):
    """steps_for gives a step that exits `code` (after `sleep` s) in fail_stage while the flag file exists."""
    flag = tmp_path / "fail.flag"
    flag.write_text("1")
    script = tmp_path / "fake_scripts" / "maybe_fail.py"
    script.write_text("import os, sys, time\n"
                      f"if os.path.exists({str(flag)!r}):\n    time.sleep({sleep})\n    sys.exit({code})\n")
    real = rp.steps_for

    def steps_for(stage, run_id, *a, **k):
        steps = real(stage, run_id, *a, **k)
        return [("maybe_fail.py", [])] + steps if stage == fail_stage else steps
    return flag, steps_for


def test_three_sittings_make_one_full_run(fake_steps, monkeypatch):
    db, results, log = fake_steps
    on(monkeypatch, "linux-box")
    import platform
    monkeypatch.setattr(rp, "host_tool_versions", lambda: {"platform": platform.platform(), "machine": rp.machine()})
    assert rp.run(str(db), S1, run_id="R1") == 0
    m = manifest(results)
    assert m["status"] == "OK" and m["stages_done"] == S1 and m["full_run"] is False
    assert rp.continue_run(str(db), S2, "R1") == 0                       # same machine, later
    m = manifest(results)
    assert m["stages"] == S1 + S2 and m["stages_done"] == S1 + S2 and m["status"] == "OK"
    assert m["continuations"][0]["different_machine"] is False
    assert m["seed"]["dynamic_seed_run"] == "R1"                         # the KLEE seeds of this run's formal stage
    on(monkeypatch, "mac")
    assert rp.continue_run(str(db), S3, "R1") == 0
    m = manifest(results)
    assert m["stages"] == list(config.PIPELINE_STAGES) and m["full_run"] is True and m["full_run_reasons"] == []
    assert [c["stages"] for c in m["continuations"]] == [S2, S3]
    assert [c["different_machine"] for c in m["continuations"]] == [False, True]
    matrix = {"matrix_run_id": "R1", "input_runs": {"static": "R1", "formal": "R1", "dynamic": "R1"}}
    assert run_manifest.full_run_status(matrix, "R1") == (True, "R1", [])
    calls = [json.loads(line)["args"] for line in open(log)]
    assert [c[0] for c in calls] == list(config.PIPELINE_STAGES) and all(c[1] == "R1" for c in calls)


def test_seed_run_comes_from_the_runs_own_formal_stage(ready, monkeypatch):  # noqa: F811
    db, _ = ready
    assert rp.seed_run_for_dynamic(str(db), ["static", "formal", "dynamic"], "R1") == "R1"


def test_a_failed_stage_is_redone_and_the_run_can_still_be_full(fake_steps, tmp_path, monkeypatch):
    db, results, log = fake_steps
    flag, steps = failing_step(tmp_path, monkeypatch, "dynamic")
    monkeypatch.setattr(rp, "steps_for", steps)
    assert rp.run(str(db), S1, run_id="R1") == 0
    partial = os.path.join(config.dynamic_run_dir("R1"))
    os.makedirs(partial)
    open(os.path.join(partial, "half.txt"), "w").write("partial")
    assert rp.continue_run(str(db), S2, "R1") == 1                       # the dynamic step fails
    m = manifest(results)
    assert m["status"] == "FAILED" and m["stages_done"] == S1 and m["failed_step"].startswith("dynamic")
    assert rp.continue_run(str(db), ["matrix"], "R1") == 2               # cannot skip the failed stage
    flag.unlink()                                                        # the cause is fixed
    assert rp.continue_run(str(db), S2, "R1") == 0
    m = manifest(results)
    part = m["continuations"][1]
    assert part["redo"]["stage"] == "dynamic" and part["redo"]["previous_status"] == "FAILED"
    assert m["continuations"][0]["status"] == "FAILED" and part["status"] == "OK"
    moved = part["redo"]["set_aside"]
    assert moved and moved[0][0] == "dynamic/R1" and moved[0][1].startswith("dynamic/R1.interrupted-")
    assert open(os.path.join(config.RESULTS_DIR, moved[0][1], "half.txt")).read() == "partial"   # kept
    assert m["stages_done"] == S1 + S2 and m["failed_step"] is None
    assert rp.continue_run(str(db), S3, "R1") == 0
    assert manifest(results)["full_run"] is True


def test_redo_deletes_only_this_runs_partial_dynamic_rows(ready, tmp_path):  # noqa: F811
    db, results = ready
    import sqlite3
    c = sqlite3.connect(db)
    have = {r[0] for r in c.execute("SELECT name FROM sqlite_master")}
    assert {"dynamic_runs", "dynamic_results"} <= have
    cols = [r[1] for r in c.execute("PRAGMA table_info(dynamic_results)")]
    c.execute("INSERT INTO dynamic_runs (run_id, started_at, languages, complete) VALUES ('R1', 'x', '[]', 0)")
    c.execute("INSERT INTO dynamic_runs (run_id, started_at, languages, complete) VALUES ('OLD', 'x', '[]', 1)")
    for rid in ("R1", "OLD"):
        c.execute("INSERT INTO dynamic_results (run_id, program_id, language) VALUES (?, 'p1', 'C')", (rid,))
    c.commit()
    labels = c.execute("SELECT COUNT(*) FROM final_labels").fetchone()[0]
    c.close()
    assert "language" in cols
    out = rp.set_aside("dynamic", "R1", str(db))
    assert out["rows_deleted"]["dynamic_results"] == 1 and out["rows_deleted"]["dynamic_runs"] == 1
    c = sqlite3.connect(db)
    assert c.execute("SELECT run_id FROM dynamic_runs").fetchall() == [("OLD",)]
    assert c.execute("SELECT run_id FROM dynamic_results").fetchall() == [("OLD",)]
    assert c.execute("SELECT COUNT(*) FROM final_labels").fetchone()[0] == labels
    c.close()
    assert rp.set_aside("static", "R1", str(db)) == {"set_aside": [], "rows_deleted": {}}


def test_an_interrupted_stage_is_redone(fake_steps, monkeypatch):
    """Terminal closed during the dynamic stage: the process died, the manifest still says RUNNING
    and the database holds partial rows (its SHA-256 no longer matches)."""
    db, results, _ = fake_steps
    assert rp.run(str(db), S1, run_id="R1") == 0
    path = results / "R1" / "manifest.json"
    m = json.load(open(path))
    m.update(status="RUNNING", stages=S1 + S2)
    m.setdefault("continuations", []).append({"stages": S2, "status": "RUNNING"})
    rp.write_manifest(str(path), m)
    import sqlite3
    c = sqlite3.connect(db)
    c.execute("CREATE TABLE written_by_the_interrupted_stage (x)")
    c.commit()
    c.close()
    assert rp.continue_run(str(db), ["matrix"], "R1") == 2               # must redo dynamic first
    assert rp.continue_run(str(db), S2, "R1") == 0
    m = manifest(results)
    assert m["continuations"][0]["status"] == "INTERRUPTED"
    redo = m["continuations"][1]["redo"]
    assert redo["previous_status"] == "INTERRUPTED" and redo["database_check"].startswith("skipped")
    assert m["status"] == "OK" and m["stages_done"] == S1 + S2


def test_a_run_held_by_a_live_process_is_not_continued(fake_steps, capsys):
    db, results, _ = fake_steps
    assert rp.run(str(db), S1, run_id="R1") == 0
    with rp.run_lock(str(results / "R1")) as mine:
        assert mine
        assert rp.continue_run(str(db), S2, "R1") == 2
    assert "another pipeline process" in capsys.readouterr().err


def test_the_lock_is_released_when_the_process_is_killed_by_a_hangup(tmp_path):
    """What a closed terminal does: SIGHUP kills the pipeline process; the kernel releases its lock."""
    child = subprocess.Popen([sys.executable, "-c",
                              "import sys, time; sys.path.insert(0, sys.argv[1]); import run_pipeline as rp\n"
                              "with rp.run_lock(sys.argv[2]) as ok:\n    print(ok, flush=True); time.sleep(60)\n",
                              config.SCRIPTS_DIR, str(tmp_path)], stdout=subprocess.PIPE, text=True)
    assert child.stdout.readline().strip() == "True"
    with rp.run_lock(str(tmp_path)) as free:
        assert not free                                                  # held by the live process
    child.send_signal(signal.SIGHUP)
    child.wait(timeout=30)
    assert child.returncode == -signal.SIGHUP
    with rp.run_lock(str(tmp_path)) as free:
        assert free


def test_a_step_during_which_the_machine_slept_fails_its_timed_stage(fake_steps, monkeypatch, capsys):
    db, results, _ = fake_steps
    clock = {"t": 0.0}
    monkeypatch.setattr(rp, "suspend_clock", lambda: clock.__setitem__("t", clock["t"] + 500) or clock["t"])
    assert rp.run(str(db), ["static"], run_id="R1") == 1
    m = manifest(results)
    step = m["steps"][0]
    assert step["exit_code"] == rp.SUSPENDED_EXIT and step["suspended_seconds"] > 400
    assert m["status"] == "FAILED" and m["stages_done"] == []
    assert "suspended" in capsys.readouterr().err
    # outside the timed stages it is recorded only
    assert rp.run(str(db), ["matrix"], run_id="R2") == 0
    assert manifest(results, "R2")["steps"][0]["suspended_seconds"] > 400


def test_no_suspension_is_recorded_for_an_ordinary_step(fake_steps):
    db, results, _ = fake_steps
    assert rp.run(str(db), ["static"], run_id="R1") == 0
    assert "suspended_seconds" not in manifest(results)["steps"][0]


def test_probe_redo_resumes_the_review_run():
    assert rp.steps_for("probe", "R1", None, redo=True)[0] == ("run_llm_review.py", ["--run-id", "R1", "--resume-if-exists"])
    assert rp.steps_for("probe", "R1", None)[0] == ("run_llm_review.py", ["--run-id", "R1"])


def test_manifest_records_jobs_and_a_sample_scope(fake_steps):
    import run_scope
    db, results, _ = fake_steps
    assert rp.run(str(db), ["static"], run_id="R1", jobs=3, limit=run_scope.Sample(2, 9)) == 0
    m = manifest(results)
    assert m["jobs"] == 3 and m["scope"] == {"kind": "sample", "n": 2, "seed": 9} and m["limit"] == 2
    assert set(m["scope_programs"]) == set(m["scope_composition"]) and isinstance(m["scope_gaps"], list)
    assert all(len(v) <= 2 for v in m["scope_programs"].values())
    assert m["full_run"] is False and any("--sample 2 --seed 9" in r for r in m["full_run_reasons"])
