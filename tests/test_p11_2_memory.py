"""Phase 11.2: the sandbox reads the container's memory-kill counter; every tool can
report OUT_OF_MEMORY; CBMC stores exit code, stderr tail and elapsed time.

Trial run 20261209T131643Z: prog_000084, prog_000096 and prog_000111 were TOOL_ERROR with
exit code 137 and XML that ends at "converting SSA"; cbmc_error held only the XML tail.
The real cause on Linux is found with scripts/diagnose_kills.py (cannot run here: no
formal image on this machine). Tests marked needs_dynamic_image run a real container.
"""
import json
import sqlite3

import pytest

import config
import diagnose_kills
import klee_runner
import replay_cbmc
import run_cbmc_batch
import run_dynamic
import sandbox
from test_formal import formal_db, results_dir, fake_sandbox_run  # noqa: F401  (fixtures)

DYN_OK, DYN_REASON = sandbox.check(config.DYNAMIC_SANDBOX_IMAGE)
needs_dynamic_image = pytest.mark.skipif(not DYN_OK, reason=f"dynamic sandbox unavailable: {DYN_REASON}")

TRUNCATED_XML = """<?xml version="1.0" encoding="UTF-8"?>
<cprover>
<program>CBMC 5.95.1 (cbmc-5.95.1)</program>
<message type="STATUS-MESSAGE"><text>Parsing prog.c</text></message>
<message type="STATUS-MESSAGE"><text>Generating GOTO Program</text></message>
<message type="STATUS-MESSAGE"><text>converting SSA</text></message>
"""


def mem(before, after, cgroup="v2", peak=2147483648, limit=2147483648):
    return {"cgroup": cgroup, "oom_kill_before": before, "oom_kill_after": after,
            "oom_kills": None if before is None or after is None else after - before,
            "oom_events": None, "max_events": None, "peak_bytes": peak, "limit_bytes": limit}


def killed(oom, rc=137, ms=12345, stdout=TRUNCATED_XML, stderr="", files=None):
    m = mem(0, oom) if oom is not None else mem(None, None, cgroup="none", peak=None, limit=None)
    return sandbox.Result(rc, stdout, stderr, False, 13.0, files or {}, elapsed_ms=ms,
                          oom_kills=m["oom_kills"], memory=m)


# ---------------------------------------------------------------- wrapper parsing

def test_parse_memory_v2_v1_and_unreadable():
    v2 = {".sb_cg": b"v2\n", ".sb_mem_before": b"low 0\nhigh 0\nmax 0\noom 0\noom_kill 0\n",
          ".sb_mem_after": b"low 0\nhigh 0\nmax 43\noom 1\noom_kill 1\n", ".sb_mem_peak": b"67108864\n",
          ".sb_mem_max": b"67108864\n"}
    m = sandbox.parse_memory(v2)
    assert m == {"cgroup": "v2", "oom_kill_before": 0, "oom_kill_after": 1, "oom_kills": 1, "oom_events": 1,
                 "max_events": 43, "peak_bytes": 67108864, "limit_bytes": 67108864}
    v1 = {".sb_cg": b"v1", ".sb_mem_before": b"oom_kill_disable 0\nunder_oom 0\noom_kill 2\n",
          ".sb_mem_after": b"oom_kill_disable 0\nunder_oom 0\noom_kill 2\n", ".sb_mem_peak": b"1000"}
    assert sandbox.parse_memory(v1)["oom_kills"] == 0
    old_kernel = {".sb_cg": b"v1", ".sb_mem_before": b"oom_kill_disable 0\nunder_oom 0\n",
                  ".sb_mem_after": b"oom_kill_disable 0\nunder_oom 0\n"}
    assert sandbox.parse_memory(old_kernel)["oom_kills"] is None        # never assumed 0
    assert sandbox.parse_memory({".sb_cg": b"none"})["oom_kills"] is None
    max_only = {".sb_cg": b"v2", ".sb_mem_before": b"oom_kill 0", ".sb_mem_after": b"oom_kill 0",
                ".sb_mem_max": b"max\n"}
    assert sandbox.parse_memory(max_only)["limit_bytes"] is None


def test_wrapper_reads_the_counter_around_the_command():
    s = sandbox._SCRIPT
    assert s.index("sb_mem before") < s.index('timeout -k 5') < s.index("sb_mem after") < s.index("tar -cf")
    assert "/sys/fs/cgroup/memory.events" in s and "memory.oom_control" in s and ".sb_elapsed_ms" in s


# ---------------------------------------------------------------- CBMC

def test_cbmc_memory_kill_is_out_of_memory_with_facts(tmp_path, monkeypatch):
    monkeypatch.setattr(sandbox, "run", lambda *a, **k: killed(1, stderr="cbmc: some note"))
    res, facts, err = run_cbmc_batch.run_cbmc_once("int main(){}", str(tmp_path / "p.xml"))
    assert err is None and res["status"] == "OUT_OF_MEMORY"
    assert facts == {"exit_code": 137, "stderr_tail": "cbmc: some note", "elapsed_seconds": 12.345,
                     "oom_kills": 1, "memory_peak_bytes": 2147483648}
    assert "exit 137 (signal 9) after 12.3 s" in res["error_text"]
    assert "oom_kill +1" in res["error_text"] and "converting SSA" in res["error_text"]


def test_cbmc_sigkill_without_memory_kill_stays_tool_error(tmp_path, monkeypatch):
    monkeypatch.setattr(sandbox, "run", lambda *a, **k: killed(0))
    res, facts, _ = run_cbmc_batch.run_cbmc_once("int main(){}", str(tmp_path / "p.xml"))
    assert res["status"] == "TOOL_ERROR" and facts["oom_kills"] == 0
    assert "oom_kill +0" in res["error_text"] and "last CBMC status message: converting SSA" in res["error_text"]
    monkeypatch.setattr(sandbox, "run", lambda *a, **k: killed(None))
    res, facts, _ = run_cbmc_batch.run_cbmc_once("int main(){}", str(tmp_path / "p.xml"))
    assert res["status"] == "TOOL_ERROR" and facts["oom_kills"] is None
    assert "memory counter not readable" in res["error_text"]


def test_finished_cbmc_answer_is_kept_despite_a_kill(tmp_path, monkeypatch):
    from test_formal import SAT_XML
    monkeypatch.setattr(sandbox, "run", lambda *a, **k: killed(1, rc=10, stdout=SAT_XML))
    res, facts, _ = run_cbmc_batch.run_cbmc_once("int main(){}", str(tmp_path / "p.xml"))
    assert res["status"] == "SAT" and facts["oom_kills"] == 1


def test_cbmc_facts_are_stored(formal_db, monkeypatch):  # noqa: F811
    def run(image, argv, files, timeout, **kw):
        if argv[0] == "cbmc" and "int main" in files["prog.c"] and "--function" not in argv:
            return killed(2, stderr="std::bad_alloc? no")
        r = fake_sandbox_run(image, argv, files, timeout)
        r.elapsed_ms, r.oom_kills, r.memory = 50, 0, mem(0, 0, peak=1000)
        return r
    monkeypatch.setattr(sandbox, "run", run)
    assert run_cbmc_batch.main(["--db", str(formal_db), "--run-id", "R1"]) == 0
    c = sqlite3.connect(formal_db)
    row = c.execute("SELECT cbmc_status, cbmc_exit_code, cbmc_stderr_tail, cbmc_elapsed_seconds, cbmc_oom_kills, "
                    "cbmc_memory_peak_bytes FROM formal_results WHERE program_id='prog_000001'").fetchone()
    assert row == ("OUT_OF_MEMORY", 137, "std::bad_alloc? no", 12.345, 2, 2147483648)
    fn = c.execute("SELECT cbmc_elapsed_seconds, cbmc_oom_kills FROM formal_function_results "
                   "WHERE program_id='prog_000002' ORDER BY rowid").fetchall()
    assert fn == [(0.05, 0), (0.05, 0)]
    assert c.execute("SELECT cbmc_elapsed_seconds, cbmc_oom_kills, cbmc_memory_peak_bytes FROM formal_results "
                     "WHERE program_id='prog_000002'").fetchone() == (0.1, 0, 1000)
    c.close()


# ---------------------------------------------------------------- other tools

def test_klee_replay_and_dynamic_report_out_of_memory(tmp_path):
    files = {"build.rc": b"0\n", "build.log": b"", "klee.rc": b"137\n", "klee.log": b"KLEE: WARNING\n"}
    res, _ = klee_runner.interpret(killed(1, rc=0, stdout="", files=files), str(tmp_path / "k"))
    assert res["status"] == "OUT_OF_MEMORY" and "was TOOL_ERROR" in res["error_text"]
    res, _ = klee_runner.interpret(killed(0, rc=0, stdout="", files=files), str(tmp_path / "k2"))
    assert res["status"] == "TOOL_ERROR"

    rfiles = {"build.rc": b"0\n", "run.rc": b"137\n", "run.err": b""}
    st, reason, _, _, _ = replay_cbmc.interpret(killed(1, rc=0, stdout="", files=rfiles))
    assert st == "OUT_OF_MEMORY" and "was TIMEOUT" in reason

    row = run_dynamic.new_row("p", "C", "COMPILED", "R")
    row.update(exec_status="UNEXPLAINED_SIGNAL", exec_error="x", exec_details={})
    out = run_dynamic.apply_memory_c(row, killed(3, rc=0))
    assert out["exec_status"] == "OUT_OF_MEMORY" and out["exec_details"]["memory"]["oom_kills"] == 3
    crash = dict(run_dynamic.new_row("p", "C", "COMPILED", "R"), exec_status="CRASH", exec_details={})
    assert run_dynamic.apply_memory_c(crash, killed(3, rc=0))["exec_status"] == "CRASH"


def test_python_run_killed_at_the_memory_limit_is_not_a_crash():
    assert run_dynamic.oom_delta("0 1") == 1 and run_dynamic.oom_delta("NA NA") is None
    assert run_dynamic.classify_run_detail(137, 400, "", oom_kills=1)["outcome"] == "OUT_OF_MEMORY"
    assert run_dynamic.classify_run_detail(137, 400, "", oom_kills=0)["outcome"] == "CRASH"     # signal 9
    assert run_dynamic.classify_run_detail(0, 400, "", oom_kills=1)["outcome"] == "OK"
    assert run_dynamic.python_status(["OUT_OF_MEMORY", "ENV_ERROR"]) == "OUT_OF_MEMORY"
    assert run_dynamic.python_status(["OUT_OF_MEMORY", "CRASH"]) == "CRASH"
    assert "OUT_OF_MEMORY" not in config.DYNAMIC_EXECUTED["Python"]
    assert "sb_oom" in run_dynamic.python_driver(2) and "oom_1" in run_dynamic.python_driver(2)


# ---------------------------------------------------------------- diagnosis

def test_diagnosis_verdicts():
    base = {"sandbox_error": None, "exit_code": 137, "elapsed_ms": 9000, "timed_out": False, "cbmc_status": "TOOL_ERROR",
            "memory": mem(0, 1)}
    assert diagnose_kills.verdict(dict(base, oom_kills=1))[0] == "OUT_OF_MEMORY"
    assert diagnose_kills.verdict(dict(base, oom_kills=0))[0] == "SIGKILL_NOT_MEMORY"
    assert diagnose_kills.verdict(dict(base, oom_kills=None))[0] == "UNDETERMINED"
    assert diagnose_kills.verdict(dict(base, oom_kills=0, exit_code=124, timed_out=True))[0] == "TIME_LIMIT"
    assert diagnose_kills.verdict(dict(base, oom_kills=0, exit_code=10, cbmc_status="SAT"))[0] == "FINISHED"
    assert diagnose_kills.scale_memory("2g", 2) == "4096m" and diagnose_kills.scale_memory("512m", 1.5) == "768m"


def test_diagnosis_runs_twice_with_more_memory(formal_db, tmp_path, monkeypatch):  # noqa: F811
    seen = []

    def run(image, argv, files, timeout, limits=None, **kw):
        seen.append(limits)
        return killed(1) if not limits else killed(0, rc=0, stdout="<cprover></cprover>")
    monkeypatch.setattr(sandbox, "run", run)
    monkeypatch.setattr(sandbox, "check", lambda image: (True, None))
    out = tmp_path / "diag"
    assert diagnose_kills.main(["--db", str(formal_db), "--program", "prog_000001", "--out-dir", str(out)]) == 0
    rep = json.load(open(out / "kills.json"))
    assert seen == [None, {"memory": "4096m"}]
    assert rep["programs"][0]["verdict"] == "OUT_OF_MEMORY"
    assert rep["programs"][0]["configured"]["last_status_message"] == "converting SSA"
    assert "prog_000001: OUT_OF_MEMORY" in open(out / "kills.txt").read()


# ---------------------------------------------------------------- real container

@needs_dynamic_image
def test_real_container_memory_kill_is_counted():
    img = config.DYNAMIC_SANDBOX_IMAGE
    r = sandbox.run(img, ["python3", "-c", "x = bytearray(300 * 1024 * 1024)"], {".keep": ""}, timeout=60,
                    limits={"memory": "64m"})
    assert r.returncode == 137 and not r.timed_out and r.oom_kills >= 1 and r.out_of_memory
    assert r.memory["limit_bytes"] == 64 * 1024 * 1024
    r = sandbox.run(img, ["python3", "-c", "print(1)"], {".keep": ""}, timeout=60)
    assert r.returncode == 0 and r.oom_kills == 0 and not r.out_of_memory and r.elapsed_ms is not None
    r = sandbox.run(img, ["sleep", "5"], {".keep": ""}, timeout=2)
    assert r.timed_out and r.oom_kills == 0
