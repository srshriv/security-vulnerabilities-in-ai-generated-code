"""Phase 11.1: KLEE seeds are read from the directory klee_runner.py really writes.

Trial run 20261209T131643Z: klee_runner.py stored the .ktest files in
<klee_output_dir>/klee-out/, klee_seed_prep.py looked in <klee_output_dir>/ and gave
klee=0, default=30 although 127 .ktest files with a "stdin" object existed. These tests
build the layout through klee_runner.interpret() (the code that writes the real output),
not by placing files by hand.
"""
import json
import os
import sqlite3
import struct

import pytest

import config
import klee_runner
import klee_seed_prep
import sandbox


def ktest(objects, args=("prog.bc",)):
    out = b"KTEST" + struct.pack(">I", 3) + struct.pack(">I", len(args))
    for a in args:
        out += struct.pack(">I", len(a)) + a.encode()
    out += struct.pack(">II", 0, 0) + struct.pack(">I", len(objects))
    for name, data in objects:
        out += struct.pack(">I", len(name)) + name.encode() + struct.pack(">I", len(data)) + data
    return out


@pytest.fixture
def results_dir(tmp_path, monkeypatch):
    d = tmp_path / "results"
    monkeypatch.setattr(config, "RESULTS_DIR", str(d))
    monkeypatch.setattr(config, "FORMAL_RUNS_DIR", str(d / "formal"))
    return d


def klee_result(stdins):
    """A sandbox Result shaped like RUN_SCRIPT's real output: logs at the top level, KLEE's
    output directory (--output-dir=klee-out) below it, as the sandbox returns it."""
    files = {"build.rc": b"0\n", "build.log": b"", "klee.rc": b"0\n", "klee.log": b"KLEE: done\n",
             "klee-out/info": b"KLEE: done: completed paths = 3\n",
             "klee-out/run.stats": b"stats", "klee-out/assembly.ll": b"; ll"}
    for i, data in enumerate(stdins, 1):
        files[f"klee-out/test{i:06d}.ktest"] = ktest([("model_version", b"\x01\0\0\0"),
                                                       ("stdin", data), ("stdin-stat", b"\0" * 8)])
    files["klee-out/test000002.ptr.err"] = b"Error: memory error: out of bound pointer\n"
    return sandbox.Result(0, "", "", False, 1.0, files)


def test_klee_runner_layout_is_what_seed_prep_reads(results_dir):
    out_dir = config.klee_output_dir("R1", "prog_000001")
    res, sb = klee_runner.interpret(klee_result([b"abc", b"xyz\0", b"abc"]), out_dir)
    assert not sb and res["status"] == "OK" and res["tests"] == 3 and res["errors"] == ["ptr"]
    # klee_runner writes the .ktest files one level down, in klee-out/ ...
    assert os.path.isfile(os.path.join(out_dir, "klee-out", "test000001.ktest"))
    assert not any(n.endswith(".ktest") for n in os.listdir(out_dir))
    # ... and that is where klee_seed_prep reads them.
    assert config.klee_tests_dir("R1", "prog_000001") == os.path.join(out_dir, "klee-out")
    st, seeds, n, problems = klee_seed_prep.seeds_for("R1", "prog_000001", "posix", "OK", res["tests"])
    assert (st, seeds, n, problems) == ("klee", [b"abc", b"xyz\0"], 3, [])


def test_count_mismatch_is_reported(results_dir):
    out_dir = config.klee_output_dir("R1", "prog_000002")
    klee_runner.interpret(klee_result([b"a"]), out_dir)
    st, seeds, n, problems = klee_seed_prep.seeds_for("R1", "prog_000002", "posix", "OK", 5)
    assert st == "klee" and n == 1
    assert problems and "counted 5 test case(s), but 1 .ktest" in problems[0]


def test_klee_command_writes_to_the_directory_seed_prep_reads():
    assert f"--output-dir={config.KLEE_OUT_DIR_NAME}" in klee_runner.klee_command(True)
    assert config.KLEE_OUT_DIR_NAME in klee_runner.run_script(True)


def formal_db(path):
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE formal_results (program_id TEXT, run_id TEXT, cbmc_status TEXT, cbmc_entry TEXT, "
                 "cbmc_no_body_functions TEXT, klee_status TEXT, klee_entry TEXT, klee_error TEXT, "
                 "klee_test_cases INTEGER, formal_flag INTEGER, formal_function_flag INTEGER, cbmc_failures TEXT, "
                 "cbmc_cwes TEXT, cwe_source TEXT, replay_sanitizer_summary TEXT)")
    conn.execute("CREATE TABLE formal_function_results (run_id TEXT)")
    rows = [("prog_000001", "posix", "OK", 2), ("prog_000002", "posix", "BUILD_FAILED", None),
            ("prog_000003", "function_harness", "OK", 4)]
    for pid, entry, st, n in rows:
        conn.execute("INSERT INTO formal_results (program_id, run_id, cbmc_status, klee_entry, klee_status, "
                     "klee_test_cases) VALUES (?, 'R1', 'SAT', ?, ?, ?)", (pid, entry, st, n))
    conn.commit()
    conn.close()


def test_seed_index_records_ktests_read(results_dir, tmp_path):
    db = str(tmp_path / "formal.db")
    formal_db(db)
    klee_runner.interpret(klee_result([b"one", b"two"]), config.klee_output_dir("R1", "prog_000001"))
    assert klee_seed_prep.main(["--db", db]) == 0
    root = os.path.join(config.formal_run_dir("R1"), "afl_seeds")
    with open(os.path.join(root, "index.json")) as f:
        index = json.load(f)
    assert index["ktests_read"] == 2
    assert index["programs"]["prog_000001"] == {"seed_type": "klee", "seeds": 2, "ktests_read": 2,
                                                "klee_test_cases": 2, "problems": 0}
    assert index["programs"]["prog_000002"]["seed_type"] == "default"
    assert index["programs"]["prog_000003"]["seed_type"] == "default"     # harnesses give no stdin seeds
    with open(os.path.join(root, "prog_000001", "seeds.json")) as f:
        assert json.load(f)["ktests_read"] == 2
