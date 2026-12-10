"""Phase 9: regression tests for the fixes from the first Linux test (FIX_PLAN.md,
"Phase 9: Linux test findings"). One section per item."""
import os
import re
import subprocess

import pytest

import config
import sandbox

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def read(*parts):
    with open(os.path.join(REPO, *parts), encoding="utf-8") as f:
        return f.read()


class FakeCompleted:
    def __init__(self, stdout="", returncode=0):
        self.stdout, self.stderr, self.returncode = stdout, "", returncode


# ---------------------------------------------------------------- 1. base images

@pytest.mark.parametrize("directory, arg, pinned", [
    ("formal", "KLEE_IMAGE", config.FORMAL_BASE_IMAGE),
    ("dynamic", "AFLPP_IMAGE", config.DYNAMIC_BASE_IMAGE),
])
def test_dockerfile_base_is_pinned_by_digest_and_labelled(directory, arg, pinned):
    text = read("docker", directory, "Dockerfile")
    assert re.search(r"@sha256:[0-9a-f]{64}$", pinned)
    assert f"ARG {arg}={pinned}\n" in text
    assert f"FROM ${{{arg}}}\nARG {arg}\nLABEL {config.SANDBOX_BASE_IMAGE_LABEL}=\"${{{arg}}}\"" in text


def test_formal_dockerfile_drops_kitware_source_before_apt_update():
    text = read("docker", "formal", "Dockerfile")
    fix = 'rm -f /etc/apt/sources.list.d/*kitware* && sed -i "/kitware/d" /etc/apt/sources.list'
    assert fix in text
    assert text.index(fix) < text.index("RUN apt-get update")


def _inspect(stdout, returncode=0):
    def fake_run(cmd, **kw):
        if cmd[1] == "info":
            return FakeCompleted("27.0\n")
        return FakeCompleted(stdout, returncode)
    return fake_run


def test_check_refuses_image_built_from_another_base(monkeypatch):
    image = config.FORMAL_SANDBOX_IMAGE
    monkeypatch.setattr(sandbox.shutil, "which", lambda name: "/usr/bin/docker")
    monkeypatch.setattr(sandbox.subprocess, "run", _inspect(f"sha256:abc|{config.FORMAL_BASE_IMAGE}\n"))
    assert sandbox.check(image) == (True, None)
    # Phase 13 C added dev_packages (the image's dev-packages label; None here: no such label)
    assert sandbox.image_info(image) == {"id": "sha256:abc", "base_image": config.FORMAL_BASE_IMAGE,
                                         "dev_packages": None}
    monkeypatch.setattr(sandbox.subprocess, "run", _inspect("sha256:abc|<no value>\n"))
    ok, reason = sandbox.check(image)
    assert not ok and "no label" in reason and f"docker build -t {image} docker/formal" in reason
    monkeypatch.setattr(sandbox.subprocess, "run", _inspect("sha256:abc|klee/klee:3.1\n"))
    ok, reason = sandbox.check(image)
    assert not ok and "klee/klee:3.1," in reason and config.FORMAL_BASE_IMAGE in reason
    monkeypatch.setattr(sandbox.subprocess, "run", _inspect("", 1))
    ok, reason = sandbox.check(image)
    assert not ok and "not found" in reason


def test_pipeline_manifest_records_base_image_digests(monkeypatch):
    import run_pipeline
    import run_cbmc_batch
    import run_dynamic
    monkeypatch.setattr(sandbox, "image_info", lambda image: {"id": "sha256:x", "base_image": sandbox.IMAGE_BASES[image]})
    monkeypatch.setattr(run_cbmc_batch, "preflight", lambda: {})
    monkeypatch.setattr(run_dynamic, "preflight", lambda languages, self_test=True: {})
    out = run_pipeline.image_versions(["formal", "dynamic"])
    assert out[config.FORMAL_SANDBOX_IMAGE]["base_image"] == config.FORMAL_BASE_IMAGE
    assert out[config.DYNAMIC_SANDBOX_IMAGE]["base_image"] == config.DYNAMIC_BASE_IMAGE
    assert out[config.DYNAMIC_SANDBOX_IMAGE]["base_image_expected"] == config.DYNAMIC_BASE_IMAGE


# ---------------------------------------------------------------- 2. edge total

import run_dynamic  # noqa: E402

# res/ files of the real run of clean.c on the Linux machine (Phase 9 evidence): empty build
# log, fuzzer_stats "total_edges : 13", afl-showmap "Captured 3 tuples (map size 13" and the
# rounded "out of 64 existing" figure, which must not be used.
CLEAN_C_REAL = {
    "build_obj.rc": b"0\n", "build.log": b"", "has_main": b"1\n", "build.rc": b"0\n", "fuzz.rc": b"0\n",
    "crashes/total": b"0\n", "hangs/total": b"0\n", "showmap.rc": b"0\n",
    "cov.map": b"000000:1\n000004:1\n000009:1\n",
    "fuzzer_stats": b"start_time        : 1\nexecs_done        : 70212\nedges_found       : 3\n"
                    b"total_edges       : 13\n",
    "showmap.log": b"[+] Captured 3 tuples (map size 13, highest value 1, total values 3) in 'res/cov.map'.\n"
                   b"[+] A coverage of 3 edges were achieved out of 64 existing (4.69%) with 7 input files.\n",
    "replay/seed_s000.rc": b"0\n", "replay/seed_s000.ms": b"3\n", "replay/seed_s000.err": b"",
}


def interp_c(files):
    return run_dynamic.interpret_c(dict(files), run_dynamic.new_row("p", "C", "COMPILED", "R"))


def test_edge_total_comes_from_a_real_run_source_not_the_build_log():
    row = interp_c(CLEAN_C_REAL)
    assert (row["edges_hit"], row["edges_total"], row["edge_coverage_pct"]) == (3, 13, 23.08)
    assert row["exec_details"]["fuzzer_map_status"] == "MEASURED"
    assert row["exec_details"]["edges_total_source"] == "fuzzer_stats"
    assert row["exec_details"]["edge_map_sizes"] == {"fuzzer_stats": 13, "afl-showmap": 13}


def test_edge_total_from_showmap_when_fuzzer_stats_lacks_it():
    files = dict(CLEAN_C_REAL, fuzzer_stats=b"execs_done : 5\n")
    row = interp_c(files)
    assert (row["edges_total"], row["edge_coverage_pct"]) == (13, 23.08)
    assert row["exec_details"]["edges_total_source"] == "afl-showmap"


def test_edge_total_sources_that_disagree_give_no_percentage():
    files = dict(CLEAN_C_REAL, fuzzer_stats=b"total_edges : 14\n")
    row = interp_c(files)
    assert (row["edges_total"], row["edge_coverage_pct"]) == (None, None)
    assert row["exec_details"]["fuzzer_map_status"] == "EDGES_TOTAL_MISMATCH"
    assert row["exec_details"]["edge_map_sizes"] == {"fuzzer_stats": 14, "afl-showmap": 13}


def test_rounded_existing_map_size_is_never_used():
    files = dict(CLEAN_C_REAL, fuzzer_stats=b"execs_done : 5\n",
                 **{"showmap.log": b"[+] A coverage of 3 edges were achieved out of 64 existing (4.69%).\n"})
    row = interp_c(files)
    assert (row["edges_total"], row["exec_details"]["fuzzer_map_status"]) == (None, "EDGES_ONLY")


# ---------------------------------------------------------------- 4. sanitizer start-up

import deduplicate_crashes as dd  # noqa: E402
import replay_cbmc  # noqa: E402
import run_pipeline  # noqa: E402

DYN_OK, DYN_REASON = sandbox.check(config.DYNAMIC_SANDBOX_IMAGE)
FORMAL_OK, FORMAL_REASON = sandbox.check(config.FORMAL_SANDBOX_IMAGE)
needs_dynamic = pytest.mark.skipif(not DYN_OK, reason=f"dynamic sandbox unavailable: {DYN_REASON}")
needs_formal = pytest.mark.skipif(not FORMAL_OK, reason=f"formal sandbox unavailable: {FORMAL_REASON}")
STAGE_OK = {"dynamic": (DYN_OK, DYN_REASON), "formal": (FORMAL_OK, FORMAL_REASON)}


def fixture_text(*parts):
    return read("tests", "fixtures", *parts)


def fake_self_test_run(rcs, build_rc=0, first_failure=""):
    def fake(image, script, files, timeout, outputs=(), env=None, executables=()):
        assert "selftest.c" in files and f"-lt {config.SANITIZER_SELF_TEST_STARTS} " in script
        out = {"build.rc": f"{build_rc}\n".encode(), "build.log": b"",
               "rcs": "".join(f"{rc}\n" for rc in rcs).encode()}
        if first_failure:
            out["first_failure.err"] = first_failure.encode()
        return sandbox.Result(0, "", "", False, 1.0, out)
    return fake


def test_self_test_passes_only_when_every_start_succeeds(monkeypatch):
    monkeypatch.setattr(sandbox, "run_script", fake_self_test_run([0] * 50))
    res = sandbox.require_sanitizer_self_test("dynamic")
    assert res["ok"] and res["failed"] == 0 and res["exit_codes"] == {"0": 50}
    assert res["compiler"] == config.DYNAMIC_C_CC and res["cflags"] == list(config.DYNAMIC_C_CFLAGS)
    assert sandbox.sanitizer_self_test("formal")["compiler"] == config.REPLAY_CC


def test_self_test_refuses_with_instruction_when_starts_fail(monkeypatch):
    rcs = [139] * 8 + [0] * 42                       # the Linux test: 8 of 40-50 starts died
    monkeypatch.setattr(sandbox, "run_script", fake_self_test_run(rcs, first_failure="Segmentation fault"))
    res = sandbox.sanitizer_self_test("dynamic")
    assert not res["ok"] and res["failed"] == 8 and res["exit_codes"] == {"0": 42, "139": 8}
    with pytest.raises(SystemExit) as e:
        sandbox.require_sanitizer_self_test("dynamic")
    msg = str(e.value.code)
    assert "8 of 50 starts failed" in msg and "vm.mmap_rnd_bits=28" in msg and "Nothing was run" in msg


def test_self_test_counts_missing_starts_and_build_failure(monkeypatch):
    monkeypatch.setattr(sandbox, "run_script", fake_self_test_run([0] * 49))
    assert sandbox.sanitizer_self_test("formal")["failed"] == 1
    monkeypatch.setattr(sandbox, "run_script", fake_self_test_run([], build_rc=1))
    res = sandbox.sanitizer_self_test("formal")
    assert not res["ok"] and "build failed" in res["error"]


def test_pipeline_refuses_when_self_test_fails(monkeypatch, full_db):
    import build_analysis_set
    build_analysis_set.build(str(full_db))
    monkeypatch.setattr(sandbox, "check", lambda image: (True, None))
    monkeypatch.setattr(sandbox, "sanitizer_self_test", lambda stage: {
        "ok": stage == "formal", "error": None, "failed": 3, "starts": 50, "compiler": "afl-clang-fast",
        "exit_codes": {"0": 47, "139": 3}})
    problems = run_pipeline.preflight(str(full_db), ["dynamic", "formal"])
    assert any("Sanitizer self-test of the dynamic stage failed" in p and "mmap_rnd_bits=28" in p
               for p in problems), problems
    assert not any("formal stage failed" in p for p in problems)
    assert run_pipeline.SELF_TESTS["dynamic"]["failed"] == 3


def test_dynamic_preflight_records_self_test(monkeypatch):
    monkeypatch.setattr(sandbox, "check", lambda image: (True, None))
    monkeypatch.setattr(sandbox, "image_info", lambda image: {"id": "x", "base_image": "b"})
    monkeypatch.setattr(sandbox, "tool_version", lambda image, argv: "v1")
    monkeypatch.setattr(sandbox, "run_script", fake_self_test_run([0] * 50))
    tools = run_dynamic.preflight(["C"])
    assert tools["sanitizer_self_test"]["ok"]
    assert "sanitizer_self_test" not in run_dynamic.preflight(["C"], self_test=False)


ASAN_HEAP = """=================================================================
==7==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000018
WRITE of size 9 at 0x602000000018 thread T0
    #0 0x4a1 in __asan_memset
    #1 0x4f1 in main /work/in/prog.c:20:5
SUMMARY: AddressSanitizer: heap-buffer-overflow /work/in/prog.c:20:5 in main
"""


def c_replay(seed_rc, seed_err=b"", reruns=()):
    files = dict(CLEAN_C_REAL)
    files.update({"replay/seed_s000.rc": f"{seed_rc}\n".encode(), "replay/seed_s000.err": seed_err})
    for k, (rc, err) in enumerate(reruns, 1):
        files.update({f"replay/seed_s000.r{k}.rc": f"{rc}\n".encode(), f"replay/seed_s000.r{k}.ms": b"3\n",
                      f"replay/seed_s000.r{k}.err": err})
    return interp_c(files)


def test_bare_signal_on_every_run_is_unexplained_signal_not_crash():
    row = c_replay(139, b"Segmentation fault\n", [(139, b""), (0, b""), (139, b"")])
    assert row["exec_status"] == "UNEXPLAINED_SIGNAL"
    assert row["afl_crashed"] is None and row["crash_stacks"] == [] and row["dynamic_cwes"] == []
    assert row["exec_details"]["unexplained_signals"] == {"seed_s000": {"UNEXPLAINED_SIGNAL": 3, "NO_CRASH": 1}}
    assert row["outcome_counts"]["UNEXPLAINED_SIGNAL"] == 1 and row["outcome_counts"]["CRASH"] == 0
    assert "UNEXPLAINED_SIGNAL" not in config.DYNAMIC_EXECUTED["C"]


def test_rerun_with_sanitizer_report_is_used():
    row = c_replay(139, b"", [(139, b""), (86, ASAN_HEAP.encode()), (86, ASAN_HEAP.encode())])
    assert row["exec_status"] == "CRASH"
    assert row["crash_stacks"][0]["error_types"] == ["heap-buffer-overflow"]
    assert row["exec_details"]["reports_from_rerun"] == ["seed_s000"]


def test_resolve_reruns_keeps_first_report_without_signal():
    first = dd.parse_report(ASAN_HEAP, 86, False)
    assert dd.resolve_reruns(first, []) is first
    bare = dd.parse_report("", 139, False)
    res = dd.resolve_reruns(bare, [dd.parse_report("", 139, False)] * 3)
    assert res["outcome"] == "UNEXPLAINED_SIGNAL" and res["rerun_counts"] == {"UNEXPLAINED_SIGNAL": 4}


def test_c_driver_reruns_bare_signals():
    script = run_dynamic.c_driver(10)
    assert f"while [ $k -le {config.SIGNAL_RERUNS} ]" in script and "$2.r$k" in script
    assert run_dynamic.SANITIZER_MARKERS in script


def replay_result(rc, err="", reruns=()):
    files = {"build.rc": b"0\n", "build.log": b"", "run.rc": f"{rc}\n".encode(), "run.err": err.encode()}
    for k, (rrc, rerr) in enumerate(reruns, 1):
        files.update({f"run.r{k}.rc": f"{rrc}\n".encode(), f"run.r{k}.err": rerr.encode()})
    return replay_cbmc.interpret(sandbox.Result(0, "", "", False, 1.0, files))[:4]   # Phase 11.3 added `match`


def test_replay_bare_signal_is_never_confirmed():
    status, reason, summary, sb = replay_result(139, "", [(139, ""), (139, ""), (0, "")])
    assert (status, summary, sb) == ("UNEXPLAINED_SIGNAL", None, False)
    assert '"exit 0": 1' in reason and '"exit 139": 3' in reason
    ubsan = "prog.c:5:12: runtime error: index 4 out of bounds for type 'int [4]'\n"
    status, reason, summary, _ = replay_result(139, "", [(139, ""), (1, ubsan), (139, "")])
    assert status == "CONFIRMED" and "runtime error" in summary and "re-run 2 after exit 139" in summary
    assert replay_cbmc.combine([("UNEXPLAINED_SIGNAL", "x", None), ("TIMEOUT", "y", None)])[0] == \
        "UNEXPLAINED_SIGNAL"


def test_replay_script_reruns_bare_signals():
    script = replay_cbmc.run_script()
    assert f"seq 1 {config.SIGNAL_RERUNS}" in script and "run.r$k.err" in script


@pytest.mark.parametrize("stage", ["dynamic", "formal"])
def test_real_sanitizer_self_test_passes_on_a_prepared_machine(stage):
    ok, reason = STAGE_OK[stage]
    if not ok:
        pytest.skip(f"{stage} sandbox unavailable: {reason}")
    res = sandbox.sanitizer_self_test(stage)
    assert res["ok"], res


@pytest.mark.parametrize("stage", ["dynamic", "formal"])
def test_real_sanitizer_self_test_refuses_a_failing_start(stage):
    ok, reason = STAGE_OK[stage]
    if not ok:
        pytest.skip(f"{stage} sandbox unavailable: {reason}")
    with pytest.raises(SystemExit, match="5 of 5 starts failed"):
        sandbox.require_sanitizer_self_test(stage, source="int main(void) { return 3; }\n", starts=5)


def real_c(tmp_path, name, seconds=10):
    row = run_dynamic.new_row(name, "C", "COMPILED", "REAL")
    return run_dynamic.analyse_c(name, fixture_text("dynamic", name), row, str(tmp_path / "dyn"), seconds, None)


@needs_dynamic
def test_real_bare_signal_is_unexplained_signal(tmp_path):
    row = real_c(tmp_path, "signal_no_report.c")
    assert row["exec_status"] == "UNEXPLAINED_SIGNAL", row["exec_error"]
    counts = row["exec_details"]["unexplained_signals"]
    assert counts and all(c == {"UNEXPLAINED_SIGNAL": 1 + config.SIGNAL_RERUNS} for c in counts.values())


@needs_dynamic
def test_real_rerun_report_replaces_bare_signal(tmp_path):
    row = real_c(tmp_path, "signal_then_report.c")
    assert row["exec_status"] == "CRASH", row["exec_error"]
    assert row["exec_details"]["reports_from_rerun"]
    assert row["crash_stacks"][0]["error_types"] == ["heap-buffer-overflow"]


@needs_formal
def test_real_replay_bare_signal_is_unexplained(tmp_path):
    status, reason, _, sb, match = replay_cbmc.replay(fixture_text("dynamic", "signal_no_report.c"), str(tmp_path))
    assert status == "UNEXPLAINED_SIGNAL", reason
    assert sb is False and match is None


# ---------------------------------------------------------------- 6. KLEE and a full /work

import io  # noqa: E402
import tarfile  # noqa: E402

import klee_runner  # noqa: E402


def wrapper_tar(members):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def fake_popen(out, returncode=0):
    class P:
        def __init__(self, *a, **kw):
            self.returncode = returncode

        def communicate(self, data=None, timeout=None):
            return out, b""
    return P


def run_with_output(monkeypatch, members):
    monkeypatch.setattr(sandbox.subprocess, "Popen", fake_popen(wrapper_tar(members)))
    return sandbox.run("img", ["true"], {"a": "x"}, timeout=10, outputs=("a",))


def test_status_files_live_outside_the_work_directory():
    cmd = sandbox.docker_command("img", "n", 10)
    assert f"{sandbox.STATUS_DIR}:rw,noexec,nosuid,nodev,size={config.SANDBOX_LIMITS['status_tmpfs']},mode=1777" in cmd
    script = cmd[cmd.index("-c") + 1]
    assert "echo $? >/sb/.sb_rc" in script and "df -Pk /work" in script and "/work/.sb_rc" not in script


def test_full_work_directory_is_reported_and_keeps_the_exit_status(monkeypatch):
    base = {"work/.sb_stdout": b"", "work/.sb_stderr": b"", "sb/.sb_elapsed": b"3\n"}
    r = run_with_output(monkeypatch, dict(base, **{"sb/.sb_rc": b"1\n", "sb/.sb_work_kb": b"0 1048576\n",
                                                   "work/in/a": b"partial"}))
    assert (r.returncode, r.error_kind) == (1, "WORK_DIR_FULL") and "0 KiB of 1048576 KiB free" in r.error
    assert r.files == {"a": b"partial"}
    # exit status lost and /work full: still WORK_DIR_FULL, not "lacks exit status"
    r = run_with_output(monkeypatch, dict(base, **{"sb/.sb_rc": b"", "sb/.sb_work_kb": b"12 1048576\n"}))
    assert r.error_kind == "WORK_DIR_FULL" and r.returncode is None
    r = run_with_output(monkeypatch, dict(base, **{"sb/.sb_rc": b"", "sb/.sb_work_kb": b"900000 1048576\n"}))
    assert (r.error_kind, r.error) == ("SANDBOX", "sandbox output lacks exit status")
    r = run_with_output(monkeypatch, dict(base, **{"sb/.sb_rc": b"0\n", "sb/.sb_work_kb": b"900000 1048576\n"}))
    assert (r.returncode, r.error, r.error_kind) == (0, None, None)


def test_klee_is_bounded_below_the_container_limits():
    script = klee_runner.run_script(True)
    for opt in config.KLEE_BOUND_OPTIONS:
        assert opt in script and script.index(opt) < script.index("prog.bc --sym-args")
    assert "--only-output-states-covering-new" in config.KLEE_BOUND_OPTIONS
    container_mb = int(config.SANDBOX_LIMITS["memory"].rstrip("g")) * 1024
    assert config.KLEE_MAX_MEMORY_MB < container_mb


def test_klee_work_dir_full_is_a_clear_status(tmp_path):
    r = sandbox.Result(1, "", "", False, 1.0, {}, "WORK_DIR_FULL: /work was full", "WORK_DIR_FULL")
    res, sandbox_failed = klee_runner.interpret(r, str(tmp_path))
    assert (res["status"], sandbox_failed) == ("WORK_DIR_FULL", True) and "full" in res["error_text"]


@needs_dynamic
def test_real_full_work_directory(monkeypatch):
    monkeypatch.setattr(config, "SANDBOX_LIMITS", dict(config.SANDBOX_LIMITS, work_tmpfs="16m"))
    r = sandbox.run(config.DYNAMIC_SANDBOX_IMAGE, ["sh", "-c", "dd if=/dev/zero of=big bs=1M count=64; exit 7"],
                    {"keep": "x"}, timeout=60)
    assert (r.returncode, r.error_kind) == (7, "WORK_DIR_FULL"), r.error


@needs_formal
def test_real_klee_on_clean_program_finishes_within_the_work_directory(tmp_path):
    src = fixture_text("dynamic", "clean.c")
    res, sandbox_failed = klee_runner.run_klee(src, str(tmp_path / "klee"), posix=True)
    assert not sandbox_failed and res["status"] == "OK", res


# ---------------------------------------------------------------- 7. sandbox failures

import json  # noqa: E402
import sqlite3  # noqa: E402

import build_analysis_set  # noqa: E402
import compile_check  # noqa: E402


def scripted_run_once(outcomes):
    """Fake sandbox._run_once returning Results with the given errors in order (None = ok)."""
    seq = list(outcomes)

    def fake(*args, **kw):
        err = seq.pop(0) if seq else None
        return sandbox.Result(None if err else 0, "", "", False, 0.1, {}, err)
    return fake, seq


def test_failed_sandbox_call_is_retried_once(monkeypatch):
    sandbox.reset_stats()
    fake, seq = scripted_run_once(["docker hiccup", None])
    monkeypatch.setattr(sandbox, "_run_once", fake)
    r = sandbox.run("img", ["true"], {}, 10)
    assert (r.error, r.attempts) == (None, 2)
    fake, seq = scripted_run_once(["boom", "boom again", None])
    monkeypatch.setattr(sandbox, "_run_once", fake)
    r = sandbox.run("img", ["true"], {}, 10)
    assert (r.error, r.error_kind, r.attempts) == ("boom again", "SANDBOX", 2) and seq == [None]   # no third try
    b = sandbox.error_budget()
    assert (b["calls"], b["retried"], b["recovered"], b["errors"]) == (2, 2, 1, 1)
    assert b["errors_by_kind"] == {"SANDBOX": 1} and not b["ok"]


def test_error_budget_threshold(monkeypatch):
    assert config.SANDBOX_ERROR_MAX_SHARE == 0.01
    sandbox.reset_stats()
    fake, _ = scripted_run_once(["x", "x"] + [None] * 99)
    monkeypatch.setattr(sandbox, "_run_once", fake)
    for _ in range(100):
        sandbox.run("img", ["true"], {}, 10)
    b = sandbox.error_budget()
    assert (b["calls"], b["errors"], b["error_share"], b["ok"]) == (100, 1, 0.01, True)   # 1 % is not above
    sandbox.run("img", ["true"], {}, 10)
    fake, _ = scripted_run_once(["x", "x"])
    monkeypatch.setattr(sandbox, "_run_once", fake)
    sandbox.run("img", ["true"], {}, 10)
    assert not sandbox.error_budget()["ok"]                                              # 2 of 102


def test_report_budget_writes_the_step_counts(monkeypatch, tmp_path, capsys):
    sandbox.reset_stats()
    path = tmp_path / "sb" / "step.json"
    monkeypatch.setenv(config.SANDBOX_REPORT_ENV, str(path))
    b = sandbox.report_budget("klee")
    assert b["ok"] and json.load(open(path))["step"] == "klee"
    assert "Sandbox calls (klee): 0" in capsys.readouterr().out


def dynamic_db(db):
    build_analysis_set.build(str(db))
    return db


def test_dynamic_step_continues_and_passes_within_the_share(db, tmp_path, monkeypatch):
    db = dynamic_db(db)
    for name, value in (("RESULTS_DIR", tmp_path), ("DYNAMIC_RUNS_DIR", tmp_path / "dynamic")):
        monkeypatch.setattr(config, name, str(value))
    monkeypatch.setattr(run_dynamic, "preflight", lambda languages, image=None: {"image": "fake"})
    calls = []

    def fake(image, argv, files, timeout, outputs, stdin_name, env, executables, limits=None):
        calls.append(files.get("prog.c") is not None)
        failing = len(calls) <= 2                      # the first program fails twice
        return sandbox.Result(None if failing else 0, "", "", False, 0.1, {},
                              "sandbox failed (docker exit 125)" if failing else None)
    monkeypatch.setattr(sandbox, "_run_once", fake)
    monkeypatch.setattr(config, "SANDBOX_ERROR_MAX_SHARE", 0.5)
    assert run_dynamic.main(["--db", str(db), "--run-id", "S1", "--fuzz-seconds", "5", "--workers", "1"]) == 0
    m = json.load(open(tmp_path / "dynamic" / "S1" / "manifest.json"))
    assert (m["sandbox"]["calls"], m["sandbox"]["errors"], m["sandbox"]["retried"]) == (3, 1, 1)
    c = sqlite3.connect(db)
    assert c.execute("SELECT COUNT(*) FROM dynamic_results WHERE run_id='S1' AND exec_status='SANDBOX_ERROR' "
                     "AND exec_error LIKE '%docker exit 125%'").fetchone()[0] == 1
    assert c.execute("SELECT complete FROM dynamic_runs WHERE run_id='S1'").fetchone()[0] == 1
    c.close()
    calls.clear()
    monkeypatch.setattr(config, "SANDBOX_ERROR_MAX_SHARE", 0.01)
    assert run_dynamic.main(["--db", str(db), "--run-id", "S2", "--fuzz-seconds", "5", "--workers", "1"]) == 1
    assert json.load(open(tmp_path / "dynamic" / "S2" / "manifest.json"))["complete"] is False


def test_compile_check_goes_on_after_a_failed_batch(monkeypatch):
    sandbox.reset_stats()
    compile_check.SANDBOX_FAILED.clear()
    monkeypatch.setattr(compile_check, "BATCH_SIZE", 2)
    seen = []

    def fake(image, argv, files, timeout, outputs, stdin_name, env, executables, limits=None):
        seen.append(sorted(f for f in files if f.startswith("src/")))
        if len(seen) <= 2:
            return sandbox.Result(None, "", "", False, 0.1, {}, "sandbox failed (docker exit 125)")
        return sandbox.Result(0, "", "", False, 0.1, {"res/f00000.rc": b"0\n", "res/f00001.rc": b"0\n"})
    monkeypatch.setattr(sandbox, "_run_once", fake)
    out = compile_check.statuses([("p1", "Python", "x=1\n"), ("p2", "Python", "y=1\n"),
                                  ("p3", "Python", "z=1\n"), ("p4", "Python", "w=1\n")])
    assert out == {"p3": ("SYNTAX_OK", None, None), "p4": ("SYNTAX_OK", None, None)}
    assert compile_check.SANDBOX_FAILED == {"p1", "p2"}
    assert sandbox.error_budget()["errors"] == 1


def test_pipeline_stores_step_sandbox_counts():
    text = read("scripts", "run_pipeline.py")
    assert "config.SANDBOX_REPORT_ENV: report" in text and 'step["sandbox"] = json.load(f)' in text


# ---------------------------------------------------------------- 8. Semgrep rules

import hashlib  # noqa: E402

import run_static  # noqa: E402
import semgrep_rules  # noqa: E402

RULES_YAML = b"rules:\n- id: r1\n  pattern: eval(...)\n  message: m\n  languages: [python]\n  severity: ERROR\n" \
             b"- id: r2\n  pattern: exec(...)\n  message: m\n  languages: [python]\n  severity: ERROR\n"


class FakeHTTP:
    def __init__(self, data):
        self.data = data

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def read(self):
        return self.data


def test_unreachable_registry_gives_a_clear_error(monkeypatch):
    monkeypatch.setattr(config, "SEMGREP_RULES_SNAPSHOT", None)

    def fail(req, timeout=None):
        raise semgrep_rules.urllib.error.URLError("[Errno 8] nodename nor servname provided")
    monkeypatch.setattr(semgrep_rules.urllib.request, "urlopen", fail)
    with pytest.raises(SystemExit) as e:
        semgrep_rules.resolve()
    msg = str(e.value.code)
    assert "could not download the Semgrep rule set p/security-audit" in msg
    assert "https://semgrep.dev/c/p/security-audit" in msg and "SEMGREP_RULES_SNAPSHOT" in msg


def test_rules_are_recorded_saved_and_used_from_files(monkeypatch, tmp_path):
    pytest.importorskip("yaml", reason="PyYAML not installed (pip install -r requirements.txt)")
    monkeypatch.setattr(config, "SEMGREP_RULES_SNAPSHOT", None)
    urls = []

    def ok(req, timeout=None):
        urls.append(req.full_url)
        return FakeHTTP(RULES_YAML)
    monkeypatch.setattr(semgrep_rules.urllib.request, "urlopen", ok)
    rules = semgrep_rules.resolve()
    assert urls == [config.SEMGREP_REGISTRY_URL.format(config=c) for c in config.SEMGREP_CONFIGS]
    rec = semgrep_rules.manifest_record(rules)["p/security-audit"]
    assert (rec["rules"], rec["sha256"], rec["source"]) == (2, hashlib.sha256(RULES_YAML).hexdigest(), "registry")
    paths = semgrep_rules.save(rules, str(tmp_path / "rules"))
    seen = {}

    def fake_tool(cmd, timeout, ok_codes=(0,), cwd=None):
        seen["cmd"] = cmd
        with open(cmd[cmd.index("--output") + 1], "w") as f:
            f.write('{"results": [], "errors": []}')
        return "OK", "", None
    monkeypatch.setattr(run_static, "run_tool", fake_tool)
    tools = {"Semgrep": {"path": "semgrep", "rule_files": paths}}
    run_static.run_semgrep(tools, "Python", str(tmp_path), [], str(tmp_path / "raw"))
    configs = [seen["cmd"][i + 1] for i, a in enumerate(seen["cmd"]) if a == "--config"]
    assert configs == [paths[c] for c in config.SEMGREP_CONFIGS] and all(os.path.isfile(c) for c in configs)
    with pytest.raises(RuntimeError):
        run_static.run_semgrep({"Semgrep": {"path": "semgrep"}}, "Python", str(tmp_path), [], str(tmp_path / "raw"))


def test_frozen_snapshot_is_used_and_checked(monkeypatch, tmp_path):
    pytest.importorskip("yaml", reason="PyYAML not installed (pip install -r requirements.txt)")
    monkeypatch.setattr(semgrep_rules.urllib.request, "urlopen", lambda req, timeout=None: FakeHTTP(RULES_YAML))
    snap = tmp_path / "snap"
    assert semgrep_rules.snapshot(str(snap)) == 0
    monkeypatch.setattr(config, "SEMGREP_RULES_SNAPSHOT", str(snap))
    monkeypatch.setattr(semgrep_rules.urllib.request, "urlopen",
                        lambda req, timeout=None: pytest.fail("downloaded although a snapshot is set"))
    rules = semgrep_rules.resolve()
    assert {e["source"] for e in rules.values()} == {"snapshot"} and rules["p/cwe-top-25"]["rules"] == 2
    (snap / semgrep_rules.file_name("p/owasp-top-ten")).write_bytes(RULES_YAML + b"# edited\n")
    with pytest.raises(SystemExit, match="does not match the SHA-256"):
        semgrep_rules.resolve()


def test_snapshot_without_index_or_rule_set_is_refused(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "SEMGREP_RULES_SNAPSHOT", str(tmp_path))
    with pytest.raises(SystemExit, match="no readable snapshot.json"):
        semgrep_rules.resolve()
    (tmp_path / "snapshot.json").write_text('{"configs": {}}')
    with pytest.raises(SystemExit, match="lacks the rule set p/security-audit"):
        semgrep_rules.resolve()


# ---------------------------------------------------------------- 9. no host clang

def test_formal_tests_never_need_a_host_compiler():
    text = read("tests", "test_formal.py")
    assert "shutil.which(\"clang\")" not in text and "HOST_CLANG" not in text and "subprocess.run" not in text
    for name in ("test_functions_from_real_clang_ast", "test_klee_harness_compiles"):
        head = text[:text.index(f"def {name}(")].rstrip().splitlines()[-1]
        assert head == "@needs_sandbox", name


# ---------------------------------------------------------------- 10. .venv

def test_virtualenv_is_ignored():
    assert ".venv/" in read(".gitignore").splitlines()


# ---------------------------------------------------------------- 11. README

def test_readme_install_covers_the_linux_machine():
    text = read("README.md")
    install = text[text.index("## Install"):text.index("## Tests and the fixture database")]
    for needed in ("python3-venv", "Node.js 22", "outside the root of your home directory", "25 GB",
                   "sudo sysctl -w vm.mmap_rnd_bits=28", "WSL2", "sudo service docker start", "resolv.conf",
                   "SEMGREP_RULES_SNAPSHOT"):
        assert needed in install, needed


# ---------------------------------------------------------------- 5. UBSan reports first

# SUMMARY lines from real runs (afl-clang-fast ASan+UBSan, config.DYNAMIC_REPLAY_ENV, AFL++
# v4.21c image, Phase 9): the exact UBSan error-type strings.
UBSAN_OOB = ("prog.c:5:9: runtime error: index 4 out of bounds for type 'int[4]'\n"
             "    #0 0x4f1 in main /work/in/prog.c:5:9\n"
             "SUMMARY: UndefinedBehaviorSanitizer: out-of-bounds-index /work/in/prog.c:5:9 in \n")
UBSAN_DIV = ("prog.c:4:15: runtime error: division by zero\n"
             "    #0 0x4f1 in main /work/in/prog.c:4:15\n"
             "SUMMARY: UndefinedBehaviorSanitizer: integer-divide-by-zero /work/in/prog.c:4:15 in \n")


@pytest.mark.parametrize("text, error_type, cwe", [
    (UBSAN_OOB, "out-of-bounds-index", "CWE-119"),
    (UBSAN_DIV, "integer-divide-by-zero", "CWE-369"),
])
def test_ubsan_error_types_are_mapped(text, error_type, cwe):
    rep = dd.parse_report(text, 86, False)
    assert (rep["outcome"], rep["sanitizer"], rep["error_type"]) == ("CRASH", "UBSan", error_type)
    assert (rep["cwe"], rep["cwe_source"]) == (cwe, "author_mapping")


def test_replay_accepts_a_ubsan_report():
    gcc_ubsan = "prog.c:5:12: runtime error: index 4 out of bounds for type 'int [4]'\n"
    status, _, summary, _ = replay_result(1, gcc_ubsan)
    assert status == "CONFIRMED" and "runtime error: index 4 out of bounds" in summary


@needs_dynamic
@pytest.mark.parametrize("name, error_type, cwe", [("oob_write.c", "out-of-bounds-index", "CWE-119"),
                                                   ("div_by_zero.c", "integer-divide-by-zero", "CWE-369")])
def test_real_ubsan_crash_is_mapped(tmp_path, name, error_type, cwe):
    row = run_dynamic.analyse_c(name, fixture_text("formal", name), run_dynamic.new_row(name, "C", "COMPILED", "R"),
                                str(tmp_path / "dyn"), 10, None)
    assert row["exec_status"] == "CRASH", row["exec_error"]
    assert row["crash_stacks"][0]["error_types"] == [error_type] and row["dynamic_cwes"] == [cwe]
