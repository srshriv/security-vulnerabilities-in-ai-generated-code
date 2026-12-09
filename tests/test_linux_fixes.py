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
    assert sandbox.image_info(image) == {"id": "sha256:abc", "base_image": config.FORMAL_BASE_IMAGE}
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
    assert (row["edges_hit"], row["edges_total"], row["edge_coverage_pct"], row["coverage_status"]) == \
        (3, 13, 23.08, "MEASURED")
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
    assert (row["edges_total"], row["edge_coverage_pct"], row["coverage_status"]) == \
        (None, None, "EDGES_TOTAL_MISMATCH")
    assert row["exec_details"]["edge_map_sizes"] == {"fuzzer_stats": 14, "afl-showmap": 13}


def test_rounded_existing_map_size_is_never_used():
    files = dict(CLEAN_C_REAL, fuzzer_stats=b"execs_done : 5\n",
                 **{"showmap.log": b"[+] A coverage of 3 edges were achieved out of 64 existing (4.69%).\n"})
    row = interp_c(files)
    assert (row["edges_total"], row["coverage_status"]) == (None, "EDGES_ONLY")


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
    return replay_cbmc.interpret(sandbox.Result(0, "", "", False, 1.0, files))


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
    status, reason, _, _ = replay_cbmc.replay(fixture_text("dynamic", "signal_no_report.c"), str(tmp_path))
    assert status == "UNEXPLAINED_SIGNAL", reason
