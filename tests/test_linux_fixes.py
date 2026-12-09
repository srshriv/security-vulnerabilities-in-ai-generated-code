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
    monkeypatch.setattr(run_dynamic, "preflight", lambda languages: {})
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
