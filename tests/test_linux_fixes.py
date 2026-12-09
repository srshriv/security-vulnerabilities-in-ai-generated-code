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
