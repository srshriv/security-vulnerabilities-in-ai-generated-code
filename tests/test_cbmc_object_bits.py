"""CBMC --object-bits (config.CBMC_OBJECT_BITS), the OBJECT_LIMIT status, and harness-error
reason categories in formal_summary (trial 5 decisions)."""
import os
import re

import pytest

import c_functions
import config
import formal_summary
import parse_cbmc_xml
import run_cbmc_batch
import run_pipeline
import sandbox

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIX = os.path.join(REPO, "tests", "fixtures", "formal")
SANDBOX_OK, SANDBOX_REASON = sandbox.check(config.FORMAL_SANDBOX_IMAGE)
needs_sandbox = pytest.mark.skipif(not SANDBOX_OK, reason=f"formal sandbox unavailable: {SANDBOX_REASON}")

LIMIT_MSG = "too many addressed objects: maximum number of objects is set to 2^n=256 (with n=8)"
LIMIT_XML = ('<?xml version="1.0" encoding="UTF-8"?>\n<cprover>\n'
             '<message type="STATUS-MESSAGE"><text>Generating GOTO Program</text></message>\n'
             f'<message type="ERROR"><text>{LIMIT_MSG}</text></message>\n</cprover>\n')


def fixture(name):
    with open(os.path.join(FIX, name), encoding="utf-8") as f:
        return f.read()


# ---------------------------------------------------------------- command and manifest

def test_every_cbmc_call_has_object_bits_16():
    assert config.CBMC_OBJECT_BITS == 16
    for cmd in (run_cbmc_batch.cbmc_command(), run_cbmc_batch.cbmc_command(function="f"),
                run_cbmc_batch.cbmc_command(flags=["-D_GNU_SOURCE", "-I", "/hdr/1"])):
        assert cmd.count("--object-bits") == 1 and cmd[cmd.index("--object-bits") + 1] == "16"
        # nothing else we pass sets the object / offset split
        assert not any(a.startswith("--object-bits=") or a in ("--16", "--32", "--64", "--LP32", "--ILP32")
                       for a in cmd)
    assert run_cbmc_batch.cbmc_command(function="f")[-2:] == ["--function", "f"]


def test_object_bits_is_recorded_in_the_pipeline_manifest_config():
    assert run_pipeline.config_snapshot()["CBMC_OBJECT_BITS"] == 16
    src = open(os.path.join(REPO, "scripts", "run_cbmc_batch.py"), encoding="utf-8").read()
    assert '"CBMC_OBJECT_BITS": config.CBMC_OBJECT_BITS' in src            # CBMC step manifest


def test_fixture_has_more_than_256_addressed_objects():
    text = fixture("many_objects.c")
    blocks = len(re.findall(r"^\s*X10\(v\d+\)$", text, re.M))
    assert blocks * 10 == 320 > 2 ** 8


# ---------------------------------------------------------------- OBJECT_LIMIT

def test_object_limit_is_its_own_status():
    res = parse_cbmc_xml.classify(LIMIT_XML, "", 6, False)
    assert res["status"] == "OBJECT_LIMIT" and LIMIT_MSG in res["error_text"]
    # also when the message comes on stderr next to an "error:" line (not PARSE_ERROR)
    res = parse_cbmc_xml.classify("", "error: " + LIMIT_MSG, 6, False)
    assert res["status"] == "OBJECT_LIMIT"
    assert "OBJECT_LIMIT" in config.CBMC_STATUSES and "OBJECT_LIMIT" in config.CBMC_FINISHED_STATUSES
    assert parse_cbmc_xml.classify("", "some other failure", 1, False)["status"] == "TOOL_ERROR"


def test_object_limit_in_function_aggregation():
    r = lambda s: {"status": s, "unwinding_complete": 1}          # noqa: E731
    assert parse_cbmc_xml.aggregate_functions([("a", r("UNSAT_BOUNDED")), ("b", r("OBJECT_LIMIT"))]) == \
        ("OBJECT_LIMIT", None)
    assert parse_cbmc_xml.aggregate_functions([("a", r("OBJECT_LIMIT")), ("b", r("TOOL_ERROR"))])[0] == "OBJECT_LIMIT"
    assert parse_cbmc_xml.aggregate_functions([("a", r("OBJECT_LIMIT")), ("b", r("SAT"))])[0] == "SAT"


def test_object_limit_through_the_sandbox_layer(monkeypatch, tmp_path):
    """run_cbmc_once on a CBMC that stops with the object limit (fake sandbox)."""
    seen = []

    def fake_run(image, cmd, files, timeout=None, **kw):
        seen.append(cmd)
        bits = int(cmd[cmd.index("--object-bits") + 1])
        out = LIMIT_XML if 2 ** bits < 320 else (
            '<?xml version="1.0"?><cprover><result property="main.pointer_dereference.1" status="SUCCESS"/>'
            '<cprover-status>SUCCESS</cprover-status></cprover>')
        return sandbox.Result(returncode=6 if out is LIMIT_XML else 0, stdout=out, stderr="", timed_out=False, elapsed=0.1)
    monkeypatch.setattr(sandbox, "run", fake_run)
    monkeypatch.setattr(config, "CBMC_OBJECT_BITS", 8)
    p = run_cbmc_batch.analyse_program("many", fixture("many_objects.c"), str(tmp_path))["program"]
    assert p["cbmc_status"] == "OBJECT_LIMIT"
    monkeypatch.setattr(config, "CBMC_OBJECT_BITS", 16)
    p = run_cbmc_batch.analyse_program("many", fixture("many_objects.c"), str(tmp_path))["program"]
    assert p["cbmc_status"] == "UNSAT_BOUNDED"
    assert [c[c.index("--object-bits") + 1] for c in seen] == ["8", "16"]


@needs_sandbox
def test_real_cbmc_hits_the_object_limit_at_8_bits_and_finishes_at_16(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "CBMC_OBJECT_BITS", 8)
    p = run_cbmc_batch.analyse_program("many8", fixture("many_objects.c"), str(tmp_path / "8"))["program"]
    assert p["cbmc_status"] == "OBJECT_LIMIT", p["cbmc_error"]
    assert "too many addressed objects" in p["cbmc_error"]
    monkeypatch.setattr(config, "CBMC_OBJECT_BITS", 16)
    p = run_cbmc_batch.analyse_program("many16", fixture("many_objects.c"), str(tmp_path / "16"))["program"]
    assert p["cbmc_status"] in config.CBMC_FINISHED_STATUSES and p["cbmc_status"] != "OBJECT_LIMIT", p["cbmc_error"]
    assert p["cbmc_status"] != "PARSE_ERROR", p["cbmc_error"]


# ---------------------------------------------------------------- harness-error reason categories

@pytest.mark.parametrize("reason, want", [
    ("printProfile: BUILD_FAILED: replay build failed (exit 1): x.c:3: error: y", ["BUILD_FAILED"]),
    ("NO_TRACE: CBMC printed no trace for the failing property", ["NO_TRACE"]),
    ("f: FILE_INPUT: the trace opens a file (fopen); g: PARAMETER_UNSUPPORTED: struct", ["FILE_INPUT", "PARAMETER_UNSUPPORTED"]),
    ("NOT_LINKABLE: gcc11 tier ...: the program does not link", ["NOT_LINKABLE"]),
    ("SANDBOX: docker failed", ["SANDBOX"]),
    ("no SAT function", ["NO_SAT_FUNCTION"]),
    ("something unexpected", ["OTHER"]),
    (None, ["OTHER"]),
])
def test_harness_error_reasons_are_categories_not_function_names(reason, want):
    assert formal_summary.harness_error_categories(reason) == want


def test_every_harness_error_code_is_a_known_category():
    src = open(c_functions.__file__, encoding="utf-8").read()
    plan_codes = set(re.findall(r'fail\("([A-Z_]+)"', src))
    replay = open(os.path.join(REPO, "scripts", "replay_cbmc.py"), encoding="utf-8").read()
    harness_codes = set(re.findall(r'"HARNESS_ERROR",\s*\(?f?"([A-Z_]+): ', replay)) | {"NOT_LINKABLE"}
    assert plan_codes and harness_codes
    assert plan_codes | harness_codes <= set(config.REPLAY_HARNESS_ERROR_CODES)
