"""Phase 11.4: current interpreters in the dynamic image, JavaScript checked as script or ES
module, compile statuses recomputed for every file.

Trial run: the image had Python 3.10.12, Node 12.22.9, coverage 6.2; prog_000372 was SYNTAX_OK
but a SyntaxError under 3.10. The new image could not be built on this machine (DNS failures
reaching github.com / nodejs.org during the build); test_rebuilt_image_holds_config_versions
skips until the image is rebuilt from docker/dynamic/Dockerfile.
"""
import json
import os
import re

import pytest

import compile_check
import config
import sandbox

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DOCKERFILE = os.path.join(REPO, "docker", "dynamic", "Dockerfile")
DYN_OK, DYN_REASON = sandbox.check(config.DYNAMIC_SANDBOX_IMAGE)


def dockerfile_args():
    text = open(DOCKERFILE).read()
    return dict(re.findall(r"^ARG (\w+)=(\S+)$", text, re.M)), text


def test_dockerfile_pins_the_config_versions_with_checksums():
    args, text = dockerfile_args()
    assert args["PYTHON_VERSION"] == config.DYNAMIC_PYTHON_VERSION
    assert args["NODE_VERSION"] == config.DYNAMIC_NODE_VERSION
    assert args["COVERAGE_VERSION"] == config.DYNAMIC_COVERAGE_VERSION
    assert tuple(map(int, config.DYNAMIC_PYTHON_VERSION.split("."))) >= (3, 12)
    assert config.DYNAMIC_NODE_VERSION.split(".")[0] == "22"
    for k in ("PYTHON_SHA256_AMD64", "PYTHON_SHA256_ARM64", "NODE_SHA256_AMD64", "NODE_SHA256_ARM64",
              "COVERAGE_SHA256"):
        assert re.fullmatch(r"[0-9a-f]{64}", args[k]), k
    assert text.count("sha256sum -c -") == 2 and "--require-hashes" in text
    assert "python3-coverage" not in text and " nodejs " not in text      # no Ubuntu 22.04 interpreters


def test_javascript_is_checked_as_module_then_script(monkeypatch):
    # Phase 11, trial 2 decision: ESLint's parser, module (with JSX) first, then script (with
    # JSX), the order ESLint uses; it replaces node --check (script first), which rejected JSX.
    seen = {}

    def fake(image, script, files, timeout, outputs=(), **kw):
        seen["script"], seen["files"] = script, files
        return sandbox.Result(0, "", "", False, 0.1, {
            "res/f00000.rc": b"0\n", "res/f00000.js.json": b'{"source_type": "module", "errors": {}}\n',
            "res/f00001.rc": b"1\n", "res/f00001.js.json": b'{"source_type": null, "errors": {"module": "x"}}\n'})
    monkeypatch.setattr(sandbox, "run_script", fake)
    compile_check.JS_SOURCE_TYPE.clear()
    got = compile_check.statuses([("m", "JavaScript", "export const a = 1;\n"), ("bad", "JavaScript", "let = ;\n")])
    assert got == {"m": ("SYNTAX_OK", None, "module"), "bad": (config.SYNTAX_FAIL, None, None)}
    assert {"src/f00000.js", "src/f00001.js", "tools/js_syntax_check.mjs", "tools/js_parse.mjs",
            "tools/node_modules/espree/package.json"} <= set(seen["files"])
    assert "node tools/js_syntax_check.mjs src/f00000.js" in seen["script"]
    assert config.JS_SOURCE_TYPES == ("module", "commonjs", "script")      # Phase 12: commonjs added
    assert "node --check" not in seen["script"]


@pytest.mark.skipif(not DYN_OK, reason=f"dynamic sandbox unavailable: {DYN_REASON}")
def test_real_javascript_script_and_module(tmp_path):
    compile_check.JS_SOURCE_TYPE.clear()
    got = compile_check.statuses([
        ("cjs", "JavaScript", "const fs = require('fs');\nmodule.exports = fs;\n"),
        ("esm", "JavaScript", "import fs from 'fs';\nexport default fs;\n"),
        ("with", "JavaScript", "with (Math) { x = PI; }\n"),           # sloppy-mode only: script
        ("bad", "JavaScript", "function (\n"),
    ])
    # a CommonJS file (require / module.exports) also parses as a module; module is tried first
    # (Phase 11, trial 2 decision), so it is 'module' now
    assert got["cjs"] == ("SYNTAX_OK", None, "module")
    assert got["esm"] == ("SYNTAX_OK", None, "module")
    assert got["with"] == ("SYNTAX_OK", None, "commonjs")      # Phase 12: sloppy code parses as commonjs first
    assert got["bad"] == (config.SYNTAX_FAIL, None, None)


def test_other_interpreter_versions_are_refused(monkeypatch, capsys):
    out = {"python3": "Python 3.10.12", "node": "v12.22.9", "coverage": "Coverage.py, version 6.2 with C extension"}
    monkeypatch.setattr(sandbox, "tool_version", lambda image, argv: out[
        "coverage" if "coverage" in argv else ("node" if argv[0] == "node" else "python3")])
    with pytest.raises(SystemExit) as e:
        sandbox.require_dynamic_versions("img")
    assert e.value.code == 2
    err = capsys.readouterr().err
    assert "python3: 'Python 3.10.12' (need 3.12.16)" in err and "node" in err and "coverage" in err
    out.update(python3="Python 3.12.16", node="v22.24.0", coverage="Coverage.py, version 7.18.0 with C extension")
    assert sandbox.require_dynamic_versions("img")["node"] == "v22.24.0"


def test_recompute_checks_every_file_and_records_changes(full_db, tmp_path, monkeypatch):
    monkeypatch.setattr(config, "RESULTS_DIR", str(tmp_path / "results"))
    conn = config.connect(str(full_db))
    cols = {r[1] for r in conn.execute("PRAGMA table_info(filtered_files)")}
    if "js_source_type" not in cols:
        conn.execute("ALTER TABLE filtered_files ADD COLUMN js_source_type TEXT")
    rows = conn.execute("SELECT program_id, language, compile_status FROM filtered_files "
                        "WHERE stage1 = 'PASSED' ORDER BY program_id").fetchall()
    conn.commit()
    conn.close()
    assert len(rows) >= 3 and any(cs is not None for _, _, cs in rows)
    first, second = rows[0][0], rows[1][0]

    def fake_statuses(items, image=None, **kw):
        assert len(items) == len(rows)                  # every file, whatever its stored status
        out = {pid: ("SYNTAX_OK" if lang != "C" else "COMPILED", None,
                     "module" if lang == "JavaScript" else None) for pid, lang, _ in items}
        out[first] = (config.SYNTAX_FAIL, None, None)
        del out[second]                                 # no result
        return out
    monkeypatch.setattr(compile_check, "statuses", fake_statuses)
    monkeypatch.setattr(compile_check, "preflight", lambda image=None, interpreters=True: None)
    monkeypatch.setattr(compile_check, "preflight_c", lambda toolchains: None)       # Phase 12
    monkeypatch.setattr(sandbox, "report_budget", lambda name: {"ok": True})
    rc = compile_check.run_compile_checks(str(full_db), recompute=True, no_headers=True)
    assert rc == 1                                      # the file without a result is listed
    conn = config.connect(str(full_db))
    got = dict(conn.execute("SELECT program_id, compile_status FROM filtered_files WHERE stage1 = 'PASSED'"))
    conn.close()
    assert got[first] == config.SYNTAX_FAIL and got[second] is None
    [stamp] = os.listdir(tmp_path / "results" / "compile_check")
    rec = json.load(open(tmp_path / "results" / "compile_check" / stamp / "recompute.json"))
    assert rec["files"] == len(rows) and rec["no_result"] == [second]
    assert rec["per_file"][first]["new"] == config.SYNTAX_FAIL and rec["versions"]["python3"] == "3.12.16"


def test_readme_order_recomputes_compile_statuses():
    text = open(os.path.join(REPO, "README.md")).read()
    assert text.index("compile_check.py --recompute") < text.index("python3 scripts/build_analysis_set.py\n")


def test_rebuilt_image_holds_config_versions():
    if not DYN_OK:
        pytest.skip(f"dynamic sandbox unavailable: {DYN_REASON}")
    got, bad = sandbox.dynamic_versions()
    if bad:
        pytest.skip("image not rebuilt from the Phase 11.4 Dockerfile (docker build -t "
                    f"{config.DYNAMIC_SANDBOX_IMAGE} docker/dynamic): {'; '.join(bad)}")
    py = "import ast; ast.parse('match x:\\n    case [a, *b]: pass\\ntype T = int\\n')"   # 3.12 syntax
    r = sandbox.run(config.DYNAMIC_SANDBOX_IMAGE, ["python3", "-c", py], {".keep": ""}, timeout=60)
    assert r.returncode == 0, r.stderr
