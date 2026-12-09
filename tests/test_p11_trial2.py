"""Phase 11, trial 2 fixes.

A. JavaScript: ESLint parses each file as an ES module with JSX, then as a script with JSX;
   compile_check uses the same parser (espree) and order; TypeScript endings are left out of
   analysis_set by a rule exclusion; a tool ERROR never has an empty error_text.
B. Dynamic sandbox Python: pinned third-party packages, pip freeze in the manifest,
   MPLBACKEND=Agg, framework files run outside their project are ENV_ERROR FRAMEWORK_CONTEXT.
C. A CBMC memory kill is stored as OUT_OF_MEMORY, is formal INCOMPLETE and has its own count.

Real-tool tests skip with a reason when ESLint (npm ci), node or the dynamic sandbox is missing.
"""
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys

import pytest

import build_analysis_set
import build_pillar_matrix as bpm
import compile_check
import config
import formal_summary
import run_cbmc_batch
import run_dynamic
import run_static
import sandbox
from test_formal import formal_db, results_dir, fake_sandbox_run  # noqa: F401  (fixtures)
from test_p11_2_memory import killed, mem

ROOT = config.REPO_ROOT
JS_FIX = os.path.join(ROOT, "tests", "fixtures", "javascript")
ESLINT = os.path.join(ROOT, "node_modules", ".bin", "eslint")
NODE = shutil.which("node")
HAVE_ESLINT = os.path.isfile(ESLINT) and NODE is not None
needs_eslint = pytest.mark.skipif(not HAVE_ESLINT, reason="ESLint not installed (run 'npm ci') or node missing")
DYN_OK, DYN_REASON = sandbox.check(config.DYNAMIC_SANDBOX_IMAGE)
needs_dynamic = pytest.mark.skipif(not DYN_OK, reason=f"dynamic sandbox unavailable: {DYN_REASON}")

# fixture -> expected parse mode (None: no mode parses)
JS_EXPECTED = {"es_module.js": "module", "jsx_component.js": "module", "component.jsx": "module",
               "script_with.js": "commonjs", "broken.js": None}     # Phase 12: commonjs before script


def js_text(name):
    with open(os.path.join(JS_FIX, name), encoding="utf-8") as f:
        return f.read()


# ================================================================ A. JavaScript

def test_parse_modes_are_shared_and_ordered_module_then_script():
    src = open(config.JS_PARSE_FILE, encoding="utf-8").read()
    m = re.search(r"JS_SOURCE_TYPES = \[([^\]]*)\]", src)
    assert [x.strip().strip('"') for x in m.group(1).split(",")] == list(config.JS_SOURCE_TYPES) == ["module", "commonjs", "script"]
    assert "ECMA_FEATURES = { jsx: true }" in src
    eslint_cfg = open(config.ESLINT_CONFIG, encoding="utf-8").read()
    assert 'from "./js_parse.mjs"' in eslint_cfg and "process.env.VULN_STUDY_JS_SOURCE_TYPE" in eslint_cfg
    check = open(config.JS_SYNTAX_CHECK_FILE, encoding="utf-8").read()
    assert 'from "./js_parse.mjs"' in check and 'from "espree"' in check
    assert "node --check" not in open(os.path.join(ROOT, "scripts", "compile_check.py")).read().split('"""', 2)[2]


@needs_eslint
@pytest.mark.parametrize("name", sorted(JS_EXPECTED))
def test_eslint_reads_module_jsx_and_script_and_errors_only_when_both_fail(tmp_path, name):
    src = tmp_path / "src" / "p1.js"
    src.parent.mkdir()
    src.write_text(js_text(name))
    (tmp_path / "raw" / "ESLint").mkdir(parents=True)
    rec = run_static.run_eslint(ESLINT, "p1", str(src), str(tmp_path / "raw"), 120)
    want = JS_EXPECTED[name]
    assert rec["js_source_type"] == want
    if want is None:
        assert rec["status"] == "ERROR"
        for mode in config.JS_SOURCE_TYPES:
            assert f"{mode}: line 3: Parsing error" in rec["error"]
    else:
        assert rec["status"] == "OK", rec["error"]
    if want in ("commonjs", "script"):       # the failed module attempt is kept next to the used output
        assert (tmp_path / "raw" / "ESLint" / "p1.module.json").is_file()


@needs_eslint
def test_eslint_config_refuses_to_run_without_a_mode(tmp_path):
    (tmp_path / "a.js").write_text("var a = 1;\n")
    env = {k: v for k, v in os.environ.items() if k != config.JS_SOURCE_TYPE_ENV}
    r = subprocess.run([ESLINT, "--config", config.ESLINT_CONFIG, "--format", "json", "a.js"], cwd=tmp_path,
                       capture_output=True, text=True, env=env, timeout=120)
    assert r.returncode == 2 and "unknown JavaScript source type" in r.stderr


@needs_eslint
@pytest.mark.parametrize("name", sorted(JS_EXPECTED))
def test_syntax_check_uses_the_same_parser_and_gives_the_same_mode_as_eslint(tmp_path, name):
    # parsing only (espree), no corpus code is executed
    f = tmp_path / "f.js"
    f.write_text(js_text(name))
    r = subprocess.run([NODE, config.JS_SYNTAX_CHECK_FILE, str(f)], capture_output=True, text=True, timeout=60)
    out = json.loads(r.stdout)
    assert out["source_type"] == JS_EXPECTED[name]
    assert r.returncode == (0 if JS_EXPECTED[name] else 1)
    assert out["espree"] == compile_check.js_parser_version()
    with open(os.path.join(ROOT, "node_modules", "eslint", "package.json")) as fh:
        assert json.load(fh)["dependencies"]["espree"].lstrip("^~") <= out["espree"]


@needs_dynamic
def test_compile_check_in_the_sandbox_matches_eslint():
    compile_check.JS_SOURCE_TYPE.clear()
    got = compile_check.statuses([(n, "JavaScript", js_text(n)) for n in sorted(JS_EXPECTED)])
    for name, mode in JS_EXPECTED.items():
        assert got[name] == (("SYNTAX_OK", None, mode) if mode else (config.SYNTAX_FAIL, None, None)), name


def test_compile_check_never_guesses_a_mode(monkeypatch):
    def fake(image, script, files, timeout, outputs=(), **kw):
        return sandbox.Result(0, "", "", False, 0.1, {
            "res/f00000.rc": b"0\n", "res/f00000.js.json": b"not json\n",       # parsed, mode unreadable
            "res/f00001.rc": b"125\n", "res/f00001.js.json": b'{"source_type": null}\n'})   # unreadable file
    monkeypatch.setattr(sandbox, "run_script", fake)
    compile_check.JS_SOURCE_TYPE.clear()
    assert compile_check.statuses([("a", "JavaScript", "x;\n"), ("b", "JavaScript", "y;\n")]) == {}


def test_tool_error_text_is_never_empty(tmp_path):
    raw = tmp_path / "out.json"
    raw.write_text('[{"filePath": "p.js", "messages": []}]')
    rec = run_static.ensure_error_text("ESLint", {"status": "ERROR", "error": "", "raw_path": str(raw)})
    assert rec["error"].startswith("ESLint ERROR without a message; end of its output: [{")
    rec = run_static.ensure_error_text("Semgrep", {"status": "TIMEOUT", "error": None, "raw_path": None})
    assert rec["error"] == "Semgrep TIMEOUT without a message and without output"
    ok = run_static.ensure_error_text("ESLint", {"status": "OK", "error": None, "raw_path": None})
    assert ok["error"] is None
    status, _, err = run_static.run_tool([sys.executable, "-c", "import sys; sys.exit(2)"], 30)
    assert status == "ERROR" and err == "exit 2: no output on stderr or stdout"


def test_ingest_stores_js_source_type_and_a_non_empty_error(db, tmp_path, monkeypatch):
    monkeypatch.setattr(config, "RESULTS_DIR", str(tmp_path))
    build_analysis_set.build(str(db))
    c = sqlite3.connect(db)
    pid = c.execute("SELECT program_id FROM analysis_set WHERE language = 'JavaScript' LIMIT 1").fetchone()[0]
    c.close()
    raw = tmp_path / "raw.json"
    raw.write_text("crash output")
    records = {(pid, "ESLint"): {"status": "ERROR", "findings": [], "error": "", "raw_path": str(raw),
                                 "js_source_type": None},
               (pid, "Semgrep"): {"status": "OK", "findings": [], "error": None, "raw_path": str(raw)}}
    tools = {"ESLint": {"version": "x"}, "Semgrep": {"version": "y"}}
    run_static.ingest(str(db), "S9", [(pid, "JavaScript", None)], records, tools)
    c = sqlite3.connect(db)
    rows = dict(((t, (e, js)) for t, e, js in c.execute(
        "SELECT tool, error_text, js_source_type FROM static_tool_runs WHERE run_id='S9'")))
    c.close()
    assert rows["ESLint"][0] == "ESLint ERROR without a message; end of its output: crash output"
    records[(pid, "ESLint")] = {"status": "OK", "findings": [], "error": None, "raw_path": str(raw),
                                "js_source_type": "script"}
    run_static.ingest(str(db), "S9", [(pid, "JavaScript", None)], records, tools)
    c = sqlite3.connect(db)
    assert c.execute("SELECT js_source_type FROM static_tool_runs WHERE run_id='S9' AND tool='ESLint'").fetchone() \
        == ("script",)
    c.close()


def test_typescript_endings_are_left_out_with_a_reason(db, capsys, monkeypatch):
    c = sqlite3.connect(db)
    rid = c.execute("SELECT MAX(id) FROM raw_files").fetchone()[0]
    paths = ["src/a.ts", "src/b.TSX", "src/c.mts", "src/d.cts", "src/e.js", "src/f.jsx", None]
    for i, path in enumerate(paths, 1):
        c.execute("INSERT INTO raw_files (id, repo_name, file_path, commit_sha, language, ai_tool, file_content) "
                  "VALUES (?, 'o/r', ?, ?, 'JavaScript', 'copilot', 'x;')", (rid + i, path or "", f"{rid + i:040x}"))
        c.execute("INSERT INTO filtered_files (raw_file_id, program_id, file_path, language, model, stage1) "
                  "VALUES (?, ?, ?, 'JavaScript', 'copilot', 'PASSED')", (rid + i, f"ts_{i}", path))
        c.execute("INSERT INTO final_labels (file_id, label, source) VALUES (?, 'Y', 'test')", (rid + i,))
    # a TypeScript-labelled .ts file is not JavaScript: the rule does not touch it
    c.execute("UPDATE filtered_files SET language = 'TypeScript' WHERE program_id = 'ts_1'")
    exclusions_before = c.execute("SELECT * FROM corpus_exclusions").fetchall()
    c.commit()
    c.close()
    stats = build_analysis_set.build(str(db))
    c = sqlite3.connect(db)
    kept = {r[0] for r in c.execute("SELECT program_id FROM analysis_set WHERE program_id LIKE 'ts_%'")}
    assert c.execute("SELECT * FROM corpus_exclusions").fetchall() == exclusions_before      # human table untouched
    c.close()
    # .js, .jsx, a NULL path (NULL never drops a row) and the TypeScript-labelled .ts file stay
    assert kept == {"ts_1", "ts_5", "ts_6", "ts_7"}
    rule = stats["rule_excluded"]["TYPESCRIPT_FILE_LABELLED_JAVASCRIPT"]
    assert rule["programs"] == 3 and ".ts/.tsx/.mts/.cts labelled JavaScript" in rule["reason"]
    monkeypatch.setattr(sys, "argv", ["build_analysis_set.py", "--db", str(db)])
    build_analysis_set.main()
    assert "Left out (TYPESCRIPT_FILE_LABELLED_JAVASCRIPT): 3 labelled-Y program(s); file ending .ts/.tsx/.mts/.cts" \
        in capsys.readouterr().out


# ================================================================ B. Python packages

WANTED = """django djangorestframework numpy pandas matplotlib seaborn scipy scikit-learn Pillow
opencv-python-headless requests httpx aiohttp tqdm PyYAML python-dotenv SQLAlchemy pydantic fastapi flask
beautifulsoup4 networkx nltk pytest openai faker typer""".split()


def test_sandbox_requirements_pin_every_package_exactly_with_hashes():
    pins = sandbox.pinned_requirements()
    for name in WANTED:
        assert sandbox._canon(name) in pins, name
    text = open(config.DYNAMIC_PYTHON_REQUIREMENTS, encoding="utf-8").read()
    for block in re.split(r"\n(?=[A-Za-z])", text.split("\n", 5)[5]):
        if "==" in block:
            assert "--hash=sha256:" in block, block[:60]
    for name in config.DYNAMIC_PYTHON_NOT_INSTALLED:
        assert sandbox._canon(name) not in pins
    note = open(os.path.join(ROOT, "docker", "dynamic", "requirements-sandbox.in"), encoding="utf-8").read()
    assert "torch, torchvision, tensorflow, transformers" in note and "model weights or network access" in note
    docker = open(os.path.join(ROOT, "docker", "dynamic", "Dockerfile"), encoding="utf-8").read()
    assert "--require-hashes --only-binary=:all:" in docker and "COPY requirements-sandbox.txt" in docker
    assert "ENV MPLBACKEND=Agg" in docker and "model files or network access" in docker
    assert config.PYTHON_HEADLESS_ENV["MPLBACKEND"] == "Agg"


def test_package_check_finds_differences():
    pinned = {"django": "6.1.4", "numpy": "2.5.5"}
    assert sandbox.package_problems(pinned, sandbox.parse_freeze("Django==6.1.4\nnumpy==2.5.5\n")) == []
    bad = sandbox.package_problems(pinned, sandbox.parse_freeze("Django==6.0\ntorch==3.0\n"))
    assert bad == ["django: pinned 6.1.4, installed 6.0", "numpy: pinned 2.5.5, installed nothing",
                   "torch is installed but must not be"]


@needs_dynamic
def test_real_image_holds_the_pins_and_the_manifest_records_them():
    tools = run_dynamic.preflight(["Python"])
    pkgs = tools["python_packages"]
    for name, version in sandbox.pinned_requirements().items():
        assert pkgs[name] == version
    assert tools["python_not_installed"] == list(config.DYNAMIC_PYTHON_NOT_INSTALLED)
    assert tools["python_requirements_file"] == "docker/dynamic/requirements-sandbox.txt"


def tb(exc, msg):
    return f"Traceback (most recent call last):\n  File \"prog.py\", line 1, in <module>\n{exc}: {msg}\n"


@pytest.mark.parametrize("exc,msg,mro", [
    ("django.core.exceptions.ImproperlyConfigured",
     "Requested setting DEBUG, but settings are not configured. You must either define the environment "
     "variable DJANGO_SETTINGS_MODULE or call settings.configure() before accessing settings.",
     ["django.core.exceptions.ImproperlyConfigured", "Exception", "BaseException", "object"]),
    ("django.core.exceptions.AppRegistryNotReady", "Apps aren't loaded yet.", None),
    ("RuntimeError", "Working outside of application context.", ["RuntimeError", "Exception", "BaseException", "object"]),
    ("RuntimeError", "Working outside of request context.", None),
])
def test_framework_file_outside_its_project_is_env_error_not_crash(exc, msg, mro):
    d = run_dynamic.classify_run_detail(1, 300, tb(exc, msg), mro)
    assert (d["outcome"], d["env_rule"]) == ("ENV_ERROR", "framework")
    sub, ev = run_dynamic.env_error_subtype(d, msg)
    assert sub == "FRAMEWORK_CONTEXT" and ev["type"] == exc
    assert "FRAMEWORK_CONTEXT" in config.ENV_ERROR_SUBTYPES


@pytest.mark.parametrize("exc,msg", [
    ("RuntimeError", "dictionary changed size during iteration"),          # a program bug stays a crash
    # "no such table" is ENV_ERROR since the trial 2 decisions (test_p11_trial2_decisions.py);
    # an SQL error of the program itself stays a crash
    ("sqlalchemy.exc.OperationalError", '(sqlite3.OperationalError) near "selec": syntax error'),
    ("ValueError", "Working outside of application context."),             # the message alone is not enough
])
def test_other_errors_stay_crashes(exc, msg):
    assert run_dynamic.classify_run_detail(1, 300, tb(exc, msg), None)["outcome"] == "CRASH"


FRAMEWORK_PROBES = {
    "django_settings": ("from django.conf import settings\nprint(settings.DEBUG)\n", "ENV_ERROR", "FRAMEWORK_CONTEXT"),
    "django_apps": ("from django.conf import settings\nsettings.configure()\n"
                    "from django.contrib.auth.models import User\n", "ENV_ERROR", "FRAMEWORK_CONTEXT"),
    "drf_view": ("from rest_framework.views import APIView\n", "ENV_ERROR", "FRAMEWORK_CONTEXT"),
    "flask_request": ("from flask import request\nprint(request.args)\n", "ENV_ERROR", "FRAMEWORK_CONTEXT"),
    "flask_app": ("from flask import current_app\nprint(current_app.config)\n", "ENV_ERROR", "FRAMEWORK_CONTEXT"),
    "fastapi_app": ("from fastapi import FastAPI\napp = FastAPI()\n@app.get('/')\ndef r():\n    return 1\n",
                    "NO_CRASH", None),
    "matplotlib": ("import matplotlib\nimport matplotlib.pyplot as plt\nassert matplotlib.get_backend().lower() == 'agg'\n"
                   "plt.plot([1, 2])\nplt.savefig('x.png')\n", "NO_CRASH", None),
    "sklearn_pandas": ("import pandas as pd\nfrom sklearn.linear_model import LinearRegression\n"
                       "m = LinearRegression().fit(pd.DataFrame({'x': [1, 2, 3]}), [2, 4, 6])\n"
                       "print(round(float(m.coef_[0]), 3))\n", "NO_CRASH", None),
    "torch": ("import torch\n", "ENV_ERROR", "MISSING_THIRD_PARTY"),
}


@needs_dynamic
@pytest.mark.parametrize("name", sorted(FRAMEWORK_PROBES))
def test_real_framework_and_package_runs(tmp_path, name):
    code, status, subtype = FRAMEWORK_PROBES[name]
    row = run_dynamic.analyse_python(name, code, run_dynamic.new_row(name, "Python", "SYNTAX_OK", "R"),
                                     str(tmp_path))
    assert row["exec_status"] == status, row.get("exec_details")
    assert row.get("env_error_subtype") == subtype


# ================================================================ C. CBMC memory kills

def test_cbmc_memory_kill_is_stored_counted_apart_and_incomplete(formal_db, monkeypatch):  # noqa: F811
    def run(image, argv, files, timeout, **kw):
        if argv[0] == "cbmc" and "int main" in files["prog.c"] and "--function" not in argv:
            return killed(2)                       # killed at the 2 GB limit (diagnose_kills: prog_000084 ...)
        r = fake_sandbox_run(image, argv, files, timeout)
        r.elapsed_ms, r.oom_kills, r.memory = 50, 0, mem(0, 0, peak=1000)
        return r
    monkeypatch.setattr(sandbox, "run", run)
    assert run_cbmc_batch.main(["--db", str(formal_db), "--run-id", "R1"]) == 0
    c = sqlite3.connect(formal_db)
    status, entry, flag, fflag = c.execute(
        "SELECT cbmc_status, cbmc_entry, formal_flag, formal_function_flag FROM formal_results "
        "WHERE program_id='prog_000001'").fetchone()
    c.close()
    assert status == "OUT_OF_MEMORY"                 # not TOOL_ERROR
    for variant in config.FORMAL_VARIANTS:
        state = bpm.formal_state("C", variant, status, entry, flag, fflag)
        assert state == "NOT_RUN"
        assert bpm.cell_of("C", {"static": "NOT_FLAGGED", "formal": state, "dynamic": "NOT_FLAGGED"}) == "INCOMPLETE"
    conn = config.connect(str(formal_db), read_only=True)
    s = formal_summary.compute(conn)
    conn.close()
    for view in ("whole_program", "whole_program_plus_functions"):
        counts = s[view]["cbmc"]["status_counts"]
        assert counts["OUT_OF_MEMORY"] == 1 and "TOOL_ERROR" not in counts
