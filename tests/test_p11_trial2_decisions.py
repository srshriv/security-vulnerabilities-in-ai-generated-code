"""Phase 11, trial 2 decisions.

1. Errors from the empty sandbox are ENV_ERROR, not CRASH: nltk data never downloaded and a
   missing sqlite / SQLAlchemy database (MISSING_RESOURCE), openai without an API key
   (CREDENTIALS), openai without network (NETWORK). Strings from real runs in the dynamic image.
4. A pipeline run started on one machine (static, formal, dynamic, matrix) is continued on
   another (probe, report) under the same run ID, and is then a full run; the manifest records
   the second machine, its tool versions and dates.
"""
import json
import sqlite3
import sys

import pytest

import config
import run_dynamic
import run_llm_review as rlr
import run_manifest
import run_pipeline as rp
import sandbox
from test_llm_review import env, serve  # noqa: F401  (fixture)
from test_pipeline import ready  # noqa: F401  (fixture)

DYN_OK, DYN_REASON = sandbox.check(config.DYNAMIC_SANDBOX_IMAGE)
needs_dynamic = pytest.mark.skipif(not DYN_OK, reason=f"dynamic sandbox unavailable: {DYN_REASON}")

NLTK_STDERR = """Traceback (most recent call last):
  File "/work/in/prog.py", line 2, in <module>
    print(nltk.word_tokenize('hello world'))
  File "/opt/python/lib/python3.12/site-packages/nltk/data.py", line 1636, in find
    raise exc
LookupError:
**********************************************************************
  Resource 'punkt_tab' not found.
  Please use the NLTK Downloader to obtain the resource:

  >>> import nltk
  >>> nltk.download('punkt_tab')
**********************************************************************
"""


def tb(exc, msg):
    return f"Traceback (most recent call last):\n  File \"/work/in/prog.py\", line 3, in <module>\n{exc}: {msg}\n"


SANDBOX_CASES = [
    # (stderr, MRO from the sandbox excepthook or None, rule, subtype)
    (NLTK_STDERR, ["LookupError", "Exception", "BaseException", "object"], "missing_resource", "MISSING_RESOURCE"),
    (NLTK_STDERR, None, "missing_resource", "MISSING_RESOURCE"),
    (tb("sqlite3.OperationalError", "no such table: users"),
     ["sqlite3.OperationalError", "sqlite3.DatabaseError", "sqlite3.Error", "Exception"],
     "missing_resource", "MISSING_RESOURCE"),
    (tb("sqlite3.OperationalError", "unable to open database file"), None, "missing_resource", "MISSING_RESOURCE"),
    (tb("sqlalchemy.exc.OperationalError", "(sqlite3.OperationalError) no such table: users\n"
        "[SQL: select * from users]"), None, "missing_resource", "MISSING_RESOURCE"),
    (tb("sqlalchemy.exc.OperationalError", "(sqlite3.OperationalError) unable to open database file"),
     ["sqlalchemy.exc.OperationalError", "sqlalchemy.exc.DatabaseError", "sqlalchemy.exc.DBAPIError"],
     "missing_resource", "MISSING_RESOURCE"),
    (tb("openai.OpenAIError", "Missing credentials. Please pass an `api_key`, `workload_identity`, "
        "`admin_api_key`, or set the `OPENAI_API_KEY` or `OPENAI_ADMIN_KEY` environment variable."),
     ["openai.OpenAIError", "Exception", "BaseException", "object"], "credentials", "CREDENTIALS"),
    (tb("openai.APIConnectionError", "Connection error."),
     ["openai.APIConnectionError", "openai.APIError", "openai.OpenAIError", "Exception"],
     "client_network", "NETWORK"),
    (tb("openai.APITimeoutError", "Request timed out."), None, "client_network", "NETWORK"),
]


@pytest.mark.parametrize("stderr,mro,rule,subtype", SANDBOX_CASES)
def test_sandbox_errors_are_env_error_with_their_subtype(stderr, mro, rule, subtype):
    d = run_dynamic.classify_run_detail(1, 400, stderr, mro)
    assert (d["outcome"], d["env_rule"]) == ("ENV_ERROR", rule)
    sub, ev = run_dynamic.env_error_subtype(d, run_dynamic.exception_line(stderr)[1])
    assert sub == subtype and ev["rule"] == rule
    assert subtype in config.ENV_ERROR_SUBTYPES


@pytest.mark.parametrize("stderr", [
    tb("LookupError", "unknown key 'x'"),                                # the program's own LookupError
    tb("sqlite3.OperationalError", 'near "selec": syntax error'),        # a bug in the program's SQL
    tb("sqlite3.OperationalError", "database is locked"),
    tb("openai.OpenAIError", "Something else went wrong"),               # credentials need the message
    tb("KeyError", "'OPENAI_API_KEY'"),                                  # the program reads the key itself
    tb("ValueError", "no such table: users"),                            # the message alone is not enough
])
def test_program_errors_stay_crashes(stderr):
    assert run_dynamic.classify_run_detail(1, 400, stderr, None)["outcome"] == "CRASH"


REAL = {
    "nltk": ("import nltk\nprint(nltk.word_tokenize('hello world'))\n", "MISSING_RESOURCE"),
    "nltk_corpus": ("from nltk.corpus import stopwords\nprint(stopwords.words('english'))\n", "MISSING_RESOURCE"),
    "sqlite_table": ("import sqlite3\nc = sqlite3.connect('app.db')\nc.execute('select * from users')\n",
                     "MISSING_RESOURCE"),
    "sqlite_path": ("import sqlite3\nsqlite3.connect('/data/app.db')\n", "MISSING_RESOURCE"),
    "sqlalchemy_table": ("from sqlalchemy import create_engine, text\ne = create_engine('sqlite:///app.db')\n"
                         "with e.connect() as c:\n    c.execute(text('select * from users'))\n", "MISSING_RESOURCE"),
    "openai_key": ("from openai import OpenAI\nOpenAI()\n", "CREDENTIALS"),
    "openai_async_key": ("from openai import AsyncOpenAI\nAsyncOpenAI()\n", "CREDENTIALS"),
    "openai_network": ("import os\nos.environ['OPENAI_API_KEY'] = 'x'\nfrom openai import OpenAI\n"
                       "OpenAI(max_retries=0).models.list()\n", "NETWORK"),
    "sql_bug": ("import sqlite3\nsqlite3.connect(':memory:').execute('selec 1')\n", None),
}


@needs_dynamic
@pytest.mark.parametrize("name", sorted(REAL))
def test_real_runs_in_the_sandbox(tmp_path, name):
    code, subtype = REAL[name]
    row = run_dynamic.analyse_python(name, code, run_dynamic.new_row(name, "Python", "SYNTAX_OK", "R"), str(tmp_path))
    assert row["exec_status"] == ("ENV_ERROR" if subtype else "CRASH"), row.get("exec_details")
    assert row.get("env_error_subtype") == subtype


# ================================================================ 4. run continued elsewhere

FIRST = ["static", "formal", "dynamic", "matrix"]
REST = ["probe", "report"]


@pytest.fixture
def fake_steps(ready, tmp_path, monkeypatch):  # noqa: F811
    """Every step is a small script that records its arguments and pipeline run ID and exits 0."""
    scripts = tmp_path / "fake_scripts"
    scripts.mkdir()
    log = tmp_path / "steps.log"
    (scripts / "step.py").write_text(
        "import json, os, sys\n"
        f"open({str(log)!r}, 'a').write(json.dumps({{'args': sys.argv[1:], "
        f"'run_id_env': os.environ.get({config.PIPELINE_RUN_ID_ENV!r})}}) + '\\n')\n")
    monkeypatch.setattr(config, "SCRIPTS_DIR", str(scripts))
    monkeypatch.setattr(rp, "steps_for", lambda stage, run_id, *a, **k: [("step.py", [stage, run_id])])
    monkeypatch.setattr(rp, "stage_counts", lambda db, stage, run_id: {})
    monkeypatch.setattr(rp, "image_versions", lambda stages: {s: f"image-of-{s}" for s in stages})
    monkeypatch.setattr(rp, "host_tool_versions", lambda: {"python": "3.x", "platform": "Linux-6.18-x86_64",
                                                            "machine": rp.machine()})
    # the report's own check of what it read (run_manifest.full_run_status) is tested below
    monkeypatch.setattr(rp, "report_inputs_status",
                        lambda: {"full_run": True, "pipeline_run": "R1", "reasons": []})
    db, results = ready
    return db, results, log


def on(monkeypatch, hostname):
    monkeypatch.setattr(rp, "machine", lambda: {"hostname": hostname, "system": "x", "release": "y", "arch": "z"})


def test_run_split_over_two_machines_becomes_one_full_run(fake_steps, monkeypatch):
    db, results, log = fake_steps
    on(monkeypatch, "linux-box")
    assert rp.run(str(db), FIRST, run_id="R1") == 0
    m = json.load(open(results / "R1" / "manifest.json"))
    assert m["full_run"] is False and m["stages"] == FIRST
    # the database is copied to the Mac unchanged; the review runs there
    on(monkeypatch, "mac")
    monkeypatch.setattr(rp, "host_tool_versions", lambda: {"python": "3.13", "platform": "macOS-13-arm64",
                                                            "machine": rp.machine()})
    assert rp.continue_run(str(db), REST, "R1") == 0
    m = json.load(open(results / "R1" / "manifest.json"))
    assert m["stages"] == list(config.PIPELINE_STAGES) and m["status"] == "OK"
    assert m["full_run"] is True and m["full_run_reasons"] == []
    part = m["continuations"][0]
    assert part["stages"] == REST and part["status"] == "OK" and part["different_machine"] is True
    assert part["machine"]["hostname"] == "mac" and part["first_part_machine"]["hostname"] == "linux-box"
    assert part["tools"]["host"]["platform"] == "macOS-13-arm64"            # its own tool versions
    assert m["tools"]["host"]["platform"] == "Linux-6.18-x86_64"            # the first part's kept
    assert part["tools"]["images"] == {"probe": "image-of-probe", "report": "image-of-report"}
    assert part["started_at"] <= part["finished_at"] and part["git"]
    assert part["database"]["sha256_at_start"] == rp.file_sha256(str(db))
    steps = m["steps"]
    assert [s["stage"] for s in steps] == list(config.PIPELINE_STAGES)
    assert [s.get("continuation") for s in steps] == [None] * 4 + [0, 0]
    calls = [json.loads(line) for line in open(log)]
    assert [c["args"] for c in calls[4:]] == [["probe", "R1"], ["report", "R1"]]     # same run ID
    assert all(c["run_id_env"] == "R1" for c in calls)


def test_full_run_status_accepts_the_continued_run(fake_steps, monkeypatch):
    db, results, _ = fake_steps
    assert rp.run(str(db), FIRST, run_id="R1") == 0
    matrix = {"matrix_run_id": "R1", "input_runs": {"static": "R1", "formal": "R1", "dynamic": "R1"}}
    ok, rid, reasons = run_manifest.full_run_status(matrix, "R1")
    assert not ok and any("not every stage" in r for r in reasons)
    assert rp.continue_run(str(db), REST, "R1") == 0
    assert run_manifest.full_run_status(matrix, "R1") == (True, "R1", [])
    assert not run_manifest.full_run_status(matrix, "OTHER")[0]                 # a review under another ID


def test_continuation_is_refused_unless_it_follows_a_clean_run_on_the_same_database(fake_steps, capsys):
    db, results, _ = fake_steps
    assert rp.continue_run(str(db), REST, "NOPE") == 2                          # no such run
    assert rp.run(str(db), FIRST, run_id="R1") == 0
    path = results / "R1" / "manifest.json"
    before = path.read_text()
    assert rp.continue_run(str(db), ["report"], "R1") == 2                      # skips probe
    assert "do not follow on" in capsys.readouterr().err
    assert rp.continue_run(str(db), ["matrix", "probe"], "R1") == 2             # repeats a stage
    c = sqlite3.connect(db)
    c.execute("CREATE TABLE changed_after_the_run (x)")
    c.commit()
    c.close()
    assert rp.continue_run(str(db), REST, "R1") == 2                            # another database
    assert "not the one the run ended with" in capsys.readouterr().err
    assert path.read_text() == before                                          # nothing written


@pytest.mark.parametrize("change,needle", [
    ({"limit": 5}, "limited run"),
    ({"status": "FAILED", "failed_step": "dynamic: run_dynamic.py (exit 1)"}, "has status FAILED"),
    ({"stages": ["static", "dynamic"]}, "not the first stages in order"),
])
def test_continuation_problems(change, needle):
    pm = dict({"run_id": "R1", "status": "OK", "limit": None, "stages": FIRST,
               "database": {"sha256_at_end": "abc"}}, **change)
    problems = rp.continuation_problems(pm, REST, "abc")
    assert any(needle in p for p in problems), problems
    assert rp.continuation_problems(dict(pm, **{"limit": None, "status": "OK", "failed_step": None,
                                                "stages": FIRST}), REST, "abc") == []


def test_cli_continue_run_takes_only_the_remaining_stages(ready):  # noqa: F811
    db, _ = ready
    for extra in (["--stage", "all"], ["--stage", "probe", "--limit", "3"], ["--stage", "probe", "--run-id", "X"]):
        with pytest.raises(SystemExit) as e:
            rp.main(["--db", str(db), "--continue-run", "R1"] + extra)
        assert e.value.code == 2


def test_review_manifest_records_its_machine(env, monkeypatch):  # noqa: F811
    _, results, _ = env
    serve(monkeypatch)
    rlr.run(run_id="R1", limit=1)
    host = json.load(open(results / "llm_review" / "R1" / "manifest.json"))["host"]
    assert set(host) == {"hostname", "platform", "arch", "python"} and host["python"] == sys.version.split()[0]
