"""Phase 11.5a: ENV_ERROR split into MISSING_THIRD_PARTY, MISSING_LOCAL, NETWORK, DISPLAY, OTHER.

Trial run: 24 of 30 Python programs ENV_ERROR, every one a ModuleNotFoundError (django x4,
numpy x2, requests, ...; project modules mb_misc, telegram_adapter, app, ...).
"""
import json

import pytest

import config
import dynamic_summary
import run_dynamic as rd
import sandbox

DYN_OK, DYN_REASON = sandbox.check(config.DYNAMIC_SANDBOX_IMAGE)
needs_dynamic_image = pytest.mark.skipif(not DYN_OK, reason=f"dynamic sandbox unavailable: {DYN_REASON}")

MNF = ["ModuleNotFoundError", "ImportError", "Exception", "BaseException", "object"]


def env(mro, rule="mro", type_=None):
    return {"outcome": "ENV_ERROR", "type": type_ or mro[0], "mro": mro, "env_rule": rule}


def test_missing_modules():
    third = rd.env_error_subtype(env(MNF), "No module named 'django'", {"name": "django", "stdlib": False},
                                 {"app", "bot"}, "corpus_files")
    assert third == ("MISSING_THIRD_PARTY", {"module": "django", "local_check": "corpus_files",
                                             "evidence": "not_stdlib_not_found_in_project"})
    local = rd.env_error_subtype(env(MNF), "No module named 'app.models'", {"name": "app.models", "stdlib": False},
                                 {"app"}, "corpus_files")
    assert local[0] == "MISSING_LOCAL" and local[1]["evidence"] == "corpus_file"
    snap = rd.env_error_subtype(env(MNF), "No module named 'mb_misc'",
                                {"name": "mb_misc", "stdlib": False, "project_hits": ["lib/mb_misc.py"]}, set(),
                                "snapshot_full")
    assert snap[0] == "MISSING_LOCAL" and snap[1]["local_check"] == "snapshot_full"
    rel = rd.env_error_subtype(env(MNF[1:]), "attempted relative import with no known parent package",
                               {"name": None}, set())
    assert rel[0] == "MISSING_LOCAL" and rel[1]["evidence"] == "relative_import"
    assert rd.env_error_subtype(env(MNF), "No module named 'tkinter'", {"name": "tkinter", "stdlib": True},
                                set())[1]["evidence"] == "stdlib_module_missing"
    assert rd.env_error_subtype(env(MNF[1:]), "cannot import name 'x' from 'json'", {"name": "json",
                                "stdlib": True}, set())[0] == "OTHER"
    # no excepthook record (the program replaced sys.excepthook): stdlib membership unknown
    nohook = rd.env_error_subtype(env(None, "name", "ModuleNotFoundError") | {"mro": None},
                                  "No module named 'numpy'", None, set())
    assert nohook == ("OTHER", {"module": "numpy", "local_check": "none", "evidence": "no_excepthook_record"})


def test_network_display_other():
    gai = ["socket.gaierror", "OSError", "Exception", "BaseException", "object"]
    assert rd.env_error_subtype(env(gai), "[Errno -3] Temporary failure in name resolution")[0] == "NETWORK"
    req = ["requests.exceptions.ConnectionError", "requests.exceptions.RequestException", "OSError"]
    assert rd.env_error_subtype(env(req, "package"), "HTTPSConnectionPool ...")[0] == "NETWORK"
    os_err = ["OSError", "Exception", "BaseException", "object"]
    assert rd.env_error_subtype(env(os_err), "[Errno 101] Network is unreachable")[0] == "NETWORK"
    assert rd.env_error_subtype(env(["_tkinter.TclError"], "display"), "no display name")[0] == "DISPLAY"
    assert rd.env_error_subtype(env(["signal:6"], "qt_display"), "")[0] == "DISPLAY"
    fnf = ["FileNotFoundError", "OSError", "Exception", "BaseException", "object"]
    assert rd.env_error_subtype(env(fnf), "[Errno 2] No such file or directory: 'data.csv'") == \
        ("OTHER", {"type": "FileNotFoundError"})
    assert rd.env_error_subtype({"outcome": "CRASH"}, "") == (None, None)


def test_local_module_names():
    names = rd.local_module_names("u/r", ["src/app/main.py", "telegram_adapter.py", "docs/x.md", "README"])
    assert names == {"src", "app", "main", "telegram_adapter", "docs"}
    assert rd.local_module_names("SYNTHETIC", ["a.py"]) == set()


def py_run_files(err, mod=None, mro=MNF):
    files = {"rc_0": b"1\n", "ms_0": b"50\n", "err_0": err.encode(), "oom_0": b"0 0\n",
             "exc_0": json.dumps(mro).encode()}
    if mod is not None:
        files["exc_0.mod"] = json.dumps(mod).encode()
    return files


def test_interpret_python_records_subtype_and_modules():
    err = "Traceback (most recent call last):\n  File \"prog.py\", line 1\nModuleNotFoundError: No module named 'django'\n"
    row = rd.interpret_python(py_run_files(err, {"name": "django", "stdlib": False}),
                              rd.new_row("p1", "Python", "SYNTAX_OK", "R"), 1, {"app"}, "corpus_files")
    assert row["exec_status"] == "ENV_ERROR" and row["env_error_subtype"] == "MISSING_THIRD_PARTY"
    assert row["missing_modules"] == ["django"]
    assert row["exec_details"]["runs"][0]["env_evidence"]["local_check"] == "corpus_files"


@needs_dynamic_image
def test_real_excepthook_records_module_and_stdlib(tmp_path):
    ctx = {"local_names": {"telegram_adapter"}, "local_check": "corpus_files"}
    row = rd.analyse_python("p1", "import os\nimport telegram_adapter\n", rd.new_row("p1", "Python", "SYNTAX_OK", "R"),
                            str(tmp_path), context=ctx)
    assert row["exec_status"] == "ENV_ERROR" and row["env_error_subtype"] == "MISSING_LOCAL", row["exec_details"]
    row = rd.analyse_python("p2", "import django_never_installed_x\n", rd.new_row("p2", "Python", "SYNTAX_OK", "R"),
                            str(tmp_path), context=ctx)
    assert row["env_error_subtype"] == "MISSING_THIRD_PARTY" and row["missing_modules"] == ["django_never_installed_x"]
    run = row["exec_details"]["runs"][0]
    assert run["env_evidence"]["evidence"] == "not_stdlib_not_found_in_project"
    row = rd.analyse_python("p3", "import socket\nsocket.create_connection(('example.com', 80), 2)\n",
                            rd.new_row("p3", "Python", "SYNTAX_OK", "R"), str(tmp_path))
    assert row["env_error_subtype"] == "NETWORK", row["exec_details"]


def test_summary_counts_subtypes(monkeypatch):
    def r(sub, mods, check="corpus_files"):
        runs = [{"outcome": "ENV_ERROR", "type": "ModuleNotFoundError", "env_rule": "mro",
                 "env_evidence": {"module": mods[0] if mods else None, "local_check": check}}]
        return {"exec_status": "ENV_ERROR", "env_error_subtype": sub, "missing_modules": json.dumps(mods),
                "exec_details": json.dumps({"runs": runs}), "exception_types": None,
                "line_coverage_pct": None, "coverage_status": "NO_DATA"}
    rows = [r("MISSING_THIRD_PARTY", ["django"]), r("MISSING_THIRD_PARTY", ["django.conf"], "none"),
            r("MISSING_LOCAL", ["app"]), r("NETWORK", [])]
    out = dynamic_summary.block(rows, "Python")
    # FRAMEWORK_CONTEXT: new subtype (Phase 11, trial 2), counted like the others
    assert out["env_error_subtype_programs"] == {"MISSING_THIRD_PARTY": 2, "MISSING_LOCAL": 1, "NETWORK": 1,
                                                 "DISPLAY": 0, "FRAMEWORK_CONTEXT": 0,
                                                 "MISSING_RESOURCE": 0, "CREDENTIALS": 0, "OTHER": 0}
    assert out["missing_third_party_local_check"] == {"corpus_files": 1, "none": 1}
    assert out["missing_module_programs"] == {"MISSING_LOCAL": {"app": 1}, "MISSING_THIRD_PARTY": {"django": 2}}
