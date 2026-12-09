"""Phase 11.5b: most imported third-party packages of the Python analysis set, by parsing only."""
import list_python_imports as lpi
import build_analysis_set
import config


def test_imports_of_parses_without_executing():
    src = ("import os, numpy as np\nfrom django.db import models\nfrom . import sibling\n"
           "try:\n    import ujson\nexcept ImportError:\n    ujson = None\n"
           "def f():\n    import pandas\n    raise SystemExit('never run')\n")
    found, rel = lpi.imports_of(src)
    assert rel == 1
    assert found == [("os", False, False), ("numpy", False, False), ("django", False, False),
                     ("ujson", True, False), ("pandas", False, True)]


def test_classify():
    assert lpi.classify("json", set()) == "stdlib" and lpi.classify("__future__", set()) == "stdlib"
    assert lpi.classify("app", {"app"}) == "local" and lpi.classify("django", {"app"}) == "third_party"


def test_main_on_the_fixture_database(full_db, tmp_path, monkeypatch, capsys):
    build_analysis_set.build(str(full_db))
    monkeypatch.setattr(config, "RESULTS_DIR", str(tmp_path))
    assert lpi.main(["--db", str(full_db)]) == 0
    out = capsys.readouterr().out
    assert "Python programs:" in out and "Distinct third-party import names" in out
    res = lpi.collect(str(full_db))
    assert res["programs"] == res["programs_parsed"] + len(res["unparsable"])
    assert all(e["kind"] != "stdlib" or e["local_in_programs"] == 0 for e in res["names"].values())
