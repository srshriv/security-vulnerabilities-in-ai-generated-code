"""Phase 1 checks: data protection, no invented values, paths from config."""
import csv
import glob
import json
import os
import re
import sqlite3
import subprocess
import sys

import pytest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(REPO, "scripts")
sys.path.insert(0, SCRIPTS)

HUMAN_TABLES = ("rater_decisions", "recheck_log", "final_labels", "corpus_exclusions")
HUMAN_WRITERS = {"rater_tool.py", "attrib.py"}


def make_db(path):
    conn = sqlite3.connect(path)
    with open(os.path.join(SCRIPTS, "schema.sql")) as f:
        conn.executescript(f.read())
    conn.commit()
    return conn


def run_script(name, db, results, *args):
    env = dict(os.environ, CORPUS_DB=str(db), RESULTS_DIR=str(results))
    return subprocess.run([sys.executable, os.path.join(SCRIPTS, name), *args],
                          env=env, capture_output=True, text=True, cwd=str(results))


def test_no_pipeline_script_writes_human_tables():
    tables = "|".join(HUMAN_TABLES)
    pat = re.compile(rf"\b(INSERT(\s+OR\s+\w+)?\s+INTO|UPDATE|DELETE\s+FROM|DROP\s+TABLE(\s+IF\s+EXISTS)?)\s+({tables})\b",
                     re.IGNORECASE)
    offenders = []
    for p in glob.glob(os.path.join(SCRIPTS, "*.py")) + glob.glob(os.path.join(SCRIPTS, "*.sh")):
        if os.path.basename(p) in HUMAN_WRITERS:
            continue
        with open(p, encoding="utf-8", errors="replace") as f:
            for i, line in enumerate(f, 1):
                if pat.search(line):
                    offenders.append(f"{os.path.basename(p)}:{i}")
    assert offenders == []


def test_no_script_deletes_rater_decisions_or_database():
    for p in glob.glob(os.path.join(SCRIPTS, "*.py")):
        src = open(p, encoding="utf-8", errors="replace").read()
        assert "DELETE FROM rater_decisions" not in src, p
        assert "os.remove(DB_PATH)" not in src, p


def test_no_hardcoded_db_paths():
    bad = re.compile(r"""sqlite3\.connect\(\s*['"][^'"]*corpus\.db['"]""")
    for p in glob.glob(os.path.join(SCRIPTS, "*.py")):
        if os.path.basename(p) == "attrib.py":  # standalone rater helper, Phase 8.4
            continue
        src = open(p, encoding="utf-8", errors="replace").read()
        assert not bad.search(src), p
        assert "/home/kiit" not in src, p


def test_config_db_from_env(tmp_path):
    db = tmp_path / "x.db"
    out = subprocess.run([sys.executable, "-c", "import config; print(config.CORPUS_DB)"],
                         env=dict(os.environ, CORPUS_DB=str(db)), cwd=SCRIPTS,
                         capture_output=True, text=True)
    assert out.stdout.strip() == str(db)


def test_connect_never_creates_database(tmp_path):
    import config
    missing = tmp_path / "missing.db"
    with pytest.raises(SystemExit):
        config.connect(str(missing))
    assert not missing.exists()


def test_attrib_save_updates_without_deleting(tmp_path):
    import attrib
    conn = make_db(tmp_path / "t.db")
    attrib.save(conn, 1, "rater_A", "Y")
    first_id = conn.execute("SELECT id FROM rater_decisions").fetchone()[0]
    attrib.save(conn, 1, "rater_A", "N", "changed")
    rows = conn.execute("SELECT id, decision, note FROM rater_decisions").fetchall()
    assert rows == [(first_id, "N", "changed")]


def test_kappa_report_not_done_without_human_ratings(tmp_path):
    db = tmp_path / "t.db"
    make_db(db).close()
    res = run_script("kappa_report.py", db, tmp_path)
    assert res.returncode == 0, res.stderr
    rows = list(csv.DictReader(open(tmp_path / "kappa_report.csv")))
    assert [r["Status"] for r in rows] == ["NOT DONE"] * 4
    assert all(r["Cohens_Kappa"] == "" for r in rows)


def test_kappa_report_uses_human_ratings_and_does_not_change_them(tmp_path):
    db = tmp_path / "t.db"
    conn = make_db(db)
    a = ["Y", "Y", "N", "N", "U", "Y"]
    b = ["Y", "N", "N", "N", "U", "Y"]
    for i, (x, y) in enumerate(zip(a, b), 1):
        conn.execute("INSERT INTO rater_decisions (file_id, rater_id, decision) VALUES (?, 'rater_A', ?)", (i, x))
        conn.execute("INSERT INTO rater_decisions (file_id, rater_id, decision) VALUES (?, 'rater_B', ?)", (i, y))
    conn.commit()
    before = conn.execute("SELECT * FROM rater_decisions ORDER BY id").fetchall()
    conn.close()

    res = run_script("kappa_report.py", db, tmp_path)
    assert res.returncode == 0, res.stderr

    after = sqlite3.connect(db).execute("SELECT * FROM rater_decisions ORDER BY id").fetchall()
    assert before == after

    # Hand computation: po = 5/6; pe = (3*2 + 2*3 + 1*1) / 36 = 13/36
    po, pe = 5 / 6, 13 / 36
    expected = (po - pe) / (1 - pe)
    row = next(csv.DictReader(open(tmp_path / "kappa_report.csv")))
    assert row["Status"] == "OK"
    assert row["Sample_Size_N"] == "6"
    assert float(row["Cohens_Kappa"]) == pytest.approx(expected, abs=1e-4)


def test_final_result_doc_has_no_typed_figures(tmp_path):
    db = tmp_path / "t.db"
    make_db(db).close()
    # without a run manifest the report refuses to run (it cannot tell which files are this run's)
    res = run_script("generate_final_result_doc.py", db, tmp_path)
    assert res.returncode != 0 and "run_manifest.json" in res.stderr
    (tmp_path / "run_manifest.json").write_text(json.dumps(
        {"matrix_run_id": "M1", "input_runs": {"static": None, "formal": None, "dynamic": None}}))
    res = run_script("generate_final_result_doc.py", db, tmp_path)
    assert res.returncode == 0, res.stderr
    text = open(tmp_path / "FINAL_RESULT.TXT").read()
    assert "NOT MEASURED" in text
    for typed in ("2,236", "7.02", "157", "83.86", "3.77", "15.55", "67.55", "1081"):
        assert typed not in text


def test_cwe_from_tool_metadata_only():
    from cwe_util import sarif_rule_cwes, semgrep_cwe, program_id_from_path
    run = {"tool": {"driver": {"rules": [
        {"id": "cpp/overflow", "properties": {"tags": ["security", "external/cwe/cwe-787"]}},
        {"id": "cpp/sql-injection-looking-name", "properties": {"tags": ["maintainability"]}},
    ]}}}
    m = sarif_rule_cwes(run)
    assert m == {"cpp/overflow": "CWE-787"}
    assert semgrep_cwe({"metadata": {"cwe": ["CWE-89: SQL Injection"]}}) == "CWE-89"
    assert semgrep_cwe({"metadata": {}}) == "UNMAPPED"
    assert program_id_from_path("x/prog_000123.c") == "prog_000123"
    assert program_id_from_path("x/other.c") is None


def test_headline_rate_is_none_for_zero_denominator():
    from metrics import rate
    assert rate(0, 0) is None
    assert rate(1, 4) == 25.0
