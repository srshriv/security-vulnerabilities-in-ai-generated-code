"""Phase 10 item 7: credit_scope / credited_functions and the 'dataset' exclusion in attrib.py."""
import argparse
import csv
import shutil
import sqlite3

import pytest

import attrib
import migrate


@pytest.fixture
def adb(db, monkeypatch):
    monkeypatch.setattr(attrib, "DB", str(db))
    monkeypatch.setattr(attrib.os, "system", lambda cmd: 0)          # show() clears the screen
    c = sqlite3.connect(str(db))
    c.execute("UPDATE raw_files SET collection_batch=2 WHERE id IN (4, 9)")
    c.commit()
    c.close()
    return db


def decisions(db, rater):
    c = sqlite3.connect(str(db))
    out = {r[0]: r[1:] for r in c.execute("SELECT file_id, decision, credit_scope, credited_functions FROM rater_decisions "
                                          "WHERE rater_id=? AND superseded IS NULL", (rater,))}
    c.close()
    return out


def answers(monkeypatch, *seq):
    it = iter(seq)
    monkeypatch.setattr("builtins.input", lambda prompt="": next(it))


def ns(**kw):
    return argparse.Namespace(**kw)


def test_save_validates_credit_fields(adb):
    c = sqlite3.connect(str(adb))
    attrib.save(c, 9, "rater_C", "Y", "", "functions", "parse, main")
    attrib.save(c, 4, "rater_C", "Y", "", "whole_file")
    assert decisions(adb, "rater_C") == {}                     # not committed yet: other connection sees nothing
    c.commit()
    assert decisions(adb, "rater_C") == {9: ("Y", "functions", "parse, main"), 4: ("Y", "whole_file", None)}
    for args, msg in [(("Y", "", "most"), "not one of"), (("N", "", "part"), "Y decisions only"),
                      (("Y", "", "part", "f"), "needs credit_scope 'functions'")]:
        with pytest.raises(SystemExit, match=msg):
            attrib.save(c, 9, "rater_C", *args)
    # a changed decision clears the credit fields
    attrib.save(c, 9, "rater_C", "N")
    c.commit()
    assert decisions(adb, "rater_C")[9] == ("N", None, None)


def test_rate_asks_credit_scope_for_batch_2_y_only(adb, tmp_path, monkeypatch):
    ids = tmp_path / "ids.txt"
    ids.write_text("1\n4\n9\n")
    # Enter; file 1 (batch 1) Y; file 4 (batch 2) Y -> F -> names; file 9 (batch 2) N
    answers(monkeypatch, "", "Y", "Y", "F", " read_input ,  main ", "N")
    attrib.cmd_rate(ns(rater="rater_C", ids=str(ids), recheck=False))
    assert decisions(adb, "rater_C") == {1: ("Y", None, None), 4: ("Y", "functions", "read_input, main"),
                                         9: ("N", None, None)}


def test_recheck_keep_keeps_credit_scope(adb, tmp_path, monkeypatch):
    ids = tmp_path / "ids.txt"
    ids.write_text("4\n")
    answers(monkeypatch, "", "Y", "P")
    attrib.cmd_rate(ns(rater="rater_C", ids=str(ids), recheck=False))
    answers(monkeypatch, "", "K")
    attrib.cmd_rate(ns(rater="rater_C", ids=str(ids), recheck=True))
    assert decisions(adb, "rater_C")[4] == ("Y", "part", None)


def test_quit_at_credit_prompt_saves_nothing_for_that_file(adb, tmp_path, monkeypatch):
    ids = tmp_path / "ids.txt"
    ids.write_text("4\n")
    answers(monkeypatch, "", "Y", "Q")
    attrib.cmd_rate(ns(rater="rater_C", ids=str(ids), recheck=False))
    assert 4 not in decisions(adb, "rater_C")


def test_export_import_carry_the_new_fields(adb, tmp_path):
    c = sqlite3.connect(str(adb))
    attrib.save(c, 4, "rater_C", "Y", "n1", "functions", "f, g")
    attrib.save(c, 1, "rater_C", "N", "n2")
    c.commit()
    c.close()
    out = tmp_path / "ratings.csv"
    attrib.cmd_export(ns(rater="rater_C", out=str(out)))
    rows = list(csv.DictReader(open(out)))
    assert list(rows[0]) == attrib.EXPORT_COLUMNS
    assert {r["file_id"]: (r["credit_scope"], r["credited_functions"]) for r in rows} == {"1": ("", ""), "4": ("functions", "f, g")}
    attrib.cmd_import(ns(rater="rater_D", csv=str(out)))
    assert decisions(adb, "rater_D") == {4: ("Y", "functions", "f, g"), 1: ("N", None, None)}


def test_import_of_old_csv_without_new_columns(adb, tmp_path):
    old = tmp_path / "old.csv"
    with open(old, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["file_id", "repo_name", "file_path", "decision", "note", "timestamp"])
        w.writerow([4, "fixture/repo4", "src/file4.py", "Y", "", "2026-01-01"])
    attrib.cmd_import(ns(rater="rater_E", csv=str(old)))
    assert decisions(adb, "rater_E") == {4: ("Y", None, None)}


def test_import_with_invalid_scope_imports_nothing(adb, tmp_path):
    bad = tmp_path / "bad.csv"
    with open(bad, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(attrib.EXPORT_COLUMNS)
        w.writerow([1, "fixture/repo1", "src/file1.c", "Y", "", "", "whole_file", ""])
        w.writerow([4, "fixture/repo4", "src/file4.py", "N", "", "", "part", ""])
    with pytest.raises(SystemExit, match="line 3"):
        attrib.cmd_import(ns(rater="rater_F", csv=str(bad)))
    assert decisions(adb, "rater_F") == {}


def test_dataset_exclusion_reason(adb, tmp_path, capsys):
    assert "dataset" in attrib.EXCLUSION_REASONS
    ex = tmp_path / "ex.csv"
    ex.write_text("file_id,reason\n4,dataset\n")
    attrib.cmd_exclude(ns(csv=str(ex)))
    c = sqlite3.connect(str(adb))
    assert c.execute("SELECT reason FROM corpus_exclusions WHERE file_id=4").fetchone() == ("dataset",)
    assert "reason 'dataset'" in capsys.readouterr().out


PHASE9_RATER_DECISIONS = """
CREATE TABLE rater_decisions_phase9 (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    file_id INTEGER REFERENCES raw_files(id),
    rater_id TEXT,
    decision TEXT,
    note TEXT,
    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    superseded INTEGER  -- 1 = older duplicate kept for the record; readers use rows where this IS NULL
);
INSERT INTO rater_decisions_phase9 (id, file_id, rater_id, decision, note, timestamp, superseded)
    SELECT id, file_id, rater_id, decision, note, timestamp, superseded FROM rater_decisions;
DROP TABLE rater_decisions;
ALTER TABLE rater_decisions_phase9 RENAME TO rater_decisions;
CREATE UNIQUE INDEX ux_rater_decisions_file_rater ON rater_decisions(file_id, rater_id) WHERE superseded IS NULL;
"""


def test_old_decisions_stay_valid_after_migration(tmp_path, base_db_path):
    p = tmp_path / "old.db"
    shutil.copyfile(base_db_path, p)
    c = sqlite3.connect(str(p))
    # The rater_decisions table of the Phase 9 schema (before credit_scope / credited_functions),
    # rebuilt with statements every SQLite version runs the same way. ALTER TABLE ... DROP COLUMN
    # differs by version: Ubuntu 24.04's SQLite 3.45 (and macOS's 3.39) failed on the second drop
    # with "incomplete input" because a comma inside a comment of the column list cut the
    # rewritten definition (test_migrate.py::test_schema_comments_inside_tables_have_no_commas).
    c.executescript(PHASE9_RATER_DECISIONS)
    assert [r[1] for r in c.execute("PRAGMA table_info(rater_decisions)")] == \
        ["id", "file_id", "rater_id", "decision", "note", "timestamp", "superseded"]
    # without the new columns: batch-1 rating works, a credit scope asks for the migration
    attrib.save(c, 1, "rater_A", "Y")
    with pytest.raises(SystemExit, match="migrate.py"):
        attrib.save(c, 1, "rater_A", "Y", "", "part")
    c.commit()
    before = attrib.effective_ratings(c)
    c.close()
    report = migrate.migrate(str(p))
    assert any("rater_decisions.credit_scope" in line for line in report)
    c = sqlite3.connect(str(p))
    assert attrib.effective_ratings(c) == before
    assert c.execute("SELECT COUNT(*) FROM rater_decisions WHERE credit_scope IS NOT NULL").fetchone()[0] == 0
    c.close()
