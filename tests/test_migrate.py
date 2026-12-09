"""Phase 2.1/2.2: migrate.py removes result duplicates, adds unique keys and columns,
never removes or changes a rating (older rater duplicates are only marked superseded)."""
import glob
import os
import sqlite3
import subprocess
import sys

import pytest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(REPO, "scripts")

UNIQUE_INDEXES = ("ux_formal_results_program", "ux_dynamic_results_run_program",
                  "ux_rater_decisions_file_rater", "ux_overconfidence_proxy_program")


def run(script, db, results, *args):
    env = dict(os.environ, CORPUS_DB=str(db), RESULTS_DIR=str(results))
    return subprocess.run([sys.executable, os.path.join(SCRIPTS, script), *args],
                          env=env, capture_output=True, text=True, cwd=str(results))


def effective_ratings(conn):
    """Newest current row per (file_id, rater_id)."""
    cols = {r[1] for r in conn.execute("PRAGMA table_info(rater_decisions)")}
    where = " WHERE superseded IS NULL" if "superseded" in cols else ""
    out = {}
    for fid, rater, dec in conn.execute(f"SELECT file_id, rater_id, decision FROM rater_decisions{where} ORDER BY id"):
        out[(fid, rater)] = dec
    return out


RATER_COLS = "id, file_id, rater_id, decision, note, timestamp"


def table_rows(conn, t):
    return sorted(conn.execute(f"SELECT * FROM {t}").fetchall(), key=repr)


def make_legacy(db):
    """Turn the fixture into a database as it was before Phase 2: no unique keys, no new columns, duplicates."""
    c = sqlite3.connect(db)
    for ix in UNIQUE_INDEXES:
        c.execute(f"DROP INDEX {ix}")
    c.execute("ALTER TABLE filtered_files DROP COLUMN repaired_content")
    c.execute("ALTER TABLE raw_files DROP COLUMN search_query")
    c.execute("ALTER TABLE rater_decisions DROP COLUMN superseded")
    c.execute("ALTER TABLE dynamic_results DROP COLUMN run_id")
    # rater_decisions duplicates: identical repeat, and a conflicting pair where the newest row wins
    c.execute("INSERT INTO rater_decisions (file_id, rater_id, decision, note, timestamp) "
              "VALUES (4, 'rater_B', 'Y', '', '2026-02-01T00:00:00')")
    c.execute("INSERT INTO rater_decisions (file_id, rater_id, decision, note, timestamp) "
              "VALUES (5, 'rater_A', 'U', 'older', '2026-02-01T00:00:00')")
    c.execute("INSERT INTO rater_decisions (file_id, rater_id, decision, note, timestamp) "
              "VALUES (5, 'rater_A', 'N', 'newest', '2026-03-01T00:00:00')")
    for verdict in ("OLD1", "OLD2", "NEWEST"):
        c.execute("INSERT INTO formal_results (program_id, cbmc_result) VALUES ('prog_000001', ?)", (verdict,))
    for exc in ("OLD", "NEWEST"):
        c.execute("INSERT INTO dynamic_results (program_id, atheris_exception_type) VALUES ('prog_000004', ?)", (exc,))
    for resp in ("OLD", "NEWEST"):
        c.execute("INSERT INTO overconfidence_proxy (program_id, response) VALUES ('prog_000004', ?)", (resp,))
    c.commit()
    return c


def test_migrate_removes_duplicates_and_keeps_ratings(db, tmp_path):
    c = make_legacy(db)
    ratings_before = effective_ratings(c)
    human_before = {t: table_rows(c, t) for t in ("final_labels", "corpus_exclusions", "recheck_log")}
    rater_rows_before = c.execute(f"SELECT {RATER_COLS} FROM rater_decisions ORDER BY id").fetchall()
    c.close()

    r = run("migrate.py", db, tmp_path)
    assert r.returncode == 0, r.stderr + r.stdout

    c = sqlite3.connect(db)
    # ratings unchanged
    assert effective_ratings(c) == ratings_before
    assert effective_ratings(c)[(5, "rater_A")] == "N"
    for t, rows in human_before.items():
        assert table_rows(c, t) == rows, t
    # no rater row removed or altered; the three older duplicates are marked superseded
    assert c.execute(f"SELECT {RATER_COLS} FROM rater_decisions ORDER BY id").fetchall() == rater_rows_before
    superseded = c.execute("SELECT file_id, rater_id, decision FROM rater_decisions WHERE superseded = 1 "
                           "ORDER BY id").fetchall()
    assert superseded == [(4, "rater_B", "Y"), (5, "rater_A", "N"), (5, "rater_A", "U")]
    assert c.execute("SELECT COUNT(*) FROM (SELECT 1 FROM rater_decisions WHERE superseded IS NULL "
                     "GROUP BY file_id, rater_id HAVING COUNT(*) > 1)").fetchone()[0] == 0
    # result tables: no duplicates; newest kept
    for t in ("formal_results", "dynamic_results", "overconfidence_proxy"):
        assert c.execute(f"SELECT COUNT(*) FROM (SELECT 1 FROM {t} GROUP BY program_id HAVING COUNT(*) > 1)").fetchone()[0] == 0, t
    assert c.execute("SELECT cbmc_result FROM formal_results WHERE program_id='prog_000001'").fetchall() == [("NEWEST",)]
    assert c.execute("SELECT atheris_exception_type FROM dynamic_results").fetchall() == [("NEWEST",)]
    assert c.execute("SELECT response FROM overconfidence_proxy").fetchall() == [("NEWEST",)]
    # unique keys now enforced
    idx = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='index'")}
    assert set(UNIQUE_INDEXES) <= idx
    with pytest.raises(sqlite3.IntegrityError):
        c.execute("INSERT INTO formal_results (program_id) VALUES ('prog_000001')")
    with pytest.raises(sqlite3.IntegrityError):
        c.execute("INSERT INTO rater_decisions (file_id, rater_id, decision) VALUES (1, 'rater_A', 'N')")
    # new columns added
    assert "repaired_content" in {r[1] for r in c.execute("PRAGMA table_info(filtered_files)")}
    assert "search_query" in {r[1] for r in c.execute("PRAGMA table_info(raw_files)")}
    c.close()
    # removed rows archived
    archived = glob.glob(str(tmp_path / "migrate" / "*" / "removed_*.csv"))
    names = {os.path.basename(p) for p in archived}
    assert names == {"removed_formal_results.csv", "removed_dynamic_results.csv", "removed_overconfidence_proxy.csv"}
    assert "WARNING: 1 (file_id, rater_id) pair(s)" in r.stdout


def test_readers_ignore_superseded_rows(db, tmp_path):
    import attrib
    import kappa
    c = make_legacy(db)
    c.close()
    assert run("migrate.py", db, tmp_path).returncode == 0
    c = sqlite3.connect(db)
    assert kappa.get_decisions(c, "rater_A")[5] == "N"
    assert dict((i, a) for i, a, _ in attrib.pairs(c))[5] == "N"
    # saving again updates the current row only
    attrib.save(c, 5, "rater_A", "Y")
    c.commit()
    assert c.execute("SELECT decision FROM rater_decisions WHERE file_id=5 AND rater_id='rater_A' "
                     "AND superseded IS NULL").fetchall() == [("Y",)]
    assert c.execute("SELECT COUNT(*) FROM rater_decisions WHERE file_id=5 AND rater_id='rater_A'").fetchone()[0] == 3


def test_migrate_dry_run_changes_nothing(db, tmp_path):
    make_legacy(db).close()
    before = open(db, "rb").read()
    r = run("migrate.py", db, tmp_path, "--dry-run")
    assert r.returncode == 0, r.stderr
    assert "DRY RUN" in r.stdout
    assert open(db, "rb").read() == before
    assert not os.path.exists(tmp_path / "migrate")


def test_migrate_is_idempotent_on_current_schema(db, tmp_path):
    c = sqlite3.connect(db)
    before = {t: table_rows(c, t) for t in ("rater_decisions", "final_labels", "filtered_files")}
    c.close()
    for _ in range(2):
        r = run("migrate.py", db, tmp_path)
        assert r.returncode == 0, r.stderr
    c = sqlite3.connect(db)
    assert {t: table_rows(c, t) for t in before} == before


def test_migrate_never_creates_database(tmp_path):
    missing = tmp_path / "missing.db"
    r = run("migrate.py", missing, tmp_path)
    assert r.returncode != 0
    assert not missing.exists()


def test_attrib_save_upserts(db):
    import attrib
    c = sqlite3.connect(db)
    n = c.execute("SELECT COUNT(*) FROM rater_decisions").fetchone()[0]
    attrib.save(c, 1, "rater_A", "U", "changed")
    c.commit()
    assert c.execute("SELECT COUNT(*) FROM rater_decisions").fetchone()[0] == n
    assert c.execute("SELECT decision FROM rater_decisions WHERE file_id=1 AND rater_id='rater_A'").fetchall() == [("U",)]


def test_migrate_replaces_one_row_per_program_dynamic_key(db, tmp_path):
    """A Phase 2 database (unique dynamic_results.program_id) gets the per-run key."""
    c = sqlite3.connect(db)
    c.execute("DROP INDEX ux_dynamic_results_run_program")
    c.execute("ALTER TABLE dynamic_results DROP COLUMN run_id")
    c.execute("DROP TABLE dynamic_runs")
    c.execute("CREATE UNIQUE INDEX ux_dynamic_results_program ON dynamic_results(program_id)")
    c.execute("INSERT INTO dynamic_results (program_id, atheris_exception_type) VALUES ('prog_000004', 'OLD')")
    c.commit()
    c.close()
    r = run("migrate.py", db, tmp_path)
    assert r.returncode == 0, r.stderr + r.stdout
    assert "dropped obsolete index ux_dynamic_results_program" in r.stdout
    c = sqlite3.connect(db)
    idx = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='index'")}
    assert "ux_dynamic_results_program" not in idx and "ux_dynamic_results_run_program" in idx
    assert "dynamic_runs" in {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    c.execute("INSERT INTO dynamic_results (program_id, run_id) VALUES ('prog_000004', 'R1')")
    c.execute("INSERT INTO dynamic_results (program_id, run_id) VALUES ('prog_000004', 'R2')")
    with pytest.raises(sqlite3.IntegrityError):
        c.execute("INSERT INTO dynamic_results (program_id, run_id) VALUES ('prog_000004', 'R2')")
    assert c.execute("SELECT atheris_exception_type FROM dynamic_results WHERE run_id IS NULL").fetchall() == [("OLD",)]
    c.close()


def test_schema_comments_inside_tables_have_no_commas():
    """SQLite keeps each CREATE TABLE text with its comments and rewrites that text on ALTER
    TABLE. Dropping the last column, it cuts back from the column name to the nearest comma.
    SQLite 3.45.1 (Ubuntu 24.04) and 3.39.4 (macOS) find a comma inside a "--" comment there,
    so the closing parenthesis ends up in the comment: "error in table rater_decisions after drop
    column: incomplete input" (Phase 11, Linux round 1). Comments in a column list carry no comma."""
    import config
    c = sqlite3.connect(":memory:")
    with open(os.path.join(config.SCRIPTS_DIR, "schema.sql"), encoding="utf-8") as f:
        c.executescript(f.read())
    bad = []
    for name, sql in c.execute("SELECT name, sql FROM sqlite_master WHERE type = 'table' AND sql IS NOT NULL"):
        for line in sql[sql.index("("):].splitlines():
            if "--" in line and "," in line.split("--", 1)[1]:
                bad.append(f"{name}: {line.strip()}")
    c.close()
    assert bad == []
