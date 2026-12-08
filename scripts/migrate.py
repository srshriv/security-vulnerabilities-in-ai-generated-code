#!/usr/bin/env python3
"""
migrate.py - bring an existing corpus database up to scripts/schema.sql.

Steps, all inside one transaction (nothing is written unless every step succeeds):
  1. Create tables from schema.sql that do not exist yet.
  2. Add columns that schema.sql defines but the database lacks (added without
     defaults, so existing rows hold NULL = "not recorded").
  3. Result tables formal_results, overconfidence_proxy (per program_id) and
     dynamic_results (per run_id, program_id): remove duplicate rows, keeping the newest (highest rowid). Every removed
     row is written to results/migrate/<timestamp>/removed_<table>.csv first (not in
     --dry-run, where the deletions happen only inside the rolled-back transaction).
     rater_decisions: no row is removed. Older duplicates of a (file_id, rater_id) are
     marked superseded = 1 by attrib.mark_superseded_duplicates (only attrib.py /
     rater_tool.py write human tables); the newest row stays current.
  4. Drop unique indexes of earlier schema versions (OBSOLETE_INDEXES), then create the
     unique indexes from schema.sql (for rater_decisions: on current rows).
  5. Check that the effective rating of every (file_id, rater_id) is unchanged and
     that recheck_log, final_labels and corpus_exclusions are unchanged. Otherwise
     roll back and exit non-zero.

Usage:
  python3 scripts/migrate.py [--db PATH] [--dry-run]
"""
import argparse
import csv
import os
import sqlite3
import sys
from datetime import datetime, timezone

import config
import attrib

SCHEMA_PATH = os.path.join(config.SCRIPTS_DIR, "schema.sql")

# table -> key columns. rater_decisions is handled by attrib.mark_superseded_duplicates.
DEDUP_KEYS = {
    "formal_results": ("program_id",),
    "dynamic_results": ("run_id", "program_id"),
    "overconfidence_proxy": ("program_id",),
}
# Unique indexes of earlier schema versions, replaced by the ones in schema.sql.
# ux_dynamic_results_program (one row per program) became ux_dynamic_results_run_program
# (one row per program per run).
OBSOLETE_INDEXES = ("ux_dynamic_results_program",)
UNCHANGED_HUMAN_TABLES = ("recheck_log", "final_labels", "corpus_exclusions")


def schema_statements():
    with open(SCHEMA_PATH) as f:
        text = f.read()
    stmts, buf = [], ""
    for line in text.splitlines(keepends=True):
        if line.strip().startswith("--"):
            continue
        buf += line
        if sqlite3.complete_statement(buf):
            stmts.append(buf.strip())
            buf = ""
    if buf.strip():
        sys.exit(f"ERROR: incomplete statement at end of {SCHEMA_PATH}")
    return stmts


def schema_columns(stmts):
    """{table: [(name, type, is_pk), ...]} from a scratch in-memory copy of the schema."""
    mem = sqlite3.connect(":memory:")
    for s in stmts:
        mem.execute(s)
    out = {}
    for (t,) in mem.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"):
        out[t] = [(r[1], r[2], r[5]) for r in mem.execute(f"PRAGMA table_info({t})")]
    mem.close()
    return out


def tables(conn):
    return {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}


def snapshot_human(conn):
    have = tables(conn)
    snap = {"ratings": attrib.effective_ratings(conn) if "rater_decisions" in have else {},
            "rater_rows": sorted(conn.execute(
                "SELECT id, file_id, rater_id, decision, note, timestamp FROM rater_decisions").fetchall(), key=repr)
            if "rater_decisions" in have else []}
    for t in UNCHANGED_HUMAN_TABLES:
        if t in tables(conn):
            snap[t] = sorted(conn.execute(f"SELECT * FROM {t}").fetchall(), key=repr)
    return snap


def archive(out_dir, table, header, rows):
    os.makedirs(out_dir, exist_ok=True)
    path = os.path.join(out_dir, f"removed_{table}.csv")
    with open(path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(header)
        w.writerows(rows)
    return path


def dedupe_result_table(conn, table, keys, out_dir, dry_run):
    cols = [r[1] for r in conn.execute(f"PRAGMA table_info({table})")]
    match = " AND ".join(f"x.{k} IS d.{k}" for k in keys)
    rows = conn.execute(
        f"SELECT rowid, * FROM {table} d WHERE rowid < "
        f"(SELECT MAX(rowid) FROM {table} x WHERE {match}) ORDER BY rowid").fetchall()
    if rows:
        if not dry_run:
            archive(out_dir, table, ["rowid"] + cols, rows)
        conn.executemany(f"DELETE FROM {table} WHERE rowid=?", [(r[0],) for r in rows])
    return len(rows)


def migrate(db_path, dry_run=False):
    stmts = schema_statements()
    wanted = schema_columns(stmts)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out_dir = os.path.join(config.RESULTS_DIR, "migrate", stamp)

    conn = config.connect(db_path)
    conn.isolation_level = None
    conn.execute("BEGIN IMMEDIATE")
    try:
        before = snapshot_human(conn)
        report = []

        # 1. missing tables
        have = tables(conn)
        for s in stmts:
            if s.upper().startswith("CREATE TABLE"):
                name = s.split("(")[0].split()[-1]
                if name not in have:
                    conn.execute(s)
                    report.append(f"created table {name}")

        # 2. missing columns
        for t, cols in wanted.items():
            existing = {r[1] for r in conn.execute(f"PRAGMA table_info({t})")}
            for name, typ, is_pk in cols:
                if name in existing:
                    continue
                if is_pk:
                    report.append(f"NOTE: {t}.{name} (primary key) cannot be added to an existing table; rowid is used")
                    continue
                conn.execute(f"ALTER TABLE {t} ADD COLUMN {name} {typ}")
                report.append(f"added column {t}.{name} {typ}")

        # 3. duplicates
        for t, keys in DEDUP_KEYS.items():
            n = dedupe_result_table(conn, t, keys, out_dir, dry_run)
            report.append(f"{t}: {n} duplicate row(s) {'found' if dry_run else 'removed'} (kept newest per {', '.join(keys)})")
        marked, conflicting = attrib.mark_superseded_duplicates(conn)
        report.append(f"rater_decisions: {marked} older duplicate row(s) "
                      f"{'found' if dry_run else 'marked superseded'} (none removed; newest per file_id, rater_id "
                      f"stays current)")
        if conflicting:
            report.append(f"WARNING: {conflicting} (file_id, rater_id) pair(s) had duplicate rows with different "
                          f"decisions; the newest decision, which every reader already used, stays current. "
                          f"Older rows remain in rater_decisions with superseded = 1.")

        # 4. unique indexes
        for name in OBSOLETE_INDEXES:
            if conn.execute("SELECT 1 FROM sqlite_master WHERE type='index' AND name=?", (name,)).fetchone():
                conn.execute(f"DROP INDEX {name}")
                report.append(f"dropped obsolete index {name}")
        for s in stmts:
            if s.upper().startswith("CREATE UNIQUE INDEX"):
                conn.execute(s)
        report.append("unique indexes present")

        # 5. human data unchanged
        after = snapshot_human(conn)
        if after["ratings"] != before["ratings"]:
            raise RuntimeError("effective ratings changed; rolled back")
        if after["rater_rows"] != before["rater_rows"]:
            raise RuntimeError("rater_decisions rows were removed or altered; rolled back")
        for t in UNCHANGED_HUMAN_TABLES:
            if t in before and after.get(t) != before[t]:
                raise RuntimeError(f"{t} changed; rolled back")
        report.append(f"checked: {len(after['ratings'])} effective ratings unchanged; no rater_decisions row "
                      f"removed or altered; "
                      f"{', '.join(UNCHANGED_HUMAN_TABLES)} unchanged")
    except Exception as e:
        conn.execute("ROLLBACK")
        conn.close()
        sys.exit(f"ERROR: migration failed, nothing written: {e}")

    if dry_run:
        conn.execute("ROLLBACK")
        report.append("DRY RUN: rolled back, nothing written")
    else:
        conn.execute("COMMIT")
        if os.path.isdir(out_dir):
            report.append(f"removed rows archived in {out_dir}")
    conn.close()
    return report


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--db", default=config.CORPUS_DB, help="database path (default: CORPUS_DB)")
    p.add_argument("--dry-run", action="store_true", help="report what would change, then roll back")
    a = p.parse_args()
    print(f"Database: {os.path.abspath(a.db)}")
    for line in migrate(a.db, a.dry_run):
        print("  " + line)


if __name__ == "__main__":
    main()
