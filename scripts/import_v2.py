#!/usr/bin/env python3
"""
import_v2.py - add the selected files of collection v2 to the corpus database as new
raw_files rows with collection_batch = 2 (FIX_PLAN Phase 10, item 5).

Reads the staging database read-only (the files with selected = 1 in one selection run of
select_v2.py, by default the latest). Writes to the corpus database only INSERTs into
raw_files. It never changes or deletes an existing row and never touches a human table
(config.HUMAN_TABLES) or any other table.

Safety:
  * --backup PATH is required and must be a current backup of the corpus database: an
    SQLite file, not the database itself, whose raw_files row count and highest id and whose
    human-table row counts equal the corpus's. Otherwise nothing runs (also in --dry-run).
  * The corpus must have been migrated (raw_files.collection_batch exists).
  * Every selected file is checked again against the corpus: a row with the same
    repository and path, or the same whitespace-normalised content hash, that this import
    did not add stops the import (the corpus changed since the selection; run select_v2.py
    again). Files this selection run already imported are counted and skipped.
  * One transaction. Afterwards every existing raw_files row and every human table is
    compared with its state before; any difference rolls everything back.
  * A selection run that a later select_v2.py run superseded (selection_runs.superseded_by)
    is refused, also in --dry-run.
  * --dry-run does everything inside the transaction, prints the counts and rolls back.
Row counts (raw_files total, per collection batch and language, human tables) are printed
before and after.

Usage:
  python3 scripts/import_v2.py --backup PATH [--db CORPUS_DB] [--staging PATH] [--run RUN_ID] [--dry-run]
"""
import argparse
import hashlib
import os
import sqlite3
import sys

import config
import staging
from filter_stage1 import content_digest
from verify_comment_location import phrase_in_comment

BATCH = 2
NEW_COLUMNS = ("collection_batch", "licence", "phrase_group", "matched_line", "matched_line_number",
               "content_sha256", "staging_candidate_id", "selection_run_id", "tool_as_written", "keyword_in_comment")


def table_names(conn):
    return {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}


def counts(conn):
    out = {"raw_files": conn.execute("SELECT COUNT(*) FROM raw_files").fetchone()[0]}
    for batch, lang, n in conn.execute("SELECT collection_batch, language, COUNT(*) FROM raw_files GROUP BY 1, 2 "
                                       "ORDER BY 1, 2"):
        out[f"raw_files batch {batch if batch is not None else '1 (NULL)'} {lang}"] = n
    have = table_names(conn)
    for t in config.HUMAN_TABLES:
        out[t] = conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0] if t in have else None
    return out


def table_digest(conn, table, order):
    """SHA-256 over every row of a table, in a fixed order (the state to compare)."""
    h = hashlib.sha256()
    for row in conn.execute(f"SELECT * FROM {table} ORDER BY {order}"):
        h.update(repr(row).encode("utf-8"))
    return h.hexdigest()


def human_state(conn):
    have = table_names(conn)
    return {t: table_digest(conn, t, "rowid") for t in config.HUMAN_TABLES if t in have}


def check_backup(backup, db):
    """Exit unless backup is a current backup of db."""
    if not backup or not os.path.isfile(backup):
        sys.exit(f"ERROR: backup file not found: {backup!r}. Back up the corpus database first, e.g.\n"
                 f"  sqlite3 \"$CORPUS_DB\" \".backup '/path/to/backups/corpus-$(date +%Y%m%d-%H%M%S).sqlite3'\"")
    if os.path.samefile(backup, db):
        sys.exit("ERROR: --backup names the corpus database itself, not a backup.")
    try:
        b = sqlite3.connect(f"file:{os.path.abspath(backup)}?mode=ro", uri=True)
        if "raw_files" not in table_names(b):
            sys.exit(f"ERROR: {backup} has no raw_files table; it is not a backup of the corpus database.")
    except sqlite3.DatabaseError as e:
        sys.exit(f"ERROR: {backup} is not an SQLite database ({e}).")
    c = config.connect(db, read_only=True)
    mine = {"raw_files": c.execute("SELECT COUNT(*), MAX(id) FROM raw_files").fetchone()}
    theirs = {"raw_files": b.execute("SELECT COUNT(*), MAX(id) FROM raw_files").fetchone()}
    for t in config.HUMAN_TABLES:
        mine[t] = c.execute(f"SELECT COUNT(*) FROM {t}").fetchone() if t in table_names(c) else None
        theirs[t] = b.execute(f"SELECT COUNT(*) FROM {t}").fetchone() if t in table_names(b) else None
    c.close()
    b.close()
    if mine != theirs:
        diff = {k: (theirs[k], mine[k]) for k in mine if mine[k] != theirs[k]}
        sys.exit(f"ERROR: {backup} is not a current backup (backup vs corpus: {diff}). Make a new backup first.")


def selected_rows(st, run_id):
    return st.execute(
        "SELECT c.id, c.repo_name, c.file_path, c.commit_sha, c.language, c.file_content, c.content_sha256, "
        "c.content_norm_sha256, c.licence, c.star_count, c.raw_url, c.retrieved_at, s.primary_phrase, "
        "s.phrase_group, s.attributed_tool, q.query, k.matched_line, k.line_number, k.tool_written "
        "FROM selection s JOIN candidates c ON c.id=s.candidate_id "
        "JOIN search_queries q ON q.id=s.query_id "
        "JOIN content_checks k ON k.candidate_id=c.id AND k.phrase=s.primary_phrase "
        "WHERE s.run_id=? AND s.selected=1 ORDER BY c.id", (run_id,)).fetchall()


def import_rows(conn, rows, run_id):
    """Insert inside the caller's transaction. Returns (inserted, already_imported, comment_fail):
    comment_fail = {(language, tool): files whose phrase is not inside a comment
    (keyword_in_comment 0; Phase 10 decision A: they fail stage 1 like batch-1 files)}."""
    existing = {}
    for rid, repo, path, sha, cand, run, content in conn.execute(
            "SELECT id, repo_name, file_path, commit_sha, staging_candidate_id, selection_run_id, file_content "
            "FROM raw_files"):
        existing[rid] = (repo, path, sha, cand, run, content)
    mine = {cand: rid for rid, (_, _, _, cand, run, _) in existing.items() if run == run_id and cand is not None}
    others = {rid: v for rid, v in existing.items() if v[4] != run_id}
    paths = {(v[0], v[1]): rid for rid, v in others.items()}
    digests = {}
    for rid, v in others.items():
        if v[5] is not None:
            digests.setdefault(content_digest(v[5]), rid)
    conflicts, inserted, already = [], 0, 0
    for row in rows:
        cid, repo, path, sha, lang, content, sha256, norm = row[:8]
        if cid in mine:
            already += 1
            continue
        if (repo, path) in paths:
            conflicts.append(f"{repo}/{path}: same repository and path as raw_files id {paths[(repo, path)]}")
        elif norm in digests:
            conflicts.append(f"{repo}/{path}: same content as raw_files id {digests[norm]}")
    if conflicts:
        raise RuntimeError(f"{len(conflicts)} selected file(s) are already in the corpus (it changed since the "
                           f"selection; run select_v2.py again):\n  " + "\n  ".join(conflicts[:20]))
    comment_fail = {}
    for row in rows:
        (cid, repo, path, sha, lang, content, sha256, norm, licence, stars, raw_url, when,
         phrase, group, tool, query, line, line_no, written) = row
        if cid in mine:
            continue
        in_comment = phrase_in_comment(lang, content, phrase, group)
        if not in_comment:
            comment_fail[(lang, tool)] = comment_fail.get((lang, tool), 0) + 1
        conn.execute(
            "INSERT INTO raw_files (repo_name, file_path, commit_sha, star_count, language, raw_url, search_keyword, "
            "search_query, ai_tool, file_content, collected_at, collection_batch, licence, phrase_group, "
            "matched_line, matched_line_number, content_sha256, staging_candidate_id, selection_run_id, "
            "tool_as_written, keyword_in_comment) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (repo, path, sha, stars, lang, raw_url, phrase, query, tool, content, when, BATCH, licence, group,
             line, line_no, sha256, cid, run_id, written, in_comment))
        inserted += 1
    return inserted, already, comment_fail


def print_counts(title, c):
    print(title)
    for k, v in c.items():
        print(f"  {k:<40} {v if v is not None else '(table absent)'}")


def run(db, staging_path, backup, run_id=None, dry_run=False):
    check_backup(backup, db)
    st = staging.connect_read_only(staging_path)
    if run_id is None:
        run_id = st.execute("SELECT MAX(run_id) FROM selection_runs").fetchone()[0]
        if run_id is None:
            sys.exit("ERROR: the staging database has no selection run; run select_v2.py first.")
    elif not st.execute("SELECT 1 FROM selection_runs WHERE run_id=?", (run_id,)).fetchone():
        sys.exit(f"ERROR: selection run {run_id} not found in the staging database.")
    if "superseded_by" in {r[1] for r in st.execute("PRAGMA table_info(selection_runs)")}:
        later = st.execute("SELECT superseded_by FROM selection_runs WHERE run_id=?", (run_id,)).fetchone()[0]
        if later is not None:
            st.close()
            sys.exit(f"ERROR: selection run {run_id} was superseded by selection run {later}; it must not be "
                     f"imported. Import the current run instead (python3 scripts/import_v2.py --run ...).")
    rows = selected_rows(st, run_id)
    st.close()

    conn = config.connect(db)
    cols = {r[1] for r in conn.execute("PRAGMA table_info(raw_files)")}
    missing = [c for c in NEW_COLUMNS if c not in cols]
    if missing:
        conn.close()
        sys.exit(f"ERROR: raw_files lacks {', '.join(missing)}. Run scripts/migrate.py on this database first.")
    conn.isolation_level = None
    conn.execute("BEGIN IMMEDIATE")
    try:
        before = counts(conn)
        print(f"Selection run {run_id}: {len(rows)} selected file(s)")
        print_counts("Before:", before)
        old_rows = table_digest(conn, "raw_files", "id")
        old_max = conn.execute("SELECT MAX(id) FROM raw_files").fetchone()[0] or 0
        old_human = human_state(conn)
        inserted, already, comment_fail = import_rows(conn, rows, run_id)
        if table_digest(conn, f"(SELECT * FROM raw_files WHERE id <= {int(old_max)})", "id") != old_rows:
            raise RuntimeError("an existing raw_files row changed")
        if human_state(conn) != old_human:
            raise RuntimeError("a human table changed")
        after = counts(conn)
        if after["raw_files"] != before["raw_files"] + inserted:
            raise RuntimeError(f"raw_files grew by {after['raw_files'] - before['raw_files']}, expected {inserted}")
    except Exception as e:
        conn.execute("ROLLBACK")
        conn.close()
        sys.exit(f"ERROR: import failed, nothing written: {e}")
    print_counts("After (dry run, rolled back):" if dry_run else "After:", after)
    print(f"{'Would insert' if dry_run else 'Inserted'} {inserted} row(s) with collection_batch = {BATCH}; "
          f"{already} already imported by this selection run.")
    print(f"Phrase not inside a comment (keyword_in_comment = 0; these fail stage 1): {sum(comment_fail.values())} "
          f"of {inserted}" + ("".join(f"\n  {lang} {tool}: {n}" for (lang, tool), n in sorted(comment_fail.items()))))
    conn.execute("ROLLBACK" if dry_run else "COMMIT")
    conn.close()
    return inserted, already, comment_fail


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--db", default=config.CORPUS_DB, help="corpus database (default: CORPUS_DB)")
    p.add_argument("--staging", default=None, help="staging database (default: COLLECTION_STAGING_DB)")
    p.add_argument("--backup", required=True, help="a current backup file of the corpus database")
    p.add_argument("--run", type=int, default=None, help="selection run (default: the latest)")
    p.add_argument("--dry-run", action="store_true", help="print what would be inserted, then roll back")
    a = p.parse_args(argv)
    return run(a.db, a.staging, a.backup, a.run, a.dry_run)


if __name__ == "__main__":
    main()
