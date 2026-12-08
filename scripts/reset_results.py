#!/usr/bin/env python3
"""
reset_results.py - clear the pipeline's result tables before a fresh run (FIX_PLAN 8.3).

Clears the rows written by the pipeline, so a new run cannot mix with an old one:

  static   static_results, static_tool_runs, static_program_flags
  formal   formal_results, formal_function_results
  dynamic  dynamic_results, dynamic_runs
  matrix   pillar_matrix
  probe    llm_review, llm_review_sample, llm_review_runs: only the rows of the run(s)
           named with --probe-run (LLM answers cost money and are never cleared wholesale)

It never touches the human tables (config.HUMAN_TABLES: rater_decisions, recheck_log,
final_labels, corpus_exclusions): a table of that list is refused before anything is
deleted, and the row counts of the human tables are compared before and after; if any
changed, the transaction is rolled back. Corpus tables (raw_files, filtered_files) and
result files under results/ are not touched (every result directory is keyed by run ID).

Without --yes it only prints what would be deleted.

Usage:
  python3 scripts/reset_results.py [--db PATH] [--pillars static,formal,dynamic,matrix]
                                   [--probe-run RUN_ID ...] [--yes]
"""
import argparse
import os
import sys

import config

# pillar -> tables cleared entirely
PILLAR_TABLES = {
    "static": ("static_results", "static_tool_runs", "static_program_flags"),
    "formal": ("formal_results", "formal_function_results"),
    "dynamic": ("dynamic_results", "dynamic_runs"),
    "matrix": ("pillar_matrix",),
}
# tables cleared only for the named probe run(s) (column run_id)
PROBE_TABLES = ("llm_review", "llm_review_sample", "llm_review_runs")


class RefusedError(Exception):
    pass


def check_not_human(tables):
    """Raise RefusedError when any table is a human table (case-insensitive)."""
    human = {t.lower() for t in config.HUMAN_TABLES}
    bad = sorted(t for t in tables if t.lower() in human)
    if bad:
        raise RefusedError(f"refusing to touch human table(s): {', '.join(bad)}")


check_not_human([t for ts in PILLAR_TABLES.values() for t in ts] + list(PROBE_TABLES))


def human_counts(conn):
    have = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    return {t: conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0] for t in config.HUMAN_TABLES if t in have}


def plan(conn, pillars, probe_runs):
    """[(table, where_sql, params, rows)] of the deletes to make."""
    check_not_human([t for p in pillars for t in PILLAR_TABLES[p]] + (list(PROBE_TABLES) if probe_runs else []))
    have = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    out = []
    for p in pillars:
        for t in PILLAR_TABLES[p]:
            if t in have:
                out.append((t, "", (), conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]))
    for run_id in probe_runs:
        for t in PROBE_TABLES:
            if t in have:
                n = conn.execute(f"SELECT COUNT(*) FROM {t} WHERE run_id = ?", (run_id,)).fetchone()[0]
                out.append((t, " WHERE run_id = ?", (run_id,), n))
    return out


def reset(db_path, pillars, probe_runs=(), apply=False):
    """Delete (apply=True) or only count the rows. Returns the plan."""
    conn = config.connect(db_path)
    try:
        deletes = plan(conn, pillars, list(probe_runs))
        if not apply:
            return deletes
        before = human_counts(conn)
        conn.isolation_level = None
        conn.execute("BEGIN IMMEDIATE")
        try:
            for table, where, params, _n in deletes:
                check_not_human([table])
                conn.execute(f"DELETE FROM {table}{where}", params)
            after = human_counts(conn)
            if after != before:
                raise RefusedError(f"human table row counts changed ({before} -> {after}); rolled back")
            conn.execute("COMMIT")
        except BaseException:
            conn.execute("ROLLBACK")
            raise
        return deletes
    finally:
        conn.close()


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--db", default=config.CORPUS_DB, help="database path (default: CORPUS_DB)")
    ap.add_argument("--pillars", default=",".join(PILLAR_TABLES),
                    help=f"comma-separated subset of {','.join(PILLAR_TABLES)}, or 'none' (default: all four)")
    ap.add_argument("--probe-run", action="append", default=[], metavar="RUN_ID",
                    help="also delete the LLM security review rows of this run (repeatable)")
    ap.add_argument("--yes", action="store_true", help="delete; without it only the counts are printed")
    a = ap.parse_args(argv)
    pillars = [] if a.pillars.strip() == "none" else [p.strip() for p in a.pillars.split(",") if p.strip()]
    unknown = [p for p in pillars if p not in PILLAR_TABLES]
    if unknown:
        sys.exit(f"ERROR: unknown pillar(s) {unknown}; choose from {', '.join(PILLAR_TABLES)} or 'none'.")
    if not pillars and not a.probe_run:
        sys.exit("ERROR: nothing to reset (no pillar and no --probe-run).")
    try:
        deletes = reset(a.db, pillars, a.probe_run, apply=a.yes)
    except RefusedError as e:
        sys.exit(f"ERROR: {e}")
    print(f"Database: {os.path.abspath(a.db)}")
    for table, where, params, n in deletes:
        scope = f" (run {params[0]})" if params else ""
        print(f"  {table:<26}{scope:<30} {n} row(s)")
    if a.yes:
        print("Deleted. Human tables unchanged.")
    else:
        print("Nothing deleted: add --yes to delete these rows.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
