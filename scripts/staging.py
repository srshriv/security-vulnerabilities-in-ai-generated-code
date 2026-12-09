"""
staging.py - the staging database of collection v2 (FIX_PLAN Phase 10).

The staging database holds search queries, downloaded candidate files, selections and
snapshot records. It is never the corpus database and must be outside the repository.
Its tables come from scripts/staging_schema.sql only.
"""
import os
import sqlite3
import sys

import config

SCHEMA_PATH = os.path.join(config.SCRIPTS_DIR, "staging_schema.sql")


def require_outside_repo(path, what):
    """Exit non-zero unless path lies outside the repository (data never goes into git)."""
    real = os.path.realpath(os.path.abspath(path))
    root = os.path.realpath(config.REPO_ROOT)
    if real == root or real.startswith(root + os.sep):
        sys.exit(f"ERROR: {what} {path} is inside the repository ({root}). "
                 f"Choose a path outside it (see scripts/config.py).")
    return real


def require_staging_path(path):
    path = os.path.abspath(path or config.COLLECTION_STAGING_DB)
    require_outside_repo(path, "staging database")
    if os.path.basename(path) == "corpus.db" or os.path.realpath(path) == os.path.realpath(config.CORPUS_DB):
        sys.exit(f"ERROR: {path} is the corpus database; the staging database must be a separate file.")
    return path


def connect_read_only(path=None):
    """Open an existing staging database without writing to it."""
    path = require_staging_path(path)
    if not os.path.isfile(path):
        sys.exit(f"ERROR: staging database not found: {path}")
    return sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=60.0)


def connect(path=None, create=False):
    """Open the staging database. create=True makes the file and its directory when absent;
    otherwise a missing file is an error. The schema is (re)applied with CREATE ... IF NOT EXISTS."""
    path = require_staging_path(path)
    if not os.path.isfile(path):
        if not create:
            sys.exit(f"ERROR: staging database not found: {path}. Run the collector's search step first, "
                     f"or set COLLECTION_STAGING_DB.")
        os.makedirs(os.path.dirname(path), exist_ok=True)
    conn = sqlite3.connect(path, timeout=60.0)
    with open(SCHEMA_PATH) as f:
        schema = f.read()
    conn.executescript(schema)
    add_missing_columns(conn, schema)
    return conn


def add_missing_columns(conn, schema):
    """Columns of the schema that an older staging database lacks are added (ALTER TABLE ADD
    COLUMN, NULL in existing rows); nothing is removed or changed."""
    ref = sqlite3.connect(":memory:")
    ref.executescript(schema)
    for (table,) in ref.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"):
        have = {r[1] for r in conn.execute(f"PRAGMA table_info({table})")}
        for _, name, typ, *_ in ref.execute(f"PRAGMA table_info({table})"):
            if name not in have:
                conn.execute(f"ALTER TABLE {table} ADD COLUMN {name} {typ}")
    ref.close()
    conn.commit()
