"""
config.py - single source of file-system paths and external tool lookup.

Every script imports its paths from here, so behaviour does not depend on the
current working directory.

Environment variables
  CORPUS_DB    path to the SQLite corpus database (default: <repo>/corpus.db)
  RESULTS_DIR  directory for generated results (default: <repo>/results)
"""
import os
import shutil
import sqlite3
import sys

SCRIPTS_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(SCRIPTS_DIR)

CORPUS_DB = os.path.abspath(os.environ.get("CORPUS_DB", os.path.join(REPO_ROOT, "corpus.db")))
RESULTS_DIR = os.path.abspath(os.environ.get("RESULTS_DIR", os.path.join(REPO_ROOT, "results")))

# Tables holding human decisions. Pipeline code must never write to these;
# only rater_tool.py and attrib.py do.
HUMAN_TABLES = ("rater_decisions", "recheck_log", "final_labels", "corpus_exclusions")

# CWE value stored when a tool's own metadata gives no CWE. Rows with this value
# are kept out of CWE tables.
UNMAPPED_CWE = "UNMAPPED"


def results_path(*parts, make_dirs=True):
    """Absolute path under RESULTS_DIR; creates the parent directory by default."""
    path = os.path.join(RESULTS_DIR, *parts)
    if make_dirs:
        os.makedirs(os.path.dirname(path), exist_ok=True)
    return path


# Views built by build_analysis_set.py. Every analysis script selects programs from these.
ANALYSIS_SET = "analysis_set"
ANALYSIS_SET_C_RUNNABLE = "analysis_set_c_runnable"


def connect(db_path=None, timeout=60.0, read_only=False):
    """Open the corpus database (read-write by default). Never creates a new database file."""
    path = os.path.abspath(db_path or CORPUS_DB)
    if not os.path.isfile(path):
        sys.exit(f"ERROR: database not found: {path}\n"
                 f"Set CORPUS_DB to the path of the corpus database.")
    mode = "ro" if read_only else "rw"
    return sqlite3.connect(f"file:{path}?mode={mode}", uri=True, timeout=timeout)


def require_tool(name, env_var=None):
    """Return the absolute path of an external tool, or exit non-zero if absent.

    If env_var is given and set, its value is used as the tool path.
    """
    if env_var and os.environ.get(env_var):
        path = os.environ[env_var]
        if not (os.path.isfile(path) and os.access(path, os.X_OK)):
            sys.exit(f"ERROR: {env_var}={path} is not an executable file.")
        return path
    path = shutil.which(name)
    if path is None:
        hint = f" (or set {env_var})" if env_var else ""
        sys.exit(f"ERROR: required tool '{name}' not found on PATH{hint}.")
    return path
