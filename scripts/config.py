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


# ---------------------------------------------------------------------------
# Static pillar (scripts/run_static.py, scripts/static_flag.py)
# ---------------------------------------------------------------------------

# Every run of run_static.py writes under results/static/<run_id>/ (raw tool output
# per program, manifest.json). Raw files of different runs never mix.
STATIC_RUNS_DIR = os.path.join(RESULTS_DIR, "static")

# Tools run per language. A language present in the analysis set needs every tool
# listed for it; a missing tool stops the run before anything is written.
# TaintTracker is the project's own AST walk (taint_tracker.py); it only reports
# candidate flows (see STATIC_CANDIDATE_TOOLS).
STATIC_TOOLS = {
    "C": ("Flawfinder", "Semgrep"),
    "Python": ("Bandit", "Semgrep", "CodeQL", "TaintTracker"),
    "JavaScript": ("ESLint", "Semgrep", "CodeQL"),
}

# Semgrep registry rule sets.
SEMGREP_CONFIGS = ("p/security-audit", "p/owasp-top-ten", "p/cwe-top-25")

# CodeQL query suites: security queries only (not security-and-quality).
CODEQL_SUITES = {
    "Python": "codeql/python-queries:codeql-suites/python-security-extended.qls",
    "JavaScript": "codeql/javascript-queries:codeql-suites/javascript-security-extended.qls",
}
CODEQL_LANGUAGE = {"Python": "python", "JavaScript": "javascript"}

# ESLint flat config that enables eslint-plugin-security (resolved from <repo>/node_modules).
ESLINT_CONFIG = os.path.join(SCRIPTS_DIR, "eslint.config.mjs")

# Wall-clock limits. A tool that exceeds its limit gets status TIMEOUT.
STATIC_FILE_TIMEOUT_SECONDS = 120          # one tool on one program
STATIC_BATCH_TIMEOUT_SECONDS = 6 * 3600    # Semgrep / CodeQL on all programs of one language
SEMGREP_RULE_TIMEOUT_SECONDS = 30          # semgrep --timeout (per rule per file)

# Two findings agree when they are from different tools, in the same program, with
# the same (mapped) CWE, and their lines differ by at most this many lines.
# static_results.tool_count = number of distinct tools in such a group.
STATIC_AGREEMENT_LINE_WINDOW = 3

# Native severity -> common scale. The native value is stored unchanged in
# static_results.severity_native; this mapping fills static_results.severity.
#   Bandit:     issue_severity LOW / MEDIUM / HIGH (kept as is)
#   Flawfinder: risk level 0-5 (0-1 LOW, 2-3 MEDIUM, 4-5 HIGH)
#   Semgrep:    INFO / WARNING / ERROR (older) and LOW / MEDIUM / HIGH / CRITICAL (newer)
#   CodeQL:     SARIF level note / warning / error
#   ESLint:     message severity 1 (warn) / 2 (error). Every eslint-plugin-security
#               rule is enabled as "warn" in ESLINT_CONFIG, so ESLint findings are MEDIUM.
SEVERITY_MAP = {
    "Bandit": {"LOW": "LOW", "MEDIUM": "MEDIUM", "HIGH": "HIGH"},
    "Flawfinder": {"0": "LOW", "1": "LOW", "2": "MEDIUM", "3": "MEDIUM", "4": "HIGH", "5": "HIGH"},
    "Semgrep": {"INFO": "LOW", "WARNING": "MEDIUM", "ERROR": "HIGH",
                "LOW": "LOW", "MEDIUM": "MEDIUM", "HIGH": "HIGH", "CRITICAL": "HIGH"},
    "CodeQL": {"note": "LOW", "warning": "MEDIUM", "error": "HIGH"},
    "ESLint": {"1": "MEDIUM", "2": "HIGH"},
}
SEVERITY_ORDER = ("LOW", "MEDIUM", "HIGH")

# Tools whose output is a candidate for human review, never a finding: kept out of
# the static flag and out of tool agreement.
STATIC_CANDIDATE_TOOLS = ("TaintTracker",)

# Rules that are not findings: Bandit B101 (assert used) and the import-only rules
# B403-B413 (they report that a module is imported, not that it is misused).
STATIC_FLAG_EXCLUDED_RULES = frozenset(
    [("Bandit", "B101")] + [("Bandit", f"B{n}") for n in range(403, 414)])

# A program is statically flagged when it has at least one finding whose CWE is in
# STATIC_FLAG_CWE_ALLOWLIST and whose mapped severity is at least
# STATIC_FLAG_MIN_SEVERITY. Both are research decisions left to the authors
# (FIX_PLAN 3.9): until they are set, static_flag.py refuses to compute the flag.
#   Example of the expected form (not a recommendation):
#     STATIC_FLAG_CWE_ALLOWLIST = frozenset({"CWE-78", "CWE-89", "CWE-95", "CWE-120"})
#     STATIC_FLAG_MIN_SEVERITY = "MEDIUM"
STATIC_FLAG_CWE_ALLOWLIST = None
STATIC_FLAG_MIN_SEVERITY = None
