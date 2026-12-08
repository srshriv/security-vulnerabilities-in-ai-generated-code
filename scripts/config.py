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

# ---------------------------------------------------------------------------
# Static flag: author decision for FIX_PLAN 3.9 (applied by scripts/static_flag.py)
# ---------------------------------------------------------------------------
# A finding is a SECURITY FINDING under a setting when all of these hold:
#   a) it comes from a security rule of its tool (static_results.security_rule = 1):
#        Bandit: any B-rule; Semgrep: every rule of SEMGREP_CONFIGS (all security
#        rule sets); CodeQL: rules tagged "security"; Flawfinder: every hit;
#        ESLint: eslint-plugin-security rules (security/*)
#   b) it has a CWE, from the tool's metadata (cwe_source = 'tool') or from the
#      author mapping in eslint_cwe_map.json (cwe_source = 'author_mapping');
#      UNMAPPED findings never count
#   c) its CWE is not in STATIC_FLAG_EXCLUDED_CWES and its (tool, rule) is not in
#      STATIC_FLAG_EXCLUDED_RULES (code quality, not security)
#   d) it meets the setting's per-tool threshold on the tool's NATIVE scale
#      (STATIC_FLAG_SETTINGS), or, where the setting allows it, at least
#      min_agreeing_tools distinct tools report the same program and CWE within
#      STATIC_AGREEMENT_LINE_WINDOW lines.
# A program is statically flagged when it has at least one security finding.
# Each setting is also computed with author-mapped findings left out.

STATIC_FLAG_EXCLUDED_CWES = frozenset(
    f"CWE-{n}" for n in (398, 561, 563, 570, 571, 617, 703, 710, 1164))

# B101 assert, B110 try/except/pass, B112 try/except/continue, B401-B413 import-only.
STATIC_FLAG_EXCLUDED_RULES = frozenset(
    [("Bandit", "B101"), ("Bandit", "B110"), ("Bandit", "B112")]
    + [("Bandit", f"B{n}") for n in range(401, 414)]
    + [("ESLint", "security/detect-object-injection"), ("ESLint", "security/detect-bidi-characters")])

# eslint-plugin-security rule -> CWE (author mapping; the plugin publishes no CWEs).
ESLINT_CWE_MAP_FILE = os.path.join(SCRIPTS_DIR, "eslint_cwe_map.json")

# Per-tool threshold on the native scale. Keys per tool:
#   "severity_native": allowed native severities; "confidence_native": allowed
#   native confidences; "min_level": Flawfinder risk level >= n;
#   "min_security_severity": CodeQL security-severity >= x (missing value fails);
#   "any": every security finding of the tool counts.
# A tool absent from a setting's "tools" never counts under that setting.
STATIC_FLAG_SETTINGS = {
    "main": {
        "tools": {
            "Bandit": {"severity_native": ("MEDIUM", "HIGH"), "confidence_native": ("MEDIUM", "HIGH")},
            "Semgrep": {"severity_native": ("WARNING", "ERROR", "MEDIUM", "HIGH", "CRITICAL")},
            "CodeQL": {"min_security_severity": 4.0},
            "Flawfinder": {"min_level": 3},
            "ESLint": {"any": True},
        },
        "min_agreeing_tools": None,
    },
    "strict": {
        "tools": {
            # Bandit HIGH severity; the main confidence condition still applies.
            "Bandit": {"severity_native": ("HIGH",), "confidence_native": ("MEDIUM", "HIGH")},
            "Semgrep": {"severity_native": ("ERROR", "HIGH", "CRITICAL")},
            "CodeQL": {"min_security_severity": 7.0},
            "Flawfinder": {"min_level": 4},
            # ESLint excluded, also from agreement.
        },
        "min_agreeing_tools": 2,
    },
    "loose": {
        "tools": {t: {"any": True} for t in ("Bandit", "Semgrep", "CodeQL", "Flawfinder", "ESLint")},
        "min_agreeing_tools": None,
    },
}
STATIC_FLAG_MAIN_SETTING = "main"
