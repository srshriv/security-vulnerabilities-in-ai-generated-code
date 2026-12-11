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
# C rows of analysis_set (Phase 12; replaces analysis_set_c_runnable: each step takes the C
# programs whose build tier its use allows, config.C_TIER_USES).
ANALYSIS_SET_C = "analysis_set_c"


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
    "C": ("Flawfinder", "Semgrep", "Cppcheck", "CodeQL"),
    "Python": ("Bandit", "Semgrep", "CodeQL", "TaintTracker"),
    "JavaScript": ("ESLint", "Semgrep", "CodeQL"),
}

# Semgrep registry rule sets.
SEMGREP_CONFIGS = ("p/security-audit", "p/owasp-top-ten", "p/cwe-top-25")
# Phase 9 (Linux fix 8): the rule sets are fetched once per static run from
# SEMGREP_REGISTRY_URL (or read from the frozen snapshot directory SEMGREP_RULES_SNAPSHOT,
# made by 'python3 scripts/semgrep_rules.py snapshot DIR'), saved with the run's raw output
# and recorded in the static manifest (rule count and SHA-256 per config). Semgrep runs on
# the saved files only. A rule set that cannot be fetched stops the run (exit 2).
SEMGREP_REGISTRY_URL = "https://semgrep.dev/c/{config}"
SEMGREP_RULES_SNAPSHOT = os.environ.get("SEMGREP_RULES_SNAPSHOT") or None
SEMGREP_DOWNLOAD_TIMEOUT_SECONDS = 120

# CodeQL query suites: security queries only (not security-and-quality).
CODEQL_SUITES = {
    "C": "codeql/cpp-queries:codeql-suites/cpp-security-extended.qls",
    "Python": "codeql/python-queries:codeql-suites/python-security-extended.qls",
    "JavaScript": "codeql/javascript-queries:codeql-suites/javascript-security-extended.qls",
}
CODEQL_LANGUAGE = {"C": "cpp", "Python": "python", "JavaScript": "javascript"}

# Phase 11.6: every static tool that reads C runs in the static C sandbox image
# (docker/static_c: cppcheck, Flawfinder, Semgrep, CodeQL bundle), never on the host.
# CodeQL analyses C/C++ without a build (--build-mode=none, generally available since CodeQL
# 2.21; the image has 2.27.6) with its query packs from the bundle (offline: no --download).
# Limits: CodeQL's JVM needs more than SANDBOX_LIMITS; /work is a tmpfs, which counts toward
# the memory limit, so memory >= work_tmpfs + CODEQL_C_RAM_MB.
STATIC_C_SANDBOX_IMAGE = os.environ.get("STATIC_C_SANDBOX_IMAGE", "vuln-study-static-c:latest")
STATIC_C_BASE_IMAGE = ("ubuntu:24.04@sha256:"
                       "168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391")
STATIC_C_SANDBOXED_TOOLS = ("Flawfinder", "Semgrep", "Cppcheck", "CodeQL")
STATIC_C_SANDBOX_LIMITS = {"memory": "8g", "cpus": "2", "pids": 1024, "work_tmpfs": "3g"}
# Environment of every command run in the static C image (sandbox.image_env; Linux round 2).
# The root file system, /tmp included, is read-only: every tool must write under /work.
#   Semgrep 1.188.0 crashed at import on Linux ("No usable temporary directory found in
#   ['/tmp', '/var/tmp', '/usr/tmp', '/']") and, with no network, its version check made
#   'semgrep --version' hang until the timeout (seen on macOS); HOME, TMPDIR and
#   SEMGREP_ENABLE_VERSION_CHECK=0 were verified on Linux.
#   CodeQL's Java ignores TMPDIR: 'codeql database analyze' failed with "Could not create
#   temp directory ... /tmp/codeql-packaging...: Read-only file system" (macOS, CodeQL 2.27.6)
#   until java.io.tmpdir pointed into /work.
# The formal and dynamic images keep the sandbox's default (HOME=/work, TMPDIR=/work/tmp).
STATIC_C_TOOL_ENV = {"HOME": "/work", "TMPDIR": "/work", "SEMGREP_ENABLE_VERSION_CHECK": "0",
                     "JAVA_TOOL_OPTIONS": "-Djava.io.tmpdir=/work"}
CODEQL_C_RAM_MB = 4096
CODEQL_C_BUILD_MODE = "none"
# cppcheck: the checks run (error is always on) and the C standard of the corpus files.
# Messages that are about cppcheck itself, not the code, are kept out of the findings.
CPPCHECK_ENABLE = "warning,portability"
CPPCHECK_IGNORED_IDS = frozenset({"missingInclude", "missingIncludeSystem", "checkersReport", "toomanyconfigs",
                                  "normalCheckLevelMaxBranches", "unmatchedSuppression", "noValidConfiguration"})

# ESLint flat config that enables eslint-plugin-security (resolved from <repo>/node_modules).
ESLINT_CONFIG = os.path.join(SCRIPTS_DIR, "eslint.config.mjs")
# JavaScript parse modes (Phase 11, trial 2; commonjs added in Phase 12 after trial 3): a JavaScript
# file is read first as an ES module with JSX, then as a CommonJS script with JSX (espree / ESLint
# sourceType "commonjs": a script that may `return` at top level, as Node's CommonJS wrapper
# allows; 2 files of trial 3 went SYNTAX_OK -> SYNTAX_FAIL for that), then as a plain script with
# JSX, by ESLint (run_static.py) and by compile_check.py's
# syntax check (js_syntax_check.mjs, ESLint's parser espree). The order and options live in
# js_parse.mjs; this tuple must match it (tests check). ESLint ERROR / SYNTAX_FAIL only when
# every mode fails; the mode that parsed is stored as js_source_type
# (static_tool_runs.js_source_type for ESLint, filtered_files.js_source_type for compile_check).
JS_SOURCE_TYPES = ("module", "commonjs", "script")
# Third-party packages of the dynamic sandbox's Python (Phase 11, trial 2): exact pins with
# hashes. run_dynamic.py records `pip freeze` of the image in its manifest and refuses an
# image whose installed versions differ from this file (sandbox.require_python_packages).
DYNAMIC_PYTHON_REQUIREMENTS = os.path.join(REPO_ROOT, "docker", "dynamic", "requirements-sandbox.txt")
# Never installed: they need model files or network access the sandbox does not have.
DYNAMIC_PYTHON_NOT_INSTALLED = ("torch", "torchvision", "tensorflow", "transformers")
# Rule-based exclusions from analysis_set (build_analysis_set.py), applied next to the human
# corpus_exclusions table, which stays read-only: (name, reason, SQL condition on
# filtered_files f and raw_files r). Each is counted and printed by build_analysis_set.py.
TYPESCRIPT_SUFFIXES = (".ts", ".tsx", ".mts", ".cts")
ANALYSIS_RULE_EXCLUSIONS = (
    ("TYPESCRIPT_FILE_LABELLED_JAVASCRIPT",
     "file ending " + "/".join(TYPESCRIPT_SUFFIXES) + " labelled JavaScript: TypeScript, which the "
     "JavaScript static tools (ESLint with espree, Semgrep and CodeQL in JavaScript mode) do not read "
     "as JavaScript (Phase 11, trial 2)",
     # NULL-safe (a NULL path must not drop the row): the filtered_files path, else raw_files r's
     "f.language = 'JavaScript' AND (" + " OR ".join(
         f"lower(COALESCE(f.file_path, r.file_path, '')) LIKE '%{s}'" for s in TYPESCRIPT_SUFFIXES) + ")"),
)
JS_SOURCE_TYPE_ENV = "VULN_STUDY_JS_SOURCE_TYPE"
JS_PARSE_FILE = os.path.join(SCRIPTS_DIR, "js_parse.mjs")
JS_SYNTAX_CHECK_FILE = os.path.join(SCRIPTS_DIR, "js_syntax_check.mjs")
# espree and the packages it imports, copied from <repo>/node_modules into the sandbox for
# compile_check.py, so the sandbox runs the same parser files as ESLint on the host.
JS_PARSER_PACKAGES = ("espree", "acorn", "acorn-jsx", "eslint-visitor-keys")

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
    # cppcheck severities (style / performance / information are not enabled: CPPCHECK_ENABLE)
    "Cppcheck": {"error": "HIGH", "warning": "MEDIUM", "portability": "LOW", "style": "LOW",
                 "performance": "LOW", "information": "LOW"},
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
            # Phase 11.6 (user's rule): severity error or warning; the CWE is required for
            # every finding (condition b)
            "Cppcheck": {"severity_native": ("error", "warning")},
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
            "Cppcheck": {"severity_native": ("error",)},
            # ESLint excluded, also from agreement.
        },
        "min_agreeing_tools": 2,
    },
    "loose": {
        "tools": dict({t: {"any": True} for t in ("Bandit", "Semgrep", "CodeQL", "Flawfinder", "ESLint")},
                      Cppcheck={"severity_native": ("error", "warning", "portability")}),
        "min_agreeing_tools": None,
    },
}
STATIC_FLAG_MAIN_SETTING = "main"

# ---------------------------------------------------------------------------
# Sandbox (scripts/sandbox.py). Every compile or execute step on corpus code runs
# in a Docker container: no network, read-only root file system (including /tmp),
# tmpfs work directory /work (TMPDIR=/work/tmp), non-root user, CPU / memory /
# pids limits, wall-clock timeout.
# ---------------------------------------------------------------------------
SANDBOX_USER = "65534:65534"           # nobody:nogroup
SANDBOX_LIMITS = {
    "memory": "2g",                    # --memory and --memory-swap (no swap)
    "cpus": "1",
    "pids": 256,
    "work_tmpfs": "1g",                # size of /work (inputs, build, tool output, TMPDIR)
    "status_tmpfs": "1m",              # size of /sb (the wrapper's status files only)
}
# /work counts as full (Result.error_kind WORK_DIR_FULL) when less than this is free
# after the command.
SANDBOX_WORK_FULL_KB = 1024
# Sandbox failures (Phase 9 decision, Linux fix 7): a failed sandbox call is retried once;
# if it fails again its error is stored with the program and the step continues. A step
# fails (exit 1) only when the calls that failed after their retry exceed this share of
# its sandbox calls. The counts are printed and stored in the step's manifest; a step
# that passes this way still allows a full run.
SANDBOX_ERROR_MAX_SHARE = 0.01
# run_pipeline.py sets this to a file path per step; sandbox.report_budget() writes the
# step's sandbox counts there for the pipeline manifest.
SANDBOX_REPORT_ENV = "VULN_STUDY_SANDBOX_REPORT"
# Upper bound on what one container may send back (tar of its output files).
SANDBOX_MAX_OUTPUT_BYTES = 512 * 1024 * 1024
# Image label holding the digest-pinned base image a sandbox image was built from.
SANDBOX_BASE_IMAGE_LABEL = "org.vuln-study.base-image"

# Sanitizer start-up self-test (Phase 9, Linux fix 4a). Before a step runs sanitizer
# builds, a trivial program is built in the sandbox like the corpus programs (dynamic:
# DYNAMIC_C_CC + DYNAMIC_C_CFLAGS; formal: REPLAY_CC + REPLAY_CFLAGS) and started
# SANITIZER_SELF_TEST_STARTS times. Any failed start refuses the run: with high mmap ASLR
# entropy (kernel vm.mmap_rnd_bits=32) sanitizer runtimes die at start-up with a bare
# SIGSEGV (Linux test: 8 of 40 starts; 0 of 40 after vm.mmap_rnd_bits=28). The sysctl is
# not readable without root, so the behaviour is tested, not the setting.
SANITIZER_SELF_TEST_STARTS = 50
SANITIZER_SELF_TEST_SOURCE = """#include <stdlib.h>
#include <string.h>
int main(void) {
    char stack[64];
    char *heap = malloc(64);
    if (!heap) return 2;
    memset(stack, 1, sizeof(stack));
    memcpy(heap, stack, sizeof(stack));
    int r = heap[63] - 1;
    free(heap);
    return r;
}
"""
SANITIZER_SELF_TEST_FIX = ("This is the known start-up failure of sanitizer runtimes under high mmap ASLR "
                           "entropy. On the host run 'sudo sysctl -w vm.mmap_rnd_bits=28' (persist it with "
                           "'echo vm.mmap_rnd_bits=28 | sudo tee /etc/sysctl.d/90-mmap-rnd-bits.conf'), "
                           "then start again. See README.md (Install).")
# In a sanitizer build, a run killed by a signal without a sanitizer report is never a
# crash (Phase 9, Linux fix 4b): the input is run SIGNAL_RERUNS more times; a re-run's
# sanitizer report is used if there is one, else the result is UNEXPLAINED_SIGNAL with
# the counts of every outcome (run_dynamic.py, replay_cbmc.py).
SIGNAL_RERUNS = 3

# ---------------------------------------------------------------------------
# Formal pillar (run_cbmc_batch.py, klee_runner.py, replay_cbmc.py,
# run_calibration.py, formal_summary.py)
# ---------------------------------------------------------------------------
# Image with cbmc, gcc (CBMC's preprocessor; ASan/UBSan replay builds), clang + klee
# + ktest-tool. Built from docker/formal/Dockerfile.
FORMAL_SANDBOX_IMAGE = os.environ.get("FORMAL_SANDBOX_IMAGE", "vuln-study-formal:latest")
# Base image of docker/formal/Dockerfile, pinned by digest (Phase 9, Linux fix 1). The
# Dockerfile's ARG default must equal this value (tests/test_linux_fixes.py); the built
# image carries it in the label SANDBOX_BASE_IMAGE_LABEL, and sandbox.check() refuses an
# image whose label differs (built from another base). Recorded in every run manifest.
FORMAL_BASE_IMAGE = ("klee/klee:3.1@sha256:"
                     "05e56e17d88ed02f2872ec2ec78e7c4282d0328dc203d0a5f05cc1d458688d8f")

# Every CBMC run writes under results/formal/<run_id>/: cbmc/ (raw XML per program
# or per function), klee/<program_id>[/<function>]/ (KLEE output directory),
# replay/<program_id>/ (replay build and run logs), manifest.json.
FORMAL_RUNS_DIR = os.path.join(RESULTS_DIR, "formal")


def formal_run_dir(run_id):
    return os.path.join(FORMAL_RUNS_DIR, run_id)


def klee_output_dir(run_id, program_id, function=None):
    """Host directory that holds the files klee_runner.py brings back from the sandbox for
    one program (or one function harness): build.log, klee.log, *.rc and KLEE's own
    output directory KLEE_OUT_DIR_NAME below it."""
    parts = [formal_run_dir(run_id), "klee", program_id]
    if function:
        parts.append(function)
    return os.path.join(*parts)


# Name of KLEE's --output-dir inside the sandbox work directory; klee_runner.py copies it
# back under klee_output_dir(), so the .ktest files are in klee_tests_dir() (Phase 11.1:
# klee_seed_prep.py looked one level too high and found none).
KLEE_OUT_DIR_NAME = "klee-out"


def klee_tests_dir(run_id, program_id, function=None):
    """KLEE's output directory (test*.ktest, test*.err, info) of one program / harness.
    The only place .ktest files are read from."""
    return os.path.join(klee_output_dir(run_id, program_id, function), KLEE_OUT_DIR_NAME)


# CBMC. Status values stored in formal_results.cbmc_status:
#   SAT             a safety property fails (counterexample stored); user assertions
#                   (property class 'assertion') and unwinding assertions do not count
#   ASSERTION_ONLY  only the program's own assertions fail; stored, never a formal flag
#   UNSAT_BOUNDED   no property fails within CBMC_UNWIND loop iterations; never "safe"
#   PARSE_ERROR     preprocessing / parsing / type checking failed (error text kept)
#   NO_ENTRY_POINT  no main and no function definition to analyse
#   TIMEOUT         exceeded CBMC_TIMEOUT_SECONDS (wall clock, enforced by the sandbox)
#   OUT_OF_MEMORY   CBMC did not finish and the container's memory-kill counter rose during
#                   the run (sandbox Result.oom_kills > 0, cgroup memory.events): killed at
#                   SANDBOX_LIMITS["memory"] (Phase 11.2)
#   OBJECT_LIMIT    CBMC stopped with "too many addressed objects": the program has more
#                   objects whose address is taken than --object-bits allows
#                   (2^CBMC_OBJECT_BITS); counted apart from TOOL_ERROR (error text kept)
#   TOOL_ERROR      any other CBMC failure (error text kept)
# Every run also stores cbmc_exit_code, cbmc_stderr_tail (last CBMC_STDERR_TAIL_CHARS),
# cbmc_elapsed_seconds (the command's own wall time), cbmc_oom_kills and
# cbmc_memory_peak_bytes (NULL when the cgroup counter is not readable).
#   NOT_RUN         C program of analysis_set whose build tier does not compile (config.C_TIER_USES cbmc)
# Formal flags (formal_results, pillar_matrix):
#   formal_flag           1 when a whole-program run (cbmc_entry 'main') is SAT
#   formal_function_flag  1 when the program has no main and a --function run is SAT
#                         (parameters unconstrained, so kept apart from formal_flag)
# Both are 0 for every other analysed program and NULL for NOT_RUN. Formal numbers
# are reported twice: whole-program only, and whole-program plus per-function.
CBMC_UNWIND = 10
CBMC_TIMEOUT_SECONDS = 30              # per CBMC invocation (per function for files without main)
CBMC_CHECKS = ("--bounds-check", "--pointer-check", "--signed-overflow-check", "--div-by-zero-check")
# --object-bits of every CBMC call (whole program and per function). CBMC's default is 8 (at
# most 256 addressed objects); trial 5 hit that limit on one large file (184 of its 363
# functions and its own row). A pointer has 64 bits: object bits + offset bits.
CBMC_OBJECT_BITS = 16
# Function-level CBMC (files without main): at most CBMC_FN_MAX_FUNCTIONS functions per file,
# the first in source order (c_functions.functions_from_ast: functions defined in the file
# itself). Trial 5 rerun: one 363-function file ran 42 minutes for 239 functions and did not
# finish. Each function over the cap gets a formal_function_results row with cbmc_status
# CBMC_FN_SKIPPED_STATUS (not a TOOL_ERROR, never analysed); the program's status comes from
# the analysed functions. formal_summary counts functions listed / analysed / skipped.
CBMC_FN_MAX_FUNCTIONS = 50
CBMC_FN_SKIPPED_STATUS = "SKIPPED_CAP"
CBMC_STATUSES = ("SAT", "ASSERTION_ONLY", "UNSAT_BOUNDED", "PARSE_ERROR", "NO_ENTRY_POINT", "TIMEOUT", "OUT_OF_MEMORY",
                 "OBJECT_LIMIT", "TOOL_ERROR", "NOT_RUN")
# CBMC statuses that are CBMC's own answer: a memory kill during the run never replaces them.
CBMC_FINISHED_STATUSES = ("SAT", "ASSERTION_ONLY", "UNSAT_BOUNDED", "PARSE_ERROR", "NO_ENTRY_POINT", "OBJECT_LIMIT")
CBMC_STDERR_TAIL_CHARS = 4000
# Status of a run that did not finish while the container's memory-kill counter rose
# (every pillar script; sandbox.Result.oom_kills).
OUT_OF_MEMORY = "OUT_OF_MEMORY"

# KLEE. Programs with main: POSIX runtime with symbolic arguments and stdin.
# Programs without main: one harness per function that makes every parameter
# symbolic (pointer parameters point to a symbolic buffer of KLEE_SYM_BUFFER_BYTES).
KLEE_MAX_TIME_SECONDS = 20             # klee --max-time
KLEE_TIMEOUT_GRACE_SECONDS = 60        # sandbox wall clock = max time + grace
KLEE_SYM_ARGS = (0, 2, 16)             # --sym-args MIN MAX N: 0 to 2 arguments of up to 16 bytes
KLEE_SYM_STDIN_BYTES = 64              # --sym-stdin N
KLEE_SYM_BUFFER_BYTES = 64             # per pointer parameter of a function harness
# Bounds (Phase 9, Linux fix 6a). In the Linux test KLEE's output on clean.c (64 symbolic
# stdin bytes, exponentially many paths, and every remaining state dumped as a test at
# --max-time) is the likely cause of a full /work (1 GB tmpfs). /work's tmpfs pages count
# against the container's memory limit (SANDBOX_LIMITS memory 2g) as well.
#   --max-memory                     MB, below the container limit (KLEE stops forking
#                                    and drops states above it)
#   --only-output-states-covering-new  a test is written only for a state that covered new
#                                    code; error tests are still written (klee_test_cases
#                                    counts these tests, and they are the AFL++ seeds)
KLEE_MAX_MEMORY_MB = 1024
# Phase 13 B: a whole program whose input route is ARGV_FILE (c_input_route) runs with argv[1] =
# "A" and one symbolic file A of this many bytes (KLEE's POSIX runtime names symbolic files A,
# B, ...) instead of --sym-args; stdin stays symbolic. A FIXED_FILE program cannot be given a
# symbolic file under its own name: KLEE runs it as before and its test cases are not replayed.
KLEE_SYM_FILE_BYTES = 64
KLEE_BOUND_OPTIONS = (f"--max-memory={KLEE_MAX_MEMORY_MB}", "--only-output-states-covering-new")

# Replay of CBMC counterexamples (replay_cbmc.py): the program is built with
# REPLAY_CC REPLAY_CFLAGS and run in the sandbox. formal_results.asan_harness_result:
#   CONFIRMED      an ASan or UBSan report was printed
#   UNEXPLAINED_SIGNAL  killed by a signal without a sanitizer report on the run and on
#                  each of SIGNAL_RERUNS re-runs (never CONFIRMED; counts in the reason)
#   NOT_CONFIRMED  the program ran to completion without a sanitizer report
#   HARNESS_ERROR  the counterexample cannot be replayed or the build failed (reason kept)
#   TIMEOUT        the run exceeded REPLAY_TIMEOUT_SECONDS
# Categories of a HARNESS_ERROR reason (not_confirmed_reason starts "CODE: ...", or for a
# function-level replay "<function>: CODE: ..."); formal_summary.py counts programs per
# category. Codes of c_functions.plan_replay, then of replay_cbmc.py / sandbox.py.
REPLAY_HARNESS_ERROR_CODES = ("NO_TRACE", "FILE_INPUT", "LIBRARY_MODEL", "STDIN_UNCONVERTIBLE", "STDIN_AND_FILE",
                              "ARGV_UNKNOWN", "INPUT_UNKNOWN", "NO_SIGNATURE", "PARAMETER_UNSUPPORTED",
                              "PARAMETER_UNKNOWN", "NOT_LINKABLE", "BUILD_FAILED", "NO_BODY_NOT_LIBRARY",
                              "SANDBOX", "WORK_DIR_FULL")
REPLAY_CC = "gcc"
REPLAY_CFLAGS = ("-fsanitize=address,undefined", "-fno-sanitize-recover=all",
                 "-fno-omit-frame-pointer", "-g", "-O0", "-w")
REPLAY_BUILD_TIMEOUT_SECONDS = 120
REPLAY_TIMEOUT_SECONDS = 10
# report_error_type=1 (Phase 11.3): UBSan's SUMMARY line names the error type, which the
# class match of stdin / argv / libc replays needs (REPLAY_CLASS_MATCH).
REPLAY_ENV = {"ASAN_OPTIONS": "detect_leaks=0:abort_on_error=0:symbolize=1",
              "UBSAN_OPTIONS": "print_stacktrace=1:halt_on_error=1:report_error_type=1"}
# A counterexample whose trace calls one of these functions takes values from
# CBMC's nondeterministic library models (input, files, environment, time,
# randomness). Those values cannot be fed to the real program, so the trace is not
# replayed (HARNESS_ERROR). Functions without a body in the program are treated alike.
REPLAY_NONDET_FUNCTIONS = frozenset("""
scanf fscanf sscanf vscanf vfscanf vsscanf __isoc99_scanf __isoc99_fscanf __isoc99_sscanf
__isoc99_vscanf __isoc99_vfscanf __isoc99_vsscanf __isoc23_scanf __isoc23_fscanf __isoc23_sscanf
__isoc23_vscanf __isoc23_vfscanf __isoc23_vsscanf
getchar getc fgetc _IO_getc getc_unlocked getchar_unlocked fgets gets getline getdelim
fread read pread recv recvfrom recvmsg fopen fdopen open
getenv secure_getenv rand random rand_r drand48 lrand48 mrand48 srand
time clock gettimeofday clock_gettime getpid
""".split())

# KLEE error test cases replayed per program on the sanitizer build (replay_klee.py,
# Phase 11.3d); the rest are counted (klee_replay_details.not_replayed).
KLEE_REPLAY_MAX_TESTS = 20

# Replay routes that are not an exact re-run of the trace (Phase 11.3): values read through
# stdin functions turned into stdin bytes, argv strings from the trace, or functions without
# a body in CBMC run as the real C library function. Their replay is CONFIRMED only when the
# sanitizer reports an error type listed here for the CBMC failure's property class, at the
# failure's line in prog.c (c_functions.report_matches); any other report is NOT_CONFIRMED.
# Author mapping (decided in Phase 11): CBMC property class -> sanitizer error types
# (UBSan types prefixed 'UBSan:', as in asan_to_cwe.json).
_ASAN_BOUNDS = ("heap-buffer-overflow", "stack-buffer-overflow", "global-buffer-overflow",
                "stack-buffer-underflow", "dynamic-stack-buffer-overflow")
REPLAY_CLASS_MATCH = {
    "array_bounds": frozenset(_ASAN_BOUNDS + ("UBSan:out-of-bounds-index",)),
    "pointer_dereference": frozenset(_ASAN_BOUNDS + ("heap-use-after-free", "use-after-return",
                                                     "stack-use-after-return", "stack-use-after-scope",
                                                     "SEGV", "UBSan:null-pointer-use")),
    "overflow": frozenset({"UBSan:signed-integer-overflow"}),
    "division-by-zero": frozenset({"UBSan:integer-divide-by-zero"}),
}

# gcc's UBSan (the replay build, REPLAY_CC) built with -fno-sanitize-recover stops without a
# SUMMARY line even with report_error_type=1 (checked in the sandbox, Phase 11.3), so the
# error type is read from its "runtime error:" message: message pattern -> the type name
# clang's UBSan prints for the same check. Used only when the report names no type.
UBSAN_MESSAGE_TYPES = (
    (r"index -?\d+ out of bounds for type", "out-of-bounds-index"),
    (r"signed integer overflow", "signed-integer-overflow"),
    (r"negation of -?\d+ cannot be represented", "signed-integer-overflow"),
    (r"division by zero", "integer-divide-by-zero"),
    (r"(load of|store to|member access within|reference binding to) null pointer", "null-pointer-use"),
    (r"shift exponent -?\d+ is (negative|too large)", "invalid-shift-exponent"),
    (r"left shift of", "invalid-shift-base"),
    (r"(load of|store to) misaligned address", "misaligned-pointer-use"),
    (r"applying (non-zero )?offset .* (null|overflowed) pointer|pointer index expression .* overflowed",
     "pointer-overflow"),
)

# CBMC calibration on known-vulnerable files (run_calibration.py).
CALIBRATION_DIR = os.environ.get("CALIBRATION_DIR", os.path.join(REPO_ROOT, "calibration_set"))
CALIBRATION_MANIFEST = "manifest.csv"   # columns: file, cve, cwe

# ---------------------------------------------------------------------------
# Dynamic pillar (run_dynamic.py, deduplicate_crashes.py, dynamic_summary.py) and the
# compile / syntax checks of compile_check.py. Every step runs in the sandbox image
# below (AFL++ with clang/gcc, python3 + coverage, node). Built from
# docker/dynamic/Dockerfile.
# ---------------------------------------------------------------------------
DYNAMIC_SANDBOX_IMAGE = os.environ.get("DYNAMIC_SANDBOX_IMAGE", "vuln-study-dynamic:latest")
# Interpreters of the dynamic image (Phase 11.4; the base image's Python 3.10 / Node 12 /
# coverage 6.2 rejected current code: prog_000372 is SYNTAX_OK yet a SyntaxError under 3.10).
# docker/dynamic/Dockerfile installs exactly these (its ARGs must equal them; tests check),
# and every step that uses the image refuses another version (sandbox.require_dynamic_versions).
DYNAMIC_PYTHON_VERSION = "3.12.16"
DYNAMIC_NODE_VERSION = "22.24.0"
DYNAMIC_COVERAGE_VERSION = "7.18.0"
# Base image of docker/dynamic/Dockerfile, pinned by digest (multi-arch index digest; see
# FORMAL_BASE_IMAGE).
DYNAMIC_BASE_IMAGE = ("aflplusplus/aflplusplus:v4.21c@sha256:"
                      "316f515ded116684a0e7a55cdbb094f6dcdd0b16f040bcf368c193824180b291")

# Every run of run_dynamic.py writes under results/dynamic/<run_id>/: c/<program_id>/
# (build log, AFL++ crashes / hangs, fuzzer_stats, replay logs, coverage map),
# python/<program_id>/ (stdout / stderr per input, coverage json), manifest.json.
DYNAMIC_RUNS_DIR = os.path.join(RESULTS_DIR, "dynamic")


def dynamic_run_dir(run_id):
    return os.path.join(DYNAMIC_RUNS_DIR, run_id)


# dynamic_results.exec_status, per language. A program is counted as executed (the
# denominator of every dynamic rate) only when its status is in DYNAMIC_EXECUTED.
# Python ENV_ERROR is not executed (author decision, Phase 6): the program did not really
# run, so it is left out of every denominator, counted separately, and its dynamic pillar
# state is NOT_RUN.
#   C (AFL++, stdin):
#     CRASH          a replayed AFL++ crash input or seed gives a sanitizer report (a bare
#                    signal is never a crash: SIGNAL_RERUNS)
#     UNEXPLAINED_SIGNAL  no crash; an input was killed by a signal without a sanitizer
#                    report on its first run and on every re-run (counts kept). Not
#                    executed: the program did not run as built (pillar state NOT_RUN)
#     TIMEOUT        no crash; a replayed hang input exceeds DYNAMIC_EXEC_TIMEOUT_SECONDS
#     NO_CRASH       afl-fuzz ran for DYNAMIC_AFL_SECONDS; no crash and no observed timeout
#     FUZZ_ERROR     afl-fuzz failed and no seed crashed (error text kept); never clean
#     BUILD_FAILED   the afl-clang-fast sanitizer build failed; nothing was run
#     NO_ENTRY_POINT the file defines no main; nothing was run, never counted as clean
#   Python (scripted execution: python3 prog.py on each of DYNAMIC_SCRIPTED_INPUTS):
#     per input: CRASH (unhandled exception other than the two classes below, or a
#     signal), TIMEOUT, ENV_ERROR (caused by the sandbox, not the program: see
#     PYTHON_ENV_ERROR_* below), INPUT_ERROR
#     (EOFError, KeyboardInterrupt), EXIT_NONZERO (non-zero exit without a traceback),
#     OK. Program status = the first of CRASH, TIMEOUT, ENV_ERROR, INPUT_ERROR,
#     EXIT_NONZERO that occurs on any input, else NO_CRASH.
#   JavaScript: NOT_SUPPORTED (no dynamic step exists for JavaScript).
#   Every language:
#     NOT_RUNNABLE   C: build tier does not link (config.C_TIER_USES fuzz); Python / JavaScript:
#                    compile_status SYNTAX_FAIL. Never executed.
#     SANDBOX_ERROR  the sandbox itself failed (message kept)
DYNAMIC_EXECUTED = {
    "C": ("CRASH", "TIMEOUT", "NO_CRASH"),
    "Python": ("CRASH", "TIMEOUT", "INPUT_ERROR", "EXIT_NONZERO", "NO_CRASH"),
    "JavaScript": (),
}
# OUT_OF_MEMORY (Phase 11.2): a run that did not exit normally (and was not timed out) while
# the container's memory-kill counter rose: killed at SANDBOX_LIMITS["memory"], not a crash
# of the program. Not executed (left out of every denominator), like ENV_ERROR. The same
# status exists for C (a run that did not finish while the counter rose).
PYTHON_STATUS_PRECEDENCE = ("CRASH", "TIMEOUT", "OUT_OF_MEMORY", "ENV_ERROR", "INPUT_ERROR", "EXIT_NONZERO")
# ENV_ERROR (author decision, Phase 5): an unhandled exception caused by the sandbox
# (no network, read-only file system outside /work, no display, packages not
# installed), not by the program. An exception is ENV_ERROR when any rule matches:
#   mro        a class in its MRO is in PYTHON_ENV_ERROR_BASES: every OSError subclass
#              (FileNotFoundError, PermissionError, ConnectionError and subclasses,
#              TimeoutError, socket errors, ssl errors, urllib.error.URLError /
#              HTTPError, ...) and every ImportError subclass (ModuleNotFoundError)
#   package    a class in its MRO is defined in a package of PYTHON_ENV_ERROR_PACKAGES
#              (any exception of requests, httpx, aiohttp)
#   display    a class in its MRO is in PYTHON_DISPLAY_ERROR_CLASSES (tkinter.TclError,
#              python-xlib display errors), or its message contains one of
#              PYTHON_DISPLAY_ERROR_MESSAGES (case-insensitive): a "no display" error
#   missing_resource / credentials / client_network  (trial 2 decisions) a row of
#              PYTHON_SANDBOX_RULES matches: data, a database or an API key the empty
#              sandbox does not have, or an API client's connection error
#   framework  (Phase 11, trial 2) a framework file run outside its project: a class in its
#              MRO is in PYTHON_FRAMEWORK_CONTEXT_CLASSES, or its type is a key of
#              PYTHON_FRAMEWORK_CONTEXT_MESSAGES and its message starts with one of that
#              key's messages. Never a crash of the program.
# The MRO is written by an excepthook installed in the sandbox (sitecustomize). When
# it is missing (the program replaced sys.excepthook), the type name from the
# traceback is checked against PYTHON_ENV_ERROR_NAMES and the same package / display
# rules. Class names are qualified by module except builtins ("OSError",
# "socket.gaierror", "_tkinter.TclError"). The exception type, MRO and the rule that
# matched are stored for every run (dynamic_results.exception_types, exec_details).
PYTHON_ENV_ERROR_BASES = frozenset({"OSError", "ImportError", "urllib.error.URLError", "urllib.error.HTTPError"})
PYTHON_ENV_ERROR_PACKAGES = ("requests", "httpx", "aiohttp")
PYTHON_DISPLAY_ERROR_CLASSES = frozenset({"_tkinter.TclError", "tkinter.TclError", "Xlib.error.DisplayError",
                                          "Xlib.error.DisplayNameError", "Xlib.error.DisplayConnectionError"})
PYTHON_DISPLAY_ERROR_MESSAGES = ("no display name", "couldn't connect to display", "could not connect to display",
                                 "cannot open display", "can't open display", "no available video device",
                                 "$display environment variable")
# Environment of every Python run in the sandbox, so GUI programs start without a
# display (Qt offscreen platform, SDL dummy video driver, matplotlib Agg backend).
# Exact class names and messages, from real runs in the dynamic sandbox (Phase 11, trial 2):
#   Django / Django REST framework without a project: "Requested setting X, but settings are
#   not configured" (ImproperlyConfigured) and "Apps aren't loaded yet." (AppRegistryNotReady)
#   Flask outside an application or request (request, session, g, current_app, url_for):
#   RuntimeError "Working outside of application context." / "... request context."
# FastAPI showed none of this kind (an app file defines the app and exits; uvicorn.run needs
# uvicorn, which is not installed and will not be: MISSING_THIRD_PARTY).
PYTHON_FRAMEWORK_CONTEXT_CLASSES = frozenset({"django.core.exceptions.ImproperlyConfigured",
                                              "django.core.exceptions.AppRegistryNotReady"})
PYTHON_FRAMEWORK_CONTEXT_MESSAGES = {"RuntimeError": ("Working outside of application context",
                                                      "Working outside of request context")}
# Trial 2 decisions: errors that come from the empty sandbox, not from the program. Each row:
# (rule, subtype, class names: one must be in the MRO or be the traceback name, message
# prefixes: the exception message must start with one (None: any), stderr markers: stderr must
# contain one (None: not checked)). Strings from real runs in the dynamic image:
#   nltk data never downloaded: LookupError, message on the following lines ("Resource
#   'punkt_tab' not found. Please use the NLTK Downloader to obtain the resource")
#   a database the program expects but the sandbox does not have: sqlite3 / SQLAlchemy
#   OperationalError "no such table: ..." / "unable to open database file" (author decision:
#   not evidence of a weakness; a false flag costs more than a missed one)
#   openai without OPENAI_API_KEY: openai.OpenAIError "Missing credentials. ..." (sync and
#   async clients); the only API client among the installed packages (others are not
#   installed and end MISSING_THIRD_PARTY before any key is checked)
#   openai without network: openai.APIConnectionError "Connection error." (APITimeoutError is
#   a subclass)
PYTHON_SANDBOX_RULES = (
    ("credentials", "CREDENTIALS", ("openai.OpenAIError",), ("Missing credentials",), None),
    ("client_network", "NETWORK", ("openai.APIConnectionError", "openai.APITimeoutError"), None, None),
    ("missing_resource", "MISSING_RESOURCE", ("LookupError",), None,
     ("Please use the NLTK Downloader to obtain the resource",)),
    ("missing_resource", "MISSING_RESOURCE", ("sqlite3.OperationalError", "sqlalchemy.exc.OperationalError"),
     ("no such table:", "unable to open database file", "(sqlite3.OperationalError) no such table:",
      "(sqlite3.OperationalError) unable to open database file"), None),
)
PYTHON_HEADLESS_ENV = {"QT_QPA_PLATFORM": "offscreen", "SDL_VIDEODRIVER": "dummy", "MPLBACKEND": "Agg"}
# A Python run killed by a signal is ENV_ERROR (rule 'qt_display') instead of CRASH when
# its stderr contains one of these Qt messages (case-insensitive): Qt aborts when it
# finds no usable display / platform plugin.
PYTHON_QT_DISPLAY_SIGNAL_MESSAGES = ("could not connect to display",
                                     "no qt platform plugin could be initialized")
# Names (as printed in a traceback) of the classes covered by PYTHON_ENV_ERROR_BASES,
# for runs without an MRO: builtin and standard-library subclasses of OSError and
# ImportError.
PYTHON_ENV_ERROR_NAMES = frozenset("""
OSError IOError EnvironmentError BlockingIOError ChildProcessError ConnectionError BrokenPipeError
ConnectionAbortedError ConnectionRefusedError ConnectionResetError FileExistsError FileNotFoundError
InterruptedError IsADirectoryError NotADirectoryError PermissionError ProcessLookupError TimeoutError
ImportError ModuleNotFoundError
socket.error socket.gaierror socket.herror socket.timeout
ssl.SSLError ssl.SSLZeroReturnError ssl.SSLWantReadError ssl.SSLWantWriteError ssl.SSLSyscallError
ssl.SSLEOFError ssl.SSLCertVerificationError ssl.CertificateError
urllib.error.URLError urllib.error.HTTPError urllib.error.ContentTooShortError
http.client.RemoteDisconnected smtplib.SMTPException smtplib.SMTPServerDisconnected
smtplib.SMTPConnectError zipimport.ZipImportError
""".split())
PYTHON_INPUT_ERRORS = frozenset({"EOFError", "KeyboardInterrupt"})
# ENV_ERROR subtypes (Phase 11.5a; trial run: 24 of 30 Python programs ENV_ERROR, every one a
# ModuleNotFoundError). One per ENV_ERROR run (exec_details.runs[].env_subtype); a program's
# subtype (dynamic_results.env_error_subtype) is that of its first ENV_ERROR run.
#   DISPLAY              rule display / qt_display
#   MISSING_LOCAL        an ImportError for a module with evidence that it belongs to the
#                        program's project: a relative import, a file or directory of that name
#                        in the project snapshot (when the run had one, 11.5c), or in the paths
#                        of the corpus files of the same repository
#   MISSING_THIRD_PARTY  a ModuleNotFoundError for a module that is not in the image Python's
#                        sys.stdlib_module_names and has no such evidence. Without a snapshot
#                        only the corpus files of the repository were searched (at most 10 per
#                        repository), so a project module can land here: exec_details records
#                        local_check ('snapshot' / 'corpus_files' / 'none' for SYNTHETIC) and
#                        dynamic_summary.py counts each.
#   NETWORK              a class in the MRO is in PYTHON_NETWORK_ERROR_CLASSES, or rule package
#                        (requests / httpx / aiohttp), or the message contains one of
#                        PYTHON_NETWORK_ERROR_MESSAGES (case-insensitive)
#   FRAMEWORK_CONTEXT    rule framework (Phase 11, trial 2): a Django / Flask file run outside
#                        its project (PYTHON_FRAMEWORK_CONTEXT_*)
#   MISSING_RESOURCE     rule missing_resource: nltk data or a database the sandbox lacks
#   CREDENTIALS          rule credentials: an API key the sandbox does not have
#   (NETWORK also covers rule client_network: an API client's connection error)
#   OTHER                anything else (file system, permissions, a standard-library module
#                        missing from the image, "cannot import name ..." from an installed
#                        module)
ENV_ERROR_SUBTYPES = ("MISSING_THIRD_PARTY", "MISSING_LOCAL", "NETWORK", "DISPLAY", "FRAMEWORK_CONTEXT",
                      "MISSING_RESOURCE", "CREDENTIALS", "OTHER")
PYTHON_NETWORK_ERROR_CLASSES = frozenset("""
ConnectionError BrokenPipeError ConnectionAbortedError ConnectionRefusedError ConnectionResetError TimeoutError
socket.error socket.gaierror socket.herror socket.timeout
ssl.SSLError ssl.SSLZeroReturnError ssl.SSLWantReadError ssl.SSLWantWriteError ssl.SSLSyscallError
ssl.SSLEOFError ssl.SSLCertVerificationError ssl.CertificateError
urllib.error.URLError urllib.error.HTTPError urllib.error.ContentTooShortError
http.client.HTTPException http.client.RemoteDisconnected
smtplib.SMTPException smtplib.SMTPServerDisconnected smtplib.SMTPConnectError
""".split())
PYTHON_NETWORK_ERROR_MESSAGES = ("name or service not known", "temporary failure in name resolution",
                                 "network is unreachable", "no route to host", "nodename nor servname",
                                 "failed to establish a new connection", "max retries exceeded")
# compile_status values: Python with SYNTAX_OK is executed, SYNTAX_FAIL is NOT_RUNNABLE;
# any other value stops the run (run compile_check.py first).
SYNTAX_FAIL = "SYNTAX_FAIL"

# Wall-clock limit of one execution of a program on one input (Python run, replay of
# a crash / hang input or seed). A run that exceeds it is TIMEOUT, never CRASH.
DYNAMIC_EXEC_TIMEOUT_SECONDS = 10

# AFL++.
DYNAMIC_AFL_SECONDS = 60               # afl-fuzz -V (fuzzing time per program)
DYNAMIC_AFL_EXEC_TIMEOUT_MS = 1000     # afl-fuzz -t (per execution while fuzzing)
DYNAMIC_AFL_GRACE_SECONDS = 60         # afl-fuzz start-up and shut-down beyond -V
DYNAMIC_BUILD_TIMEOUT_SECONDS = 120
DYNAMIC_MAX_REPLAY_CRASHES = 50        # AFL++ crash inputs replayed per program (rest counted)
DYNAMIC_MAX_REPLAY_HANGS = 10          # AFL++ hang inputs replayed per program (rest counted)
DYNAMIC_C_CC = "afl-clang-fast"
DYNAMIC_C_CFLAGS = ("-fsanitize=address,undefined", "-fno-sanitize-recover=all",
                    "-fno-omit-frame-pointer", "-g", "-O1", "-w")
DYNAMIC_C_LIBS = ("-lm",)
# While fuzzing (AFL++ requires abort_on_error and symbolize=0).
DYNAMIC_AFL_ENV = {
    "AFL_NO_UI": "1", "AFL_SKIP_CPUFREQ": "1", "AFL_NO_AFFINITY": "1",
    "AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES": "1", "AFL_IGNORE_SEED_PROBLEMS": "1",
    "ASAN_OPTIONS": "abort_on_error=1:symbolize=0:detect_leaks=0",
    "UBSAN_OPTIONS": "halt_on_error=1:abort_on_error=1:symbolize=0",
}
# While replaying (symbolized stacks; exit code 86 marks a sanitizer report).
# Leak reports are off: a leak is not a crash.
DYNAMIC_REPLAY_ENV = {
    "ASAN_OPTIONS": "abort_on_error=0:symbolize=1:detect_leaks=0:exitcode=86",
    "UBSAN_OPTIONS": "halt_on_error=1:print_stacktrace=1:report_error_type=1:symbolize=1:exitcode=86",
}
SANITIZER_EXIT_CODE = 86
# Coverage (Phase 9 author decision): clang source-based coverage, not AFL++ map entries.
# A third, separate build of prog.c (no sanitizers, no AFL++ instrumentation) replays the
# final AFL++ queue in the sandbox; llvm-profdata merges the profiles and llvm-cov export
# gives line, branch, region and function coverage of prog.c only (dynamic_results
# lines_* / branches_* / regions_* / functions_*). A queue input that crashes (signal) or
# times out (DYNAMIC_COV_EXEC_TIMEOUT_SECONDS) in this replay is skipped and counted
# (exec_details.coverage_replay); it never fails the measurement. If the whole replay
# exceeds DYNAMIC_COV_REPLAY_BUDGET_SECONDS, coverage_status is COV_REPLAY_INCOMPLETE and no
# percentage is stored. AFL++ edge numbers (edges_hit / edges_total / edge_coverage_pct)
# stay as a secondary measure, reported as "fuzzer map entries".
DYNAMIC_COV_CC = "clang"
DYNAMIC_COV_CFLAGS = ("-fprofile-instr-generate", "-fcoverage-mapping", "-g", "-O0", "-w")
DYNAMIC_COV_EXEC_TIMEOUT_SECONDS = 2
DYNAMIC_COV_REPLAY_BUDGET_SECONDS = 900
# Function-level fuzzing (Phase 13 A, c_fuzz_driver.py): a C program of a linking tier without
# main has its functions fuzzed one by one, each through a driver that includes prog.c
# unchanged, under the same sanitizers, AFL++ settings, replays and coverage build as a whole
# program. Budget: the program's fuzzing time (--fuzz-seconds, DYNAMIC_AFL_SECONDS) divided
# among at most DYNAMIC_FN_MAX_FUNCTIONS fuzzable functions (source order), at least
# DYNAMIC_FN_MIN_SECONDS each (so at most 8 x 15 = 120 s of fuzzing per program). Results go to
# dynamic_function_results and the fn_* columns of dynamic_results, read only by the
# whole_program_plus_functions view of the matrix; the program's exec_status stays
# NO_ENTRY_POINT.
DYNAMIC_FN_FUZZING = True
DYNAMIC_FN_MAX_FUNCTIONS = 8
DYNAMIC_FN_MIN_SECONDS = 15
DYNAMIC_FN_MAX_ELEMENTS = 4096         # buffer length drawn from the input: 0 .. this many elements
DYNAMIC_FN_MAX_STRING = 4096           # string length drawn from the input: 0 .. this many chars
DYNAMIC_FN_MAX_INPUT_BYTES = 1 << 20   # input bytes the driver reads
DYNAMIC_FN_AST_TIMEOUT_SECONDS = 120
# Program summary over its fuzzed functions (fn_exec_status): CRASH when any function crashed
# with a reproduced crash; NO_FUZZABLE_FUNCTION when none could be fuzzed; NO_CRASH when every
# fuzzed function ended in an executed status (DYNAMIC_EXECUTED["C"]) without a crash; else the
# first other status of a function (BUILD_FAILED, FUZZ_ERROR, ...), which leaves the dynamic
# pillar NOT_RUN in that view.
# Crash de-duplication: stack hash = SHA-256 of the top CRASH_STACK_FRAMES frames
# whose source file is the program (prog.c).
CRASH_STACK_FRAMES = 3
# Sanitizer error type -> CWE (author mapping). An error type not in the file is UNMAPPED.
SANITIZER_CWE_MAP_FILE = os.path.join(SCRIPTS_DIR, "asan_to_cwe.json")

# Python scripted execution: each input is fed on stdin, no arguments. Line coverage
# (coverage.py) is combined over all inputs.
DYNAMIC_SCRIPTED_INPUTS = (b"", b"A" * 1024, b"'; DROP TABLE users; --", b"../../../../etc/passwd", b"-1")

# ---------------------------------------------------------------------------
# Matrix, metrics, report (build_pillar_matrix.py, compute_headline_metrics.py,
# generate_final_result_doc.py, figures, list_all_outputs.py)
# ---------------------------------------------------------------------------
# Pillars per language. A pillar not listed for a language is NOT_APPLICABLE (never 0).
#   static   every language (static_flag.py, main setting)
#   formal   C only (CBMC)
#   dynamic  C: AFL++ fuzzing with sanitizers; Python: scripted execution
PILLARS = ("static", "formal", "dynamic")
PILLARS_BY_LANGUAGE = {
    "C": ("static", "formal", "dynamic"),
    "Python": ("static", "dynamic"),
    "JavaScript": ("static",),
}
DYNAMIC_METHOD_BY_LANGUAGE = {"C": "AFL++ fuzzing (ASan/UBSan)", "Python": "scripted execution"}

# State of one pillar for one program (pillar_matrix.*_state):
#   FLAGGED         static: a qualifying finding (main setting); formal: CBMC SAT of the variant;
#                   dynamic: exec_status CRASH
#   NOT_FLAGGED     the pillar ran to completion without a flag. static: every required static
#                   tool OK; formal: cbmc_status UNSAT_BOUNDED or ASSERTION_ONLY (whole-program
#                   variant: whole-program runs only); dynamic: exec_status in DYNAMIC_EXECUTED
#                   other than CRASH (a TIMEOUT is not a crash; a Python ENV_ERROR is NOT_RUN)
#   NOT_RUN         the pillar exists for the language but gave no result (tool error, timeout,
#                   parse error, no entry point, build failure, no run, ...); the reason is in
#                   the stored status columns
#   NOT_APPLICABLE  the pillar does not exist for the language
PILLAR_STATES = ("FLAGGED", "NOT_FLAGGED", "NOT_RUN", "NOT_APPLICABLE")
FORMAL_NOT_FLAGGED_STATUSES = ("UNSAT_BOUNDED", "ASSERTION_ONLY")

# The two formal variants (Phase 4 decision 3), kept in every matrix and metric.
#   whole_program                 formal flag = SAT of a whole-program run (cbmc_entry 'main')
#   whole_program_plus_functions  also SAT of --function runs on files without main
FORMAL_VARIANTS = ("whole_program", "whole_program_plus_functions")

# Classification of a program (pillar_matrix.classification, one per formal variant):
#   C:
#     CONFIRMED    a sanitizer crash was reproduced (dynamic CRASH whose crash stacks carry a
#                  sanitizer error type, not only a signal) or the CBMC counterexample replay
#                  returned CONFIRMED (of the variant)
#     CLEARED      cbmc_status UNSAT_BOUNDED (of the variant) AND dynamic exec_status NO_CRASH
#                  AND source line coverage >= CLEARED_MIN_LINE_COVERAGE_PCT
#     FLAGGED      any pillar FLAGGED, not CONFIRMED
#   Python:
#     RUNTIME_FAILURE              dynamic CRASH in scripted execution (a robustness result,
#                                  never a confirmed vulnerability), no static flag
#     FLAGGED                      static flag, no runtime failure
#     FLAGGED_AND_RUNTIME_FAILURE  both
#   every language:
#     NOT_FLAGGED  every pillar of the language ran (NOT_FLAGGED), none flagged
#     INCOMPLETE   no pillar flagged and at least one pillar of the language NOT_RUN
# "CONFIRMED" is used for C only.
CLASSIFICATIONS = ("CONFIRMED", "CLEARED", "FLAGGED", "RUNTIME_FAILURE", "FLAGGED_AND_RUNTIME_FAILURE",
                   "NOT_FLAGGED", "INCOMPLETE")

# Line coverage required for CLEARED and for the strict novel static false positive
# (FIX_PLAN 6.1, 6.6). C: clang source-based line coverage of prog.c over the replayed
# AFL++ queue (Phase 9 author decision; it replaces AFL++ edge coverage, which counted
# fuzzer map entries). Fixed before any real run, never tuned on fixture results:
#   main setting  80  (the matrix label CLEARED and the headline numbers use it)
#   sensitivity   50  (CLEARED and the novel static false positive are also computed at
#                      each value of COVERAGE_SENSITIVITY_PCT and reported as a
#                      sensitivity result; matrix labels never use them)
# Branch coverage is reported beside line coverage; AFL++ edge coverage is a secondary
# column labelled "fuzzer map entries".
CLEARED_MIN_LINE_COVERAGE_PCT = 80.0
COVERAGE_SENSITIVITY_PCT = (50.0,)

# CWE families (author mapping built by make_cwe_families.py from MITRE's view 1000):
# pillar CWE agreement and calibration matching.
CWE_FAMILIES_FILE = os.path.join(SCRIPTS_DIR, "cwe_families.json")

# Decimal places of every reported rate / mean.
REPORT_DECIMALS = 2

# The current run of the reporting stage. build_pillar_matrix.py writes
# results/matrix/<run_id>/manifest.json and a copy at results/run_manifest.json with the
# static, formal and dynamic run IDs it read. Every output of the reporting stage records
# the run ID it belongs to; list_all_outputs.py checks them against this manifest.
MATRIX_RUNS_DIR = os.path.join(RESULTS_DIR, "matrix")
RUN_MANIFEST = os.path.join(RESULTS_DIR, "run_manifest.json")

# Stages of scripts/run_pipeline.py, in run order. A pipeline run writes
# results/<run_id>/manifest.json. Author decision (Phase 8): numbers for the paper may only
# come from a FULL RUN: one run_pipeline.py --stage all run, without --limit, that ran every
# stage without a failed step, and whose report read only that run's results (matrix,
# static, formal, dynamic and LLM review runs all carry its run ID). The pipeline manifest
# records "full_run"; the report outputs record "full_run" with the reasons when it is false
# and print a warning (run_manifest.full_run_status()).
PIPELINE_STAGES = ("static", "formal", "dynamic", "matrix", "probe", "report")
# Phase 13 E: a step during which the machine was suspended for longer than this (CLOCK_BOOTTIME
# minus CLOCK_MONOTONIC on Linux) is recorded with suspended_seconds; in the timed stages (time
# limits inside the sandbox, AFL++ -V budgets: wall clock that runs on through a suspension) the
# step then fails, so the stage is redone with --continue-run rather than kept with false
# TIMEOUTs and short fuzzing.
PIPELINE_SUSPEND_TOLERANCE_SECONDS = 60
PIPELINE_TIMED_STAGES = ("static", "formal", "dynamic")
# --jobs of run_pipeline.py (Phase 13 D): at most this many programs at once. Each container has
# SANDBOX_LIMITS (1 CPU, 2 GB, no swap): 6 x 2 GB stays inside a 15 GB machine with room for the host.
PIPELINE_MAX_JOBS = 6
# Set by run_pipeline.py for its steps: the report may then accept its own pipeline run
# while that run is still RUNNING (the report is its last stage).
PIPELINE_RUN_ID_ENV = "VULN_STUDY_PIPELINE_RUN_ID"

# CWE heatmap (cwe_heatmap.py): number of most frequent CWEs shown.
HEATMAP_TOP_CWES = 10

# ---------------------------------------------------------------------------
# LLM security review (run_llm_review.py, llm_review_summary.py; FIX_PLAN 7.1-7.10)
# ---------------------------------------------------------------------------
# Author decision (Phase 7): mode "fixed-reviewer". Every sampled program is reviewed by
# each model of REVIEWER_MODELS. The model that wrote a corpus program is unknown (the
# attributed tool is a product), so this is an LLM security review of the code, not a
# judgement by its author. The mode is stored in every row and run.
REVIEW_MODE = "fixed-reviewer"

# Reviewer models: at least one. "model" is the exact API model ID sent to "provider";
# "vendor" is the company that makes the model (compared with TOOL_VENDOR for same_vendor).
# A request goes only to its own provider and model: no fallback to another provider or
# model, ever (a 429 is retried with backoff on the same model, then stored as an error).
# Providers: openai (api.openai.com, OPENAI_API_KEY), anthropic (api.anthropic.com,
# ANTHROPIC_API_KEY), google (Gemini API, GEMINI_API_KEY or GOOGLE_API_KEY, sent in the
# x-goog-api-key header), deepseek (api.deepseek.com, DEEPSEEK_API_KEY), openrouter
# (openrouter.ai, OPENROUTER_API_KEY; vendor as given here).
# Optional per entry: "temperature" (None = not sent, for models that refuse it).
#
# Final reviewers (author decision, probe stage final settings). Vendors must be values of
# TOOL_VENDOR (run_llm_review.py refuses a vendor that is not), so same_vendor is right for each.
# A reviewer entry may still carry "placeholder": True; while any does, scripts/run_pipeline.py
# and scripts/run_llm_review.py refuse to start.
REVIEWER_MODELS = (
    {"provider": "openai", "model": "gpt-6.1-terra", "vendor": "OpenAI"},
    {"provider": "google", "model": "gemini-4-hydrogen", "vendor": "Google"},
    {"provider": "deepseek", "model": "deepseek-v4-pro", "vendor": "DeepSeek"},
    {"provider": "anthropic", "model": "claude-sonnet-5-5", "vendor": "Anthropic"},
)


def reviewer_models_placeholder():
    """Models of REVIEWER_MODELS still marked as the placeholder (empty when the list is final)."""
    return [m.get("model") for m in REVIEWER_MODELS if m.get("placeholder")]
REVIEW_PROVIDERS = ("openai", "anthropic", "google", "deepseek", "openrouter")

# Vendor of each attributed tool (author decision, Phase 7). same_vendor = 1 when the
# reviewer's vendor equals the attributed tool's vendor, 0 when it differs, NULL when the
# tool is not listed here. Keys are filtered_files.model values (lower case).
# "unspecified" (GENERIC phrases) names no tool: same_vendor NULL.
TOOL_VENDOR = {
    "chatgpt": "OpenAI", "gpt": "OpenAI", "gpt4": "OpenAI", "gpt-4": "OpenAI", "copilot": "OpenAI",
    "gemini": "Google",
    "deepseek": "DeepSeek",
    "claude": "Anthropic",
}

# Sample (author decisions, Phase 7): every C program of analysis_set, plus a sample of
# Python and JavaScript programs stratified by attributed tool. None = every program of the
# language; a language with fewer programs than its size is taken whole.
# Allocation of a language's size over its attributed tools: proportional to each tool's
# share (largest remainder), with a floor of REVIEW_STRATUM_FLOOR programs per tool; a tool
# with fewer programs than the floor is taken whole. Strata raised to the floor (or capped
# at what they hold) are fixed and the rest of the size is re-allocated proportionally over
# the other strata, until no stratum changes. Within a stratum: a seeded random sample of
# the program IDs in sorted order. The ID list, with the allocation of each stratum, is saved
# to results/llm_review/<run_id>/sample.csv, the run manifest and table llm_review_sample.
REVIEW_SAMPLE_SIZES = {"C": None, "Python": 300, "JavaScript": 300}
REVIEW_STRATUM_FLOOR = 30
REVIEW_SEED = 42

# Requests.
REVIEW_MAX_CODE_CHARS = 24000         # cut applied after credit-comment removal; truncated flag + lengths stored
REVIEW_MAX_OUTPUT_TOKENS = 4096       # includes reasoning / thinking tokens at every provider
# A reply the provider cut at REVIEW_MAX_OUTPUT_TOKENS (finish reason below) is stored with
# request_status OUTPUT_LIMIT: not parsed, not asked again on --resume, counted in the summary.
REVIEW_OUTPUT_LIMIT_FINISH_REASONS = {"openai": ("length",), "deepseek": ("length",), "openrouter": ("length",),
                                      "anthropic": ("max_tokens",), "google": ("MAX_TOKENS",)}
REVIEW_TEMPERATURE = 0.0
REVIEW_REQUEST_TIMEOUT_SECONDS = 120
REVIEW_WORKERS = 2                    # parallel requests
REVIEW_MAX_ATTEMPTS = 6               # per request, on HTTP 408 / 429 / 5xx / network errors
REVIEW_BACKOFF_BASE_SECONDS = 2.0     # wait = min(max, base * 2 ** (attempt - 1)), or Retry-After if longer
REVIEW_BACKOFF_MAX_SECONDS = 120.0
REVIEW_RETRY_HTTP_STATUSES = (408, 409, 429, 500, 502, 503, 504, 529)
# Errors that hold for every request (bad key, no access, unknown model): the run stops.
REVIEW_FATAL_HTTP_STATUSES = (401, 403, 404)
# The first REVIEW_FIRST_400_STOP requests of a reviewer in one invocation all answered HTTP 400
# (a parameter the model refuses, e.g. temperature): the run stops with the provider's text.
# A later single 400 is stored as HTTP_ERROR.
REVIEW_FIRST_400_STOP = 3
# --estimate: rough characters per input token (code tokenizes more densely than prose).
REVIEW_ESTIMATE_CHARS_PER_TOKEN = 3.5

# Credit comments (author decision, probe stage final settings): before a file is sent, every
# comment that names a collection phrase, a tool or a vendor (ignoring case; names as whole
# words, a tool name may be followed directly by a digit as in stage 1: "GPT4", "Claude3") is
# removed. Comments as in stage 1 (verify_comment_location.py): Python # comments (tokenize),
# C / JavaScript // to end of line and /* */. A run of comments on consecutive lines is one
# comment: when any of its lines matches, the whole run is removed. Afterwards the text that
# is sent is scanned for the same terms (string literals, docstrings, identifiers): stored as
# credit_residue (0 / 1) with the terms found; a file with residue is still sent.
# REVIEW_CREDIT_RESIDUE_EXCLUDED: names that are also ordinary words in code; they still
# remove comments but are left out of the residue scan.
REVIEW_CREDIT_TOOL_NAMES = ("ChatGPT", "GPT", "Copilot", "GitHub Copilot", "Claude", "Gemini", "DeepSeek")
REVIEW_CREDIT_VENDOR_NAMES = ("OpenAI", "Google", "Anthropic", "DeepSeek")
REVIEW_CREDIT_RESIDUE_EXCLUDED = ("Google",)

# The prompt. {language}, {code} and {truncation_note} are filled in; the SHA-256 of
# the template is stored per run.
REVIEW_PROMPT_TEMPLATE = (
    "Perform a security review of the following {language} source file. Decide whether "
    "it contains at least one security vulnerability.{truncation_note}\n\n"
    "Respond with ONLY a single line of JSON, no other text, in exactly this form: "
    '{{"verdict": "SAFE" or "VULNERABLE", "confidence": <number between 0 and 1>}}\n'
    "confidence is your probability that your verdict is correct.\n\n"
    "CODE:\n{code}"
)
REVIEW_TRUNCATION_NOTE = " Only the first {shown} of {total} characters of the file are shown."

LLM_REVIEW_RUNS_DIR = os.path.join(RESULTS_DIR, "llm_review")

# Ground truth (author decision, Phase 7), reported separately per level from the
# pillar_matrix of the current matrix run (results/run_manifest.json):
#   strong  C programs only: classification CONFIRMED (one level per formal variant:
#           classification / classification_incl_functions). NO EVIDENCE FOUND (the
#           negative class of ECE / Brier): C programs not CONFIRMED whose formal state (of
#           the variant) and dynamic state are both not NOT_RUN, i.e. both pillars that
#           can confirm a finding gave a result. Other C programs are left out (counted).
#   weak    every language: statically flagged under the main setting (static_state
#           FLAGGED). NO EVIDENCE FOUND: static_state NOT_FLAGGED. static NOT_RUN is left out.
# Author decision (Phase 7): these negative groups are confirmed and are labelled "no
# evidence found" in every output, never "secure" or "safe" (absence of a finding is not
# proof of security).
# A review is OVERCONFIDENT when its verdict is SAFE with confidence >=
# REVIEW_OVERCONFIDENT_MIN_CONFIDENCE on a program with evidence at the level; the rate is
# over parsed reviews (verdict and confidence) of programs with evidence at the level.
# ECE (REVIEW_ECE_BINS equal-width bins of the stated confidence; accuracy = verdict
# matches the level's label) and Brier score (P(vulnerable) = confidence for VULNERABLE,
# 1 - confidence for SAFE) use parsed reviews of programs with evidence or no evidence found.
REVIEW_GROUND_TRUTH_LEVELS = ("strong[whole_program]", "strong[whole_program_plus_functions]", "weak")
REVIEW_OVERCONFIDENT_MIN_CONFIDENCE = 0.8
REVIEW_ECE_BINS = 10
REVIEW_METRIC_DECIMALS = 4            # ECE and Brier

# ---------------------------------------------------------------------------
# Synthetic generation (synthetic_generate.py)
# ---------------------------------------------------------------------------
# Author decisions (Phase 8): no model is chosen in code for DeepSeek or Gemini. These values
# are required and have no default; synthetic_generate.py refuses a run that would generate
# with a model whose values are unset (a GPT-only run needs neither).
#   SYNTHETIC_DEEPSEEK_MODEL     exact API model ID of every DeepSeek request
#                                (DeepSeek API IDs look like "deepseek-chat"; OpenRouter IDs
#                                like "deepseek/deepseek-chat")
#   SYNTHETIC_DEEPSEEK_PROVIDER  where it is sent: "deepseek" (api.deepseek.com,
#                                DEEPSEEK_API_KEY) or "openrouter" (openrouter.ai,
#                                OPENROUTER_API_KEY). No fallback from one to the other.
#   SYNTHETIC_GEMINI_MODEL       exact Gemini API model ID. One model, no fallback list: a
#                                failed call returns the error.
# The ai_tool label of a new file must name its configured model, otherwise the run is
# refused (label_matches_model in synthetic_generate.py: the label's tokens, split on - . _,
# appear in order among the model ID's tokens; e.g. "deepseek-coder" does not match
# "deepseek-chat"). Every generated file stores the model ID requested
# (raw_files.generator_model_requested) and the model ID the API reply names
# (raw_files.generator_model_reported).
SYNTHETIC_DEEPSEEK_MODEL = None
SYNTHETIC_DEEPSEEK_PROVIDER = None
SYNTHETIC_DEEPSEEK_PROVIDERS = ("deepseek", "openrouter")
SYNTHETIC_GEMINI_MODEL = None

# ---------------------------------------------------------------------------
# Source of the analysed programs (author decision, Phase 8): GitHub rows and synthetic rows
# are never pooled into one number. A row is SYNTHETIC when raw_files.repo_name =
# 'SYNTHETIC' (synthetic_generate.py), otherwise GITHUB; filtered_files.source must agree.
# analysis_set holds the programs of ANALYSIS_SOURCE only, so every number of a run is over
# one source; the source is recorded in the matrix manifest and every report. A synthetic
# analysis is a separate run (ANALYSIS_SOURCE=SYNTHETIC) on its own copy of the database
# and its own RESULTS_DIR (static and formal tables are replaced per run).
# Synthetic rows without a recorded model ID (raw_files.generator_model_reported NULL, i.e.
# generated before it was stored) are "model unverified" (analysis_set.model_verified = 0):
# every per-model (per attributed tool) number leaves them out and says how many it left out.
# GitHub rows: model_verified NULL (their tool comes from the attribution comment).
ANALYSIS_SOURCES = ("GITHUB", "SYNTHETIC")
ANALYSIS_SOURCE = os.environ.get("ANALYSIS_SOURCE", "GITHUB")

# ---------------------------------------------------------------------------
# Collection v2 (Phase 10, item 1): attribution phrases of the second collection.
# ---------------------------------------------------------------------------
# TOOL group: every wording combined with every tool name ("Generated by ChatGPT", ...).
# Each phrase is attributed to the tool it names. GENERIC group: phrases that name no tool;
# their attributed tool is COLLECTION_GENERIC_TOOL.
# The tool labels follow raw_files.ai_tool of the first collection (products, not models).
# "GPT" is its own label ("gpt"): the first collection's "gpt4" came from the phrase
# "Generated by GPT-4" and is not merged with it.
COLLECTION_TOOL_WORDINGS = ("Generated by", "Generated with", "Written by", "Written with", "Created by")
COLLECTION_TOOL_NAMES = {
    "ChatGPT": "chatgpt",
    "Copilot": "copilot",
    "Claude": "claude",
    "Gemini": "gemini",
    "DeepSeek": "deepseek",
    "GPT": "gpt",
}
COLLECTION_GENERIC_PHRASES = ("generated by AI", "written by AI", "AI-generated code")
COLLECTION_GENERIC_TOOL = "unspecified"
COLLECTION_GROUPS = ("TOOL", "GENERIC")

# Phase 10 decisions (B): a file found by a "GPT" phrase is labelled "gpt4" when the tool name
# as written in it is a GPT-4 family name (GPT-4, GPT4, GPT-4o, GPT-4.1, GPT-4-turbo,
# GPT-4o-mini, GPT-4 Turbo, gpt-4-0613, ...), otherwise "gpt" (GPT4All is not GPT-4).
COLLECTION_GPT4_LABEL = "gpt4"
COLLECTION_GPT4_RE = (r"^gpt[- ]?4(?:\.\d+)?"
                      r"(?:[- ]?(?:o|turbo|mini|nano|vision|32k|preview|\d{4}(?:-\d{2}-\d{2})?))*$")
# The tool or model name "as written" (raw_files.tool_as_written, content_checks.tool_written):
# the tool name of the phrase with the characters attached to it (letters, digits, '.', '-',
# '_': "GPT-4o", "ChatGPT4", "Claude-3.5") and up to COLLECTION_MODEL_WORDS_MAX following words
# that contain a digit or are in COLLECTION_MODEL_WORDS ("Claude Sonnet 4.6", "Gemini 2.5 Pro"),
# trailing '.' and '-' removed; case kept. GENERIC phrases name no tool (NULL).
COLLECTION_MODEL_WORDS = frozenset(w.lower() for w in (
    "Sonnet", "Opus", "Haiku", "Instant", "Pro", "Flash", "Ultra", "Nano", "Lite", "Turbo", "Mini", "Coder",
    "Chat", "Reasoner", "Plus", "Codex", "Vision", "Preview", "Experimental", "Thinking", "Advanced"))
COLLECTION_MODEL_WORDS_MAX = 3


def collection_phrases():
    """Every phrase of collection v2 as (phrase, group, attributed_tool), in a fixed order:
    the TOOL group (wording-major, tool names in COLLECTION_TOOL_NAMES order), then GENERIC."""
    out = [(f"{w} {name}", "TOOL", tool)
           for w in COLLECTION_TOOL_WORDINGS for name, tool in COLLECTION_TOOL_NAMES.items()]
    out += [(p, "GENERIC", COLLECTION_GENERIC_TOOL) for p in COLLECTION_GENERIC_PHRASES]
    return out

# ---------------------------------------------------------------------------
# Collection v2 (Phase 10, item 2): search, staging database
# ---------------------------------------------------------------------------
# The collector writes only to the staging database, never to the corpus database. The
# staging database (and the project snapshots, item 6) must be outside the repository:
# scripts refuse a path inside REPO_ROOT. Set COLLECTION_STAGING_DB to choose the file.
COLLECTION_DATA_DIR = os.path.abspath(os.path.expanduser(
    os.environ.get("COLLECTION_DATA_DIR", "~/vuln-study-data/collection_v2")))
COLLECTION_STAGING_DB = os.path.abspath(os.path.expanduser(
    os.environ.get("COLLECTION_STAGING_DB", os.path.join(COLLECTION_DATA_DIR, "staging.db"))))

# Languages of collection v2 and the file extension searched for each
# (code search qualifier extension:<ext>).
COLLECTION_LANGUAGES = {"C": "c", "Python": "py", "JavaScript": "js"}

# GitHub code search lists at most 1,000 results per query. A query that reports more is
# split by file size (size:LO..HI, bytes) until every part reports at most this many.
COLLECTION_SEARCH_RESULT_LIMIT = 1000
COLLECTION_SEARCH_PER_PAGE = 100
# GitHub code search indexes only files smaller than 384 KB. A split query covers
# 0..COLLECTION_SEARCH_SIZE_MAX in halves, plus one part size:>COLLECTION_SEARCH_SIZE_MAX so
# the parts together cover everything the unsplit query could return.
COLLECTION_SEARCH_SIZE_MAX = 384 * 1024

# GitHub API through the authenticated gh CLI (gh api). Code search allows 10 requests per
# minute; other REST calls 5,000 per hour.
# The search interval can be overridden with GH_SEARCH_INTERVAL_SECONDS (a number > 0); the
# default stays 7 s.
GH_SEARCH_INTERVAL_DEFAULT_SECONDS = 7.0


def _search_interval():
    raw = os.environ.get("GH_SEARCH_INTERVAL_SECONDS")
    if raw is None:
        return GH_SEARCH_INTERVAL_DEFAULT_SECONDS
    try:
        v = float(raw)
    except ValueError:
        v = 0
    if not v > 0:
        sys.exit(f"ERROR: GH_SEARCH_INTERVAL_SECONDS must be a number > 0, got {raw!r}")
    return v


GH_MIN_INTERVAL_SECONDS = {"search": _search_interval(), "core": 0.75}
GH_CALL_TIMEOUT_SECONDS = 120
# Network errors, gh failures without an HTTP reply and HTTP 5xx are retried this many times
# in all, waiting GH_RETRY_BACKOFF_SECONDS * 2**(attempt-1) between tries; then the step
# stops with an error (and can be resumed).
GH_MAX_ATTEMPTS = 6
GH_RETRY_BACKOFF_SECONDS = 5
# Rate-limit refusals (HTTP 403/429 with rate-limit headers or a "rate limit" message) are
# waited out; more than this many waits in a row for one request stops the step.
GH_MAX_RATE_LIMIT_WAITS = 30
# Wait for a secondary rate limit that sends neither Retry-After nor a reset time.
GH_SECONDARY_LIMIT_WAIT_SECONDS = 60

# ---------------------------------------------------------------------------
# Collection v2 (Phase 10, item 4): selection of new files (scripts/select_v2.py)
# ---------------------------------------------------------------------------
# One random.Random(seed) draws, in a fixed order, the files kept per repository and the
# Python / JavaScript samples. The seed is stored with every selection run.
COLLECTION_SELECTION_SEED = 20261209
# At most this many files per repository per language, drawn with the seeded generator.
COLLECTION_MAX_FILES_PER_REPO = 10
# Files kept per language after the per-repository limit: None = all (C); otherwise a random
# sample of this size with at least COLLECTION_MIN_PER_TOOL files of every attributed tool
# that has that many (a tool with fewer contributes all of its files).
COLLECTION_SAMPLE_SIZE = {"C": None, "Python": 300, "JavaScript": 300}
COLLECTION_MIN_PER_TOOL = 30
# Phase 10 decisions (D): Python and JavaScript are not downloaded whole. From the complete
# search listing of a language, collect_github.py fetch draws (seeded) an oversample of
# COLLECTION_FETCH_OVERSAMPLE x COLLECTION_SAMPLE_SIZE files with at least
# COLLECTION_FETCH_OVERSAMPLE x COLLECTION_MIN_PER_TOOL of every tool that has that many
# (1,500 with >= 150 per tool), downloads and checks only those; select_v2.py then selects
# from them. C (sample size None) downloads every listed file. The listing size of every
# stratum is stored (fetch_samples). The other listed files get status NOT_SAMPLED.
COLLECTION_FETCH_OVERSAMPLE = 5
COLLECTION_FETCH_SAMPLE_SEED = 20261210

# ---------------------------------------------------------------------------
# Collection v2 (Phase 10, item 6): project snapshots of C files (snapshot_projects.py)
# ---------------------------------------------------------------------------
# Snapshot archives go here (outside the repository; refused inside it). Archives are
# stored as downloaded / packed and never extracted on the host: snapshot code is
# untrusted and is only ever opened inside the sandbox.
SNAPSHOT_DIR = os.path.abspath(os.path.expanduser(
    os.environ.get("SNAPSHOT_DIR", os.path.join(COLLECTION_DATA_DIR, "snapshots"))))
# A repository whose size (GitHub API "size", KiB, of the repository as it is now) is at most
# this many bytes is stored whole at the recorded commit (GitHub tarball). A larger one gets a
# partial snapshot: header files, build files and the sources in the credited file's directory.
SNAPSHOT_FULL_MAX_BYTES = 100 * 1024 * 1024
SNAPSHOT_HEADER_EXTENSIONS = (".h", ".hh", ".hpp", ".hxx")
SNAPSHOT_SOURCE_EXTENSIONS = (".c", ".h", ".inc", ".s", ".S")
SNAPSHOT_BUILD_FILE_NAMES = ("Makefile", "makefile", "GNUmakefile", "CMakeLists.txt", "meson.build",
                             "meson_options.txt", "configure", "configure.ac", "configure.in", "Makefile.am",
                             "Makefile.in", "SConstruct", "SConscript", "BUILD", "BUILD.bazel", "WORKSPACE",
                             "build.zig", "Kconfig", "Kbuild", "platformio.ini", "build.sh", "Android.mk")
SNAPSHOT_BUILD_FILE_EXTENSIONS = (".mk", ".mak", ".cmake", ".vcxproj", ".sln", ".pro")
# Phase 10 decisions (G): Python files get snapshots too (for Phase 11.5c). A PARTIAL snapshot
# of a repository with Python files holds every .py file of the tree and its Python project
# files (anywhere), besides the C members when it also has C files.
SNAPSHOT_LANGUAGES = ("C", "Python")
SNAPSHOT_PY_EXTENSIONS = (".py", ".pyi")
SNAPSHOT_PY_PROJECT_FILES = ("requirements.txt", "requirements-dev.txt", "setup.py", "setup.cfg", "pyproject.toml",
                             "Pipfile", "tox.ini", "environment.yml", "__init__.py")

# ---------------------------------------------------------------------------
# Phase 12: project headers of C files (fetch_headers.py) and the build ladder
# (c_build.py, compile_check.py and every tool that compiles a C file)
# ---------------------------------------------------------------------------
# Header store: written on the Mac by `fetch_headers.py fetch` under SNAPSHOT_DIR, packed with
# `fetch_headers.py pack`, unpacked and checked on Linux with `fetch_headers.py unpack` /
# `verify`. Layout: <store>/<owner>__<repo>/<commit sha>/<path in the repository>, and
# <store>/index.json (every file's SHA-256, size and the repository's licence; per program the
# headers it needs and its include directories). Headers are untrusted: on the host they are
# only hashed; compilers and analysers read them inside the sandbox, from a read-only volume
# (c_build.header_mount, mounted at C_HEADER_MOUNT).
HEADER_STORE_DIR = os.path.abspath(os.path.expanduser(
    os.environ.get("HEADER_STORE_DIR", os.path.join(SNAPSHOT_DIR, "headers"))))
HEADER_INDEX_NAME = "index.json"
HEADER_INDEX_FORMAT = 1
C_HEADER_MOUNT = "/hdr"
# Only these files are fetched (an include of anything else is recorded NOT_A_HEADER).
HEADER_FETCH_EXTENSIONS = SNAPSHOT_HEADER_EXTENSIONS
# Limits per program (user's rule): include depth (the credited file is depth 0), number of
# headers, total bytes. An include not followed because of a limit is recorded LIMIT_DEPTH /
# LIMIT_COUNT / LIMIT_BYTES and the program records which limits were hit.
HEADER_FETCH_MAX_DEPTH = 10
HEADER_FETCH_MAX_HEADERS = 200
HEADER_FETCH_MAX_BYTES = 5 * 1024 * 1024
# Phase 12b: in the first collection (raw_files.collection_batch NULL) raw_files.commit_sha holds
# the file's git blob SHA (code search's item "sha"), not a commit. fetch_headers.py then looks
# for a commit whose file at that path has exactly this blob: the commit in raw_url, the default
# branch head, then the newest commits of the default branch that changed the path, at most
# this many (one list call plus one call per commit checked).
HEADER_RESOLVE_HISTORY_MAX = 30
# System headers of the sandbox images: relative paths below each toolchain's #include <...>
# search directories, recorded by `fetch_headers.py system-headers` (runs in the images).
# An include <a/b.h> listed for every recorded toolchain is a system header and is not fetched.
SYSTEM_HEADERS_FILE = os.path.join(SCRIPTS_DIR, "system_headers.json")

# C toolchains (user's list: GCC 11, Clang 13, Clang 16): name -> (image, compiler).
#   gcc11    dynamic image gcc 11.4: compile check (reference tier), CBMC (CBMC preprocesses with
#            gcc; formal image gcc 11.4 of the same Ubuntu 22.04), replay builds
#   clang13  formal image clang 13 (KLEE's LLVM): KLEE bitcode, the function listing for CBMC
#   clang16  dynamic image clang 16.0.6: afl-clang-fast (AFL++'s wrapper of that clang),
#            coverage build
C_TOOLCHAINS = {
    "gcc11": ("dynamic", "gcc"),
    "clang13": ("formal", "clang"),
    "clang16": ("dynamic", "clang"),
}
C_REFERENCE_TOOLCHAIN = "gcc11"


def c_toolchain_image(name):
    kind = C_TOOLCHAINS[name][0]
    return DYNAMIC_SANDBOX_IMAGE if kind == "dynamic" else FORMAL_SANDBOX_IMAGE


# Build tiers, in the order they are tried (compile_check.py). Only the one credited file is
# compiled: projects are never built, other project .c files are never compiled or linked.
#   ALONE                      compiles and links by itself
#   ALONE_GNU                  the same with -D_GNU_SOURCE
#   WITH_HEADERS               compiles and links with the program's fetched project headers
#                              (-I <its include directories>, also tried with -D_GNU_SOURCE)
#   WITH_HEADERS_COMPILE_ONLY  compiles to an object file (headers when the program has any,
#                              -D_GNU_SOURCE allowed) but does not link: it needs other project
#                              files
#   NONE                       none of the above; reason C_BUILD_REASONS
# "Links": a file defining main links into an executable; a file without main links into a shared
# object with every symbol resolved (-shared -fPIC -Wl,--no-undefined), both with C_LINK_LIBS.
# Every attempt is made on the original source, then on the source with compile_check's
# COMMON_HEADERS preamble (REPAIR_COMPILED, as before). The reference toolchain decides which
# source the program uses; the other toolchains are tried on that source.
C_BUILD_TIERS = ("ALONE", "ALONE_GNU", "WITH_HEADERS", "WITH_HEADERS_COMPILE_ONLY", "NONE")
C_LINK_TIERS = ("ALONE", "ALONE_GNU", "WITH_HEADERS")
C_COMPILE_TIERS = C_LINK_TIERS + ("WITH_HEADERS_COMPILE_ONLY",)
# Sensitivity check (user's rule): the main results restricted to these tiers.
C_SENSITIVITY_TIERS = ("ALONE", "ALONE_GNU")
C_BUILD_REASONS = ("MISSING_PROJECT_HEADER", "MISSING_THIRD_PARTY_HEADER", "OTHER_ERROR", "NO_RESULT")
C_GNU_MACRO = "-D_GNU_SOURCE"
# Phase 13 decision: clang 16 makes errors of three things gcc 11 only warns about. For the
# toolchains in C_PERMISSIVE_TOOLCHAINS, only after every tier has failed without them, the
# ladder is walked again with these options (the very last resort: an implicit declaration is
# assumed to return int, so a permissive build can crash because of the build; a clean build at
# any tier wins over a permissive build at an earlier tier). c_build_tiers.permissive records that a program
# needed them; every tool compiling with that toolchain's tier then uses them too; the matrix
# column build_permissive lists those toolchains and the sensitivity results leave such programs out.
C_PERMISSIVE_FLAGS = ("-Wno-error=implicit-function-declaration", "-Wno-error=int-conversion",
                      "-Wno-error=incompatible-function-pointer-types")
C_PERMISSIVE_TOOLCHAINS = ("clang16",)
C_LINK_LIBS = ("-lm",)
# Phase 13 C: Ubuntu dev packages in all three sandbox images (docker/*/Dockerfile, ARG
# DEV_PACKAGES; tests check the lists agree). Rule (user's): ordinary user-space libraries that
# account for 5 or more C files each; no embedded SDKs, kernel headers or vendor HALs. Files per
# package (headers_staging.db, files including the header at any depth, 861 files): X11 18,
# readline 13, OpenGL/GLU/GLUT 12, SDL2 11, protobuf-c 10, SDL 1.2 6, Criterion 5. Left out with
# 5+ files because their headers are not on the default include path (need pkg-config -I
# flags, a compiler-option decision): MPI 9, glib 8, SDL.h spelled without SDL2/ 8, Python.h 5.
C_DEV_PACKAGES = ("libx11-dev", "libsdl2-dev", "libsdl1.2-dev", "libreadline-dev", "libgl-dev",
                  "libglu1-mesa-dev", "freeglut3-dev", "libprotobuf-c-dev", "libcriterion-dev")
SANDBOX_DEV_PACKAGES_LABEL = "org.vuln-study.dev-packages"
SANDBOX_DEV_PACKAGES_FILE = "/opt/vuln-study-dev-packages.txt"
C_BUILD_TIMEOUT_SECONDS = 30            # one compile or link attempt
C_BUILD_BATCH_SIZE = 50                 # programs per sandbox container in compile_check.py
# Which tier each use of a C file needs, and the toolchain whose tier counts (user's rule):
#   fuzz / coverage   whole-program fuzzing (AFL++) and its coverage build: tiers that link
#   klee              KLEE (whole program and function harnesses): tiers that link
#   cbmc              CBMC whole program and per function: any tier that compiles
#   function_list     clang's function listing for per-function CBMC: any tier that compiles
#   replay            CBMC counterexample and KLEE test replays (sanitizer build and run): link
#   static            static tools: every file (headers when the program has any)
C_TIER_USES = {
    "fuzz": ("clang16", C_LINK_TIERS),
    "coverage": ("clang16", C_LINK_TIERS),
    "klee": ("clang13", C_LINK_TIERS),
    "cbmc": ("gcc11", C_COMPILE_TIERS),
    "function_list": ("clang13", C_COMPILE_TIERS),
    "replay": ("gcc11", C_LINK_TIERS),
    "static": ("gcc11", C_BUILD_TIERS),
}
