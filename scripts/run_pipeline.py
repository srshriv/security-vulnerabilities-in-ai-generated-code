#!/usr/bin/env python3
"""
run_pipeline.py - the one runner of the analysis pipeline (FIX_PLAN 8.1, 8.2).

Stages, always run in this order (each step is a script of scripts/, run as a separate
process; the first step that exits non-zero stops the pipeline with exit status 1):

  static   run_static.py, static_summary.py
  formal   run_cbmc_batch.py, klee_runner.py, replay_cbmc.py, replay_klee.py, klee_seed_prep.py,
           formal_summary.py, run_calibration.py
  dynamic  run_dynamic.py (KLEE seeds of the formal run when present), dynamic_summary.py
  matrix   build_pillar_matrix.py (writes results/run_manifest.json)
  probe    run_llm_review.py, llm_review_summary.py (LLM security review, mode fixed-reviewer)
  report   compute_headline_metrics.py, kappa_report.py, final_corpus_table_pure.py,
           coverage_violin.py, upset_plot.py, cwe_heatmap.py, static_overlap.py,
           generate_final_result_doc.py, list_all_outputs.py

Full run (author decision, Phase 8): the manifest records "full_run": true only when
--stage all ran every stage in this one run, without --limit, every step succeeded, and the
report read only this run's results; otherwise false with "full_run_reasons". The report
scripts print a warning and write "full_run": false when they read a limited run or mixed
run IDs. Numbers for the paper may only come from a full run.

Every run gets one run ID (--run-id, default the UTC start time). The static, formal,
dynamic, matrix and probe runs it starts all carry that ID, and the pipeline writes
results/<run_id>/manifest.json: git commit, database SHA-256 (at start and at end), tool
versions, configuration, seed, start / end time, every step with its exit status, and
counts per stage. The manifest is rewritten after every step, so a failed run is recorded
too.

Before anything runs, the pipeline refuses to start (exit status 2, nothing run, each
problem printed with what to do) when:
  - the database is missing, or table final_labels is missing or empty
    (every stage needs the human attribution labels)
  - the analysis_set views are missing (scripts/build_analysis_set.py)
  - formal / dynamic: a program of analysis_set has no compile_status
    (scripts/compile_check.py), or the Docker sandbox image of the stage is not built
  - static: a required static tool is missing (run_static.py preflight)
  - probe: config.REVIEWER_MODELS still holds the placeholder, or an API key is missing
  - report: matplotlib / pandas are not installed
With --stage all every check applies.

--limit N is passed to every step that takes it (a smoke test). Every step then covers the
same programs: the first N of the analysis set per language, by program_id (run_scope.py,
Phase 11.7); C programs whose build tier does not allow a step are NOT_RUN there (config.C_TIER_USES), never replaced. The dynamic and probe runs
are then incomplete, the matrix reads this run's dynamic run (--dynamic-run) when the
dynamic stage ran in the same invocation, and the
headline metrics report the LLM review as NOT RUN (they read complete review runs only).

--sample N --seed S (Phase 13 D) is a trial like --limit N, but with N random programs per
language (run_scope.sampled_ids), the same in every step; the manifest records the scope, the
sample's collection batches and C build tiers, and any batch or tier of the analysis set the
sample lacks ("scope_gaps", also printed). Same N, S and analysis set: same programs.

Usage:
  python3 scripts/run_pipeline.py [--db PATH] [--stage all|STAGE[,STAGE...]]
                                  [--limit N | --sample N --seed S] [--run-id ID]
  python3 scripts/run_pipeline.py [--db PATH] --continue-run ID --stage NEXT[,NEXT...] [--jobs N]

--jobs N (Phase 13 D, default 1): programs CBMC, KLEE, the two replays and the dynamic stage
analyse at once (their --workers; the static stage keeps its own). Each program still runs in
its own container with config.SANDBOX_LIMITS (1 CPU, 2 GB), so N containers need N CPUs and up
to 2N GB; the results do not depend on the order programs finish in, but time-bounded tools
(AFL++ -V, CBMC and KLEE time limits) get less done when the machine is busy, so a different N
can move programs near a limit (TIMEOUT, coverage). The manifest records N; compare runs made
with the same N.

--continue-run (trial 2 decision): the next stages of a finished run, on this machine, under
the same run ID (e.g. probe,report on a Mac after static,formal,dynamic,matrix on Linux);
see continue_run(). The run is then a full run when all its parts together ran every stage.
"""
import argparse
import contextlib
import fcntl
import hashlib
import importlib.util
import json
import os
import platform
import sqlite3
import subprocess
import sys
import time
from datetime import datetime, timezone

import config
import run_scope
import sandbox

STAGES = config.PIPELINE_STAGES
# Sanitizer self-test results of the last preflight() ({stage: result}), for the manifest.
SELF_TESTS = {}
README = "README.md"


# ---------------------------------------------------------------- steps

def steps_for(stage, run_id, limit, seed_run=None, dynamic_run=None, redo=False, jobs=1):
    """[(script, [args])] of one stage. dynamic_run: the dynamic run the matrix must read
    instead of the newest complete one (an incomplete --limit run of this pipeline). redo
    (Phase 13 E): the stage is run again after an interruption; the LLM review then continues
    its own run (--run-id ID --resume-if-exists), keeping the answers it already has. jobs: programs analysed at once by
    CBMC, KLEE, the replays and the dynamic stage (their --workers; static keeps its own)."""
    lim = run_scope.args_of(limit)
    rid = ["--run-id", run_id]
    w = ["--workers", str(jobs)]
    if stage == "static":
        return [("run_static.py", rid + lim), ("static_summary.py", [])]
    if stage == "formal":
        return [("run_cbmc_batch.py", rid + lim + w), ("klee_runner.py", lim + w), ("replay_cbmc.py", lim + w),
                ("replay_klee.py", lim + w), ("klee_seed_prep.py", lim), ("formal_summary.py", []),
                ("run_calibration.py", rid)]
    if stage == "dynamic":
        seeds = ["--seed-run", seed_run] if seed_run else []
        return [("run_dynamic.py", rid + lim + seeds + w), ("dynamic_summary.py", rid)]
    if stage == "matrix":
        return [("build_pillar_matrix.py", rid + (["--dynamic-run", dynamic_run] if dynamic_run else []))]
    if stage == "probe":
        # redo: resume the review run, or start it when the earlier attempt stopped before it
        # began (e.g. the model check failed)
        review = rid + ["--resume-if-exists"] if redo else rid
        return [("run_llm_review.py", review + lim), ("llm_review_summary.py", rid)]
    if stage == "report":
        return [(s, []) for s in ("compute_headline_metrics.py", "kappa_report.py", "final_corpus_table_pure.py",
                                  "coverage_violin.py", "upset_plot.py", "cwe_heatmap.py", "static_overlap.py",
                                  "generate_final_result_doc.py", "list_all_outputs.py")]
    raise ValueError(stage)


def parse_stages(text):
    if text.strip() == "all":
        return list(STAGES)
    asked = [s.strip() for s in text.split(",") if s.strip()]
    unknown = [s for s in asked if s not in STAGES]
    if unknown or not asked:
        sys.exit(f"ERROR: unknown stage(s) {unknown or text!r}; choose 'all' or from {', '.join(STAGES)}.")
    return [s for s in STAGES if s in asked]


# ---------------------------------------------------------------- preflight (refusals)

def _tables(conn):
    return {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type IN ('table', 'view')")}


def preflight(db_path, stages):
    """[problem text] (empty when the pipeline may start). Each text says what to do."""
    problems = []
    if not os.path.isfile(db_path):
        return [f"Database not found: {db_path}. Give --db PATH or set CORPUS_DB."]
    conn = config.connect(db_path, read_only=True)
    try:
        have = _tables(conn)
        n_labels = conn.execute("SELECT COUNT(*) FROM final_labels").fetchone()[0] if "final_labels" in have else 0
        if not n_labels:
            problems.append(
                "Table final_labels is " + ("empty" if "final_labels" in have else "missing")
                + ": the human attribution labels are required by every stage. Finish the ratings, then run "
                  "'python3 scripts/migrate.py' (if not done) and 'python3 scripts/attrib.py finalize "
                  "--resolved disagreements.csv', then 'python3 scripts/build_analysis_set.py'. "
                  f"See '{README}' (Running on the real database).")
        elif config.ANALYSIS_SET not in have or config.ANALYSIS_SET_C not in have:
            problems.append("The analysis_set views are missing: run 'python3 scripts/build_analysis_set.py'.")
        else:
            languages = sorted(r[0] for r in conn.execute(f"SELECT DISTINCT language FROM {config.ANALYSIS_SET}"))
            if not languages:
                problems.append("analysis_set is empty: check final_labels and corpus_exclusions, then re-run "
                                "'python3 scripts/build_analysis_set.py'.")
            if {"formal", "dynamic"} & set(stages):
                n = conn.execute(f"SELECT COUNT(*) FROM {config.ANALYSIS_SET} "
                                 f"WHERE compile_status IS NULL").fetchone()[0]
                if n:
                    problems.append(f"{n} program(s) of analysis_set have no compile_status: run "
                                    f"'python3 scripts/compile_check.py' (in the dynamic sandbox), then "
                                    f"'python3 scripts/build_analysis_set.py'.")
                n = conn.execute(f"SELECT COUNT(*) FROM {config.ANALYSIS_SET} WHERE language = 'C' "
                                 f"AND build_tier IS NULL").fetchone()[0]
                if n:
                    problems.append(f"{n} C program(s) of analysis_set have no build tier (Phase 12): run "
                                    f"'python3 scripts/compile_check.py --recompute' with the header store, then "
                                    f"'python3 scripts/build_analysis_set.py'.")
            if "static" in stages and languages:
                problems += _static_tools_problems(languages)
    finally:
        conn.close()

    for stage, image, directory in (("formal", config.FORMAL_SANDBOX_IMAGE, "docker/formal"),
                                    ("dynamic", config.DYNAMIC_SANDBOX_IMAGE, "docker/dynamic")):
        if stage in stages:
            ok, reason = sandbox.check(image)
            if not ok:
                hint = "" if "docker build" in reason else f"; build the image with 'docker build -t {image} {directory}'"
                problems.append(f"The {stage} stage needs the Docker sandbox: {reason}{hint}. Docker must be running.")
                continue
            # Sanitizer start-up self-test (Linux fix 4a); the result goes into the manifest.
            res = SELF_TESTS[stage] = sandbox.sanitizer_self_test(stage)
            if not res["ok"]:
                problems.append(f"Sanitizer self-test of the {stage} stage failed in {image}: "
                                + (res["error"] or f"{res['failed']} of {res['starts']} starts of a trivial "
                                   f"{res['compiler']} sanitizer build failed (exit codes {res['exit_codes']}). "
                                   + config.SANITIZER_SELF_TEST_FIX))
    if "probe" in stages:
        problems += _probe_problems()
    if "report" in stages:
        missing = [m for m in ("matplotlib", "pandas") if importlib.util.find_spec(m) is None]
        if missing:
            problems.append(f"Python package(s) {', '.join(missing)} not installed (report stage): "
                            f"'pip install -r requirements.txt'.")
    return problems


def _static_tools_problems(languages):
    import run_static
    try:
        run_static.preflight(languages)
    except SystemExit as e:
        detail = str(e.code).split("\n", 1)[-1].strip()
        return [f"Static tool(s) missing or broken: {detail}. Install them (see '{README}', Install); "
                f"for ESLint run 'npm ci'."]
    return []


def _probe_problems():
    out = []
    placeholder = config.reviewer_models_placeholder()
    if placeholder:
        out.append(f"config.REVIEWER_MODELS still holds the placeholder ({', '.join(placeholder)}). Edit "
                   f"scripts/config.py: replace the list with the final reviewer models (exact API model IDs) and "
                   f"delete the \"placeholder\" key.")
    if importlib.util.find_spec("requests") is None or importlib.util.find_spec("dotenv") is None:
        return out + ["Python packages requests / python-dotenv not installed (probe stage): "
                      "'pip install -r requirements.txt'."]
    from dotenv import load_dotenv
    import run_llm_review
    load_dotenv(os.path.join(config.REPO_ROOT, ".env"))
    missing = sorted({f"{m.get('provider')} ({' or '.join(run_llm_review.API_KEY_VARS[m['provider']])})"
                      for m in config.REVIEWER_MODELS
                      if m.get("provider") in run_llm_review.API_KEY_VARS
                      and not run_llm_review.api_key(m["provider"])})
    if missing:
        out.append(f"API key missing for: {', '.join(missing)}. Put it in the environment or in <repo>/.env.")
    return out


# ---------------------------------------------------------------- manifest (8.2)

def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def file_sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def git_state():
    def git(*args):
        r = subprocess.run(["git", "-C", config.REPO_ROOT] + list(args), capture_output=True, text=True, timeout=60)
        if r.returncode != 0:
            raise RuntimeError(r.stderr.strip() or f"git {' '.join(args)} failed")
        return r.stdout.strip()
    try:
        return {"commit": git("rev-parse", "HEAD"), "branch": git("rev-parse", "--abbrev-ref", "HEAD"),
                "dirty": bool(git("status", "--porcelain"))}
    except (OSError, RuntimeError, subprocess.TimeoutExpired) as e:
        return {"commit": None, "error": str(e)}


def _first_line(cmd):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    except FileNotFoundError:
        return "NOT FOUND"
    except subprocess.TimeoutExpired:
        return "TIMEOUT"
    text = (r.stdout.strip() or r.stderr.strip())
    if r.returncode != 0:
        return f"ERROR (exit {r.returncode}): {text[:200]}"
    return text.splitlines()[0] if text else "NO OUTPUT"


def machine():
    """The computer a stage ran on (recorded so a run continued elsewhere says so)."""
    return {"hostname": platform.node(), "system": platform.system(), "release": platform.release(),
            "arch": platform.machine()}


def host_tool_versions():
    """Versions of the tools that run on the host. Tools inside the sandbox images are
    recorded per image below and in each stage's own manifest."""
    eslint = os.path.join(config.REPO_ROOT, "node_modules", ".bin", "eslint")
    out = {"python": sys.version.split()[0], "platform": platform.platform(), "sqlite": sqlite3.sqlite_version,
           "machine": machine()}
    for name, cmd in (("bandit", ["bandit", "--version"]), ("flawfinder", ["flawfinder", "--version"]),
                      ("semgrep", ["semgrep", "--version"]), ("codeql", ["codeql", "version", "--format=terse"]),
                      ("node", ["node", "--version"]), ("eslint", [eslint, "--version"]),
                      ("docker", ["docker", "--version"])):
        out[name] = _first_line(cmd)
    return out


def image_versions(stages):
    out = {}
    for stage, image in (("formal", config.FORMAL_SANDBOX_IMAGE), ("dynamic", config.DYNAMIC_SANDBOX_IMAGE),
                         ("static", config.STATIC_C_SANDBOX_IMAGE)):
        if stage in stages:
            info = sandbox.image_info(image) or {}
            out[image] = {"id": info.get("id"), "base_image": info.get("base_image"),
                          "base_image_expected": sandbox.IMAGE_BASES.get(image),
                          "sanitizer_self_test": SELF_TESTS.get(stage),
                          # Phase 13 C: the dev packages the image was built with, and their versions
                          "dev_packages": info.get("dev_packages"),
                          "dev_packages_expected": list(config.C_DEV_PACKAGES),
                          "dev_package_versions": (sandbox.dev_package_versions(image)
                                                   if info.get("dev_packages") else None)}
    if "formal" in stages:
        import run_cbmc_batch
        out[config.FORMAL_SANDBOX_IMAGE].update(run_cbmc_batch.preflight())
    if "dynamic" in stages:
        import run_dynamic
        out[config.DYNAMIC_SANDBOX_IMAGE].update(run_dynamic.preflight(["C", "Python"], self_test=False))
    return out


def _jsonable(v):
    if isinstance(v, dict):
        return {str(k): _jsonable(x) for k, x in v.items()}
    if isinstance(v, (list, tuple)):
        return [_jsonable(x) for x in v]
    if isinstance(v, (set, frozenset)):
        return sorted(_jsonable(x) for x in v)
    if isinstance(v, bytes):
        return v.decode("latin-1")
    if v is None or isinstance(v, (str, int, float, bool)):
        return v
    return repr(v)


def config_snapshot():
    return {k: _jsonable(getattr(config, k)) for k in sorted(dir(config))
            if k.isupper() and not k.startswith("_")}


COUNT_QUERIES = {
    "static": [
        ("tool_runs_by_tool_status", "SELECT tool, status, COUNT(*) FROM static_tool_runs WHERE run_id=? GROUP BY 1, 2"),
        ("findings_by_tool", "SELECT tool, COUNT(*) FROM static_results WHERE run_id=? GROUP BY 1"),
        ("flagged_programs_by_setting",
         "SELECT setting || CASE author_mapping_included WHEN 1 THEN '' ELSE '_without_author_mapping' END, "
         "SUM(flagged) FROM static_program_flags WHERE run_id=? GROUP BY 1"),
    ],
    "formal": [
        ("cbmc_status", "SELECT cbmc_status, COUNT(*) FROM formal_results WHERE run_id=? GROUP BY 1"),
        ("klee_status", "SELECT COALESCE(klee_status, 'NULL'), COUNT(*) FROM formal_results WHERE run_id=? GROUP BY 1"),
        ("replay_result", "SELECT COALESCE(asan_harness_result, 'NULL'), COUNT(*) FROM formal_results "
                          "WHERE run_id=? GROUP BY 1"),
    ],
    "dynamic": [
        ("exec_status_by_language", "SELECT language, exec_status, COUNT(*) FROM dynamic_results WHERE run_id=? "
                                    "GROUP BY 1, 2"),
        ("run_complete", "SELECT 'complete', complete FROM dynamic_runs WHERE run_id=?"),
    ],
    "matrix": [
        ("classification_by_language", "SELECT language, COALESCE(classification, 'NULL'), COUNT(*) "
                                       "FROM pillar_matrix WHERE run_id=? GROUP BY 1, 2"),
    ],
    "probe": [
        ("requests_by_model_status", "SELECT reviewer_model, request_status, COUNT(*) FROM llm_review "
                                     "WHERE run_id=? GROUP BY 1, 2"),
        ("parse_by_model_status", "SELECT reviewer_model, COALESCE(parse_status, 'NULL'), COUNT(*) FROM llm_review "
                                  "WHERE run_id=? GROUP BY 1, 2"),
        ("sampled_programs", "SELECT 'programs', COUNT(*) FROM llm_review_sample WHERE run_id=?"),
        ("run_complete", "SELECT 'complete', complete FROM llm_review_runs WHERE run_id=?"),
    ],
}


def stage_counts(db_path, stage, run_id):
    """{name: nested counts} of the rows this run wrote in one stage (report: none)."""
    out = {}
    conn = config.connect(db_path, read_only=True)
    try:
        for name, sql in COUNT_QUERIES.get(stage, []):
            node = {}
            for row in conn.execute(sql, (run_id,)):
                *keys, n = row
                d = node
                for k in keys[:-1]:
                    d = d.setdefault(str(k), {})
                d[str(keys[-1])] = n
            out[name] = node
    finally:
        conn.close()
    return out


def stage_manifest_paths(stages, run_id):
    paths = {"static": os.path.join(config.STATIC_RUNS_DIR, run_id, "manifest.json"),
             "formal": os.path.join(config.formal_run_dir(run_id), "manifest.json"),
             "dynamic": os.path.join(config.dynamic_run_dir(run_id), "manifest.json"),
             "matrix": os.path.join(config.MATRIX_RUNS_DIR, run_id, "manifest.json"),
             "probe": os.path.join(config.LLM_REVIEW_RUNS_DIR, run_id, "manifest.json")}
    return {s: os.path.relpath(p, config.RESULTS_DIR) for s, p in paths.items() if s in stages and os.path.exists(p)}


def write_manifest(path, manifest):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2, sort_keys=True)
        f.write("\n")
    os.replace(tmp, path)


# ---------------------------------------------------------------- run

def seed_run_for_dynamic(db_path, stages, run_id):
    """Formal run whose KLEE seeds the dynamic stage uses (None: default seeds)."""
    if "formal" in stages:
        return run_id
    conn = config.connect(db_path, read_only=True)
    try:
        if "formal_results" not in _tables(conn):
            return None
        runs = [r[0] for r in conn.execute("SELECT DISTINCT run_id FROM formal_results")]
    finally:
        conn.close()
    if len(runs) == 1 and runs[0] and os.path.exists(
            os.path.join(config.formal_run_dir(runs[0]), "afl_seeds", "index.json")):
        return runs[0]
    return None


def report_inputs_status():
    """{"full_run", "pipeline_run", "reasons"} of the results the report stage read: the current
    matrix run manifest and the LLM review run named in headline_metrics.json."""
    import run_manifest
    manifest = run_manifest.load(required=False)
    if manifest is None:
        return {"full_run": False, "pipeline_run": None, "reasons": ["no run manifest"]}
    path = os.path.join(config.RESULTS_DIR, "headline_metrics.json")
    review = None
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            review = json.load(f).get("llm_review")
    review_run = review.get("review_run_id") if isinstance(review, dict) else None
    ok, source, reasons = run_manifest.full_run_status(manifest, review_run)
    return {"full_run": ok, "pipeline_run": source, "reasons": reasons}


def full_run_record(stages, limit, status, run_id):
    """(full_run, reasons, report_inputs) of a finished pipeline run (author decision, Phase 8):
    a full run is --stage all, no --limit, every step succeeded, and the report read only this
    run's results."""
    reasons = []
    if list(stages) != list(STAGES):
        reasons.append(f"stages {', '.join(stages)}, not --stage all")
    if limit is not None:
        reasons.append(f"limited run ({run_scope.text(limit)})")
    if status != "OK":
        reasons.append(f"status {status}")
    report_inputs = None
    if "report" in stages and status == "OK":
        report_inputs = report_inputs_status()
        if not report_inputs["full_run"]:
            reasons.append("the report read other results: " + "; ".join(report_inputs["reasons"]))
        elif report_inputs["pipeline_run"] != run_id:
            reasons.append(f"the report read run {report_inputs['pipeline_run']}, not this run")
    return not reasons, reasons, report_inputs


def scope_report(db_path, limit):
    """{"scope_programs", "scope_composition", "scope_gaps"} of a limited run, printed."""
    conn = config.connect(db_path, read_only=True)
    try:
        ids = run_scope.scope_ids(conn, limit)
        comp, full = run_scope.composition(conn, ids), run_scope.composition(conn)
    finally:
        conn.close()
    gaps = run_scope.coverage_gaps(comp, full)
    for lang, rec in sorted(comp.items()):
        tiers = "; ".join(f"{tc} {dict(sorted(t.items()))}" for tc, t in sorted(rec["tiers"].items()))
        print(f"  scope {lang}: {rec['programs']} programs, {dict(sorted(rec['batches'].items()))}"
              + (f"; tiers {tiers}" if tiers else ""))
    for g in gaps:
        print(f"WARNING: the scope does not cover {g}", file=sys.stderr)
    return {"scope_programs": {k: v for k, v in sorted(ids.items())}, "scope_composition": comp, "scope_gaps": gaps}


def run(db_path, stages, limit=None, run_id=None, jobs=1):
    db_path = os.path.abspath(db_path)
    problems = preflight(db_path, stages)
    if problems:
        print("REFUSED: the pipeline did not start; nothing was run or written.", file=sys.stderr)
        for p in problems:
            print(f"  - {p}", file=sys.stderr)
        return 2

    started = datetime.now(timezone.utc)
    run_id = run_id or started.strftime("%Y%m%dT%H%M%SZ")
    run_dir = os.path.join(config.RESULTS_DIR, run_id)
    if os.path.exists(run_dir):
        print(f"ERROR: {run_dir} already exists; choose another --run-id.", file=sys.stderr)
        return 2
    os.makedirs(run_dir)
    manifest_path = os.path.join(run_dir, "manifest.json")
    env = dict(os.environ, CORPUS_DB=db_path, RESULTS_DIR=config.RESULTS_DIR, PYTHONUNBUFFERED="1",
               **{config.PIPELINE_RUN_ID_ENV: run_id})

    print(f"Pipeline run {run_id}: stages {', '.join(stages)}" + (f", {run_scope.text(limit)}" if limit else ""))
    print(f"Database: {db_path}")
    print("Recording database SHA-256, git state and tool versions ...")
    manifest = {
        "run_id": run_id, "status": "RUNNING", "started_at": started.isoformat(timespec="seconds"),
        "finished_at": None, "stages": stages, "limit": limit, "complete": limit is None,
        "full_run": False, "full_run_reasons": ["run not finished"], "report_inputs": None,
        "database": {"path": db_path, "sha256_at_start": file_sha256(db_path), "sha256_at_end": None},
        "git": git_state(), "seed": {"REVIEW_SEED": config.REVIEW_SEED},
        "tools": {"host": host_tool_versions(), "images": image_versions(stages)},
        "config": config_snapshot(), "results_dir": config.RESULTS_DIR,
        "steps": [], "counts": {}, "stage_manifests": {},
        "scope": run_scope.describe(limit), "stages_done": [], "jobs": jobs,
    }
    if limit is not None:
        manifest.update(scope_report(db_path, limit))
    write_manifest(manifest_path, manifest)

    with run_lock(run_dir):                  # a new run directory: nobody else holds it
        status = run_stages(manifest, manifest_path, stages, db_path, limit, run_id, run_dir, env, jobs=jobs)
        return finish(manifest, manifest_path, stages, db_path, limit, run_id, status)


SUSPENDED_EXIT = 75          # recorded as a step's exit code when the machine slept during it


def suspend_clock():
    """A clock that keeps counting while the machine is suspended (Linux CLOCK_BOOTTIME; the wall
    clock elsewhere). Its advance minus time.monotonic()'s over a step is the time suspended."""
    if hasattr(time, "CLOCK_BOOTTIME"):
        return time.clock_gettime(time.CLOCK_BOOTTIME)
    return time.time()


def stage_outputs(stage, run_id):
    """Result directories a stage writes under its run ID (set aside before it is redone)."""
    return {"static": [os.path.join(config.STATIC_RUNS_DIR, run_id)],
            "formal": [config.formal_run_dir(run_id), os.path.join(config.RESULTS_DIR, "calibration", run_id)],
            "dynamic": [config.dynamic_run_dir(run_id)]}.get(stage, [])


def set_aside(stage, run_id, db_path):
    """Before a stage is redone (Phase 13 E): its result directories of this run ID are renamed
    <dir>.interrupted-<UTC time> (kept, not deleted), and for the dynamic stage this run's rows in
    dynamic_function_results, dynamic_results and dynamic_runs are deleted (pipeline output written
    as the stage went; static and formal replace their tables in one transaction at the end, so
    an interruption leaves none of their rows). Human tables are never touched. Returns
    {"set_aside": [[from, to]], "rows_deleted": {table: n}}."""
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    moved = []
    for d in stage_outputs(stage, run_id):
        if os.path.exists(d):
            to = f"{d}.interrupted-{stamp}"
            os.rename(d, to)
            moved.append([os.path.relpath(d, config.RESULTS_DIR), os.path.relpath(to, config.RESULTS_DIR)])
    deleted = {}
    if stage == "dynamic":
        conn = config.connect(db_path)
        try:
            have = _tables(conn)
            with conn:
                for t in ("dynamic_function_results", "dynamic_results", "dynamic_runs"):
                    if t in have:
                        deleted[t] = conn.execute(f"DELETE FROM {t} WHERE run_id = ?", (run_id,)).rowcount
        finally:
            conn.close()
    for a, b in moved:
        print(f"  set aside {a} -> {b}")
    if any(deleted.values()):
        print(f"  deleted this run's partial dynamic rows: {deleted}")
    return {"set_aside": moved, "rows_deleted": deleted}


@contextlib.contextmanager
def run_lock(run_dir):
    """Held while a pipeline process runs stages of the run in run_dir (an advisory lock on
    run_dir/.pipeline.lock, released by the kernel when the process dies). Yields False when
    another process holds it."""
    fh = open(os.path.join(run_dir, ".pipeline.lock"), "a+")
    try:
        try:
            fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            yield False
            return
        yield True
    finally:
        fh.close()


def run_stages(manifest, manifest_path, stages, db_path, limit, run_id, run_dir, env, continuation=None,
               redo=None, jobs=1):
    """Run the steps of `stages`, appending each to manifest["steps"] and each stage that
    finished to manifest["stages_done"]; returns "OK" or "FAILED". redo: the first stage is run
    again after an interruption (Phase 13 E; its earlier output is set aside first)."""
    status = "OK"
    done_before = list(manifest.get("stages_done") or [])
    for stage in stages:
        if redo is not None and stage == stages[0]:
            redo.update(set_aside(stage, run_id, db_path))
            write_manifest(manifest_path, manifest)
        seed_run = (seed_run_for_dynamic(db_path, done_before + list(stages), run_id)
                    if stage == "dynamic" else None)
        if stage == "dynamic":
            manifest["seed"]["dynamic_seed_run"] = seed_run
        dynamic_run = run_id if (stage == "matrix" and limit and "dynamic" in stages) else None
        for script, args in steps_for(stage, run_id, limit, seed_run, dynamic_run,
                                      redo=redo is not None and stage == stages[0], jobs=jobs):
            cmd = [sys.executable, os.path.join(config.SCRIPTS_DIR, script)] + args
            print(f"\n{'=' * 75}\n[{stage}] {script} {' '.join(args)}\n{'=' * 75}", flush=True)
            step = {"stage": stage, "script": script, "args": args, "started_at": now()}
            if continuation is not None:
                step["continuation"] = continuation          # index into manifest["continuations"]
            report = os.path.join(run_dir, "sandbox", f"{len(manifest['steps']):02d}_{script}.json")
            t0, s0 = time.monotonic(), suspend_clock()
            code = subprocess.run(cmd, env=dict(env, **{config.SANDBOX_REPORT_ENV: report})).returncode
            awake = time.monotonic() - t0
            step.update(finished_at=now(), seconds=round(awake, 1), exit_code=code)
            suspended = round(max(0.0, (suspend_clock() - s0) - awake), 1)
            if suspended > config.PIPELINE_SUSPEND_TOLERANCE_SECONDS:
                step["suspended_seconds"] = suspended
                if stage in config.PIPELINE_TIMED_STAGES and code == 0:
                    code = step["exit_code"] = SUSPENDED_EXIT
                    print(f"ERROR: the machine was suspended for {suspended:.0f} s during {script}: its time "
                          f"limits and fuzzing budgets do not hold. Redo the stage with --continue-run {run_id} "
                          f"--stage {','.join(STAGES[STAGES.index(stage):len(done_before) + len(stages)])}.",
                          file=sys.stderr)
            if os.path.exists(report):
                with open(report, encoding="utf-8") as f:
                    step["sandbox"] = json.load(f)       # retry / error counts (Linux fix 7)
            manifest["steps"].append(step)
            if code != 0:
                status = "FAILED"
                manifest["failed_step"] = f"{stage}: {script} (exit {code})"
                break
            write_manifest(manifest_path, manifest)
        try:
            manifest["counts"][stage] = stage_counts(db_path, stage, run_id)
        except sqlite3.Error as e:
            if status == "OK":
                raise
            manifest["counts"][stage] = {"error": f"counts not available after the failed step: {e}"}
        if status != "OK":
            break
        manifest.setdefault("stages_done", list(done_before))
        manifest["stages_done"].append(stage)
        done_before.append(stage)
        write_manifest(manifest_path, manifest)
    return status


def finish(manifest, manifest_path, stages, db_path, limit, run_id, status):
    manifest["status"] = status
    manifest["finished_at"] = now()
    manifest["full_run"], manifest["full_run_reasons"], manifest["report_inputs"] = full_run_record(
        stages, limit, status, run_id)
    manifest["database"]["sha256_at_end"] = file_sha256(db_path)
    manifest["stage_manifests"] = stage_manifest_paths(stages, run_id)
    write_manifest(manifest_path, manifest)
    print(f"\n{'=' * 75}")
    if status == "OK":
        print(f"PIPELINE FINISHED: run {run_id}. Manifest: {manifest_path}")
        if manifest["full_run"]:
            print(f"FULL RUN: yes. Numbers for the paper may be taken from this run ({run_id}).")
        else:
            print("FULL RUN: no (" + "; ".join(manifest["full_run_reasons"]) + "). "
                  "Numbers for the paper may only come from a full run.")
        return 0
    print(f"PIPELINE FAILED at {manifest['failed_step']}. Manifest: {manifest_path}", file=sys.stderr)
    return 1


def stages_done(pm):
    """Stages of a run that finished (manifest "stages_done"; a manifest from before Phase 13 E
    without it: all its stages when the run ended OK, else None: unknown)."""
    if "stages_done" in pm:
        return list(pm["stages_done"])
    return list(pm.get("stages") or []) if pm.get("status") == "OK" else None


def continuation_problems(pm, stages, db_sha, interrupted=False):
    """Why a pipeline run (its manifest pm) may not be continued with `stages` on this database
    (SHA-256 db_sha); empty when it may. A run that ended OK continues with its next stages. A run
    whose last part FAILED, or was interrupted (interrupted: status RUNNING and no process holds
    its lock; the terminal closed, the machine was switched off, the process was killed), is
    continued by redoing the stage that did not finish, then the next ones (Phase 13 E)."""
    problems = []
    status = pm.get("status")
    done = stages_done(pm)
    if status == "RUNNING" and not interrupted:
        problems.append(f"run {pm.get('run_id')} is still running")
    elif status not in ("OK", "FAILED", "RUNNING"):
        problems.append(f"run {pm.get('run_id')} has status {status}")
    if pm.get("limit") is not None:
        problems.append(f"run {pm.get('run_id')} is a limited run (--limit {pm['limit']})")
    if done is None:
        problems.append(f"run {pm.get('run_id')} has status {status}"
                        + (f" (failed step {pm['failed_step']})" if pm.get("failed_step") else "")
                        + " and its manifest does not say which stages finished (written before Phase 13 E): "
                          "start a new run")
    elif done != list(STAGES[:len(done)]):
        problems.append(f"run {pm.get('run_id')} ran stages {done}, not the first stages in order")
    elif list(stages) != list(STAGES[len(done):len(done) + len(stages)]) or not stages:
        what = "the stage to redo and the next ones are" if status != "OK" else "the next stages are"
        problems.append(f"stages {stages} do not follow on from {done}: {what} "
                        f"{list(STAGES[len(done):])}, in that order")
    if not (status == "RUNNING" and interrupted) and (pm.get("database") or {}).get("sha256_at_end") != db_sha:
        problems.append("this database is not the one the run ended with (SHA-256 differs from the manifest's "
                        "database.sha256_at_end): copy the database unchanged after the run")
    return problems


def continue_run(db_path, stages, run_id, jobs=1):
    """Run the remaining stages of an earlier pipeline run, on this machine, under the same run
    ID (phase 11 trial 2 decision: static, formal, dynamic and matrix on the Linux machine, the
    database and results/ copied to the Mac, the LLM review and report there). The steps are
    appended to the run's manifest; manifest["continuations"] records the machine, host and
    image tool versions, git state, dates and database SHA-256 of each continuation, and
    whether the machine differs from the one that started the run. The run is a full run when
    the stages of all its parts together are every stage and each part succeeded."""
    db_path = os.path.abspath(db_path)
    run_dir = os.path.join(config.RESULTS_DIR, run_id)
    manifest_path = os.path.join(run_dir, "manifest.json")
    if not os.path.isfile(manifest_path):
        print(f"ERROR: {manifest_path} not found: copy results/{run_id}/ (with the rest of results/) from the "
              f"machine that ran the first stages.", file=sys.stderr)
        return 2
    with open(manifest_path, encoding="utf-8") as f:
        manifest = json.load(f)
    with run_lock(run_dir) as free:
        if not free:
            print(f"REFUSED: another pipeline process is running stages of run {run_id} now; nothing was "
                  f"run or written.", file=sys.stderr)
            return 2
        return _continue_locked(db_path, stages, run_id, run_dir, manifest_path, manifest, jobs)


def _continue_locked(db_path, stages, run_id, run_dir, manifest_path, manifest, jobs=1):
    db_sha = file_sha256(db_path) if os.path.isfile(db_path) else None
    interrupted = manifest.get("status") == "RUNNING"          # we hold the lock: its process is gone
    problems = continuation_problems(manifest, stages, db_sha, interrupted) + preflight(db_path, stages)
    if problems:
        print(f"REFUSED: run {run_id} was not continued; nothing was run or written.", file=sys.stderr)
        for p in problems:
            print(f"  - {p}", file=sys.stderr)
        return 2
    done = stages_done(manifest)
    redo = None
    if manifest.get("status") != "OK":
        redo = {"stage": stages[0], "previous_status": "INTERRUPTED" if interrupted else manifest["status"],
                "failed_step": manifest.get("failed_step"),
                "database_check": ("skipped: the interrupted part never recorded the database's end state"
                                   if interrupted else "the database is the one the failed part ended with")}
        for c in manifest.get("continuations") or []:
            if c.get("status") == "RUNNING":
                c["status"] = "INTERRUPTED"
    first = (manifest.get("tools") or {}).get("host") or {}
    here = machine()
    before = first.get("machine") or {}
    part = {"stages": list(stages), "started_at": now(), "finished_at": None, "machine": here,
            "different_machine": (before.get("hostname"), first.get("platform")) != (here["hostname"],
                                                                                    platform.platform()),
            "first_part_machine": before or {"platform": first.get("platform")},
            "tools": {"host": host_tool_versions(), "images": image_versions(stages)},
            "git": git_state(), "database": {"path": db_path, "sha256_at_start": db_sha, "sha256_at_end": None},
            "status": "RUNNING", "jobs": jobs}
    if redo is not None:
        part["redo"] = redo
    manifest.setdefault("continuations", []).append(part)
    index = len(manifest["continuations"]) - 1
    all_stages = done + list(stages)
    manifest.update(status="RUNNING", stages=all_stages, stages_done=done, finished_at=None, full_run=False,
                    full_run_reasons=["run not finished"], failed_step=None)
    write_manifest(manifest_path, manifest)
    print(f"Continuing pipeline run {run_id}: stages {', '.join(stages)} on {here['hostname']} "
          f"({'a different machine' if part['different_machine'] else 'the same machine'})")
    env = dict(os.environ, CORPUS_DB=db_path, RESULTS_DIR=config.RESULTS_DIR, PYTHONUNBUFFERED="1",
               **{config.PIPELINE_RUN_ID_ENV: run_id})
    if redo is not None:
        print(f"Redoing stage {redo['stage']} (the previous part was {redo['previous_status']}); its earlier "
              f"output is set aside.")
    status = run_stages(manifest, manifest_path, stages, db_path, None, run_id, run_dir, env, continuation=index,
                        redo=redo, jobs=jobs)
    part.update(status=status, finished_at=now(), database=dict(part["database"], sha256_at_end=file_sha256(db_path)))
    manifest["database"]["path_continued"] = db_path
    return finish(manifest, manifest_path, all_stages, db_path, None, run_id, status)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--db", default=config.CORPUS_DB, help="database path (default: CORPUS_DB)")
    ap.add_argument("--stage", default="all", help=f"'all' or a comma-separated subset of {','.join(STAGES)}")
    ap.add_argument("--limit", type=int, default=None, help="first N programs per language of the analysis set, the same in every step (smoke test)")
    run_scope.add_arguments(ap)
    ap.add_argument("--jobs", type=int, default=1,
                    help="programs analysed at once by CBMC, KLEE, the replays and the dynamic stage (default 1)")
    ap.add_argument("--run-id", default=None, help="default: UTC start time, e.g. 20261208T101500Z")
    ap.add_argument("--continue-run", default=None, metavar="RUN_ID",
                    help="run the next stages (--stage) of this finished run under its run ID, on this machine "
                         "(e.g. --stage probe,report after static,formal,dynamic,matrix on another machine)")
    a = ap.parse_args(argv)
    if a.limit is not None and a.limit < 1:
        sys.exit("ERROR: --limit must be at least 1.")
    if a.jobs < 1 or a.jobs > config.PIPELINE_MAX_JOBS:
        ap.error(f"--jobs must be between 1 and {config.PIPELINE_MAX_JOBS}")
    if a.continue_run:
        if a.limit is not None or a.sample is not None or a.seed is not None or a.run_id or a.stage.strip() == "all":
            ap.error("--continue-run takes --stage with the remaining stages only "
                     "(no --limit, --sample, --seed, --run-id or 'all')")
        return continue_run(a.db, parse_stages(a.stage), a.continue_run, jobs=a.jobs)
    return run(a.db, parse_stages(a.stage), limit=run_scope.from_args(a, ap), run_id=a.run_id, jobs=a.jobs)


if __name__ == "__main__":
    sys.exit(main())
