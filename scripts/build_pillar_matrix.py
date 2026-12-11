"""
build_pillar_matrix.py
----------------------
Builds the pillar matrix: one row per program of analysis_set, per language.

Pillars per language (config.PILLARS_BY_LANGUAGE): C static, formal, dynamic; Python
static and dynamic (scripted execution); JavaScript static only. A pillar that does not
exist for a language is NOT_APPLICABLE, never 0.

Inputs (each from one run; the run IDs go into the manifest):
  static   static_program_flags / static_results of the stored run of run_static.py:
           FLAGGED = a qualifying finding under the main setting (static_flag.py);
           NOT_FLAGGED = every required static tool OK and no qualifying finding;
           NOT_RUN otherwise. static_cwes = CWEs of the qualifying findings.
  formal   formal_results of the stored run of run_cbmc_batch.py (C only), two variants
           (config.FORMAL_VARIANTS): FLAGGED = formal_flag (whole-program SAT), or also
           formal_function_flag (incl. functions); NOT_FLAGGED = cbmc_status UNSAT_BOUNDED or
           ASSERTION_ONLY (whole-program variant: whole-program runs only); NOT_RUN
           otherwise. formal_cwes = cbmc_cwes of a flagged program.
  dynamic  dynamic_results of the newest complete dynamic run, or of --dynamic-run (C, Python): FLAGGED =
           exec_status CRASH; NOT_FLAGGED = another status of config.DYNAMIC_EXECUTED;
           NOT_RUN otherwise (including Python ENV_ERROR: the program did not really run). dynamic_cwe = JSON list of every mapped CWE of the crash
           stacks (C). sanitizer_crash (C) = a crash stack carries a sanitizer error type.

Per program and formal variant:
  cell_label       the flagged pillars of the language (ALL_THREE, STATIC_FORMAL, ...,
                   STATIC_ONLY, NONE) when every pillar of the language ran;
                   INCOMPLETE when one of them is NOT_RUN
  classification   config.CLASSIFICATIONS (CONFIRMED only for C, RUNTIME_FAILURE for a
                   Python crash, CLEARED only for C)
  pillars_flagged  number of pillars FLAGGED
  cwe_family_agreement / _status: whether the flagged pillars agree on a CWE family
                   (cwe_families.json): AGREE (one family shared by every flagged pillar),
                   PARTIAL (only some pairs share one), DISAGREE, NO_CWE (a flagged pillar
                   has no mapped CWE), FEWER_THAN_TWO_FLAGGED
Columns without suffix use the whole-program variant; *_incl_functions the other.
Function-level fuzzing (Phase 13 A): the dynamic pillar of the whole_program_plus_functions view
(dynamic_state_incl_functions, dynamic_cwe_incl_functions, sanitizer_crash_incl_functions) of a C
program without main (exec_status NO_ENTRY_POINT) comes from its fuzzed functions
(dynamic_results.fn_exec_status: CRASH -> FLAGGED, NO_CRASH -> NOT_FLAGGED, else NOT_RUN); for
every other program it equals the whole-program state. The whole-program view never reads it.
In that view a function crash with a sanitizer report in a function CBMC found SAT
(formal_function_results) is the confirmation source 'function_fuzzing'.
asan_confirmed = CBMC replay CONFIRMED (whole-program runs); never the dynamic flag.
confirmation_source / _incl_functions = JSON list of what confirmed a CONFIRMED C program:
fuzzing, cbmc_replay, klee_replay (replay_klee.py); NULL when nothing did.
afl_crashed = C dynamic crash only (NULL for other languages and C programs not executed).

build_tier / build_tiers (Phase 12): the C program's build tier (reference toolchain) and its tier
per toolchain (JSON); the matrix manifest counts C programs per tier, and
compute_headline_metrics.py repeats the C results restricted to config.C_SENSITIVITY_TIERS.

Writes pillar_matrix (rows of this run only), results/pillar_matrix.csv (Run_ID column) and
the run manifest (results/run_manifest.json, results/matrix/<run_id>/manifest.json).
"""

import argparse
import csv
import json
import sqlite3
import sys
from datetime import datetime, timezone

import config
import cwe_families
import dynamic_common
import formal_common as fc
import run_manifest
import static_flag
from config import connect, results_path

VARIANT_SUFFIX = {"whole_program": "", "whole_program_plus_functions": "_incl_functions"}
SHORT = {"static": "S", "formal": "F", "dynamic": "D"}


# ---------------------------------------------------------------- pillar states

def static_state(flagged, complete):
    if flagged:
        return "FLAGGED"
    return "NOT_FLAGGED" if complete else "NOT_RUN"


def formal_state(language, variant, cbmc_status, cbmc_entry, formal_flag, formal_function_flag):
    if "formal" not in config.PILLARS_BY_LANGUAGE.get(language, ()):
        return "NOT_APPLICABLE"
    whole = variant == "whole_program"
    if formal_flag == 1 or (not whole and formal_function_flag == 1):
        return "FLAGGED"
    if cbmc_status in config.FORMAL_NOT_FLAGGED_STATUSES and (cbmc_entry == "main" or not whole):
        return "NOT_FLAGGED"
    return "NOT_RUN"


def dynamic_state(language, exec_status):
    if "dynamic" not in config.PILLARS_BY_LANGUAGE.get(language, ()):
        return "NOT_APPLICABLE"
    if exec_status == "CRASH":
        return "FLAGGED"
    if exec_status in config.DYNAMIC_EXECUTED.get(language, ()):
        return "NOT_FLAGGED"
    return "NOT_RUN"


def dynamic_state_incl_functions(language, exec_status, fn_exec_status):
    """Dynamic pillar of the whole_program_plus_functions view (Phase 13 A)."""
    if language == "C" and exec_status == "NO_ENTRY_POINT":
        return {"CRASH": "FLAGGED", "NO_CRASH": "NOT_FLAGGED"}.get(fn_exec_status, "NOT_RUN")
    return dynamic_state(language, exec_status)


def cell_of(language, states):
    """Cell of a program: flagged pillars of the language, or INCOMPLETE. states: {pillar: state}."""
    pillars = config.PILLARS_BY_LANGUAGE[language]
    if any(states[p] == "NOT_RUN" for p in pillars):
        return "INCOMPLETE"
    flagged = [p for p in pillars if states[p] == "FLAGGED"]
    if not flagged:
        return "NONE"
    if len(flagged) == len(config.PILLARS):
        return "ALL_THREE"
    if len(flagged) == 1:
        return f"{flagged[0].upper()}_ONLY"
    return "_".join(p.upper() for p in flagged)


def sanitizer_crash(crash_stacks):
    """1 when a crash stack carries a sanitizer error type (not only 'signal:N'), 0 when there
    are stacks but none does, None without stacks."""
    if not crash_stacks:
        return None
    types = [t for s in crash_stacks for t in s.get("error_types", [])]
    return int(any(t and not t.startswith("signal:") for t in types))


# CLEARED rule for files without main (plus-functions view): function-level CBMC must have
# analysed every function. A program with functions over config.CBMC_FN_MAX_FUNCTIONS is never
# CLEARED (its formal pillar is incomplete); a SAT function or a confirmed crash still counts.
# A function that is TIMEOUT, OUT_OF_MEMORY, OBJECT_LIMIT or TOOL_ERROR already keeps the program
# from UNSAT_BOUNDED (parse_cbmc_xml.aggregate_functions), so it is never CLEARED either.
CLEARED_FUNCTION_CAP_RULE = (
    f"a C program without main is CLEARED in the plus-functions view only if function-level CBMC "
    f"analysed every function: programs with functions over CBMC_FN_MAX_FUNCTIONS "
    f"({config.CBMC_FN_MAX_FUNCTIONS}) are never CLEARED; any function TIMEOUT, OUT_OF_MEMORY, "
    f"OBJECT_LIMIT or TOOL_ERROR also prevents CLEARED")


def over_function_cap(conn):
    """Program IDs with a function CBMC skipped over config.CBMC_FN_MAX_FUNCTIONS."""
    return {r[0] for r in conn.execute("SELECT DISTINCT program_id FROM formal_function_results "
                                       "WHERE cbmc_status = ?", (config.CBMC_FN_SKIPPED_STATUS,))}


def cleared(cbmc_status, cbmc_entry, exec_status, line_coverage_pct, variant, threshold, fn_over_cap=False):
    """C program cleared at a line-coverage threshold: cbmc_status UNSAT_BOUNDED (whole-program
    variant: whole-program run) AND dynamic NO_CRASH AND source line coverage of prog.c
    (llvm-cov over the replayed AFL++ queue) >= threshold. The one definition used by the
    matrix label (config.CLEARED_MIN_LINE_COVERAGE_PCT) and by the metrics (also at
    config.COVERAGE_SENSITIVITY_PCT). AFL++ fuzzer map entries never decide it.
    fn_over_cap: function-level CBMC skipped functions over its cap (CLEARED_FUNCTION_CAP_RULE)."""
    if fn_over_cap and cbmc_entry == "functions":
        return False
    unsat = cbmc_status == "UNSAT_BOUNDED" and (cbmc_entry == "main" or variant != "whole_program")
    return bool(unsat and exec_status == "NO_CRASH" and line_coverage_pct is not None
                and line_coverage_pct >= threshold)


def confirmation_sources(language, states, rec, variant):
    """Sources that confirm a C program for one formal variant (Phase 11.3d): 'fuzzing' (dynamic
    CRASH with a sanitizer error type), 'cbmc_replay' (CBMC counterexample replay CONFIRMED;
    whole-program variant: whole-program runs only), 'klee_replay' (a KLEE error test case
    gave a sanitizer report; KLEE's error tests are whole-program runs, so both variants)."""
    if language != "C":
        return []
    out = []
    if states["dynamic"] == "FLAGGED" and rec["sanitizer_crash"] == 1:
        out.append("fuzzing")
    if rec["cbmc_replay_result"] == "CONFIRMED" and (rec["cbmc_entry"] == "main" or variant != "whole_program"):
        out.append("cbmc_replay")
    if rec.get("klee_replay_result") == "CONFIRMED":
        out.append("klee_replay")
    if (variant != "whole_program" and states["dynamic"] == "FLAGGED"
            and set(rec.get("fn_sanitizer_crash_functions") or ()) & set(rec.get("cbmc_sat_functions") or ())):
        out.append("function_fuzzing")
    return out


def classify(language, states, rec, variant):
    """Classification label of one program for one formal variant (see config.CLASSIFICATIONS)."""
    pillars = config.PILLARS_BY_LANGUAGE[language]
    any_flag = any(states[p] == "FLAGGED" for p in pillars)
    if language == "C":
        if confirmation_sources(language, states, rec, variant):
            return "CONFIRMED"
        if cleared(rec["cbmc_status"], rec["cbmc_entry"], rec["exec_status"], rec["line_coverage_pct"],
                   variant, config.CLEARED_MIN_LINE_COVERAGE_PCT, rec.get("fn_over_cap", False)):
            return "CLEARED"
    if language == "Python":
        s, d = states["static"] == "FLAGGED", states["dynamic"] == "FLAGGED"
        if s and d:
            return "FLAGGED_AND_RUNTIME_FAILURE"
        if d:
            return "RUNTIME_FAILURE"
    if any_flag:
        return "FLAGGED"
    if all(states[p] == "NOT_FLAGGED" for p in pillars):
        return "NOT_FLAGGED"
    return "INCOMPLETE"


def cwe_agreement(language, states, cwes):
    """(status, detail) of CWE-family agreement among the flagged pillars.
    cwes: {pillar: [CWE, ...]}. detail: {"S-F": [families], ..., "all": [families]} or None."""
    flagged = [p for p in config.PILLARS_BY_LANGUAGE[language] if states[p] == "FLAGGED"]
    if len(flagged) < 2:
        return "FEWER_THAN_TWO_FLAGGED", None
    fams = {p: cwe_families.families(cwes.get(p)) for p in flagged}
    if any(not fams[p] for p in flagged):
        return "NO_CWE", {"pillars_without_cwe": [p for p in flagged if not fams[p]]}
    detail = {}
    for i, a in enumerate(flagged):
        for b in flagged[i + 1:]:
            detail[f"{SHORT[a]}-{SHORT[b]}"] = sorted(fams[a] & fams[b])
    common = frozenset.intersection(*fams.values())
    detail["all"] = sorted(common)
    if common:
        return "AGREE", detail
    if any(v for k, v in detail.items() if k != "all"):
        return "PARTIAL", detail
    return "DISAGREE", detail


# ---------------------------------------------------------------- inputs

def static_run(conn):
    runs = [r[0] for r in conn.execute("SELECT DISTINCT run_id FROM static_tool_runs")]
    if len(runs) > 1:
        sys.exit(f"ERROR: static_tool_runs holds several runs {runs}; expected one.")
    return runs[0] if runs else None


def formal_run(conn):
    fc.require_columns(conn)
    runs = [r[0] for r in conn.execute("SELECT DISTINCT run_id FROM formal_results")]
    if not runs:
        return None
    return fc.current_run(conn)


def load_records(conn, dyn_run):
    q = f"""
    SELECT a.program_id, a.attributed_tool, a.language,
           fr.cbmc_status, fr.cbmc_entry, fr.formal_flag, fr.formal_function_flag, fr.klee_error,
           fr.cbmc_cwes, fr.asan_harness_result, fr.klee_replay_result,
           d.exec_status, d.exec_method, d.crash_stacks, d.dynamic_cwes, d.edge_coverage_pct,
           d.line_coverage_pct, d.branch_coverage_pct, d.fn_exec_status, d.fn_dynamic_cwes,
           d.fn_sanitizer_crash_functions, a.build_tier{''.join(f', a.build_tier_{tc}' for tc in config.C_TOOLCHAINS)}
           {''.join(f', a.build_permissive_{tc}' for tc in config.C_TOOLCHAINS)}
    FROM {config.ANALYSIS_SET} a
    LEFT JOIN formal_results fr ON fr.program_id = a.program_id
    LEFT JOIN dynamic_results d ON d.program_id = a.program_id AND d.run_id = ?
    ORDER BY a.program_id
    """
    cols = ("program_id", "attributed_tool", "language", "cbmc_status", "cbmc_entry", "formal_flag",
            "formal_function_flag", "klee_error", "cbmc_cwes", "cbmc_replay_result", "klee_replay_result",
            "exec_status",
            "exec_method", "crash_stacks", "dynamic_cwes", "edge_coverage_pct", "line_coverage_pct",
            "branch_coverage_pct", "fn_exec_status", "fn_dynamic_cwes", "fn_sanitizer_crash_functions",
            "build_tier") + tuple(f"build_tier_{tc}" for tc in config.C_TOOLCHAINS) \
        + tuple(f"build_permissive_{tc}" for tc in config.C_TOOLCHAINS)
    sat = {}
    for pid, fn in conn.execute("SELECT program_id, function FROM formal_function_results WHERE cbmc_status = 'SAT'"):
        sat.setdefault(pid, []).append(fn)
    capped = over_function_cap(conn)
    out = []
    for row in conn.execute(q, (dyn_run,)):
        r = dict(zip(cols, row))
        r["fn_dynamic_cwes"] = fc.loads(r["fn_dynamic_cwes"]) or []
        r["fn_sanitizer_crash_functions"] = fc.loads(r["fn_sanitizer_crash_functions"]) or []
        r["cbmc_sat_functions"] = sorted(sat.get(r["program_id"], []))
        r["fn_over_cap"] = r["program_id"] in capped
        r["crash_stacks"] = fc.loads(r["crash_stacks"]) or []
        r["cbmc_cwes"] = fc.loads(r["cbmc_cwes"]) or []
        r["dynamic_cwes"] = fc.loads(r["dynamic_cwes"]) or []
        r["sanitizer_crash"] = sanitizer_crash(r["crash_stacks"]) if r["language"] == "C" else None
        out.append(r)
    return out


def build_row(rec, flagged, static_cwes, complete):
    """pillar_matrix row (dict) of one program."""
    lang = rec["language"]
    if lang not in config.PILLARS_BY_LANGUAGE:
        sys.exit(f"ERROR: {rec['program_id']}: language {lang!r} has no entry in config.PILLARS_BY_LANGUAGE.")
    pid = rec["program_id"]
    s_state = static_state(pid in flagged, complete.get(pid, False))
    d_state = dynamic_state(lang, rec["exec_status"])
    d_state_fn = dynamic_state_incl_functions(lang, rec["exec_status"], rec.get("fn_exec_status"))
    by_function = lang == "C" and rec["exec_status"] == "NO_ENTRY_POINT"
    fn_cwes = rec.get("fn_dynamic_cwes") or []
    is_c = lang == "C"
    row = {
        "program_id": pid, "model": rec["attributed_tool"], "language": lang,
        "static_state": s_state, "dynamic_state": d_state,
        "static_flagged": {"FLAGGED": 1, "NOT_FLAGGED": 0}.get(s_state),
        "static_cwes": json.dumps(sorted(static_cwes.get(pid, ()))) if s_state == "FLAGGED" else None,
        "cbmc_status": rec["cbmc_status"] if is_c else None,
        "cbmc_entry": rec["cbmc_entry"] if is_c else None,
        "cbmc_sat": ({"SAT": 1, "UNSAT_BOUNDED": 0}.get(rec["cbmc_status"])
                     if is_c and rec["cbmc_entry"] == "main" else None),
        "klee_error": rec["klee_error"] if is_c else None,
        "formal_function_flag": rec["formal_function_flag"] if is_c else None,
        "cbmc_replay_result": rec["cbmc_replay_result"] if is_c else None,
        "klee_replay_result": rec.get("klee_replay_result") if is_c else None,
        "asan_confirmed": (int(rec["cbmc_replay_result"] == "CONFIRMED")
                           if is_c and rec["cbmc_entry"] == "main" and rec["cbmc_replay_result"] else None),
        "asan_confirmed_incl_functions": (int(rec["cbmc_replay_result"] == "CONFIRMED")
                                          if is_c and rec["cbmc_replay_result"] else None),
        "dynamic_exec_status": rec["exec_status"],
        "dynamic_method": config.DYNAMIC_METHOD_BY_LANGUAGE.get(lang) if d_state != "NOT_APPLICABLE" else None,
        "afl_crashed": ({"FLAGGED": 1, "NOT_FLAGGED": 0}.get(d_state) if is_c else None),
        "sanitizer_crash": rec["sanitizer_crash"],
        "dynamic_cwe": json.dumps(rec["dynamic_cwes"]) if d_state == "FLAGGED" else None,
        "edge_coverage_pct": rec["edge_coverage_pct"] if is_c else None,
        "line_coverage_pct": rec["line_coverage_pct"] if lang in ("C", "Python") else None,
        "branch_coverage_pct": rec["branch_coverage_pct"] if is_c else None,
        "build_tier": rec.get("build_tier") if is_c else None,
        "build_tiers": (json.dumps({tc: rec.get(f"build_tier_{tc}") for tc in config.C_TOOLCHAINS})
                        if is_c else None),
        "build_permissive": (json.dumps([tc for tc in config.C_TOOLCHAINS if rec.get(f"build_permissive_{tc}")])
                             if is_c else None),
        "dynamic_state_incl_functions": d_state_fn,
        "dynamic_cwe_incl_functions": (json.dumps(fn_cwes if by_function else rec["dynamic_cwes"])
                                       if d_state_fn == "FLAGGED" else None),
        "sanitizer_crash_incl_functions": ((int(bool(rec.get("fn_sanitizer_crash_functions")))
                                            if rec.get("fn_exec_status") == "CRASH" else None)
                                           if by_function else rec["sanitizer_crash"]),
    }
    for variant in config.FORMAL_VARIANTS:
        sfx = VARIANT_SUFFIX[variant]
        f_state = formal_state(lang, variant, rec["cbmc_status"], rec["cbmc_entry"], rec["formal_flag"],
                               rec["formal_function_flag"])
        whole = variant == "whole_program"
        states = {"static": s_state, "formal": f_state, "dynamic": d_state if whole else d_state_fn}
        f_cwes = rec["cbmc_cwes"] if f_state == "FLAGGED" else []
        cwes = {"static": static_cwes.get(pid, ()), "formal": f_cwes,
                "dynamic": fn_cwes if (by_function and not whole) else rec["dynamic_cwes"]}
        status, detail = cwe_agreement(lang, states, cwes)
        row[f"formal_state{sfx}"] = f_state
        row[f"formal_cwes{sfx}"] = json.dumps(sorted(f_cwes)) if f_state == "FLAGGED" else None
        row[f"cell_label{sfx}"] = cell_of(lang, states)
        row[f"classification{sfx}"] = classify(lang, states, rec, variant)
        sources = confirmation_sources(lang, states, rec, variant)
        row[f"confirmation_source{sfx}"] = json.dumps(sources) if sources else None
        row[f"pillars_flagged{sfx}"] = sum(1 for p in config.PILLARS_BY_LANGUAGE[lang] if states[p] == "FLAGGED")
        row[f"cwe_family_agreement_status{sfx}"] = status
        row[f"cwe_family_agreement{sfx}"] = json.dumps(detail) if detail is not None else None
    return row


MATRIX_COLUMNS = (
    "program_id", "model", "language", "static_state", "static_flagged", "static_cwes",
    "formal_state", "formal_state_incl_functions", "cbmc_status", "cbmc_entry", "cbmc_sat",
    "formal_function_flag", "formal_cwes", "formal_cwes_incl_functions", "klee_error",
    "cbmc_replay_result", "klee_replay_result", "asan_confirmed", "asan_confirmed_incl_functions",
    "dynamic_state", "dynamic_method", "dynamic_exec_status", "afl_crashed", "sanitizer_crash",
    "dynamic_cwe", "line_coverage_pct", "branch_coverage_pct", "edge_coverage_pct",
    "cell_label", "cell_label_incl_functions", "classification", "classification_incl_functions",
    "confirmation_source", "confirmation_source_incl_functions",
    "pillars_flagged", "pillars_flagged_incl_functions",
    "cwe_family_agreement_status", "cwe_family_agreement",
    "cwe_family_agreement_status_incl_functions", "cwe_family_agreement_incl_functions",
    "build_tier", "build_tiers",
    "dynamic_state_incl_functions", "dynamic_cwe_incl_functions", "sanitizer_crash_incl_functions",
    "build_permissive",
)


def analysis_source(conn):
    """The one source (GITHUB or SYNTHETIC) of the analysis set; exits when it holds both or
    when the view predates the source split (author decision, Phase 8: never pooled)."""
    try:
        sources = sorted(r[0] for r in conn.execute(f"SELECT DISTINCT source FROM {config.ANALYSIS_SET}"))
        conn.execute(f"SELECT model_verified FROM {config.ANALYSIS_SET} LIMIT 0")
    except sqlite3.OperationalError as e:
        sys.exit(f"ERROR: {config.ANALYSIS_SET} predates the source split ({e}). "
                 f"Run scripts/migrate.py, then scripts/build_analysis_set.py.")
    if len(sources) > 1:
        sys.exit(f"ERROR: {config.ANALYSIS_SET} holds programs of several sources {sources}; GitHub and "
                 f"synthetic programs are never pooled. Rebuild it with scripts/build_analysis_set.py.")
    return sources[0] if sources else config.ANALYSIS_SOURCE


def build_matrix(run_id=None, dynamic_run=None):
    print("=" * 70)
    print("BUILDING PILLAR MATRIX (per language)")
    print("=" * 70)
    conn = connect()
    fc.require_view(conn, config.ANALYSIS_SET)
    started = datetime.now(timezone.utc)
    run_id = run_id or "matrix-" + started.strftime("%Y%m%dT%H%M%S%fZ")

    source = analysis_source(conn)
    print(f"source   : {source} (GitHub and synthetic programs are never pooled)")
    s_run = static_run(conn)
    f_run = formal_run(conn)
    d_run = dynamic_common.select_run(conn, dynamic_run, required=False)
    for name, rid in (("static", s_run), ("formal", f_run), ("dynamic", d_run)):
        print(f"{name:<8} run: {rid if rid else 'none (pillar NOT_RUN for every program)'}")

    qualified = static_flag.qualifying(static_flag.load_findings(conn), config.STATIC_FLAG_MAIN_SETTING)
    flagged = set(static_flag.program_counts(qualified))
    static_cwes = {}
    for f in qualified:
        static_cwes.setdefault(f["program_id"], set()).add(f["cwe"])
    complete = static_flag.static_ran(conn)

    records = load_records(conn, d_run)
    rows = [build_row(rec, flagged, static_cwes, complete) for rec in records]
    # CLEARED_FUNCTION_CAP_RULE: programs over the function cap, and those it kept from CLEARED
    # (they would be CLEARED in the plus-functions view without the rule)
    over_cap = [rec for rec in records if rec.get("fn_over_cap") and rec["cbmc_entry"] == "functions"]
    by_pid = {r["program_id"]: r for r in rows}
    kept = [rec["program_id"] for rec in over_cap
            if by_pid[rec["program_id"]]["classification_incl_functions"] != "CONFIRMED"
            and cleared(rec["cbmc_status"], rec["cbmc_entry"], rec["exec_status"], rec["line_coverage_pct"],
                        "whole_program_plus_functions", config.CLEARED_MIN_LINE_COVERAGE_PCT)]

    conn.isolation_level = None
    conn.execute("BEGIN IMMEDIATE")
    try:
        conn.execute("DELETE FROM pillar_matrix")
        cols = ("run_id",) + MATRIX_COLUMNS
        conn.executemany(f"INSERT INTO pillar_matrix ({', '.join(cols)}) VALUES ({', '.join('?' * len(cols))})",
                         [(run_id,) + tuple(r[c] for c in MATRIX_COLUMNS) for r in rows])
        conn.execute("COMMIT")
    except BaseException:
        conn.execute("ROLLBACK")
        raise
    finally:
        conn.close()

    csv_path = results_path("pillar_matrix.csv")
    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["Run_ID"] + ["attributed_tool" if c == "model" else c for c in MATRIX_COLUMNS])
        for r in rows:
            w.writerow([run_id] + ["" if r[c] is None else r[c] for c in MATRIX_COLUMNS])

    languages = sorted({r["language"] for r in rows})
    manifest = {
        "matrix_run_id": run_id,
        "created_at": started.isoformat(),
        "database": config.CORPUS_DB,
        "languages": languages,
        "programs": len(rows),
        "analysis_source": source,
        "input_runs": {"static": s_run, "formal": f_run, "dynamic": d_run},
        "c_build_tiers": c_tier_counts(rows),
        "cleared_function_cap": {"rule": CLEARED_FUNCTION_CAP_RULE,
                                 "CBMC_FN_MAX_FUNCTIONS": config.CBMC_FN_MAX_FUNCTIONS,
                                 "programs_over_function_cap": len(over_cap),
                                 "programs_kept_from_cleared": len(kept)},
        "config": {
            "PILLARS_BY_LANGUAGE": config.PILLARS_BY_LANGUAGE,
            "FORMAL_VARIANTS": list(config.FORMAL_VARIANTS),
            "STATIC_FLAG_MAIN_SETTING": config.STATIC_FLAG_MAIN_SETTING,
            "CLEARED_MIN_LINE_COVERAGE_PCT": config.CLEARED_MIN_LINE_COVERAGE_PCT,
            "COVERAGE_SENSITIVITY_PCT": list(config.COVERAGE_SENSITIVITY_PCT),
            "CWE_FAMILIES_FILE": config.CWE_FAMILIES_FILE,
        },
        "outputs": {"pillar_matrix.csv": run_id},
    }
    run_manifest.write(manifest)

    print(f"\nPillar matrix: {len(rows)} programs, run {run_id}")
    if any(r["language"] == "C" for r in rows):
        print(f"  C build tiers: {manifest['c_build_tiers']}")
        print(f"  CLEARED rule: {CLEARED_FUNCTION_CAP_RULE}. Programs over the function cap: {len(over_cap)}; "
              f"kept from CLEARED by the rule: {len(kept)}")
    for lang in languages:
        lrows = [r for r in rows if r["language"] == lang]
        print(f"\n  {lang} ({len(lrows)} programs; pillars: {', '.join(config.PILLARS_BY_LANGUAGE[lang])})")
        for variant in config.FORMAL_VARIANTS:
            sfx = VARIANT_SUFFIX[variant]
            cells = _count(r[f"cell_label{sfx}"] for r in lrows)
            cls = _count(r[f"classification{sfx}"] for r in lrows)
            print(f"    [{variant}] cells: {cells}")
            print(f"    [{variant}] classification: {cls}")
    print(f"\nCSV: {csv_path}\nManifest: {config.RUN_MANIFEST}")
    print("=" * 70)
    return run_id


def c_tier_counts(rows):
    """{"reference": {tier: n}, "<toolchain>": {tier: n}} over the matrix's C rows (NOT_CHECKED: no tier)."""
    crows = [r for r in rows if r["language"] == "C"]
    out = {"reference_toolchain": config.C_REFERENCE_TOOLCHAIN,
           "reference": _count(r["build_tier"] or "NOT_CHECKED" for r in crows)}
    for tc in config.C_TOOLCHAINS:
        out[tc] = _count((json.loads(r["build_tiers"]).get(tc) if r["build_tiers"] else None) or "NOT_CHECKED"
                         for r in crows)
    out["permissive"] = {tc: sum(1 for r in crows if tc in json.loads(r.get("build_permissive") or "[]"))
                         for tc in config.C_PERMISSIVE_TOOLCHAINS}
    return out


def _count(values):
    out = {}
    for v in values:
        out[v] = out.get(v, 0) + 1
    return dict(sorted(out.items()))


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Build the pillar matrix and the run manifest.")
    ap.add_argument("--run-id", default=None, help="matrix run ID (default: matrix-<UTC time>)")
    ap.add_argument("--dynamic-run", default=None,
                    help="dynamic run to read (default: the newest complete dynamic run)")
    a = ap.parse_args()
    build_matrix(run_id=a.run_id, dynamic_run=a.dynamic_run)
