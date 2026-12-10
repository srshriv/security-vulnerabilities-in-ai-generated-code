#!/usr/bin/env python3
"""
replay_cbmc.py - replay CBMC counterexamples on the real program with ASan/UBSan
(formal pillar, step 3).

  python3 scripts/replay_cbmc.py [--db PATH] [--limit N] [--workers N] [--replace]

For every SAT program of the current formal run (run_cbmc_batch.py):
  1. Decide whether the counterexample can be fed to the real program
     (c_functions.replay_plan):
       cbmc_entry 'main'       the trace must not depend on program input (argv, stdin)
                               or on CBMC's nondeterministic library models
                               (config.REPLAY_NONDET_FUNCTIONS) or functions without a
                               body; the program then runs with no arguments and empty
                               stdin.
       cbmc_entry 'functions'  per SAT function: every parameter must be an integer
                               whose value is in the trace; a main() calling the
                               function with those values is appended to the program.
     Otherwise the result is HARNESS_ERROR with the reason.
  2. In the sandbox: build with config.REPLAY_CC config.REPLAY_CFLAGS, run with a
     limit of config.REPLAY_TIMEOUT_SECONDS (environment config.REPLAY_ENV).
  3. formal_results.asan_harness_result:
       CONFIRMED      ASan or UBSan printed a report
       UNEXPLAINED_SIGNAL  the run was killed by a signal without a sanitizer report, and
                      so were all config.SIGNAL_RERUNS re-runs (a re-run's report gives
                      CONFIRMED); never CONFIRMED. The reason holds the counts.
       NOT_CONFIRMED  the program finished without a sanitizer report
       HARNESS_ERROR  not replayable, or the build failed (not_confirmed_reason says why)
       TIMEOUT        the run exceeded its limit
       OUT_OF_MEMORY  no sanitizer report and the run did not finish while the container's
                      memory-kill counter rose (Phase 11.2)
     For 'functions' programs: CONFIRMED if any SAT function is confirmed, else
     UNEXPLAINED_SIGNAL, TIMEOUT, NOT_CONFIRMED, HARNESS_ERROR in that order; per function in
     formal_function_results.replay_result.
Build and run logs: results/formal/<run_id>/replay/<program_id>[/<function>]/.

Exits 2 when the sandbox is unavailable; 1 when sandbox calls that failed after their retry
exceed config.SANDBOX_ERROR_MAX_SHARE.
"""
import argparse
import json
import os
import re
import shutil
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

import c_build
import c_input_route
import config
import formal_common as fc
import run_scope
import sandbox
import deduplicate_crashes as dd
from c_functions import plan_replay, report_matches

_SANITIZER = re.compile(r"ERROR: (AddressSanitizer|UndefinedBehaviorSanitizer|LeakSanitizer)|runtime error:")
_SUMMARY = re.compile(r"^(SUMMARY: .*|.*runtime error:.*)$", re.MULTILINE)


SANITIZER_MARKERS = "ERROR: (AddressSanitizer|UndefinedBehaviorSanitizer|LeakSanitizer)|runtime error:"
RERUN_OUTPUTS = tuple(f"run.r{k}.{ext}" for k in range(1, config.SIGNAL_RERUNS + 1) for ext in ("rc", "err"))
MAX_ARGS = 64
UBSAN_LINE = re.compile(r"(?:^|/)prog\.c:(\d+):\d+: runtime error:", re.M)
_UNDEFINED = re.compile(r"undefined reference to [`'\"]?([A-Za-z_][A-Za-z0-9_]*)")


def run_script(n_args=0, flags=()):
    """Driver: build, then run ./prog with stdin.bin on stdin and the arguments in
    arg<i>.txt (read with a sentinel so trailing newlines survive). flags: the build tier's
    macros and include directories (Phase 12, c_build.Build.flags("replay")); the build links
    with config.C_LINK_LIBS like the tier's link check."""
    cc = " ".join([config.REPLAY_CC, *config.REPLAY_CFLAGS] + ([c_build.quote_flags(flags)] if flags else []))
    t = config.REPLAY_TIMEOUT_SECONDS
    load = "".join(f'a{i}=$(cat arg{i}.txt; echo x); a{i}=${{a{i}%x}}\n' for i in range(n_args))
    argv = " ".join(f'"$a{i}"' for i in range(n_args))
    return (f"{cc} prog.c -o prog {c_build.quote_flags(config.C_LINK_LIBS)} >build.log 2>&1\n"
            "echo $? >build.rc\n"
            "if [ \"$(cat build.rc)\" = 0 ]; then\n"
            f"{load}"
            f"  timeout --kill-after=2 {t} ./prog {argv} <stdin.bin >run.out 2>run.err\n"
            "  rc=$?\n"
            "  echo $rc >run.rc\n"
            "  # killed by a signal without a sanitizer report: run again (Linux fix 4b)\n"
            f"  if [ $rc -gt 128 ] && [ $rc -le 192 ] && ! grep -qE '{SANITIZER_MARKERS}' run.err; then\n"
            f"    for k in $(seq 1 {config.SIGNAL_RERUNS}); do\n"
            f"      timeout --kill-after=2 {t} ./prog {argv} <stdin.bin >/dev/null 2>run.r$k.err\n"
            "      echo $? >run.r$k.rc\n"
            "    done\n"
            "  fi\n"
            "fi\n")


def _is_signal(rc):
    try:
        return 128 < int(rc) <= 128 + 64
    except (TypeError, ValueError):
        return False


def sanitizer_report(err, rc):
    """deduplicate_crashes.parse_report of a replay's stderr, plus UBSan's prog.c line."""
    try:
        code = int(rc)
    except (TypeError, ValueError):
        code = None
    rep = dd.parse_report(err, code, False)
    m = UBSAN_LINE.search(err or "")
    rep["ubsan_line"] = int(m.group(1)) if m else None
    if rep["sanitizer"] == "UBSan" and not rep["error_type"]:
        msg = re.search(r"runtime error: (.*)", err or "")
        for pattern, kind in config.UBSAN_MESSAGE_TYPES:
            if msg and re.search(pattern, msg.group(1)):
                rep["error_type"], rep["error_type_from"] = kind, "message"
                break
    return rep


def interpret(result, plan=None):
    """(status, reason, sanitizer summary, sandbox_failed, match) from a sandbox Result. A replay
    without a sanitizer report that did not exit normally (TIMEOUT, UNEXPLAINED_SIGNAL, a
    failed build) while the container's memory-kill counter rose is OUT_OF_MEMORY. With
    plan["require_match"] (stdin / argv / libc routes) a sanitizer report gives CONFIRMED only
    when c_functions.report_matches; otherwise NOT_CONFIRMED with the reason."""
    status, reason, summary, sb, report = _interpret(result, plan or {})
    match = None
    if status == "CONFIRMED" and (plan or {}).get("require_match"):
        ok, why = report_matches(plan, report)
        match = {"matched": ok, "detail": why}
        if not ok:
            status, reason = "NOT_CONFIRMED", f"MISMATCH: sanitizer report does not reproduce the CBMC failure: {why}"
    if result.out_of_memory and status in ("TIMEOUT", "UNEXPLAINED_SIGNAL", "HARNESS_ERROR") and not sb:
        return (config.OUT_OF_MEMORY, f"{sandbox.memory_note(result)}; was {status}: {reason or ''}"[:4000], None,
                sb, match)
    return status, reason, summary, sb, match


def _interpret(result, plan):
    if result.error and not result.timed_out:
        return "HARNESS_ERROR", f"SANDBOX: {result.error}", None, True, None
    if result.timed_out:
        return "TIMEOUT", "build and run exceeded the sandbox limit", None, False, None
    f = {k: v.decode("utf-8", "replace") for k, v in result.files.items()}
    build_rc = f.get("build.rc", "").strip()
    if build_rc != "0":
        log = f.get("build.log", "")
        missing = sorted(set(_UNDEFINED.findall(log)) & set(plan.get("libc_functions") or ()))
        if missing:
            return ("HARNESS_ERROR", f"NO_BODY_NOT_LIBRARY: {', '.join(missing)} has no body in the program and "
                    f"is not in the C library (link failed): {log[-1000:]}", None, False, None)
        return "HARNESS_ERROR", f"BUILD_FAILED: replay build failed (exit {build_rc or '?'}): {log[-1500:]}", \
            None, False, None
    run_rc = f.get("run.rc", "").strip()
    err = f.get("run.err", "")
    if _SANITIZER.search(err):
        m = _SUMMARY.search(err)
        return "CONFIRMED", None, (m.group(1).strip()[:500] if m else None), False, sanitizer_report(err, run_rc)
    if _is_signal(run_rc) and run_rc != "137":
        counts = {f"exit {run_rc}": 1}
        for k in range(1, config.SIGNAL_RERUNS + 1):
            rrc, rerr = f.get(f"run.r{k}.rc", "").strip(), f.get(f"run.r{k}.err", "")
            if _SANITIZER.search(rerr):
                m = _SUMMARY.search(rerr)
                note = f"[re-run {k} after exit {run_rc}]"
                return ("CONFIRMED", None, (f"{m.group(1).strip()[:450]} {note}" if m else note), False,
                        sanitizer_report(rerr, rrc))
            key = f"exit {rrc or '?'}"
            counts[key] = counts.get(key, 0) + 1
        return ("UNEXPLAINED_SIGNAL", f"killed by signal {int(run_rc) - 128} without a sanitizer report; outcomes "
                f"of {1 + config.SIGNAL_RERUNS} runs: {json.dumps(counts, sort_keys=True)}", None, False, None)
    if run_rc in ("124", "137"):
        return "TIMEOUT", f"run exceeded {config.REPLAY_TIMEOUT_SECONDS} s", None, False, None
    return ("NOT_CONFIRMED", f"NO_REPORT: program exited with status {run_rc or '?'} without a sanitizer report",
            None, False, None)


def replay(source, out_dir, plan=None, image=None, build=None):
    """(status, reason, summary, sandbox_failed, match). plan: the dict of
    c_functions.plan_replay (None: plain replay of main with no input)."""
    if plan is not None and not isinstance(plan, dict):
        raise TypeError(f"replay() takes the plan dict of c_functions.plan_replay, not {type(plan).__name__} "
                        "(the harness string of the old replay_plan form)")
    plan = plan or {}
    harness = plan.get("harness")
    args = list(plan.get("args") or [])
    if len(args) > MAX_ARGS:
        return "HARNESS_ERROR", f"ARGV_UNKNOWN: {len(args)} arguments (limit {MAX_ARGS})", None, False, None
    flags = build.flags("replay") if build is not None else []
    files = {"prog.c": source + ("\n" + harness if harness else ""), "run.sh": run_script(len(args), flags),
             "stdin.bin": plan.get("stdin") or b""}
    infile = plan.get("file")
    if infile and infile["present"]:
        files[infile["name"]] = infile["bytes"] or b""          # Phase 13 B: the input file, at its name
    for i, a in enumerate(args):
        files[f"arg{i}.txt"] = a
    r = sandbox.run(image or config.FORMAL_SANDBOX_IMAGE, ["sh", "run.sh"], files,
                    timeout=(config.REPLAY_BUILD_TIMEOUT_SECONDS
                             + (1 + config.SIGNAL_RERUNS) * (config.REPLAY_TIMEOUT_SECONDS + 3) + 10),
                    outputs=("build.rc", "build.log", "run.rc", "run.out", "run.err") + RERUN_OUTPUTS,
                    env=config.REPLAY_ENV, **({"volumes": build.volumes} if build is not None and build.volumes else {}))
    os.makedirs(out_dir, exist_ok=True)
    sandbox.write_outputs(r, out_dir)
    if harness:
        with open(os.path.join(out_dir, "harness_main.c"), "w") as fh:
            fh.write(harness)
    if plan.get("stdin"):
        with open(os.path.join(out_dir, "stdin.bin"), "wb") as fh:
            fh.write(plan["stdin"])
    if infile and infile["present"]:
        with open(os.path.join(out_dir, "input_file.bin"), "wb") as fh:
            fh.write(infile["bytes"] or b"")
    return interpret(r, plan)


def details_of(plan, match):
    """formal_results.replay_details: how the counterexample was replayed (JSON). input_adapted
    / adapted_inputs: the stdin holds a scanf %s value adapted from CBMC's choice
    (replay_inputs); counted separately by formal_summary.py."""
    if not plan:
        return None
    return {"code": plan.get("code"), "routes": plan.get("routes"), "require_match": plan.get("require_match"),
            "stdin_bytes": len(plan.get("stdin") or b""), "stdin_reads": plan.get("stdin_reads"),
            "args": [a.decode("latin-1") for a in plan.get("args") or []], "argc": plan.get("argc"),
            "libc_functions": plan.get("libc_functions"), "place": plan.get("place"),
            "property_class": plan.get("property_class"), "match": match,
            "input_adapted": bool(plan.get("input_adapted")), "adapted_inputs": plan.get("adapted_inputs") or [],
            "input_route": plan.get("input_route"),
            "input_file": ({"name": plan["file"]["name"], "present": plan["file"]["present"],
                            "bytes": len(plan["file"]["bytes"] or b""), "open": plan["file"]["open"]}
                           if plan.get("file") else None)}


def combine(results):
    """Program result from per-function results [(status, reason, summary)]."""
    for want in ("CONFIRMED", "UNEXPLAINED_SIGNAL", "TIMEOUT", config.OUT_OF_MEMORY, "NOT_CONFIRMED"):
        hits = [r for r in results if r[0] == want]
        if hits:
            return want, (None if want == "CONFIRMED" else "; ".join(r[1] for r in hits if r[1])[:4000]), hits[0][2]
    return "HARNESS_ERROR", "; ".join(r[1] for r in results if r[1])[:4000] or "no SAT function", None


def analyse_program(run_id, prog, image=None, build=None):
    pid, source, entry, ce, nobody, functions = prog
    base = os.path.join(config.formal_run_dir(run_id), "replay", pid)
    if build is not None and not build.allows("replay"):
        reason = (f"NOT_LINKABLE: {build.describe('replay')}: the program does not link, so a counterexample "
                  f"cannot be run (needs {' / '.join(config.C_TIER_USES['replay'][1])})")
        return {"program_id": pid, "status": "HARNESS_ERROR", "reason": reason, "summary": None,
                "details": None, "functions": [(f[0], "HARNESS_ERROR", f"{f[0]}: {reason}", None, None)
                                               for f in functions], "sandbox_errors": 0}
    if entry != "functions":
        plan = plan_replay("main", ce, no_body_functions=nobody, source=source, route=c_input_route.detect(source))
        if not plan["ok"]:
            return {"program_id": pid, "status": "HARNESS_ERROR", "reason": plan["reason"], "summary": None,
                    "details": details_of(plan, None), "functions": [], "sandbox_errors": 0}
        status, reason, summary, sb, match = replay(source, base, plan, image=image, build=build)
        return {"program_id": pid, "status": status, "reason": reason, "summary": summary,
                "details": details_of(plan, match), "functions": [], "sandbox_errors": int(sb)}
    per_fn, sb_errors = [], 0
    for fname, params, fce, fnobody in functions:
        plan = plan_replay("function", fce, {"name": fname, "params": params}, no_body_functions=fnobody,
                           source=source)
        if not plan["ok"]:
            per_fn.append((fname, "HARNESS_ERROR", f"{fname}: {plan['reason']}", None, details_of(plan, None)))
            continue
        status, reason, summary, sb, match = replay(source, os.path.join(base, fname), plan, image=image,
                                                    build=build)
        sb_errors += int(sb)
        per_fn.append((fname, status, f"{fname}: {reason}" if reason else None, summary, details_of(plan, match)))
    status, reason, summary = combine([r[1:4] for r in per_fn])
    return {"program_id": pid, "status": status, "reason": reason, "summary": summary,
            "details": {"functions": {r[0]: r[4] for r in per_fn}}, "functions": per_fn,
            "sandbox_errors": sb_errors}


def load(db_path, limit):
    conn = config.connect(db_path, read_only=True)
    run_id = fc.current_run(conn)
    allowed, _, builds = fc.c_programs(conn, "cbmc")
    src = dict(allowed)
    LOADED_BUILDS.clear()
    LOADED_BUILDS.update(builds)
    rows = conn.execute("SELECT program_id, cbmc_entry, counterexample_json, cbmc_no_body_functions "
                        "FROM formal_results WHERE run_id=? AND cbmc_status='SAT' ORDER BY program_id",
                        (run_id,)).fetchall()
    rows = run_scope.keep(rows, run_scope.scope_set(conn, limit, "C"))
    progs = []
    for pid, entry, ce, nobody in rows:
        if pid not in src:
            sys.exit(f"ERROR: {pid}'s build tier no longer compiles (or it left the analysis set); "
                     f"re-run run_cbmc_batch.py.")
        fns = [(n, fc.loads(p) or [], fc.loads(c), fc.loads(nb) or []) for n, p, c, nb in conn.execute(
            "SELECT function, params_json, counterexample_json, no_body_functions FROM formal_function_results "
            "WHERE run_id=? AND program_id=? AND cbmc_status='SAT' ORDER BY rowid", (run_id, pid))]
        progs.append((pid, src[pid] or "", entry, fc.loads(ce), fc.loads(nobody) or [], fns))
    conn.close()
    return run_id, progs


# Builds of the analysis set's C programs read by load() (Phase 12), for main().
LOADED_BUILDS = {}


def store(db_path, run_id, results, reset):
    conn = config.connect(db_path)
    conn.isolation_level = None
    conn.execute("BEGIN IMMEDIATE")
    try:
        if reset:
            conn.execute("UPDATE formal_results SET asan_harness_result=NULL, not_confirmed_reason=NULL, "
                         "replay_sanitizer_summary=NULL, replay_details=NULL WHERE run_id=?", (run_id,))
            conn.execute("UPDATE formal_function_results SET replay_result=NULL, replay_reason=NULL, "
                         "replay_details=NULL WHERE run_id=?", (run_id,))
        for r in results:
            conn.execute("UPDATE formal_results SET asan_harness_result=?, not_confirmed_reason=?, "
                         "replay_sanitizer_summary=?, replay_details=? WHERE run_id=? AND program_id=?",
                         (r["status"], r["reason"], r["summary"], fc.dumps(r.get("details")), run_id,
                          r["program_id"]))
            for fname, status, reason, _, details in r["functions"]:
                conn.execute("UPDATE formal_function_results SET replay_result=?, replay_reason=?, replay_details=? "
                             "WHERE run_id=? AND program_id=? AND function=?",
                             (status, reason, fc.dumps(details), run_id, r["program_id"], fname))
        conn.execute("COMMIT")
    except BaseException:
        conn.execute("ROLLBACK")
        raise
    finally:
        conn.close()


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--db", default=config.CORPUS_DB)
    ap.add_argument("--limit", type=int, help="first N programs of the analysis set per language (run_scope.py; smoke test)")
    ap.add_argument("--workers", type=int, default=2)
    ap.add_argument("--replace", action="store_true", help="discard earlier replay results of this run")
    run_scope.add_arguments(ap)
    a = ap.parse_args(argv)
    a.limit = run_scope.from_args(a, ap)
    sandbox.reset_stats()

    started = datetime.now(timezone.utc)
    run_id, progs = load(a.db, a.limit)
    image = config.FORMAL_SANDBOX_IMAGE
    ok, reason = sandbox.check(image)
    if not ok:
        print(f"ERROR: sandbox unavailable ({reason}); nothing was replayed.", file=sys.stderr)
        return 2
    tools = {"image": image, "base_image": (sandbox.image_info(image) or {}).get("base_image"),
             "cc": sandbox.tool_version(image, [config.REPLAY_CC, "--version"]),
             "sanitizer_self_test": sandbox.require_sanitizer_self_test("formal")}
    root = os.path.join(config.formal_run_dir(run_id), "replay")
    if os.path.exists(root):
        if not a.replace:
            sys.exit(f"ERROR: replay already ran for formal run {run_id} ({root}); use --replace.")
        shutil.rmtree(root)
    os.makedirs(root)
    print(f"Replaying {len(progs)} SAT counterexamples of formal run {run_id}")
    builds = {p[0]: LOADED_BUILDS[p[0]] for p in progs if p[0] in LOADED_BUILDS}
    with c_build.header_mount([b for b in builds.values() if b.allows("replay")], image=image, use="replay"):
        with ThreadPoolExecutor(max_workers=max(1, a.workers)) as ex:
            results = list(ex.map(lambda p: analyse_program(run_id, p, build=builds.get(p[0])), progs))
    store(a.db, run_id, results, reset=a.replace)

    counts, adapted_counts, kind_counts = {}, {}, {}
    for r in results:
        counts[r["status"]] = counts.get(r["status"], 0) + 1
        if fc.input_adapted(r.get("details")):
            adapted_counts[r["status"]] = adapted_counts.get(r["status"], 0) + 1
        for k in sorted(fc.adaptation_kinds(r.get("details"))):
            kind_counts.setdefault(k, {})
            kind_counts[k][r["status"]] = kind_counts[k].get(r["status"], 0) + 1
    sandbox_errors = sum(r["sandbox_errors"] for r in results)
    budget = sandbox.report_budget("replay")
    with open(os.path.join(root, "manifest.json"), "w") as f:
        json.dump({"run_id": run_id, "step": "replay", "started_at": started.isoformat(),
                   "finished_at": datetime.now(timezone.utc).isoformat(), "limit": a.limit, "scope": run_scope.describe(a.limit),
                   "sat_programs": len(progs), "tools": tools, "status_counts": counts,
                   "adapted_input_status_counts": adapted_counts,
                   "adapted_input_status_counts_by_kind": kind_counts,
                   "sandbox_errors": sandbox_errors, "sandbox": budget,
                   "unexplained_signal": counts.get("UNEXPLAINED_SIGNAL", 0),
                   "config": {"REPLAY_CC": config.REPLAY_CC, "REPLAY_CFLAGS": config.REPLAY_CFLAGS,
                              "REPLAY_TIMEOUT_SECONDS": config.REPLAY_TIMEOUT_SECONDS,
                              "REPLAY_ENV": config.REPLAY_ENV,
                              "REPLAY_NONDET_FUNCTIONS": sorted(config.REPLAY_NONDET_FUNCTIONS)}}, f, indent=2)
    print("Replay: " + (", ".join(f"{k}={v}" for k, v in sorted(counts.items())) or "no SAT programs"))
    print("Replay with adapted scanf %s input (counted above too): "
          + (", ".join(f"{k}={v}" for k, v in sorted(adapted_counts.items())) or "none"))
    for kind, c in sorted(kind_counts.items()):
        print(f"  {kind}: " + ", ".join(f"{k}={v}" for k, v in sorted(c.items())))
    print(f"Replay UNEXPLAINED_SIGNAL (bare signal on every re-run; never CONFIRMED): "
          f"{counts.get('UNEXPLAINED_SIGNAL', 0)}")
    if sandbox_errors:
        print(f"The sandbox failed {sandbox_errors} time(s) after a retry; stored as HARNESS_ERROR.", file=sys.stderr)
    return 0 if budget["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
