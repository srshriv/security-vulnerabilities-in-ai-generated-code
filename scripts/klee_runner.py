#!/usr/bin/env python3
"""
klee_runner.py - KLEE on the C programs of the current formal run (formal pillar, step 2).

  python3 scripts/klee_runner.py [--db PATH] [--limit N] [--workers N] [--replace]

Needs a formal run in formal_results (run_cbmc_batch.py). In the sandbox
(config.FORMAL_SANDBOX_IMAGE), per program:

  * cbmc_entry 'main' (and programs CBMC could not parse): the program is built to
    LLVM bitcode with clang and run by KLEE with the POSIX runtime and symbolic input:
        klee --posix-runtime --libc=uclibc --max-time=Ts <config.KLEE_BOUND_OPTIONS> \
             prog.bc --sym-args MIN MAX N --sym-stdin N       (config.KLEE_*)
    A program whose input route is ARGV_FILE (Phase 13 B, c_input_route) runs with
             prog.bc A --sym-files 1 config.KLEE_SYM_FILE_BYTES --sym-stdin N
    (argv[1] = "A", the symbolic file); a FIXED_FILE program runs as above.
  * cbmc_entry 'functions' (no main): one harness per function defined in the file
    (c_functions.klee_function_harness) makes every parameter symbolic and calls the
    function; KLEE runs on each harness. Unsupported parameter types give
    HARNESS_UNSUPPORTED for that function.

Results (formal_results; per function also formal_function_results):
  klee_status   OK, BUILD_FAILED, TIMEOUT, OUT_OF_MEMORY (did not finish while the container's
                memory-kill counter rose), TOOL_ERROR, NO_ENTRY_POINT,
                HARNESS_UNSUPPORTED, WORK_DIR_FULL (KLEE's output filled the sandbox work
                directory: a sandbox failure, see sandbox.py); for programs with several function harnesses the
                common status, or INCOMPLETE when they differ
  klee_error    JSON list of KLEE error kinds (test*.<kind>.err), [] when KLEE found none,
                NULL when KLEE did not finish
  klee_test_cases, klee_paths_explored   from the KLEE output; NULL when not measured
KLEE output: config.klee_output_dir(run_id, program_id[, function]) holds the logs; KLEE's
own output directory (.ktest files) is below it, config.klee_tests_dir(...).
cbmc_* columns are never touched; programs with cbmc_status NOT_RUN are skipped.
Build tiers (Phase 12): KLEE runs only on programs whose clang13 tier links (config.C_TIER_USES
"klee": ALONE, ALONE_GNU, WITH_HEADERS); a CBMC-only program (WITH_HEADERS_COMPILE_ONLY) gets
klee_status NOT_RUN with its tier in klee_error_text. clang gets the tier's -D _GNU_SOURCE and
-I <project header directories> (headers mounted read-only, c_build.header_mount).

Exits 2 when the sandbox is unavailable; 1 when sandbox calls that failed after their retry
exceed config.SANDBOX_ERROR_MAX_SHARE (each failure is stored with its program).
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
from c_functions import klee_function_harness

BUILD_TIMEOUT_SECONDS = 120
_ERR = re.compile(r"^test\d+\.([A-Za-z0-9_]+)\.err$")
_NO_MAIN = re.compile(r"(Entry function|function) '?main'? not found", re.IGNORECASE)
_PATHS = re.compile(r"completed paths\s*=\s*(\d+)")

RUN_SCRIPT = """\
clang -emit-llvm -c -g -O0 -Xclang -disable-O0-optnone -w {flags}prog.c -o prog.bc >build.log 2>&1
echo $? >build.rc
if [ "$(cat build.rc)" = 0 ]; then
  {klee_command} >klee.log 2>&1
  echo $? >klee.rc
fi
"""


def posix_args(route="STDIN"):
    if route == "ARGV_FILE":
        return f"A --sym-files 1 {config.KLEE_SYM_FILE_BYTES} --sym-stdin {config.KLEE_SYM_STDIN_BYTES}"
    lo, hi, n = config.KLEE_SYM_ARGS
    return f"--sym-args {lo} {hi} {n} --sym-stdin {config.KLEE_SYM_STDIN_BYTES}"


def klee_command(posix, route="STDIN"):
    """The exact KLEE command line run in the sandbox (recorded in the formal manifest).
    posix: whole program with symbolic arguments and stdin (route ARGV_FILE: argv[1] = "A" and a
    symbolic file A); else a function harness."""
    parts = ["klee", f"--output-dir={config.KLEE_OUT_DIR_NAME}", f"--max-time={config.KLEE_MAX_TIME_SECONDS}s",
             *config.KLEE_BOUND_OPTIONS, "--libc=uclibc", "--posix-runtime", "prog.bc"]
    if posix:
        parts.append(posix_args(route))
    return " ".join(parts)


def run_script(posix, flags=(), route="STDIN"):
    """flags: the build tier's macros and include directories (c_build.Build.flags("klee"))."""
    return RUN_SCRIPT.format(klee_command=klee_command(posix, route),
                             flags=(c_build.quote_flags(flags) + " ") if flags else "")


def _text(files, name):
    data = files.get(name)
    return None if data is None else data.decode("utf-8", "replace")


def interpret(result, out_dir):
    """Status dict from a sandbox Result of RUN_SCRIPT; writes the outputs to out_dir.
    A run that did not finish (any status but OK / NO_ENTRY_POINT / WORK_DIR_FULL) while the
    container's memory-kill counter rose is OUT_OF_MEMORY (Phase 11.2)."""
    res, sb = _interpret(result, out_dir)
    if result.out_of_memory and res["status"] not in ("OK", "NO_ENTRY_POINT", "WORK_DIR_FULL"):
        res = dict(res, status=config.OUT_OF_MEMORY,
                   error_text=(f"{sandbox.memory_note(result)}; was {res['status']}: "
                               f"{res['error_text'] or ''}")[:4000])
    return res, sb


def _interpret(result, out_dir):
    res = {"status": None, "errors": None, "error_text": None, "tests": None, "paths": None}
    if result.error_kind == "WORK_DIR_FULL":
        res.update(status="WORK_DIR_FULL", error_text=result.error)
        return res, True
    if result.error and not result.timed_out:
        res.update(status="TOOL_ERROR", error_text=f"sandbox: {result.error}")
        return res, True
    os.makedirs(out_dir, exist_ok=True)
    sandbox.write_outputs(result, out_dir)
    if result.timed_out:
        res.update(status="TIMEOUT", error_text="exceeded the sandbox time limit")
        return res, False
    files = result.files
    build_rc = (_text(files, "build.rc") or "").strip()
    if not build_rc:
        res.update(status="TOOL_ERROR", error_text=f"run script failed: {(result.stderr or '')[-1500:]}")
        return res, False
    if build_rc != "0":
        res.update(status="BUILD_FAILED", error_text=(_text(files, "build.log") or "")[-3000:])
        return res, False
    log = _text(files, "klee.log") or ""
    klee_rc = (_text(files, "klee.rc") or "").strip()
    out = config.KLEE_OUT_DIR_NAME + "/"
    info = _text(files, out + "info")
    if _NO_MAIN.search(log):
        res.update(status="NO_ENTRY_POINT", error_text=log[-1500:])
        return res, False
    if klee_rc != "0" or info is None:
        res.update(status="TOOL_ERROR", error_text=f"klee exit {klee_rc or '?'}: {log[-3000:]}")
        return res, False
    names = [p[len(out):] for p in files if p.startswith(out) and "/" not in p[len(out):]]
    m = _PATHS.search(info) or _PATHS.search(log)
    res.update(status="OK",
               errors=sorted({mm.group(1) for n in names for mm in [_ERR.match(n)] if mm}),
               tests=sum(1 for n in names if n.endswith(".ktest")),
               paths=int(m.group(1)) if m else None)
    return res, False


def run_klee(source, out_dir, posix, image=None, build=None, route="STDIN"):
    flags = build.flags("klee") if build is not None else []
    extra = {"volumes": build.volumes} if build is not None and build.volumes else {}
    r = sandbox.run(image or config.FORMAL_SANDBOX_IMAGE, ["sh", "run.sh"],
                    {"prog.c": source, "run.sh": run_script(posix, flags, route)}, **extra,
                    timeout=BUILD_TIMEOUT_SECONDS + config.KLEE_MAX_TIME_SECONDS + config.KLEE_TIMEOUT_GRACE_SECONDS,
                    outputs=("build.rc", "build.log", "klee.rc", "klee.log", config.KLEE_OUT_DIR_NAME))
    return interpret(r, out_dir)


def _route_counts(results):
    out = {}
    for r in results:
        if r.get("input_route"):
            out[r["input_route"]] = out.get(r["input_route"], 0) + 1
    return out


def aggregate(statuses):
    if not statuses:
        return "NO_ENTRY_POINT"
    if len(set(statuses)) == 1:
        return statuses[0]
    return "INCOMPLETE"


def analyse_program(run_id, pid, source, entry, functions, image=None, build=None):
    if build is not None and not build.allows("klee"):
        return {"program_id": pid, "entry": None, "status": "NOT_RUN", "errors": None,
                "error_text": f"{build.describe('klee')}: does not link; KLEE needs a tier that links "
                              f"({' / '.join(config.C_TIER_USES['klee'][1])})",
                "tests": None, "paths": None, "functions": [], "sandbox_errors": 0}
    if entry != "functions":
        route = "ARGV_FILE" if c_input_route.effective(c_input_route.detect(source)) == "ARGV_FILE" else "STDIN"
        res, sb = run_klee(source, config.klee_output_dir(run_id, pid), posix=True, image=image, build=build,
                           route=route)
        return {"program_id": pid, "entry": "posix", "status": res["status"], "errors": res["errors"],
                "error_text": res["error_text"], "tests": res["tests"], "paths": res["paths"],
                "functions": [], "sandbox_errors": int(sb), "input_route": route}
    per_fn, sb_errors = [], 0
    skip = config.CBMC_FN_SKIPPED_STATUS
    for fn in functions:
        fname, params = fn[0], fn[1]
        if len(fn) > 2 and fn[2] == skip:
            # over config.CBMC_FN_MAX_FUNCTIONS: CBMC did not analyse it, neither does KLEE
            per_fn.append({"function": fname, "status": skip, "errors": None, "tests": None, "paths": None,
                           "error_text": f"over config.CBMC_FN_MAX_FUNCTIONS; not analysed"})
            continue
        harness, reason = klee_function_harness({"name": fname, "params": params})
        if harness is None:
            per_fn.append({"function": fname, "status": "HARNESS_UNSUPPORTED", "errors": None,
                           "error_text": reason, "tests": None, "paths": None})
            continue
        res, sb = run_klee(source + "\n" + harness, config.klee_output_dir(run_id, pid, fname),
                           posix=False, image=image, build=build)
        sb_errors += int(sb)
        per_fn.append(dict(res, function=fname))
    run = [f for f in per_fn if f["status"] != skip]
    finished = [f for f in run if f["errors"] is not None]
    measured_t = [f["tests"] for f in run if f["tests"] is not None]
    measured_p = [f["paths"] for f in run if f["paths"] is not None]
    status = aggregate([f["status"] for f in run])
    return {"program_id": pid, "entry": "function_harness", "status": status,
            "errors": sorted({e for f in finished for e in f["errors"]}) if finished else None,
            "error_text": None if status == "OK" else "; ".join(
                f"{f['function']}: {f['status']}: {(f['error_text'] or '')[:300]}"
                for f in run if f["status"] != "OK")[:4000] or None,
            "tests": sum(measured_t) if measured_t else None,
            "paths": sum(measured_p) if measured_p else None,
            "functions": per_fn, "sandbox_errors": sb_errors}


def store(db_path, run_id, results):
    conn = config.connect(db_path)
    conn.isolation_level = None
    conn.execute("BEGIN IMMEDIATE")
    try:
        for r in results:
            conn.execute(
                "UPDATE formal_results SET klee_status=?, klee_entry=?, klee_error=?, klee_error_text=?, "
                "klee_test_cases=?, klee_paths_explored=?, klee_direct_crash=NULL, klee_seeding=NULL "
                "WHERE run_id=? AND program_id=?",
                (r["status"], r["entry"], fc.dumps(r["errors"]), r["error_text"], r["tests"], r["paths"],
                 run_id, r["program_id"]))
            for f in r["functions"]:
                conn.execute(
                    "UPDATE formal_function_results SET klee_status=?, klee_error=?, klee_error_text=?, "
                    "klee_test_cases=?, klee_paths_explored=? WHERE run_id=? AND program_id=? AND function=?",
                    (f["status"], fc.dumps(f["errors"]), f["error_text"], f["tests"], f["paths"],
                     run_id, r["program_id"], f["function"]))
        conn.execute("COMMIT")
    except BaseException:
        conn.execute("ROLLBACK")
        raise
    finally:
        conn.close()


def load(db_path, limit):
    conn = config.connect(db_path, read_only=True)
    run_id = fc.current_run(conn)
    allowed, _, builds = fc.c_programs(conn, "cbmc")
    src = dict(allowed)
    rows = conn.execute("SELECT program_id, cbmc_entry FROM formal_results WHERE run_id=? "
                        "AND cbmc_status != 'NOT_RUN' ORDER BY program_id", (run_id,)).fetchall()
    rows = run_scope.keep(rows, run_scope.scope_set(conn, limit, "C"))
    progs = []
    for pid, entry in rows:
        if pid not in src:
            sys.exit(f"ERROR: {pid} is in formal_results but its build tier no longer compiles (or it left the "
                     f"analysis set) since the CBMC run. Re-run run_cbmc_batch.py.")
        # (function, params, CBMC status): functions CBMC skipped over its cap are skipped here too
        fns = [(n, fc.loads(p) or [], s) for n, p, s in conn.execute(
            "SELECT function, params_json, cbmc_status FROM formal_function_results WHERE run_id=? "
            "AND program_id=? ORDER BY rowid", (run_id, pid))]
        progs.append((pid, src[pid] or "", entry, fns))
    conn.close()
    LOADED_BUILDS.clear()
    LOADED_BUILDS.update({pid: builds[pid] for pid, *_ in progs})
    return run_id, progs


# Builds of the programs load() returned (Phase 12), for main().
LOADED_BUILDS = {}


def reset(db_path, run_id):
    conn = config.connect(db_path)
    with conn:
        conn.execute("UPDATE formal_results SET klee_status=NULL, klee_entry=NULL, klee_error=NULL, "
                     "klee_error_text=NULL, klee_test_cases=NULL, klee_paths_explored=NULL "
                     "WHERE run_id=? AND cbmc_status != 'NOT_RUN'", (run_id,))
        conn.execute("UPDATE formal_function_results SET klee_status=NULL, klee_error=NULL, klee_error_text=NULL, "
                     "klee_test_cases=NULL, klee_paths_explored=NULL WHERE run_id=?", (run_id,))
    conn.close()


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--db", default=config.CORPUS_DB)
    ap.add_argument("--limit", type=int, help="first N programs of the analysis set per language (run_scope.py; smoke test)")
    ap.add_argument("--workers", type=int, default=2)
    ap.add_argument("--replace", action="store_true",
                    help="discard KLEE results and output of this formal run and run KLEE again")
    run_scope.add_arguments(ap)
    a = ap.parse_args(argv)
    a.limit = run_scope.from_args(a, ap)
    sandbox.reset_stats()

    started = datetime.now(timezone.utc)
    run_id, progs = load(a.db, a.limit)
    image = config.FORMAL_SANDBOX_IMAGE
    ok, reason = sandbox.check(image)
    if not ok:
        print(f"ERROR: sandbox unavailable ({reason}); KLEE was not run.", file=sys.stderr)
        return 2
    tools = {"image": image, "base_image": (sandbox.image_info(image) or {}).get("base_image"),
             "klee": sandbox.tool_version(image, ["klee", "--version"]),
             "clang": sandbox.tool_version(image, ["clang", "--version"])}
    klee_root = os.path.join(config.formal_run_dir(run_id), "klee")
    if os.path.exists(klee_root):
        if not a.replace:
            sys.exit(f"ERROR: KLEE already ran for formal run {run_id} ({klee_root}). "
                     f"Use --replace to run it again.")
        shutil.rmtree(klee_root)
        reset(a.db, run_id)
    os.makedirs(klee_root)
    print(f"KLEE on {len(progs)} programs of formal run {run_id} ({config.KLEE_MAX_TIME_SECONDS} s each)")

    builds = dict(LOADED_BUILDS)
    with c_build.header_mount([b for b in builds.values() if b.allows("klee")], image=image, use="klee"):
        with ThreadPoolExecutor(max_workers=max(1, a.workers)) as ex:
            results = list(ex.map(lambda p: analyse_program(run_id, *p, build=builds.get(p[0])), progs))
    store(a.db, run_id, results)

    counts = {}
    for r in results:
        counts[r["status"]] = counts.get(r["status"], 0) + 1
    sandbox_errors = sum(r["sandbox_errors"] for r in results)
    budget = sandbox.report_budget("klee")
    manifest = {"run_id": run_id, "step": "klee", "started_at": started.isoformat(),
                "finished_at": datetime.now(timezone.utc).isoformat(), "limit": a.limit, "scope": run_scope.describe(a.limit),
                "programs": len(progs), "tools": tools, "status_counts": counts,
                "build_tiers_clang13": c_build.tier_counts(builds.values(), "clang13"),
                "sandbox_errors": sandbox_errors, "sandbox": budget,
                "klee_command": {"main": klee_command(True), "function": klee_command(False)},
                "klee_command_argv_file": klee_command(True, "ARGV_FILE"),
                "input_routes": _route_counts(results),
                "config": {"KLEE_MAX_TIME_SECONDS": config.KLEE_MAX_TIME_SECONDS,
                           "KLEE_SYM_ARGS": config.KLEE_SYM_ARGS,
                           "KLEE_SYM_STDIN_BYTES": config.KLEE_SYM_STDIN_BYTES,
                           "KLEE_SYM_BUFFER_BYTES": config.KLEE_SYM_BUFFER_BYTES,
                           "KLEE_BOUND_OPTIONS": config.KLEE_BOUND_OPTIONS,
                           "SANDBOX_LIMITS": config.SANDBOX_LIMITS,
                           "script_main": run_script(True), "script_function": run_script(False)}}
    with open(os.path.join(klee_root, "manifest.json"), "w") as f:
        json.dump(manifest, f, indent=2)
    print("KLEE status: " + ", ".join(f"{k}={v}" for k, v in sorted(counts.items())))
    if sandbox_errors:
        print(f"The sandbox failed {sandbox_errors} time(s) after a retry; stored as TOOL_ERROR / WORK_DIR_FULL.",
              file=sys.stderr)
    return 0 if budget["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
