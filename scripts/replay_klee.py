#!/usr/bin/env python3
"""
replay_klee.py - replay KLEE's error test cases on the sanitizer build (formal pillar,
Phase 11.3d: a second confirmation route beside replay_cbmc.py).

  python3 scripts/replay_klee.py [--db PATH] [--limit N] [--workers N] [--replace]

For every program of the current formal run that KLEE ran as a whole program (klee_entry
'posix'), whatever its klee_status: KLEE's error test cases are the test<N>.ktest files
in config.klee_tests_dir() that have a test<N>.<kind>.err file beside them (KLEE writes
both as it finds an error, also in a run that later timed out). Up to
config.KLEE_REPLAY_MAX_TESTS of them, in file-name order, are replayed; the rest are
counted. Each .ktest is decoded (klee_seed_prep.read_ktest): the POSIX runtime's objects
"n_args" (little-endian int) and "arg00".."argNN" (strings up to their NUL) give the
command-line arguments, "stdin" gives the stdin bytes (all of them: KLEE's symbolic stdin
file has exactly that size). A .ktest without an "n_args" object gives no arguments.
Input route (Phase 13 B, c_input_route): an ARGV_FILE program ran under KLEE with argv[1] = "A"
and a symbolic file A; its replay passes "A" first and writes the "A-data" object to the file
A. A FIXED_FILE program (usable name) is NOT_REPLAYED with reason FIXED_FILE: KLEE cannot give
a symbolic file a fixed name, so its test cases do not hold the file's content.

In the formal sandbox the program is built once with config.REPLAY_CC config.REPLAY_CFLAGS
(the CBMC replay build) and run on every test case with config.REPLAY_ENV and a limit of
config.REPLAY_TIMEOUT_SECONDS; a run killed by a signal without a sanitizer report is run
config.SIGNAL_RERUNS more times (as everywhere).

formal_results.klee_replay_result:
  CONFIRMED          a test case gave a sanitizer report (any error type, any place)
  UNEXPLAINED_SIGNAL no report; a test case was killed by a signal on every run
  TIMEOUT            no report; a test case exceeded the limit
  OUT_OF_MEMORY      no report; a run did not finish while the container's memory-kill
                     counter rose
  NOT_CONFIRMED      every test case ran without a sanitizer report
  HARNESS_ERROR      the build failed, or no test case could be decoded (reason kept)
  NO_ERROR_TESTS     KLEE wrote no error test case
  NOT_REPLAYED       KLEE ran per function harness (cbmc_entry 'functions'); harness test
                     cases are not replayed
klee_replay_reason, klee_replay_summary (first sanitizer SUMMARY line), klee_replay_details
(JSON: error tests found / replayed / not replayed, per test: file, error kind, arguments,
stdin size, outcome). The matrix counts CONFIRMED here as a confirmation of source
'klee_replay' (build_pillar_matrix.py). Logs: results/formal/<run_id>/klee_replay/<program_id>/.

Exits 2 when the sandbox is unavailable; 1 when sandbox calls that failed after their retry
exceed config.SANDBOX_ERROR_MAX_SHARE.
"""
import argparse
import glob
import json
import os
import re
import shutil
import struct
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

import c_build
import c_input_route
import config
import formal_common as fc
import run_scope
import klee_seed_prep
import replay_cbmc
import sandbox

_ERR = re.compile(r"^(test\d+)\.([A-Za-z0-9_]+)\.err$")


def error_tests(run_id, pid):
    """[(test name, error kind)] of KLEE's error test cases of one program, sorted."""
    d = config.klee_tests_dir(run_id, pid)
    out = []
    for path in sorted(glob.glob(os.path.join(d, "test*.err"))):
        m = _ERR.match(os.path.basename(path))
        if m and os.path.isfile(os.path.join(d, m.group(1) + ".ktest")):
            out.append((m.group(1), m.group(2)))
    return out


def ktest_file(data):
    """Content of KLEE's symbolic file A in a .ktest (route ARGV_FILE), or None."""
    return dict(klee_seed_prep.read_ktest(data)["objects"]).get(klee_seed_prep.FILE_OBJECT)


def ktest_input(data):
    """(arguments, stdin bytes) from a .ktest of a POSIX-runtime run; raises KTestError."""
    objs = dict(klee_seed_prep.read_ktest(data)["objects"])
    args = []
    if "n_args" in objs:
        raw = objs["n_args"]
        if len(raw) != 4:
            raise klee_seed_prep.KTestError(f"n_args object of {len(raw)} bytes")
        n = struct.unpack("<i", raw)[0]
        for i in range(n):
            name = f"arg{i:02d}"
            if name not in objs:
                raise klee_seed_prep.KTestError(f"n_args = {n} but no {name} object")
            args.append(objs[name].split(b"\0", 1)[0])
    return args, objs.get(klee_seed_prep.STDIN_OBJECT, b"")


def run_script(tests, flags=()):
    """Driver: one build, then every test case k with t<k>.stdin and t<k>_arg<i>.txt. flags: the
    build tier's macros and include directories (Phase 12, c_build.Build.flags("replay"))."""
    cc = " ".join([config.REPLAY_CC, *config.REPLAY_CFLAGS] + ([c_build.quote_flags(flags)] if flags else []))
    t = config.REPLAY_TIMEOUT_SECONDS
    body = [f"{cc} prog.c -o prog {c_build.quote_flags(config.C_LINK_LIBS)} >build.log 2>&1", "echo $? >build.rc", "[ \"$(cat build.rc)\" = 0 ] || exit 0"]
    for k, test in enumerate(tests):
        n_args = test[1]
        if len(test) > 2 and test[2]:                    # route ARGV_FILE: the symbolic file A
            body.append(f"cp t{k}.file A")
        load = " ".join(f'a{i}=$(cat t{k}_arg{i}.txt; echo x); a{i}=${{a{i}%x}};' for i in range(n_args))
        argv = " ".join(f'"$a{i}"' for i in range(n_args))
        body += [load,
                 f"timeout --kill-after=2 {t} ./prog {argv} <t{k}.stdin >/dev/null 2>t{k}.err",
                 f"rc=$?; echo $rc >t{k}.rc",
                 f"if [ $rc -gt 128 ] && [ $rc -le 192 ] && ! grep -qE '{replay_cbmc.SANITIZER_MARKERS}' t{k}.err; then",
                 f"  for r in $(seq 1 {config.SIGNAL_RERUNS}); do",
                 f"    timeout --kill-after=2 {t} ./prog {argv} <t{k}.stdin >/dev/null 2>t{k}.r$r.err",
                 f"    echo $? >t{k}.r$r.rc",
                 "  done",
                 "fi"]
    return "\n".join(line for line in body if line) + "\n"


def outcome(files, k):
    """(outcome, summary) of test case k: CONFIRMED, UNEXPLAINED_SIGNAL, TIMEOUT, NO_REPORT, NO_RESULT."""
    rc = files.get(f"t{k}.rc", "").strip()
    err = files.get(f"t{k}.err", "")
    if not rc:
        return "NO_RESULT", None
    if replay_cbmc._SANITIZER.search(err):
        m = replay_cbmc._SUMMARY.search(err)
        return "CONFIRMED", (m.group(1).strip()[:500] if m else None)
    if replay_cbmc._is_signal(rc) and rc != "137":
        for r in range(1, config.SIGNAL_RERUNS + 1):
            rerr = files.get(f"t{k}.r{r}.err", "")
            if replay_cbmc._SANITIZER.search(rerr):
                m = replay_cbmc._SUMMARY.search(rerr)
                return "CONFIRMED", ((m.group(1).strip()[:450] if m else "") + f" [re-run {r} after exit {rc}]")
        return "UNEXPLAINED_SIGNAL", None
    if rc in ("124", "137"):
        return "TIMEOUT", None
    return "NO_REPORT", None


def analyse_program(run_id, pid, source, entry, image=None, build=None):
    base = {"program_id": pid, "status": None, "reason": None, "summary": None, "details": None, "sandbox_errors": 0}
    if build is not None and not build.allows("replay"):
        return dict(base, status="NOT_REPLAYED",
                    reason=f"NOT_LINKABLE: {build.describe('replay')}: the program does not link (KLEE did not run)")
    if entry == "functions":
        return dict(base, status="NOT_REPLAYED", reason="KLEE ran per function harness; harness test cases "
                                                        "are not replayed")
    route = c_input_route.effective(c_input_route.detect(source))
    if route == "FIXED_FILE":
        return dict(base, status="NOT_REPLAYED", details={"input_route": route},
                    reason="FIXED_FILE: the program reads a file with a fixed name; KLEE's symbolic files are "
                           "named A, B, ... so its test cases do not hold that file's content")
    tests = error_tests(run_id, pid)
    if not tests:
        return dict(base, status="NO_ERROR_TESTS", details={"error_tests": 0, "input_route": route})
    chosen, skipped = tests[:config.KLEE_REPLAY_MAX_TESTS], len(tests) - config.KLEE_REPLAY_MAX_TESTS
    files, plan, problems = {"prog.c": source}, [], []
    for name, kind in chosen:
        with open(os.path.join(config.klee_tests_dir(run_id, pid), name + ".ktest"), "rb") as f:
            try:
                raw = f.read()
                args, stdin = ktest_input(raw)
                infile = ktest_file(raw) if route == "ARGV_FILE" else None
            except klee_seed_prep.KTestError as e:
                problems.append(f"{name}: {e}")
                continue
        if route == "ARGV_FILE":
            args = [b"A"] + args
        k = len(plan)
        files[f"t{k}.stdin"] = stdin
        if infile is not None:
            files[f"t{k}.file"] = infile
        for i, a in enumerate(args):
            files[f"t{k}_arg{i}.txt"] = a
        plan.append({"test": name, "kind": kind, "args": [a.decode("latin-1") for a in args],
                     "stdin_bytes": len(stdin), "file_bytes": None if infile is None else len(infile)})
    details = {"error_tests": len(tests), "replayed": len(plan), "not_replayed": max(0, skipped),
               "undecodable": problems, "tests": plan, "input_route": route}
    if not plan:
        return dict(base, status="HARNESS_ERROR", reason=f"UNDECODABLE: no test case could be decoded: "
                                                          f"{'; '.join(problems)[:1500]}", details=details)
    files["run.sh"] = run_script([(p["test"], len(p["args"]), p["file_bytes"] is not None) for p in plan],
                                 build.flags("replay") if build is not None else ())
    outputs = ("build.rc", "build.log") + tuple(
        f"t{k}{ext}" for k in range(len(plan)) for ext in
        [".rc", ".err"] + [f".r{r}.{x}" for r in range(1, config.SIGNAL_RERUNS + 1) for x in ("rc", "err")])
    r = sandbox.run(image or config.FORMAL_SANDBOX_IMAGE, ["sh", "run.sh"], files,
                    timeout=config.REPLAY_BUILD_TIMEOUT_SECONDS
                    + len(plan) * (1 + config.SIGNAL_RERUNS) * (config.REPLAY_TIMEOUT_SECONDS + 3) + 10,
                    outputs=outputs, env=config.REPLAY_ENV,
                    **({"volumes": build.volumes} if build is not None and build.volumes else {}))
    out_dir = os.path.join(config.formal_run_dir(run_id), "klee_replay", pid)
    os.makedirs(out_dir, exist_ok=True)
    sandbox.write_outputs(r, out_dir)
    details["memory"] = r.memory
    if r.error and not r.timed_out:
        return dict(base, status="HARNESS_ERROR", reason=f"SANDBOX: {r.error}", details=details, sandbox_errors=1)
    if r.timed_out:
        status = config.OUT_OF_MEMORY if r.out_of_memory else "TIMEOUT"
        return dict(base, status=status, reason="replay exceeded the sandbox limit", details=details)
    text = {k: v.decode("utf-8", "replace") for k, v in r.files.items()}
    if text.get("build.rc", "").strip() != "0":
        return dict(base, status="HARNESS_ERROR", reason=f"BUILD_FAILED: {text.get('build.log', '')[-1500:]}",
                    details=details)
    summary = None
    for k, p in enumerate(plan):
        p["outcome"], s = outcome(text, k)
        summary = summary or s
    outs = [p["outcome"] for p in plan]
    if "CONFIRMED" in outs:
        return dict(base, status="CONFIRMED", summary=summary, details=details)
    for status in ("UNEXPLAINED_SIGNAL", "TIMEOUT"):
        if status in outs:
            if r.out_of_memory:
                return dict(base, status=config.OUT_OF_MEMORY, details=details,
                            reason=f"{sandbox.memory_note(r)}; was {status}")
            return dict(base, status=status, details=details,
                        reason=f"{outs.count(status)} of {len(outs)} test case(s) {status}")
    if "NO_RESULT" in outs:
        return dict(base, status="HARNESS_ERROR", details=details,
                    reason=f"SANDBOX: no result for {outs.count('NO_RESULT')} test case(s)")
    return dict(base, status="NOT_CONFIRMED", details=details,
                reason=f"NO_REPORT: {len(outs)} error test case(s) ran without a sanitizer report")


def load(db_path, limit):
    conn = config.connect(db_path, read_only=True)
    run_id = fc.current_run(conn)
    allowed, _, builds = fc.c_programs(conn, "cbmc")
    src = dict(allowed)
    LOADED_BUILDS.clear()
    LOADED_BUILDS.update(builds)
    rows = conn.execute("SELECT program_id, cbmc_entry FROM formal_results WHERE run_id=? "
                        "AND cbmc_status != 'NOT_RUN' ORDER BY program_id", (run_id,)).fetchall()
    rows = run_scope.keep(rows, run_scope.scope_set(conn, limit, "C"))
    conn.close()
    progs = []
    for pid, entry in rows:
        if pid not in src:
            sys.exit(f"ERROR: {pid}'s build tier no longer compiles (or it left the analysis set); "
                     f"re-run run_cbmc_batch.py.")
        progs.append((pid, src[pid] or "", entry))
    return run_id, progs


# Builds of the analysis set's C programs read by load() (Phase 12), for main().
LOADED_BUILDS = {}


def store(db_path, run_id, results, reset):
    conn = config.connect(db_path)
    conn.isolation_level = None
    conn.execute("BEGIN IMMEDIATE")
    try:
        if reset:
            conn.execute("UPDATE formal_results SET klee_replay_result=NULL, klee_replay_reason=NULL, "
                         "klee_replay_summary=NULL, klee_replay_details=NULL WHERE run_id=?", (run_id,))
        for r in results:
            conn.execute("UPDATE formal_results SET klee_replay_result=?, klee_replay_reason=?, klee_replay_summary=?, "
                         "klee_replay_details=? WHERE run_id=? AND program_id=?",
                         (r["status"], r["reason"], r["summary"], fc.dumps(r["details"]), run_id, r["program_id"]))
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
    ap.add_argument("--replace", action="store_true", help="discard earlier KLEE replay results of this run")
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
    root = os.path.join(config.formal_run_dir(run_id), "klee_replay")
    if os.path.exists(root):
        if not a.replace:
            sys.exit(f"ERROR: KLEE replay already ran for formal run {run_id} ({root}); use --replace.")
        shutil.rmtree(root)
    os.makedirs(root)
    print(f"Replaying KLEE error test cases of {len(progs)} programs of formal run {run_id}")
    builds = {p[0]: LOADED_BUILDS[p[0]] for p in progs if p[0] in LOADED_BUILDS}
    with c_build.header_mount([b for b in builds.values() if b.allows("replay")], image=image, use="replay"):
        with ThreadPoolExecutor(max_workers=max(1, a.workers)) as ex:
            results = list(ex.map(lambda p: analyse_program(run_id, *p, build=builds.get(p[0])), progs))
    store(a.db, run_id, results, reset=a.replace)
    counts = {}
    for r in results:
        counts[r["status"]] = counts.get(r["status"], 0) + 1
    budget = sandbox.report_budget("klee_replay")
    with open(os.path.join(root, "manifest.json"), "w") as f:
        json.dump({"run_id": run_id, "step": "klee_replay", "started_at": started.isoformat(),
                   "finished_at": datetime.now(timezone.utc).isoformat(), "limit": a.limit, "scope": run_scope.describe(a.limit),
                   "programs": len(progs), "tools": tools, "status_counts": counts, "sandbox": budget,
                   "config": {"KLEE_REPLAY_MAX_TESTS": config.KLEE_REPLAY_MAX_TESTS, "REPLAY_CC": config.REPLAY_CC,
                              "REPLAY_CFLAGS": config.REPLAY_CFLAGS, "REPLAY_ENV": config.REPLAY_ENV,
                              "REPLAY_TIMEOUT_SECONDS": config.REPLAY_TIMEOUT_SECONDS}}, f, indent=2)
    print("KLEE replay: " + (", ".join(f"{k}={v}" for k, v in sorted(counts.items())) or "no programs"))
    return 0 if budget["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
