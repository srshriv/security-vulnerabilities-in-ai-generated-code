#!/usr/bin/env python3
"""
diagnose_kills.py - find out why CBMC runs were killed (Phase 11.2). Diagnostics only:
writes nothing to the database.

  python3 scripts/diagnose_kills.py [--db PATH] [--program ID ...] [--memory-factor F]

Programs: the --program IDs, else every program of the current formal run whose CBMC
run ended with exit code 137 (SIGKILL) or status OUT_OF_MEMORY / TOOL_ERROR / TIMEOUT
(programs analysed per function are skipped: give the program ID to run its main
command anyway). Each program runs twice in the formal sandbox, with exactly the
command and time limit of run_cbmc_batch.py:

  1. configured   config.SANDBOX_LIMITS (what the pipeline uses)
  2. more memory  the memory limit times --memory-factor (default 2), everything else
                  unchanged: if the program then finishes, memory was the limit

For each run: exit code (and signal), the command's own elapsed time, the container's
memory-kill counter (cgroup v2 memory.events oom_kill; cgroup v1 memory.oom_control),
memory.peak, the memory limit, CBMC's last status message and the stderr tail.

Verdict per program, from run 1 (cgroup v2 counts kills by any OOM killer, the
container's own and the kernel's global one, in oom_kill):
  OUT_OF_MEMORY      oom_kill rose: killed at the memory limit (proven)
  TIME_LIMIT         exit 124, or exit 137 at or after the time limit (timeout's -k)
  SIGKILL_NOT_MEMORY exit 137 before the time limit and oom_kill unchanged: not a
                     memory kill and not the time limit; the cause is elsewhere
  FINISHED           CBMC finished (status from classify)
  UNDETERMINED       the counter could not be read, or the sandbox call failed

Output: results/diagnostics/<UTC time>/kills.json and kills.txt (also printed).
Exit status: 0; 2 when the sandbox is unavailable.
"""
import argparse
import json
import os
import re
import sys
from datetime import datetime, timezone

import c_build
import config
import formal_common as fc
import parse_cbmc_xml
import run_cbmc_batch
import sandbox

_SIZE = re.compile(r"^(\d+)([kmg]?)$", re.IGNORECASE)


def scale_memory(value, factor):
    """'2g' * 2 -> '4096m' (docker --memory syntax)."""
    m = _SIZE.match(str(value).strip())
    if not m:
        raise ValueError(f"unreadable memory limit {value!r}")
    mib = int(m.group(1)) * {"": 1 / (1024 * 1024), "k": 1 / 1024, "m": 1, "g": 1024}[m.group(2).lower()]
    return f"{int(mib * factor)}m"


def one_run(source, limits, image=None, build=None):
    flags = build.flags("cbmc") if build is not None else []
    extra = {"volumes": build.volumes} if build is not None and build.volumes else {}
    r = sandbox.run(image or config.FORMAL_SANDBOX_IMAGE, run_cbmc_batch.cbmc_command(flags=flags), {"prog.c": source},
                    timeout=config.CBMC_TIMEOUT_SECONDS, limits=limits, **extra)
    res = parse_cbmc_xml.classify(r.stdout, r.stderr, r.returncode, r.timed_out) if not r.error else None
    rc = r.returncode
    return {"limits": dict(config.SANDBOX_LIMITS, **(limits or {})),
            "exit_code": rc, "signal": rc - 128 if rc is not None and 128 < rc <= 192 else None,
            "elapsed_ms": r.elapsed_ms, "timed_out": r.timed_out, "oom_kills": r.oom_kills, "memory": r.memory,
            "cbmc_status": res["status"] if res else None,
            "last_status_message": parse_cbmc_xml.last_status_message(r.stdout),
            "stderr_tail": (r.stderr or "")[-2000:] or None, "sandbox_error": r.error}


def verdict(run):
    """(verdict, explanation) from one run (see the module docstring)."""
    if run["sandbox_error"]:
        return "UNDETERMINED", f"sandbox call failed: {run['sandbox_error'][:300]}"
    if run["oom_kills"]:
        m = run["memory"] or {}
        return "OUT_OF_MEMORY", (f"memory.events oom_kill rose by {run['oom_kills']} (cgroup {m.get('cgroup')}, "
                                 f"limit {m.get('limit_bytes')} B, peak {m.get('peak_bytes')} B)")
    rc, ms = run["exit_code"], run["elapsed_ms"]
    limit_ms = config.CBMC_TIMEOUT_SECONDS * 1000
    if rc == 124 or run["timed_out"]:
        return "TIME_LIMIT", f"exit {rc} after {ms} ms (limit {limit_ms} ms)"
    if run["oom_kills"] is None:
        return "UNDETERMINED", (f"exit {rc} after {ms} ms; the memory-kill counter was not readable "
                                f"(cgroup {(run['memory'] or {}).get('cgroup')})")
    if rc == 137:
        return "SIGKILL_NOT_MEMORY", (f"SIGKILL after {ms} ms, before the {limit_ms} ms limit, with oom_kill "
                                      f"unchanged: neither a memory kill nor the time limit")
    if run["cbmc_status"] in config.CBMC_FINISHED_STATUSES:
        return "FINISHED", f"CBMC finished: {run['cbmc_status']} (exit {rc}, {ms} ms)"
    return "UNDETERMINED", f"exit {rc} after {ms} ms, status {run['cbmc_status']}, oom_kill unchanged"


def select_programs(conn, wanted):
    allowed, _, builds = fc.c_programs(conn, "cbmc")
    src = dict(allowed)
    SELECTED_BUILDS.clear()
    SELECTED_BUILDS.update(builds)
    if wanted:
        missing = [p for p in wanted if p not in src]
        if missing:
            sys.exit(f"ERROR: not C programs of the analysis set whose build tier compiles: {', '.join(missing)}")
        return [(p, src[p]) for p in wanted]
    run_id = fc.current_run(conn)
    rows = conn.execute("SELECT program_id FROM formal_results WHERE run_id=? AND cbmc_entry='main' AND "
                        "(cbmc_exit_code=137 OR cbmc_status IN ('OUT_OF_MEMORY','TOOL_ERROR','TIMEOUT')) "
                        "ORDER BY program_id", (run_id,)).fetchall()
    return [(p, src[p]) for (p,) in rows if p in src]


# Builds read by select_programs (Phase 12), for main().
SELECTED_BUILDS = {}


def text_report(rep):
    lines = [f"Kill diagnosis {rep['started_at']} (image {rep['image']}, CBMC timeout "
             f"{rep['cbmc_timeout_seconds']} s, memory {rep['memory_configured']} / {rep['memory_raised']})", ""]
    for p in rep["programs"]:
        lines.append(f"{p['program_id']}: {p['verdict']} - {p['explanation']}")
        for name in ("configured", "more_memory"):
            r = p[name]
            lines.append(f"    {name:<11} exit {r['exit_code']}  {r['elapsed_ms']} ms  oom_kill "
                         f"{r['oom_kills']}  peak {(r['memory'] or {}).get('peak_bytes')} B  status "
                         f"{r['cbmc_status']}  last message: {r['last_status_message']}")
    lines += ["", "Verdict counts: " + ", ".join(f"{k}={v}" for k, v in sorted(rep["verdicts"].items()))]
    return "\n".join(lines) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--db", default=config.CORPUS_DB)
    ap.add_argument("--program", action="append", default=[])
    ap.add_argument("--memory-factor", type=float, default=2.0)
    ap.add_argument("--out-dir")
    a = ap.parse_args(argv)
    if a.memory_factor <= 1:
        sys.exit("ERROR: --memory-factor must be above 1.")
    conn = config.connect(a.db, read_only=True)
    programs = select_programs(conn, a.program)
    conn.close()
    if not programs:
        sys.exit("ERROR: no programs to diagnose.")
    image = config.FORMAL_SANDBOX_IMAGE
    ok, reason = sandbox.check(image)
    if not ok:
        print(f"ERROR: sandbox unavailable ({reason}); nothing was run.", file=sys.stderr)
        return 2
    started = datetime.now(timezone.utc)
    raised = scale_memory(config.SANDBOX_LIMITS["memory"], a.memory_factor)
    rep = {"started_at": started.isoformat(), "image": image, "cbmc_command": run_cbmc_batch.cbmc_command(),
           "cbmc_timeout_seconds": config.CBMC_TIMEOUT_SECONDS,
           "memory_configured": config.SANDBOX_LIMITS["memory"], "memory_raised": raised,
           "programs": [], "verdicts": {}}
    builds = {pid: SELECTED_BUILDS[pid] for pid, _ in programs if pid in SELECTED_BUILDS}
    with c_build.header_mount(list(builds.values()), image=image, use="cbmc"):
        for pid, source in programs:
            b = builds.get(pid)
            first = one_run(source or "", None, image, b)
            second = one_run(source or "", {"memory": raised}, image, b)
            v, why = verdict(first)
            rep["programs"].append({"program_id": pid, "verdict": v, "explanation": why,
                                    "more_memory_verdict": verdict(second)[0], "build_flags": b.flags("cbmc") if b else [],
                                    "configured": first, "more_memory": second})
            rep["verdicts"][v] = rep["verdicts"].get(v, 0) + 1
    out = a.out_dir or os.path.join(config.RESULTS_DIR, "diagnostics", started.strftime("%Y%m%dT%H%M%SZ"))
    os.makedirs(out, exist_ok=True)
    with open(os.path.join(out, "kills.json"), "w") as f:
        json.dump(rep, f, indent=2)
    txt = text_report(rep)
    with open(os.path.join(out, "kills.txt"), "w") as f:
        f.write(txt)
    print(txt + f"Written to {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
