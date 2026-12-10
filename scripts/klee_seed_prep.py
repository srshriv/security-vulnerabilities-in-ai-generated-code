#!/usr/bin/env python3
"""
klee_seed_prep.py - AFL++ seed inputs from KLEE test cases of the current formal run.

  python3 scripts/klee_seed_prep.py [--db PATH] [--limit N] [--replace]

For every C program of the formal run (cbmc_status other than NOT_RUN):
  * KLEE ran on main with the POSIX runtime (klee_entry 'posix', klee_status OK) and
    wrote .ktest files: each .ktest is decoded (read_ktest) and the bytes of its
    symbolic stdin object ("stdin") become one seed. seed_type = 'klee'.
  * otherwise (no KLEE run, no test cases, no stdin object): the fixed seeds in
    DEFAULT_SEEDS are written. seed_type = 'default'.
The .ktest files are read from config.klee_tests_dir() (KLEE's output directory
klee-out/ below config.klee_output_dir()). A program whose number of .ktest files differs
from the klee_test_cases klee_runner.py stored is reported (problems; exit 1).
Seeds go to results/formal/<run_id>/afl_seeds/<program_id>/ with seeds.json
(seed_type, files, number of .ktest files read); index.json lists every program with its
seed type and number of .ktest files read, and the total.
Nothing is written to the database. Pure Python: no tool is run.
"""
import argparse
import glob
import hashlib
import json
import os
import shutil
import struct
import sys

import config
import formal_common as fc
import run_scope

# Used only when KLEE gave no stdin test case; always recorded as seed_type 'default'.
DEFAULT_SEEDS = (b"A" * 64, b"A" * 256, b"\x00" * 32, b"\xff" * 32, b"-1\n0\n100000\n",
                 b"%s%s%s%s%n", b"admin=1&user=test\n")
STDIN_OBJECT = "stdin"
FILE_OBJECT = "A-data"          # KLEE's symbolic file A (route ARGV_FILE, Phase 13 B)


class KTestError(ValueError):
    pass


def read_ktest(data):
    """Decode a KLEE .ktest file (magic KTEST or BOUT\\n, big-endian fields).

    Returns {'version', 'args', 'sym_argvs', 'sym_argv_len', 'objects': [(name, bytes)]}.
    """
    pos = 0

    def take(n):
        nonlocal pos
        if pos + n > len(data):
            raise KTestError("truncated .ktest file")
        chunk = data[pos:pos + n]
        pos += n
        return chunk

    def u32():
        return struct.unpack(">I", take(4))[0]

    magic = take(5)
    if magic not in (b"KTEST", b"BOUT\n"):
        raise KTestError(f"not a .ktest file (magic {magic!r})")
    version = u32()
    args = [take(u32()).decode("utf-8", "replace") for _ in range(u32())]
    sym_argvs = sym_argv_len = None
    if version >= 2:
        sym_argvs, sym_argv_len = u32(), u32()
    objects = []
    for _ in range(u32()):
        name = take(u32()).decode("utf-8", "replace")
        objects.append((name, take(u32())))
    return {"version": version, "args": args, "sym_argvs": sym_argvs, "sym_argv_len": sym_argv_len,
            "objects": objects}


def seeds_for(run_id, pid, entry, status, expected_tests=None):
    """(seed_type, [bytes], ktests_read, problems).

    The .ktest files are read from config.klee_tests_dir(run_id, pid): KLEE's own output
    directory, which klee_runner.py copies back below config.klee_output_dir(). When
    klee_runner.py counted test cases (expected_tests, formal_results.klee_test_cases)
    and a different number of .ktest files is found there, that is recorded as a problem
    (Phase 11.1: a wrong directory gave 0 seeds for every program without an error).
    A test case with a symbolic file A (object "A-data": KLEE ran the program with argv[1] = "A",
    route ARGV_FILE, Phase 13 B) gives that file's content as the seed, since AFL++ then fuzzes
    the file; else the stdin object."""
    seeds, problems, ktests = [], [], []
    if entry == "posix" and status == "OK":
        tests_dir = config.klee_tests_dir(run_id, pid)
        ktests = sorted(glob.glob(os.path.join(tests_dir, "*.ktest")))
        if expected_tests is not None and expected_tests != len(ktests):
            problems.append(f"klee_runner.py counted {expected_tests} test case(s), but {len(ktests)} .ktest "
                            f"file(s) are in {tests_dir}")
        for kt in ktests:
            with open(kt, "rb") as f:
                try:
                    obj = dict(read_ktest(f.read())["objects"])
                except KTestError as e:
                    problems.append(f"{os.path.basename(kt)}: {e}")
                    continue
            key = FILE_OBJECT if FILE_OBJECT in obj else STDIN_OBJECT
            if key in obj and obj[key] not in seeds:
                seeds.append(obj[key])
    if seeds:
        return "klee", seeds, len(ktests), problems
    return "default", list(DEFAULT_SEEDS), len(ktests), problems


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--db", default=config.CORPUS_DB)
    ap.add_argument("--limit", type=int, help="first N programs of the analysis set per language (run_scope.py; smoke test)")
    ap.add_argument("--replace", action="store_true", help="discard seeds written earlier for this run")
    run_scope.add_arguments(ap)
    a = ap.parse_args(argv)
    a.limit = run_scope.from_args(a, ap)

    conn = config.connect(a.db, read_only=True)
    run_id = fc.current_run(conn)
    rows = conn.execute("SELECT program_id, klee_entry, klee_status, klee_test_cases FROM formal_results WHERE run_id=? "
                        "AND cbmc_status != 'NOT_RUN' ORDER BY program_id", (run_id,)).fetchall()
    rows = run_scope.keep(rows, run_scope.scope_set(conn, a.limit, "C"))
    conn.close()
    root = os.path.join(config.formal_run_dir(run_id), "afl_seeds")
    if os.path.exists(root):
        if not a.replace:
            sys.exit(f"ERROR: {root} exists; use --replace to write the seeds again.")
        shutil.rmtree(root)
    index, bad = {}, 0
    for pid, entry, status, expected in rows:
        seed_type, seeds, n_kt, problems = seeds_for(run_id, pid, entry, status, expected)
        d = os.path.join(root, pid)
        os.makedirs(d)
        files = []
        for i, s in enumerate(seeds):
            name = f"{seed_type}_{i:03d}_{hashlib.sha256(s).hexdigest()[:8]}.bin"
            with open(os.path.join(d, name), "wb") as f:
                f.write(s)
            files.append(name)
        meta = {"program_id": pid, "seed_type": seed_type, "files": files, "ktests_read": n_kt,
                "klee_entry": entry, "klee_status": status, "problems": problems}
        with open(os.path.join(d, "seeds.json"), "w") as f:
            json.dump(meta, f, indent=2)
        index[pid] = {"seed_type": seed_type, "seeds": len(files), "ktests_read": n_kt,
                      "klee_test_cases": expected, "problems": len(problems)}
        bad += bool(problems)
    n_klee = sum(1 for v in index.values() if v["seed_type"] == "klee")
    n_ktests = sum(v["ktests_read"] for v in index.values())
    with open(os.path.join(root, "index.json"), "w") as f:
        json.dump({"run_id": run_id, "ktests_read": n_ktests, "programs": index}, f, indent=2)
    print(f"Seeds for {len(index)} programs of formal run {run_id}: klee={n_klee}, "
          f"default={len(index) - n_klee}; {n_ktests} .ktest file(s) read. Written to {root}")
    if bad:
        print(f"ERROR: unreadable .ktest files for {bad} program(s); see seeds.json 'problems'.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
