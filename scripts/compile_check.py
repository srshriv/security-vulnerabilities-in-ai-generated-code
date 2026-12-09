#!/usr/bin/env python3
"""
compile_check.py - compile / syntax-check Stage-1 PASSED files whose compile_status
is NULL, and store the result in filtered_files.compile_status.

Every check runs in the Docker sandbox (config.DYNAMIC_SANDBOX_IMAGE,
scripts/sandbox.py), in batches of BATCH_SIZE files per container; nothing is
compiled on the host. Without Docker or the image the script exits non-zero and
writes nothing.

  C           gcc -Wall -Wno-unused -fsyntax-only: COMPILED; else the same check on the
              file with COMMON_HEADERS prepended: REPAIR_COMPILED (repaired source stored
              in filtered_files.repaired_content; analysis_set exposes it as
              file_content); else COMPILE_FAIL.
  Python      python3 -m py_compile: SYNTAX_OK / SYNTAX_FAIL.
  JavaScript  node --check: SYNTAX_OK / SYNTAX_FAIL.
  A file with no content is COMPILE_FAIL. A check that times out, or whose result
  the sandbox did not return, leaves compile_status NULL and makes the script exit 1.
  A batch whose sandbox call fails (after one retry, sandbox.run) leaves its files NULL,
  is reported, and the script goes on; it exits 1 for that only when failed calls exceed
  config.SANDBOX_ERROR_MAX_SHARE (Phase 9, Linux fix 7). Run it again to check the
  files left NULL.

  --backfill-repaired: for REPAIR_COMPILED rows stored before repaired_content
  existed, rebuild the repaired source, check in the sandbox that it still compiles,
  and store it.

Usage:
  python3 scripts/compile_check.py [--db PATH] [--backfill-repaired]
"""
import argparse
import shlex
import sys

import config
import sandbox

COMMON_HEADERS = [
    '#include <stdio.h>',
    '#include <stdlib.h>',
    '#include <string.h>',
    '#include <stdint.h>',
    '#include <stdbool.h>',
]
CHECK_TIMEOUT_SECONDS = 30
BATCH_SIZE = 100
EXT = {"C": ".c", "Python": ".py", "JavaScript": ".js"}
COMMANDS = {
    "C": ["gcc", "-Wall", "-Wno-unused", "-fsyntax-only"],
    "Python": ["python3", "-m", "py_compile"],
    "JavaScript": ["node", "--check"],
}


def repaired_source(content):
    return '\n'.join(COMMON_HEADERS) + '\n\n' + content


def check_batch(items, image=None):
    """items: [(key, language, source)]. Returns {key: exit code or None (no result /
    timed out)} and {key: tool output}. Runs one sandbox container."""
    files, lines = {}, ["set -u", "mkdir -p res"]
    for i, (key, lang, src) in enumerate(items):
        name = f"src/f{i:05d}{EXT[lang]}"
        files[name] = src
        cmd = " ".join(shlex.quote(c) for c in COMMANDS[lang] + [name])
        lines.append(f"timeout -k 2 {CHECK_TIMEOUT_SECONDS} {cmd} >res/.log 2>&1; echo $? >res/f{i:05d}.rc; "
                     f"head -c 4000 res/.log >res/f{i:05d}.log")
    lines.append("exit 0")
    r = sandbox.run_script(image or config.DYNAMIC_SANDBOX_IMAGE, "\n".join(lines) + "\n", files,
                           timeout=len(items) * (CHECK_TIMEOUT_SECONDS + 3) + 60, outputs=("res",))
    if r.error or r.timed_out:
        print(f"  sandbox failed for a batch of {len(items)} checks: {r.error or 'timed out'}; their "
              f"compile_status stays NULL.", file=sys.stderr)
        SANDBOX_FAILED.update(key for key, _, _ in items)
        return {}, {}
    if r.out_of_memory:
        print(f"  the container's memory limit killed {r.oom_kills} process(es) in a batch of {len(items)} checks "
              f"({sandbox.memory_note(r)}); checks killed this way get no result (compile_status NULL).",
              file=sys.stderr)
        OUT_OF_MEMORY_BATCHES.append(len(items))
    codes, logs = {}, {}
    for i, (key, _, _) in enumerate(items):
        raw = r.files.get(f"res/f{i:05d}.rc")
        try:
            rc = int(raw.decode().strip()) if raw is not None else None
        except ValueError:
            rc = None
        codes[key] = None if rc in (None, 124, 137) else rc
        logs[key] = (r.files.get(f"res/f{i:05d}.log") or b"").decode("utf-8", "replace")
    return codes, logs


# Keys of checks whose batch the sandbox failed to run (reported separately from timeouts).
SANDBOX_FAILED = set()
# Sizes of batches in which the container's memory limit killed a process (Phase 11.2).
OUT_OF_MEMORY_BATCHES = []


def statuses(rows, image=None):
    """rows: [(program_id, language, content)]. Returns {program_id: (status, repaired)};
    programs without a result are left out."""
    out, items = {}, []
    for pid, lang, content in rows:
        if content is None:
            out[pid] = ("COMPILE_FAIL", None)
        elif lang in EXT:
            items.append((pid, lang, content))
            if lang == "C":
                items.append(((pid, "repaired"), lang, repaired_source(content)))
        else:
            sys.exit(f"ERROR: {pid}: unknown language {lang!r}; nothing was written.")
    codes = {}
    for i in range(0, len(items), BATCH_SIZE):
        codes.update(check_batch(items[i:i + BATCH_SIZE], image)[0])
    for pid, lang, content in rows:
        if pid in out:
            continue
        rc = codes.get(pid)
        if lang == "C":
            rrc = codes.get((pid, "repaired"))
            if rc == 0:
                out[pid] = ("COMPILED", None)
            elif rc is not None and rrc == 0:
                out[pid] = ("REPAIR_COMPILED", repaired_source(content))
            elif rc is not None and rrc is not None:
                out[pid] = ("COMPILE_FAIL", None)
        elif rc is not None:
            out[pid] = ("SYNTAX_OK" if rc == 0 else config.SYNTAX_FAIL, None)
    return out


def preflight(image=None):
    image = image or config.DYNAMIC_SANDBOX_IMAGE
    ok, reason = sandbox.check(image)
    if not ok:
        sys.exit(f"ERROR: sandbox unavailable ({reason}). Corpus code is never compiled outside the sandbox; "
                 f"nothing was checked.")
    for argv in (["gcc", "--version"], ["python3", "--version"], ["node", "--version"]):
        print(f"  {argv[0]}: {sandbox.tool_version(image, argv)}")


def run_compile_checks(db_path):
    conn = config.connect(db_path)
    rows = conn.execute(
        "SELECT ff.program_id, ff.language, r.file_content FROM filtered_files ff "
        "JOIN raw_files r ON ff.raw_file_id = r.id "
        "WHERE ff.stage1 = 'PASSED' AND ff.compile_status IS NULL ORDER BY ff.program_id").fetchall()
    print(f"Running compile checks on {len(rows)} files (database {db_path})")
    if not rows:
        print("  No files to check.")
        return 0
    sandbox.reset_stats()
    preflight()
    result = statuses(rows)
    counts = {}
    for pid, (status, repaired) in result.items():
        conn.execute("UPDATE filtered_files SET compile_status = ?, repaired_content = ? WHERE program_id = ?",
                     (status, repaired, pid))
        counts[status] = counts.get(status, 0) + 1
    conn.commit()
    conn.close()
    for status, n in sorted(counts.items(), key=lambda x: -x[1]):
        print(f"  {status}: {n}")
    budget = sandbox.report_budget("compile_check")
    failed_batch = {k if isinstance(k, str) else k[0] for k in SANDBOX_FAILED}
    missing = [pid for pid, _, _ in rows if pid not in result and pid not in failed_batch]
    if failed_batch:
        print(f"Sandbox failure: compile_status left NULL for {len(failed_batch)} file(s); run compile_check.py "
              f"again to check them: {', '.join(sorted(failed_batch)[:20])}", file=sys.stderr)
    if missing:
        print(f"ERROR: no result (timeout or missing output) for {len(missing)} file(s); compile_status left "
              f"NULL: {', '.join(missing[:20])}", file=sys.stderr)
        return 1
    return 0 if budget["ok"] else 1


def backfill_repaired(db_path):
    """Store repaired_content for REPAIR_COMPILED rows that lack it. Exits non-zero on failure."""
    conn = config.connect(db_path)
    rows = conn.execute(
        "SELECT ff.program_id, r.file_content FROM filtered_files ff JOIN raw_files r ON ff.raw_file_id = r.id "
        "WHERE ff.compile_status = 'REPAIR_COMPILED' AND ff.repaired_content IS NULL ORDER BY ff.program_id").fetchall()
    print(f"Backfilling repaired source for {len(rows)} REPAIR_COMPILED files...")
    if not rows:
        return 0
    preflight()
    items = [(pid, "C", repaired_source(content or "")) for pid, content in rows]
    codes = {}
    for i in range(0, len(items), BATCH_SIZE):
        codes.update(check_batch(items[i:i + BATCH_SIZE])[0])
    failed = []
    for pid, content in rows:
        if codes.get(pid) != 0:
            failed.append(pid)
            continue
        conn.execute("UPDATE filtered_files SET repaired_content = ? WHERE program_id = ?",
                     (repaired_source(content or ""), pid))
    conn.commit()
    conn.close()
    print(f"Stored repaired source for {len(rows) - len(failed)} files.")
    if failed:
        sys.exit(f"ERROR: {len(failed)} REPAIR_COMPILED files do not compile after repair "
                 f"(compile_status left unchanged): {', '.join(failed[:20])}")
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--db", default=config.CORPUS_DB)
    ap.add_argument("--backfill-repaired", action="store_true",
                    help="store repaired_content for REPAIR_COMPILED rows that lack it")
    a = ap.parse_args(argv)
    if a.backfill_repaired:
        return backfill_repaired(a.db)
    return run_compile_checks(a.db)


if __name__ == "__main__":
    sys.exit(main())
