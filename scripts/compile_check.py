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
  Python      python3 -m py_compile (config.DYNAMIC_PYTHON_VERSION): SYNTAX_OK / SYNTAX_FAIL.
  JavaScript  ESLint's parser (espree) in the same modes and order as run_static.py runs ESLint
              (Phase 11, trial 2; config.JS_SOURCE_TYPES, js_parse.mjs): an ES module with JSX,
              then a script with JSX. SYNTAX_OK when either parses (filtered_files.js_source_type
              'module' or 'script'); SYNTAX_FAIL when both fail. JavaScript has only the static
              pillar, so the question is whether the static tools can read the file, not whether
              Node can run it (node --check rejected JSX). js_syntax_check.mjs runs under the
              image's node; espree and its imports are copied from <repo>/node_modules (npm ci)
              into each container, so it is the parser ESLint uses.
  A file with no content is COMPILE_FAIL. A check that times out, or whose result
  the sandbox did not return, leaves compile_status NULL and makes the script exit 1.
  A batch whose sandbox call fails (after one retry, sandbox.run) leaves its files NULL,
  is reported, and the script goes on; it exits 1 for that only when failed calls exceed
  config.SANDBOX_ERROR_MAX_SHARE (Phase 9, Linux fix 7). Run it again to check the
  files left NULL.

  --backfill-repaired: for REPAIR_COMPILED rows stored before repaired_content
  existed, rebuild the repaired source, check in the sandbox that it still compiles,
  and store it.

  --recompute (Phase 11.4): check EVERY Stage-1 PASSED file again, whatever its stored
  compile_status (run it after rebuilding the dynamic image with new interpreters). New
  statuses replace the old ones (repaired_content and js_source_type with them); a file
  whose check gives no result is set to NULL and listed (exit 1: run compile_check.py again
  for those). Every change is written to results/compile_check/<UTC time>/recompute.json
  (old and new status per file) and counted on screen.

The image must hold config.DYNAMIC_PYTHON_VERSION, DYNAMIC_NODE_VERSION and
DYNAMIC_COVERAGE_VERSION (sandbox.require_dynamic_versions); otherwise exit 2.

Usage:
  python3 scripts/compile_check.py [--db PATH] [--backfill-repaired | --recompute]
"""
import argparse
import json
import os
import shlex
import sys
from datetime import datetime, timezone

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
    "JavaScript": ["node", "tools/js_syntax_check.mjs"],
}
JS_PARSER_SUFFIXES = (".js", ".cjs", ".mjs", ".json")


def js_parser_files():
    """{sandbox path: bytes}: js_syntax_check.mjs, js_parse.mjs and the parser packages
    (config.JS_PARSER_PACKAGES) from <repo>/node_modules. Exits when a package is missing."""
    out = {}
    for src, name in ((config.JS_SYNTAX_CHECK_FILE, "js_syntax_check.mjs"), (config.JS_PARSE_FILE, "js_parse.mjs")):
        with open(src, "rb") as f:
            out[f"tools/{name}"] = f.read()
    for pkg in config.JS_PARSER_PACKAGES:
        root = os.path.join(config.REPO_ROOT, "node_modules", pkg)
        if not os.path.isfile(os.path.join(root, "package.json")):
            sys.exit(f"ERROR: {root} missing: the JavaScript syntax check uses ESLint's parser from "
                     f"node_modules. Run 'npm ci' in the repository; nothing was checked.")
        for d, _, files in os.walk(root):
            for name in files:
                if name.endswith(JS_PARSER_SUFFIXES):
                    path = os.path.join(d, name)
                    with open(path, "rb") as f:
                        out["tools/node_modules/" + os.path.relpath(path, os.path.join(config.REPO_ROOT, "node_modules"))
                            .replace(os.sep, "/")] = f.read()
    return out


def js_parser_version():
    with open(os.path.join(config.REPO_ROOT, "node_modules", "espree", "package.json"), encoding="utf-8") as f:
        return json.load(f)["version"]


def repaired_source(content):
    return '\n'.join(COMMON_HEADERS) + '\n\n' + content


def check_batch(items, image=None):
    """items: [(key, language, source)]. Returns {key: exit code or None (no result /
    timed out)} and {key: tool output}. Runs one sandbox container."""
    files, lines = {}, ["set -u", "mkdir -p res"]
    if any(lang == "JavaScript" for _, lang, _ in items):
        files.update(js_parser_files())
    for i, (key, lang, src) in enumerate(items):
        if lang == "JavaScript":
            # js_syntax_check.mjs prints one JSON line (source_type, errors); exit 0 parsed, 1 not,
            # 2 unreadable (no result)
            name = f"src/f{i:05d}.js"
            files[name] = src
            node = " ".join(shlex.quote(c) for c in COMMANDS[lang] + [name])
            lines.append(f"timeout -k 2 {CHECK_TIMEOUT_SECONDS} {node} >res/f{i:05d}.js.json 2>res/.log; rc=$?; "
                         f"if [ $rc = 2 ]; then rc=125; fi; echo $rc >res/f{i:05d}.rc; "
                         f"cat res/f{i:05d}.js.json res/.log | head -c 4000 >res/f{i:05d}.log")
            continue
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
        codes[key] = None if rc in (None, 124, 125, 137) else rc
        logs[key] = (r.files.get(f"res/f{i:05d}.log") or b"").decode("utf-8", "replace")
        js = r.files.get(f"res/f{i:05d}.js.json")
        if js is not None and codes[key] is not None:
            try:
                st = json.loads(js.decode("utf-8", "replace").strip().splitlines()[-1]).get("source_type")
            except (ValueError, IndexError, AttributeError):
                st = None
            if codes[key] == 0 and st not in config.JS_SOURCE_TYPES:
                codes[key] = None          # "parsed" without a mode: no result, never a guess
            elif codes[key] == 0:
                JS_SOURCE_TYPE[key] = st
    return codes, logs


# js_source_type of JavaScript files that passed ('script' / 'module'), by check key.
JS_SOURCE_TYPE = {}


# Keys of checks whose batch the sandbox failed to run (reported separately from timeouts).
SANDBOX_FAILED = set()
# Sizes of batches in which the container's memory limit killed a process (Phase 11.2).
OUT_OF_MEMORY_BATCHES = []


def statuses(rows, image=None):
    """rows: [(program_id, language, content)]. Returns {program_id: (status, repaired,
    js_source_type)}; programs without a result are left out."""
    out, items = {}, []
    for pid, lang, content in rows:
        if content is None:
            out[pid] = ("COMPILE_FAIL", None, None)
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
                out[pid] = ("COMPILED", None, None)
            elif rc is not None and rrc == 0:
                out[pid] = ("REPAIR_COMPILED", repaired_source(content), None)
            elif rc is not None and rrc is not None:
                out[pid] = ("COMPILE_FAIL", None, None)
        elif rc is not None:
            out[pid] = ("SYNTAX_OK" if rc == 0 else config.SYNTAX_FAIL, None,
                        JS_SOURCE_TYPE.get(pid) if lang == "JavaScript" and rc == 0 else None)
    return out


def preflight(image=None, interpreters=True):
    """Sandbox check and tool versions. interpreters=False (C only: --backfill-repaired, or a
    run with no Python / JavaScript file) skips the interpreter version requirement."""
    image = image or config.DYNAMIC_SANDBOX_IMAGE
    ok, reason = sandbox.check(image)
    if not ok:
        sys.exit(f"ERROR: sandbox unavailable ({reason}). Corpus code is never compiled outside the sandbox; "
                 f"nothing was checked.")
    print(f"  gcc: {sandbox.tool_version(image, ['gcc', '--version'])}")
    if not interpreters:
        return
    for tool, version in sandbox.require_dynamic_versions(image).items():
        print(f"  {tool}: {version}")
    js_parser_files()           # exits when npm ci has not been run
    print(f"  espree (ESLint's parser, JavaScript check): {js_parser_version()}; modes "
          f"{' then '.join(config.JS_SOURCE_TYPES)}, with JSX")


def run_compile_checks(db_path, recompute=False):
    conn = config.connect(db_path)
    if "js_source_type" not in {r[1] for r in conn.execute("PRAGMA table_info(filtered_files)")}:
        sys.exit("ERROR: filtered_files.js_source_type missing. Run scripts/migrate.py first.")
    where = "ff.stage1 = 'PASSED'" + ("" if recompute else " AND ff.compile_status IS NULL")
    rows = conn.execute(
        "SELECT ff.program_id, ff.language, r.file_content, ff.compile_status FROM filtered_files ff "
        f"JOIN raw_files r ON ff.raw_file_id = r.id WHERE {where} ORDER BY ff.program_id").fetchall()
    old = {pid: cs for pid, _, _, cs in rows}
    rows = [(pid, lang, content) for pid, lang, content, _ in rows]
    print(f"Running compile checks on {len(rows)} files{' (recompute: every file)' if recompute else ''} "
          f"(database {db_path})")
    if not rows:
        print("  No files to check.")
        return 0
    sandbox.reset_stats()
    preflight(interpreters=any(lang != "C" for _, lang, _ in rows))
    result = statuses(rows)
    counts, changes = {}, {}
    for pid, (status, repaired, js_type) in result.items():
        conn.execute("UPDATE filtered_files SET compile_status = ?, repaired_content = ?, js_source_type = ? "
                     "WHERE program_id = ?", (status, repaired, js_type, pid))
        counts[status] = counts.get(status, 0) + 1
        if recompute and old[pid] != status:
            changes[f"{old[pid]} -> {status}"] = changes.get(f"{old[pid]} -> {status}", 0) + 1
    no_result = [pid for pid, _, _ in rows if pid not in result]
    if recompute:
        for pid in no_result:
            conn.execute("UPDATE filtered_files SET compile_status = NULL, repaired_content = NULL, "
                         "js_source_type = NULL WHERE program_id = ?", (pid,))
    conn.commit()
    conn.close()
    if recompute:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        out_dir = os.path.join(config.RESULTS_DIR, "compile_check", stamp)
        os.makedirs(out_dir, exist_ok=True)
        with open(os.path.join(out_dir, "recompute.json"), "w") as f:
            json.dump({"database": os.path.abspath(db_path), "files": len(rows),
                       "versions": {"python3": config.DYNAMIC_PYTHON_VERSION, "node": config.DYNAMIC_NODE_VERSION,
                                    "espree": js_parser_version(), "js_source_types": list(config.JS_SOURCE_TYPES)},
                       "changes": changes, "no_result": no_result,
                       "per_file": {pid: {"old": old[pid], "new": result.get(pid, (None,))[0],
                                          "js_source_type": result.get(pid, (None, None, None))[2]}
                                    for pid, _, _ in rows}}, f, indent=2)
        print("  Changed: " + (", ".join(f"{k}: {v}" for k, v in sorted(changes.items())) or "none"))
        print(f"  Written to {os.path.join(out_dir, 'recompute.json')}")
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
    preflight(interpreters=False)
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
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--backfill-repaired", action="store_true",
                   help="store repaired_content for REPAIR_COMPILED rows that lack it")
    g.add_argument("--recompute", action="store_true",
                   help="check every Stage-1 PASSED file again (after an image rebuild)")
    a = ap.parse_args(argv)
    if a.backfill_repaired:
        return backfill_repaired(a.db)
    return run_compile_checks(a.db, recompute=a.recompute)


if __name__ == "__main__":
    sys.exit(main())
