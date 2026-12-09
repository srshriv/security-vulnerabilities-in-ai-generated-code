"""
deduplicate_crashes.py - read sanitizer reports of replayed crash inputs and group
them by stack (dynamic pillar, used by run_dynamic.py).

parse_report(stderr, rc, timed_out)
    One replay of a C program built with ASan + UBSan (config.DYNAMIC_C_CFLAGS),
    run with config.DYNAMIC_REPLAY_ENV. Returns a dict with
      outcome       CRASH (sanitizer report), TIMEOUT (the run exceeded its limit),
                    UNEXPLAINED_SIGNAL (killed by a signal without a sanitizer report:
                    never a crash, see resolve_reruns) or NO_CRASH (anything else, any
                    exit code)
      sanitizer     'ASan' / 'UBSan' / None
      error_type    sanitizer error type, from the report's SUMMARY line (e.g.
                    stack-buffer-overflow, SEGV, signed-integer-overflow), or from the
                    ERROR line when there is no SUMMARY; 'signal:<n>' for a signal
                    without a report (UNEXPLAINED_SIGNAL)
      access        'read' / 'write' for ASan memory errors, else None
      cwe           from config.SANITIZER_CWE_MAP_FILE (asan_to_cwe.json) by error type
                    only (UBSan types are looked up as 'UBSan:<type>'); UNMAPPED when
                    the map has no entry. No word in the output stands in for a type.
      frames        frames of the first stack of the report: [function, file, line]
      program_frames  the top config.CRASH_STACK_FRAMES frames whose source file is
                    the program, as 'function file:line'
      stack_hash    first 16 hex digits of SHA-256 over program_frames; a crash with no
                    program frame is keyed by its error type instead

resolve_reruns(report, reruns)
    Phase 9 decision (Linux fix 4b): in a sanitizer build a signal exit without a sanitizer
    report is never CRASH. Such an input is run config.SIGNAL_RERUNS more times; the first
    re-run with a sanitizer report replaces the report, else the result stays
    UNEXPLAINED_SIGNAL with the counts of every outcome.

group_stacks(reports)
    De-duplicates CRASH reports by stack_hash.
"""
import hashlib
import json
import os
import re

import config

PROGRAM_FILE = "prog.c"

SUMMARY_RE = re.compile(r"^SUMMARY: (AddressSanitizer|UndefinedBehaviorSanitizer): (\S+)", re.M)
ASAN_ERROR_RE = re.compile(r"ERROR: AddressSanitizer: (\S+)(?: (\S+))?")
UBSAN_RUNTIME_RE = re.compile(r"runtime error: ")
ACCESS_RE = re.compile(r"^(READ|WRITE) of size \d+", re.M)
FRAME_RE = re.compile(r"^\s*#(\d+) 0x[0-9a-fA-F]+ in (.+?) (\S+?):(\d+)(?::\d+)?\s*$")
ANY_FRAME_RE = re.compile(r"^\s*#\d+ 0x[0-9a-fA-F]+")

SANITIZER_NAMES = {"AddressSanitizer": "ASan", "UndefinedBehaviorSanitizer": "UBSan"}

_CWE_MAP = None


def cwe_map():
    global _CWE_MAP
    if _CWE_MAP is None:
        with open(config.SANITIZER_CWE_MAP_FILE, encoding="utf-8") as f:
            _CWE_MAP = json.load(f)
    return _CWE_MAP


def lookup_cwe(sanitizer, error_type, access):
    """(cwe, cwe_source) for a sanitizer error type; (UNMAPPED, None) when not in the map."""
    if sanitizer is None or error_type is None:
        return config.UNMAPPED_CWE, None
    key = f"UBSan:{error_type}" if sanitizer == "UBSan" else error_type
    entry = cwe_map().get(key)
    if isinstance(entry, dict) and "cwe" not in entry and access:
        entry = entry.get(access)
    if isinstance(entry, dict) and entry.get("cwe"):
        return entry["cwe"], "author_mapping"
    return config.UNMAPPED_CWE, None


def first_stack(stderr, start):
    """Frames of the first stack printed after offset start: [[function, file, line], ...]."""
    frames, seen = [], False
    for line in stderr[start:].splitlines():
        if ANY_FRAME_RE.match(line):
            seen = True
            m = FRAME_RE.match(line)
            if m:
                frames.append([m.group(2), m.group(3), int(m.group(4))])
        elif seen:
            break
    return frames


def parse_report(stderr, rc, timed_out):
    stderr = stderr or ""
    rep = {"outcome": "NO_CRASH", "sanitizer": None, "error_type": None, "access": None,
           "cwe": None, "cwe_source": None, "frames": [], "program_frames": [], "stack_hash": None,
           "summary": None, "exit_code": rc}
    if timed_out:
        rep["outcome"] = "TIMEOUT"
        return rep
    summary = SUMMARY_RE.search(stderr)
    asan = ASAN_ERROR_RE.search(stderr)
    ubsan = UBSAN_RUNTIME_RE.search(stderr)
    start = None
    if summary:
        rep["sanitizer"] = SANITIZER_NAMES[summary.group(1)]
        rep["error_type"] = summary.group(2)
        rep["summary"] = stderr[summary.start():].splitlines()[0][:500]
    if asan:
        start = asan.start()
        if rep["sanitizer"] is None:
            rep["sanitizer"] = "ASan"
            et = asan.group(1)
            if et == "attempting" and asan.group(2):
                et = asan.group(2)
            rep["error_type"] = et
    elif ubsan:
        start = ubsan.start()
        if rep["sanitizer"] is None:
            rep["sanitizer"] = "UBSan"
    if rep["sanitizer"] is not None:
        rep["outcome"] = "CRASH"
        if rep["sanitizer"] == "ASan":
            acc = ACCESS_RE.search(stderr)
            rep["access"] = acc.group(1).lower() if acc else None
    elif is_signal(rc):
        rep["outcome"] = "UNEXPLAINED_SIGNAL"
        rep["error_type"] = f"signal:{rc - 128}"
        return rep
    else:
        return rep

    rep["cwe"], rep["cwe_source"] = lookup_cwe(rep["sanitizer"], rep["error_type"], rep["access"])
    if start is not None:
        rep["frames"] = first_stack(stderr, start)
    prog = [f"{fn} {os.path.basename(path)}:{line}" for fn, path, line in rep["frames"]
            if os.path.basename(path) == PROGRAM_FILE]
    rep["program_frames"] = prog[:config.CRASH_STACK_FRAMES]
    key = "\n".join(rep["program_frames"]) if rep["program_frames"] else f"no-program-frame:{rep['error_type']}"
    rep["stack_hash"] = hashlib.sha256(key.encode("utf-8")).hexdigest()[:16]
    return rep


def is_signal(rc):
    """True for the shell's exit status of a process killed by a signal (128 + n)."""
    return rc is not None and 128 < rc <= 128 + 64


def resolve_reruns(report, reruns):
    """Final report of one input whose first run gave `report`; reruns: reports of the
    re-runs (config.SIGNAL_RERUNS of them when the first run was UNEXPLAINED_SIGNAL)."""
    if report["outcome"] != "UNEXPLAINED_SIGNAL":
        return report
    runs = [report] + list(reruns)
    counts = {}
    for r in runs:
        counts[r["outcome"]] = counts.get(r["outcome"], 0) + 1
    for i, r in enumerate(reruns, 1):
        if r["outcome"] == "CRASH" and r["sanitizer"] is not None:
            return dict(r, rerun=i, first_run_exit_code=report["exit_code"], rerun_counts=counts)
    return dict(report, rerun_counts=counts, reruns=len(reruns))


def group_stacks(reports):
    """[{stack_hash, program_frames, error_types, cwes, inputs}] for CRASH reports, one per
    stack hash, ordered by hash. reports: [(input_name, report)]."""
    groups = {}
    for name, rep in reports:
        if rep["outcome"] != "CRASH":
            continue
        g = groups.setdefault(rep["stack_hash"], {"stack_hash": rep["stack_hash"],
                                                  "program_frames": rep["program_frames"],
                                                  "error_types": set(), "cwes": set(), "inputs": []})
        g["error_types"].add(rep["error_type"])
        g["cwes"].add(rep["cwe"])
        g["inputs"].append(name)
    out = []
    for h in sorted(groups):
        g = groups[h]
        out.append(dict(g, error_types=sorted(g["error_types"]), cwes=sorted(g["cwes"]),
                        inputs=sorted(g["inputs"])))
    return out
