#!/usr/bin/env python3
"""
run_static.py - the static pillar: run every static tool on the analysis set,
save raw output per program, ingest once.

  python3 scripts/run_static.py [--db PATH] [--limit N] [--workers N] [--run-id ID]

Steps
  1. Read the programs of the analysis_set view (built by build_analysis_set.py).
  2. Preflight: every tool that config.STATIC_TOOLS requires for a language present
     in the set must be installed; its version is recorded. Any missing or broken
     tool stops the run (exit 2) before anything is written.
       C           Flawfinder, Semgrep, Cppcheck, CodeQL (cpp security-extended, no build):
                   all four in the static C sandbox image (config.STATIC_C_SANDBOX_IMAGE,
                   docker/static_c; Phase 11.6), never on the host
       Python      Bandit, Semgrep, CodeQL (security-extended), TaintTracker (candidates)
       JavaScript  ESLint + eslint-plugin-security, Semgrep, CodeQL (security-extended)
     Semgrep's registry rule sets (config.SEMGREP_CONFIGS) are fetched once (or read
     from the snapshot config.SEMGREP_RULES_SNAPSHOT; semgrep_rules.py), saved to
     raw/Semgrep/rules/ and used from there; a rule set that cannot be fetched stops
     the run (exit 2).
  3. Write the sources to a temporary directory (deleted afterwards; corpus code is
     never committed). Static tools only read them; nothing is compiled or run.
  4. Per-file tools (Bandit, Flawfinder, ESLint, TaintTracker) run once per program;
     Semgrep and CodeQL run once per language and their output is split per program.
     Raw output goes to results/static/<run_id>/raw/<tool>/<program_id>.*; a new run
     never reads files of an earlier run.
  5. Per program per tool a status is stored in static_tool_runs:
       OK             the tool ran and its output was read
       ERROR          the tool failed or reported an error for this program (message kept)
       TIMEOUT        the tool exceeded its time limit (config.STATIC_*_TIMEOUT_SECONDS)
       OUT_OF_MEMORY  (sandboxed C tools) killed while the container's memory-kill counter rose
  6. One transaction replaces static_results and static_tool_runs with this run.
     CWE: from the tool's own metadata (Bandit: bandit_cwe_corrections.json first),
     cwe_source 'tool'; for ESLint from the author mapping eslint_cwe_map.json,
     cwe_source 'author_mapping'; UNMAPPED otherwise. Severity: native value plus the
     mapping in config.SEVERITY_MAP; CodeQL security-severity and "security" tag kept.
     tool_count: distinct tools reporting the same program and CWE within
     config.STATIC_AGREEMENT_LINE_WINDOW lines. In the same transaction
     static_program_flags gets the static flag of every program under every setting
     of config.STATIC_FLAG_SETTINGS, with and without author-mapped findings
     (static_flag.py).
  7. results/static/<run_id>/manifest.json records tool versions, configuration,
     program count, status counts and the Semgrep rules used (source, rule count and
     SHA-256 per config).

Exit status: 0 when every batch tool run succeeded; 1 when a Semgrep or CodeQL run
failed as a whole (its programs are stored as ERROR/TIMEOUT); 2 on preflight errors.
"""
import argparse
import csv
import functools
import hashlib
import io
import json
import os
import posixpath
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

import c_build
import config
from cwe_util import cwe_from_text, program_id_from_path, sarif_rule_cwes, semgrep_cwe
import run_scope
import sandbox
import semgrep_rules
import static_flag
import taint_tracker

EXT = {"C": ".c", "Python": ".py", "JavaScript": ".js"}
PER_FILE_TOOLS = ("Bandit", "Flawfinder", "ESLint", "TaintTracker")
BATCH_TOOLS = ("Semgrep", "CodeQL")
CORRECTIONS_FILE = os.path.join(config.SCRIPTS_DIR, "bandit_cwe_corrections.json")


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def map_severity(tool, native):
    """Mapped severity (config.SEVERITY_MAP) or None when the native value is unknown."""
    if native is None:
        return None
    return config.SEVERITY_MAP.get(tool, {}).get(str(native))


def finding(pid, tool, path, line, rule_id, cwe, severity_native, message,
            cwe_native=None, cwe_corrected=0, confidence_native=None, severity=None,
            security_rule=None, security_severity=None, cwe_source="tool"):
    cwe = cwe or config.UNMAPPED_CWE
    return {
        "program_id": pid, "tool": tool, "file_path": os.path.basename(path or ""),
        "line_number": line, "rule_id": rule_id, "cwe": cwe,
        "cwe_native": cwe_native, "cwe_corrected": cwe_corrected,
        "cwe_source": None if cwe == config.UNMAPPED_CWE else cwe_source,
        "security_rule": security_rule, "security_severity": security_severity,
        "severity_native": None if severity_native is None else str(severity_native),
        "severity": severity if severity is not None else map_severity(tool, severity_native),
        "confidence_native": confidence_native, "message": message,
    }


@functools.lru_cache(maxsize=None)
def load_eslint_cwe_map(path=None):
    """{eslint rule id: CWE} from the author mapping (config.ESLINT_CWE_MAP_FILE)."""
    with open(path or config.ESLINT_CWE_MAP_FILE, encoding="utf-8") as f:
        return dict(json.load(f)["rules"])


def load_bandit_corrections(path=CORRECTIONS_FILE):
    with open(path, encoding="utf-8") as f:
        raw = json.load(f)
    return {k: v["correct_cwe"] for k, v in raw.items() if k != "_note"}


def run_tool(cmd, timeout, ok_codes=(0,), cwd=None, env=None):
    """Run a command. Returns (status, stdout, error_text)."""
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, cwd=cwd,
                           errors="replace", env=env)
    except subprocess.TimeoutExpired:
        return "TIMEOUT", "", f"exceeded {timeout} s"
    except OSError as e:
        return "ERROR", "", f"{e.__class__.__name__}: {e}"
    if r.returncode not in ok_codes:
        tail = (r.stderr or "").strip() or (r.stdout or "").strip()
        return "ERROR", r.stdout, f"exit {r.returncode}: {tail[-2000:] or 'no output on stderr or stdout'}"
    return "OK", r.stdout, None


def ensure_error_text(tool, rec):
    """A tool ERROR / TIMEOUT / OUT_OF_MEMORY record never has an empty error_text (Phase 11,
    trial 2: one ESLint ERROR was stored with only its raw path): fall back to the end of the
    tool's raw output, else a sentence saying there was none."""
    if rec.get("status") == "OK" or (rec.get("error") or "").strip():
        return rec
    tail = ""
    raw = rec.get("raw_path")
    if raw and os.path.isfile(raw):
        with open(raw, encoding="utf-8", errors="replace") as f:
            tail = f.read().strip()[-1500:]
    rec["error"] = (f"{tool} {rec.get('status')} without a message; end of its output: {tail}" if tail
                    else f"{tool} {rec.get('status')} without a message and without output")
    return rec


# ---------------------------------------------------------------------------
# Parsers (pure functions; tested without the tools)
# ---------------------------------------------------------------------------

def parse_bandit(text, pid, corrections):
    """Bandit JSON -> (status, findings, error_text)."""
    try:
        data = json.loads(text)
    except ValueError as e:
        return "ERROR", [], f"unreadable Bandit JSON: {e}"
    out = []
    for r in data.get("results", []):
        rule = r.get("test_id")
        native = r.get("issue_cwe") or {}
        cwe_native = f"CWE-{native['id']}" if native.get("id") else None
        cwe = corrections.get(rule) or cwe_native or config.UNMAPPED_CWE
        out.append(finding(pid, "Bandit", r.get("filename"), r.get("line_number"), rule, cwe,
                           r.get("issue_severity"), r.get("issue_text"), cwe_native=cwe_native,
                           cwe_corrected=int(cwe_native is not None and cwe != cwe_native),
                           confidence_native=r.get("issue_confidence"),
                           security_rule=int(bool(rule) and rule.startswith("B"))))
    errors = data.get("errors") or []
    if errors:
        return "ERROR", out, "; ".join(str(e.get("reason", e)) for e in errors)[:2000]
    return "OK", out, None


def parse_flawfinder(text, pid):
    """Flawfinder --csv -> (status, findings, error_text)."""
    try:
        rows = list(csv.DictReader(io.StringIO(text)))
    except csv.Error as e:
        return "ERROR", [], f"unreadable Flawfinder CSV: {e}"
    out = []
    for r in rows:
        if "Line" not in r or "Level" not in r:
            return "ERROR", [], "Flawfinder CSV lacks Line/Level columns"
        cwe = cwe_from_text(r.get("CWEs"))
        out.append(finding(pid, "Flawfinder", r.get("File"), int(r["Line"]) if r["Line"].isdigit() else None,
                           r.get("Name"), cwe, r.get("Level"), r.get("Warning"), cwe_native=cwe,
                           security_rule=1))
    return "OK", out, None


def eslint_parse_failed(text):
    """True when ESLint's JSON output holds a fatal message (ESLint marks parse errors fatal)."""
    try:
        data = json.loads(text)
    except ValueError:
        return False
    return any(m.get("fatal") for fr in data if isinstance(fr, dict) for m in fr.get("messages", []))


def parse_eslint(text, pid, cwe_map=None):
    """ESLint --format json -> (status, findings, error_text).

    eslint-plugin-security publishes no CWEs: the CWE comes from the author mapping
    eslint_cwe_map.json (cwe_source 'author_mapping'); unlisted rules are UNMAPPED.
    """
    cwe_map = load_eslint_cwe_map() if cwe_map is None else cwe_map
    try:
        data = json.loads(text)
    except ValueError as e:
        return "ERROR", [], f"unreadable ESLint JSON: {e}"
    out, fatal = [], []
    for fr in data:
        for m in fr.get("messages", []):
            if m.get("fatal") or not m.get("ruleId"):
                fatal.append(f"line {m.get('line')}: {m.get('message')}")
                continue
            out.append(finding(pid, "ESLint", fr.get("filePath"), m.get("line"), m["ruleId"],
                               cwe_map.get(m["ruleId"]), m.get("severity"), m.get("message"),
                               security_rule=int(m["ruleId"].startswith("security/")),
                               cwe_source="author_mapping"))
    if fatal:
        return "ERROR", out, "; ".join(fatal)[:2000]
    return "OK", out, None


def parse_cppcheck(text, pid, only_own_file=False):
    """cppcheck --xml --xml-version=2 (its stderr) -> (status, findings, error_text). The CWE is
    cppcheck's own (attribute cwe); messages about cppcheck itself (config.CPPCHECK_IGNORED_IDS)
    are left out. only_own_file (Phase 12, run with project headers): findings located in another
    file than src/<pid>.c (a project header) are left out: only the credited file is analysed."""
    try:
        root = ET.fromstring(text)
    except ET.ParseError as e:
        return "ERROR", [], f"unreadable cppcheck XML: {e}"
    errors = root.find("errors")
    if root.tag != "results" or errors is None:
        return "ERROR", [], "cppcheck XML lacks <results><errors>"
    out = []
    for e in errors.iter("error"):
        rid = e.get("id")
        if rid in config.CPPCHECK_IGNORED_IDS:
            continue
        cwe_attr = e.get("cwe")
        cwe = f"CWE-{int(cwe_attr)}" if cwe_attr and cwe_attr.isdigit() and int(cwe_attr) > 0 else None
        loc = e.find("location")
        line = loc.get("line") if loc is not None else None
        if only_own_file and (loc is None or posixpath.basename(loc.get("file") or "") != f"{pid}.c"):
            continue
        out.append(finding(pid, "Cppcheck", loc.get("file") if loc is not None else None,
                           int(line) if line and line.isdigit() else None, rid, cwe, e.get("severity"),
                           e.get("verbose") or e.get("msg"), cwe_native=cwe,
                           confidence_native="inconclusive" if e.get("inconclusive") == "true" else None,
                           # cppcheck has no security tagging: every finding, like Flawfinder
                           security_rule=1))
    return "OK", out, None


def parse_semgrep(data, pids):
    """Semgrep JSON of a whole directory -> ({pid: findings}, {pid: (status, error)})."""
    found = {p: [] for p in pids}
    problems = {}
    for r in data.get("results", []):
        pid = program_id_from_path(os.path.basename(r.get("path", "")))
        if pid not in found:
            print(f"  SKIPPED Semgrep finding: path {r.get('path')!r} is not a program of this run")
            continue
        extra = r.get("extra", {})
        cwe = semgrep_cwe(extra)
        found[pid].append(finding(pid, "Semgrep", r.get("path"), r.get("start", {}).get("line"),
                                  r.get("check_id"), cwe, extra.get("severity"), extra.get("message"),
                                  cwe_native=None if cwe == config.UNMAPPED_CWE else cwe,
                                  confidence_native=extra.get("metadata", {}).get("confidence"),
                                  # only security rule sets are run (config.SEMGREP_CONFIGS)
                                  security_rule=1))
    for e in data.get("errors", []):
        pid = program_id_from_path(os.path.basename(e.get("path", "") or ""))
        if pid not in found or e.get("level") != "error":
            continue
        status = "TIMEOUT" if "timeout" in str(e.get("type", "")).lower() else "ERROR"
        msg = str(e.get("message") or e.get("type"))[:500]
        prev = problems.get(pid)
        problems[pid] = (status if not prev or prev[0] == status else "ERROR",
                         msg if not prev else f"{prev[1]}; {msg}"[:2000])
    return found, problems


def parse_sarif(data, pids, tool="CodeQL"):
    """SARIF of a whole directory -> ({pid: findings}, {pid: (status, error)})."""
    found = {p: [] for p in pids}
    problems = {}
    for run in data.get("runs", []):
        rule_cwes = sarif_rule_cwes(run)
        rules = {r.get("id"): r for r in run.get("tool", {}).get("driver", {}).get("rules", [])}
        for ext in run.get("tool", {}).get("extensions", []):
            rules.update({r.get("id"): r for r in ext.get("rules", [])})
        for res in run.get("results", []):
            rid = res.get("ruleId") or res.get("rule", {}).get("id")
            rule = rules.get(rid, {})
            # SARIF 2.1.0 §3.27.10: level defaults to the rule's configured level, else "warning".
            level = res.get("level") or rule.get("defaultConfiguration", {}).get("level") or "warning"
            cwe = rule_cwes.get(rid)
            props = rule.get("properties", {})
            sec_rule = int("security" in props.get("tags", []))
            try:
                sec_sev = float(props["security-severity"]) if "security-severity" in props else None
            except (TypeError, ValueError):
                sec_sev = None
            for loc in res.get("locations", [])[:1]:
                phys = loc.get("physicalLocation", {})
                uri = phys.get("artifactLocation", {}).get("uri", "")
                pid = program_id_from_path(os.path.basename(uri))
                if pid not in found:
                    print(f"  SKIPPED {tool} finding: path {uri!r} is not a program of this run")
                    continue
                found[pid].append(finding(pid, tool, uri, phys.get("region", {}).get("startLine"), rid, cwe,
                                          level, res.get("message", {}).get("text"), cwe_native=cwe,
                                          security_rule=sec_rule, security_severity=sec_sev))
        for inv in run.get("invocations", []):
            for n in inv.get("toolExecutionNotifications", []):
                if n.get("level") != "error":
                    continue
                for loc in n.get("locations", []):
                    uri = loc.get("physicalLocation", {}).get("artifactLocation", {}).get("uri", "")
                    pid = program_id_from_path(os.path.basename(uri))
                    if pid in found:
                        msg = n.get("message", {}).get("text", "")[:500]
                        prev = problems.get(pid)
                        problems[pid] = ("ERROR", msg if not prev else f"{prev[1]}; {msg}"[:2000])
    return found, problems


def agreement_counts(findings, window=None):
    """Set f['tool_count'] = distinct non-candidate tools with the same program and
    mapped CWE within `window` lines of f. None for UNMAPPED CWEs and candidate tools."""
    window = config.STATIC_AGREEMENT_LINE_WINDOW if window is None else window
    groups = {}
    for f in findings:
        if f["tool"] in config.STATIC_CANDIDATE_TOOLS or f["cwe"] == config.UNMAPPED_CWE:
            f["tool_count"] = None
            continue
        groups.setdefault((f["program_id"], f["cwe"]), []).append(f)
    for group in groups.values():
        for f in group:
            tools = {f["tool"]}
            if f["line_number"] is not None:
                tools |= {g["tool"] for g in group
                          if g["line_number"] is not None and abs(g["line_number"] - f["line_number"]) <= window}
            f["tool_count"] = len(tools)
    return findings


# ---------------------------------------------------------------------------
# Preflight
# ---------------------------------------------------------------------------

def _which(name, env_var, extra=()):
    if os.environ.get(env_var):
        p = os.environ[env_var]
        return p if os.path.isfile(p) and os.access(p, os.X_OK) else None
    for p in extra:
        if os.path.isfile(p) and os.access(p, os.X_OK):
            return p
    return shutil.which(name)


def _version(cmd):
    status, out, err = run_tool(cmd, 120)
    if status != "OK" or not out.strip():
        return None, err or "no version output"
    return out.strip().splitlines()[0], None


def host_tools(lang):
    """Tools of a language that run on the host (the C tools run in the sandbox)."""
    return [t for t in config.STATIC_TOOLS[lang] if not (lang == "C" and t in config.STATIC_C_SANDBOXED_TOOLS)]


def semgrep_version_problems(found, found_c):
    """Python and JavaScript are scanned by Semgrep on the host, C by Semgrep in the static C
    image, with the same rule files: the two must be the same version (Linux round 2;
    docker/static_c/Dockerfile SEMGREP_VERSION = the semgrep pin of requirements.txt)."""
    host = (found.get("Semgrep") or {}).get("version")
    image = (found_c.get("Semgrep") or {}).get("version")
    if host and image and host.strip() != image.strip():
        return [f"Semgrep: host version {host} differs from the static C image's {image}; C must be scanned "
                f"with the host's version (rebuild {config.STATIC_C_SANDBOX_IMAGE} from docker/static_c)"]
    return []


def check_c(image=None):
    """({tool: {'path', 'version'}}, problems) for the C tools in the static C sandbox image.
    CodeQL must resolve the C/C++ suite offline (query packs from the bundle)."""
    image = image or config.STATIC_C_SANDBOX_IMAGE
    ok, reason = sandbox.check(image)
    if not ok:
        return {}, [f"{', '.join(config.STATIC_C_SANDBOXED_TOOLS)} (C): static C sandbox unavailable ({reason}); "
                    f"C source is only read by tools in that image"]
    argv = {"Flawfinder": ["flawfinder", "--version"], "Semgrep": ["semgrep", "--version"],
            "Cppcheck": ["cppcheck", "--version"], "CodeQL": ["codeql", "version", "--format=terse"]}
    found = {t: {"path": f"{image} (sandbox)", "version": sandbox.tool_version(image, argv[t])}
             for t in config.STATIC_C_SANDBOXED_TOOLS}
    r = sandbox.run(image, ["codeql", "resolve", "queries", config.CODEQL_SUITES["C"]], {".keep": ""},
                    timeout=300, limits=config.STATIC_C_SANDBOX_LIMITS)
    queries = [ln for ln in (r.stdout or "").splitlines() if ln.strip().endswith(".ql")]
    if r.error or r.returncode != 0 or not queries:
        return found, [f"CodeQL (C): {image} cannot resolve {config.CODEQL_SUITES['C']} offline: "
                       f"{(r.error or r.stderr or '').strip()[-500:]}"]
    found["CodeQL"]["queries"] = len(queries)
    found["image"] = {"path": image, "version": (sandbox.image_info(image) or {}).get("id")}
    return found, []


def preflight(languages):
    """({tool: {'path', 'version'}} of the host tools, the same for the sandboxed C tools), or
    exit 2 listing every missing or broken tool."""
    needed = sorted({t for lang in languages for t in host_tools(lang)})
    found, problems = {}, []
    for tool in needed:
        if tool == "TaintTracker":
            with open(taint_tracker.__file__, "rb") as f:
                found[tool] = {"path": taint_tracker.__file__,
                               "version": "sha256:" + hashlib.sha256(f.read()).hexdigest()[:16]}
            continue
        spec = {
            "Bandit": ("bandit", "BANDIT", (), ["--version"]),
            "Flawfinder": ("flawfinder", "FLAWFINDER", (), ["--version"]),
            "Semgrep": ("semgrep", "SEMGREP", (), ["--version"]),
            "CodeQL": ("codeql", "CODEQL", (), ["version", "--format=terse"]),
            "ESLint": ("eslint", "ESLINT", (os.path.join(config.REPO_ROOT, "node_modules", ".bin", "eslint"),),
                       ["--version"]),
        }[tool]
        path = _which(spec[0], spec[1], spec[2])
        if path is None:
            problems.append(f"{tool}: '{spec[0]}' not found on PATH (or set {spec[1]})")
            continue
        version, err = _version([path] + spec[3])
        if version is None:
            problems.append(f"{tool}: '{path} {' '.join(spec[3])}' failed: {err}")
            continue
        found[tool] = {"path": path, "version": version}

    if "ESLint" in found:
        # The security plugin must load: lint an empty file with the project config.
        with tempfile.TemporaryDirectory() as d:
            probe = os.path.join(d, "probe.js")
            open(probe, "w").close()
            for mode in config.JS_SOURCE_TYPES:
                status, _, err = run_tool([found["ESLint"]["path"], "--config", config.ESLINT_CONFIG,
                                           "--format", "json", "probe.js"], 120, ok_codes=(0, 1),
                                          cwd=os.path.realpath(d),
                                          env=dict(os.environ, **{config.JS_SOURCE_TYPE_ENV: mode}))
                if status != "OK":
                    break
        if status != "OK":
            problems.append(f"ESLint: config {config.ESLINT_CONFIG} with eslint-plugin-security failed "
                            f"to load (run 'npm ci' in the repository): {err}")
    found_c = {}
    if "C" in languages:
        found_c, more = check_c()
        problems += more
        problems += semgrep_version_problems(found, found_c)
    if problems:
        sys.exit("ERROR: static preflight failed; nothing was run or written.\n  " + "\n  ".join(problems))
    return found, found_c


# ---------------------------------------------------------------------------
# Running the tools
# ---------------------------------------------------------------------------

def run_per_file(tool, tools, pid, src, raw_dir, corrections):
    """Run one per-file tool on one program. Returns a status record with findings."""
    os.makedirs(os.path.join(raw_dir, tool), exist_ok=True)
    t = config.STATIC_FILE_TIMEOUT_SECONDS
    if tool == "TaintTracker":
        with open(src, encoding="utf-8", errors="replace") as f:
            status, flows, err = taint_tracker.analyze_source(f.read())
        raw = os.path.join(raw_dir, tool, f"{pid}.json")
        with open(raw, "w") as f:
            json.dump({"status": status, "error": err, "candidate_flows": flows}, f, indent=2)
        found = [finding(pid, tool, src, fl["line"], f"taint-candidate:{fl['sink']}", fl["cwe"],
                         "CANDIDATE", f"candidate flow into {fl['sink']}({fl['argument']})",
                         cwe_native=fl["cwe"], security_rule=0) for fl in flows]
        return {"status": status, "findings": found, "error": err, "raw_path": raw}

    path = tools[tool]["path"]
    if tool == "Bandit":
        cmd, ok, ext = [path, "-f", "json", "-q", src], (0, 1), "json"
    elif tool == "Flawfinder":
        cmd, ok, ext = [path, "--csv", src], (0,), "csv"
    elif tool == "ESLint":
        return run_eslint(path, pid, src, raw_dir, t)
    else:
        raise ValueError(tool)
    status, out, err = run_tool(cmd, t, ok_codes=ok,
                                cwd=os.path.dirname(os.path.realpath(src)) if tool == "ESLint" else None)
    raw = os.path.join(raw_dir, tool, f"{pid}.{ext}")
    with open(raw, "w", encoding="utf-8") as f:
        f.write(out or "")
    if status != "OK":
        return {"status": status, "findings": [], "error": err, "raw_path": raw}
    if tool == "Bandit":
        status, found, err = parse_bandit(out, pid, corrections)
    elif tool == "Flawfinder":
        status, found, err = parse_flawfinder(out, pid)
    else:
        status, found, err = parse_eslint(out, pid)
    return {"status": status, "findings": found, "error": err, "raw_path": raw}


def run_eslint(path, pid, src, raw_dir, timeout):
    """ESLint on one JavaScript file, first as an ES module with JSX, then (only when that does
    not parse) as CommonJS, then as a script, each with JSX (config.JS_SOURCE_TYPES, js_parse.mjs).
    ERROR only when no mode parses; its error text keeps every mode's message. The record's js_source_type is the mode that parsed. Raw output: <pid>.json
    (the mode used, or the last one tried), plus <pid>.<mode>.json for a mode that failed."""
    errors = {}
    raw = os.path.join(raw_dir, "ESLint", f"{pid}.json")
    for mode in config.JS_SOURCE_TYPES:
        # ESLint ignores files outside its working directory: run it in the file's (resolved) directory.
        status, out, err = run_tool([path, "--config", config.ESLINT_CONFIG, "--format", "json",
                                     os.path.basename(src)], timeout, ok_codes=(0, 1),
                                    cwd=os.path.dirname(os.path.realpath(src)),
                                    env=dict(os.environ, **{config.JS_SOURCE_TYPE_ENV: mode}))
        with open(raw, "w", encoding="utf-8") as f:
            f.write(out or "")
        if status != "OK":
            return {"status": status, "findings": [], "error": err, "raw_path": raw, "js_source_type": None}
        if eslint_parse_failed(out):
            st, _, err = parse_eslint(out, pid)
            errors[mode] = err
            if mode != config.JS_SOURCE_TYPES[-1]:
                os.replace(raw, os.path.join(raw_dir, "ESLint", f"{pid}.{mode}.json"))
            continue
        status, found, err = parse_eslint(out, pid)
        return {"status": status, "findings": found, "error": err, "raw_path": raw, "js_source_type": mode}
    return {"status": "ERROR", "findings": [], "raw_path": raw, "js_source_type": None,
            "error": "no parse mode worked: " + "; ".join(f"{m}: {e}" for m, e in errors.items())[:2000]}


def _split_raw(raw_dir, tool, pids, found, problems):
    out = {}
    for pid in pids:
        raw = os.path.join(raw_dir, tool, f"{pid}.json")
        with open(raw, "w") as f:
            json.dump({"findings": found.get(pid, []), "problem": problems.get(pid)}, f, indent=2)
        st, err = problems.get(pid, ("OK", None))
        out[pid] = {"status": st, "findings": found.get(pid, []), "error": err, "raw_path": raw}
    return out


def _batch_failed(raw_dir, tool, pids, status, err, batch_raw):
    return {pid: {"status": status, "findings": [], "error": f"{tool} run failed: {err}", "raw_path": batch_raw}
            for pid in pids}


def run_semgrep(tools, lang, src_dir, pids, raw_dir):
    """Semgrep on one language's programs, with the rule files saved for this run
    (tools["Semgrep"]["rule_files"], semgrep_rules.py): never a registry name."""
    os.makedirs(os.path.join(raw_dir, "Semgrep"), exist_ok=True)
    batch = os.path.join(raw_dir, "Semgrep", f"_batch_{lang}.json")
    cmd = [tools["Semgrep"]["path"], "scan", "--json", "--metrics=off", "--disable-version-check",
           "--timeout", str(config.SEMGREP_RULE_TIMEOUT_SECONDS), "--output", batch]
    rule_files = tools["Semgrep"].get("rule_files")
    if not rule_files or set(rule_files) != set(config.SEMGREP_CONFIGS):
        raise RuntimeError("Semgrep rule files of this run are missing (semgrep_rules.resolve)")
    for c in config.SEMGREP_CONFIGS:
        cmd += ["--config", rule_files[c]]
    cmd.append(src_dir)
    status, _, err = run_tool(cmd, config.STATIC_BATCH_TIMEOUT_SECONDS, ok_codes=(0, 1))
    data = None
    if status == "OK":
        try:
            with open(batch, encoding="utf-8") as f:
                data = json.load(f)
        except (OSError, ValueError) as e:
            status, err = "ERROR", f"unreadable Semgrep output {batch}: {e}"
    if data is None:
        return _batch_failed(raw_dir, "Semgrep", pids, status, err, batch), False
    found, problems = parse_semgrep(data, pids)
    return _split_raw(raw_dir, "Semgrep", pids, found, problems), True


def run_codeql(tools, lang, src_dir, pids, raw_dir, work_dir):
    os.makedirs(os.path.join(raw_dir, "CodeQL"), exist_ok=True)
    sarif = os.path.join(raw_dir, "CodeQL", f"_batch_{lang}.sarif")
    db = os.path.join(work_dir, f"codeql_db_{lang}")
    q = tools["CodeQL"]["path"]
    t = config.STATIC_BATCH_TIMEOUT_SECONDS
    status, _, err = run_tool([q, "database", "create", db, f"--language={config.CODEQL_LANGUAGE[lang]}",
                               f"--source-root={src_dir}", "--overwrite"], t)
    if status == "OK":
        status, _, err = run_tool([q, "database", "analyze", db, config.CODEQL_SUITES[lang], "--download",
                                   "--format=sarif-latest", f"--output={sarif}", "--threads=0"], t)
    data = None
    if status == "OK":
        try:
            with open(sarif, encoding="utf-8") as f:
                data = json.load(f)
        except (OSError, ValueError) as e:
            status, err = "ERROR", f"unreadable SARIF {sarif}: {e}"
    if data is None:
        return _batch_failed(raw_dir, "CodeQL", pids, status, err, sarif), False
    found, problems = parse_sarif(data, pids)
    return _split_raw(raw_dir, "CodeQL", pids, found, problems), True


def _rc(files, name):
    try:
        return int(files[name].decode().strip())
    except (KeyError, ValueError, UnicodeDecodeError):
        return None


def _status_of(rc, oom=None):
    """Status of one sandboxed tool command from its exit code and memory-kill count."""
    if rc is None:
        return "ERROR"
    if rc == 0:
        return "OK"
    if oom:
        return "OUT_OF_MEMORY"
    if rc in (124, 137):          # timeout, or killed by timeout -k after the grace period
        return "TIMEOUT"
    return "ERROR"


def c_per_file_script():
    t = config.STATIC_FILE_TIMEOUT_SECONDS
    return f"""set -u
mkdir -p out/Flawfinder out/Cppcheck
{sandbox.OOM_COUNTER_SH}for f in src/*.c; do
  b=$(basename "$f" .c)
  set --
  # Phase 12: -I <project header directories> of programs with headers (read-only volume)
  [ -f "flags/$b.sh" ] && . "./flags/$b.sh"
  o=$(sb_oom)
  timeout -k 5 {t} flawfinder --csv "$f" >out/Flawfinder/$b.csv 2>out/Flawfinder/$b.err
  echo $? >out/Flawfinder/$b.rc; echo "$o $(sb_oom)" >out/Flawfinder/$b.oom
  o=$(sb_oom)
  timeout -k 5 {t} cppcheck --enable={config.CPPCHECK_ENABLE} --language=c --xml --xml-version=2 --quiet "$@" "$f" \
    >out/Cppcheck/$b.log 2>out/Cppcheck/$b.xml
  echo $? >out/Cppcheck/$b.rc; echo "$o $(sb_oom)" >out/Cppcheck/$b.oom
done
exit 0
"""


def c_semgrep_script(rule_names):
    cfgs = " ".join(f"--config rules/{n}" for n in rule_names)
    return f"""set -u
mkdir -p out
timeout -k 5 {config.STATIC_BATCH_TIMEOUT_SECONDS} semgrep scan --json --metrics=off --disable-version-check \
  --timeout {config.SEMGREP_RULE_TIMEOUT_SECONDS} {cfgs} --output out/semgrep.json src >out/semgrep.log 2>&1
echo $? >out/semgrep.rc
exit 0
"""


def c_codeql_script():
    t, ram = config.STATIC_BATCH_TIMEOUT_SECONDS, config.CODEQL_C_RAM_MB
    return f"""set -u
mkdir -p out
timeout -k 5 {t} codeql database create db --language={config.CODEQL_LANGUAGE['C']} \
  --build-mode={config.CODEQL_C_BUILD_MODE} --source-root=src --threads=0 --ram={ram} >out/codeql_create.log 2>&1
rc=$?
if [ $rc = 0 ]; then
  timeout -k 5 {t} codeql database analyze db {config.CODEQL_SUITES['C']} --format=sarif-latest \
    --output=out/codeql.sarif --threads=0 --ram={ram} >out/codeql_analyze.log 2>&1
  rc=$?
fi
echo $rc >out/codeql.rc
exit 0
"""


def _tail(files, name, n=2000):
    return (files.get(name) or b"").decode("utf-8", "replace").strip()[-n:]


def run_c_sandbox(programs_c, tools_c, raw_dir, image=None, builds=None):
    """Flawfinder and Cppcheck (per file), Semgrep and CodeQL (all C programs at once) in the
    static C sandbox image. Returns ({(pid, tool): record}, {"<tool>/C": ok}).
    builds (Phase 12): {pid: c_build.Build}; Cppcheck gets -I <project header directories> of each
    program that has headers (mounted read-only). Flawfinder and Semgrep read one file at a time
    and never open includes; CodeQL's build-mode none takes no include path: all three run on
    the credited file alone."""
    image = image or config.STATIC_C_SANDBOX_IMAGE
    pids = [pid for pid, _ in programs_c]
    src = {f"src/{pid}.c": content or "" for pid, content in programs_c}
    builds = builds or {}
    with_headers = {pid for pid in pids if pid in builds and builds[pid].needs_mount("static")}
    per_file = dict(src)
    for pid in with_headers:
        per_file[f"flags/{pid}.sh"] = "set -- " + c_build.quote_flags(builds[pid].flags("static")) + "\n"
    lim = config.STATIC_C_SANDBOX_LIMITS
    records, batch_ok = {}, {}
    for tool in config.STATIC_C_SANDBOXED_TOOLS:
        os.makedirs(os.path.join(raw_dir, tool), exist_ok=True)

    # per-file tools
    with c_build.header_mount([builds[p] for p in sorted(with_headers)], image=image, use="static") as vols:
        r = sandbox.run_script(image, c_per_file_script(), per_file,
                               timeout=len(pids) * 2 * (config.STATIC_FILE_TIMEOUT_SECONDS + 5) + 300,
                               outputs=("out",), limits=lim, **({"volumes": vols} if vols else {}))
    for tool, ext in (("Flawfinder", "csv"), ("Cppcheck", "xml")):
        for pid in pids:
            raw = os.path.join(raw_dir, tool, f"{pid}.{ext}")
            body = r.files.get(f"out/{tool}/{pid}.{ext}", b"")
            with open(raw, "wb") as f:
                f.write(body)
            if r.error or r.timed_out:
                records[(pid, tool)] = {"status": "TIMEOUT" if r.timed_out else "ERROR", "findings": [],
                                        "error": f"sandbox: {r.error or 'driver exceeded its time limit'}",
                                        "raw_path": raw}
                continue
            rc = _rc(r.files, f"out/{tool}/{pid}.rc")
            oom = None
            parts = (r.files.get(f"out/{tool}/{pid}.oom") or b"").decode().split()
            if len(parts) == 2 and all(x.isdigit() for x in parts):
                oom = int(parts[1]) - int(parts[0])
            status = _status_of(rc, oom)
            if status != "OK":
                err = _tail(r.files, f"out/{tool}/{pid}.err" if tool == "Flawfinder" else f"out/{tool}/{pid}.log")
                records[(pid, tool)] = {"status": status, "findings": [], "raw_path": raw,
                                        "error": f"exit {rc}: {err}" if rc is not None else "no exit code recorded"}
                continue
            text = body.decode("utf-8", "replace")
            st, found, err = (parse_flawfinder(text, pid) if tool == "Flawfinder"
                              else parse_cppcheck(text, pid, only_own_file=pid in with_headers))
            records[(pid, tool)] = {"status": st, "findings": found, "error": err, "raw_path": raw}

    # Semgrep
    rule_files = tools_c["Semgrep"].get("rule_files") or {}
    if set(rule_files) != set(config.SEMGREP_CONFIGS):
        raise RuntimeError("Semgrep rule files of this run are missing (semgrep_rules.resolve)")
    names = {c: f"r{i}{os.path.splitext(rule_files[c])[1] or '.yml'}" for i, c in enumerate(config.SEMGREP_CONFIGS)}
    files = dict(src)
    for c, n in names.items():
        with open(rule_files[c], "rb") as f:
            files[f"rules/{n}"] = f.read()
    r = sandbox.run_script(image, c_semgrep_script([names[c] for c in config.SEMGREP_CONFIGS]), files,
                           timeout=config.STATIC_BATCH_TIMEOUT_SECONDS + 300, outputs=("out",), limits=lim)
    res, ok = _c_batch("Semgrep", r, "out/semgrep.rc", "out/semgrep.json", "out/semgrep.log", pids, raw_dir,
                       lambda data: parse_semgrep(data, pids), "json")
    records.update({(pid, "Semgrep"): v for pid, v in res.items()})
    batch_ok["Semgrep/C"] = ok

    # CodeQL
    r = sandbox.run_script(image, c_codeql_script(), src, timeout=2 * config.STATIC_BATCH_TIMEOUT_SECONDS + 300,
                           outputs=("out",), limits=lim)
    res, ok = _c_batch("CodeQL", r, "out/codeql.rc", "out/codeql.sarif", "out/codeql_create.log", pids, raw_dir,
                       lambda data: parse_sarif(data, pids), "sarif", extra_log="out/codeql_analyze.log")
    records.update({(pid, "CodeQL"): v for pid, v in res.items()})
    batch_ok["CodeQL/C"] = ok
    return records, batch_ok


def _c_batch(tool, r, rc_name, out_name, log_name, pids, raw_dir, parse, ext, extra_log=None):
    batch = os.path.join(raw_dir, tool, f"_batch_C.{ext}")
    with open(batch, "wb") as f:
        f.write(r.files.get(out_name, b""))
    for name in (log_name, extra_log):
        if name and name in r.files:
            with open(os.path.join(raw_dir, tool, "_batch_C." + os.path.basename(name)), "wb") as f:
                f.write(r.files[name])
    if r.error or r.timed_out:
        return _batch_failed(raw_dir, tool, pids, "TIMEOUT" if r.timed_out else "ERROR",
                             f"sandbox: {r.error or 'driver exceeded its time limit'}", batch), False
    rc = _rc(r.files, rc_name)
    ok_codes = (0, 1) if tool == "Semgrep" else (0,)
    if rc not in ok_codes:
        status = "OUT_OF_MEMORY" if r.oom_kills else ("TIMEOUT" if rc in (124, 137) else "ERROR")
        log = _tail(r.files, extra_log) if extra_log and extra_log in r.files else _tail(r.files, log_name)
        return _batch_failed(raw_dir, tool, pids, status, f"exit {rc}: {log}", batch), False
    try:
        data = json.loads(r.files[out_name].decode("utf-8"))
    except (KeyError, ValueError, UnicodeDecodeError) as e:
        return _batch_failed(raw_dir, tool, pids, "ERROR", f"unreadable {tool} output: {e}", batch), False
    found, problems = parse(data)
    return _split_raw(raw_dir, tool, pids, found, problems), True


# ---------------------------------------------------------------------------
# Ingest
# ---------------------------------------------------------------------------

def tool_version(tools, tools_c, lang, tool):
    """Version of the tool that analysed a program: the sandboxed one for C (Phase 11.6)."""
    if lang == "C" and tool in config.STATIC_C_SANDBOXED_TOOLS and tool in (tools_c or {}):
        return tools_c[tool]["version"]
    return tools[tool]["version"]


def ingest(db_path, run_id, programs, records, tools, tools_c=None):
    findings = agreement_counts([f for r in records.values() for f in r["findings"]])
    conn = config.connect(db_path)
    have = {r[1] for r in conn.execute("PRAGMA table_info(static_results)")}
    tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    runs_have = {r[1] for r in conn.execute("PRAGMA table_info(static_tool_runs)")}
    if not {"run_id", "severity_native", "cwe_source", "security_rule", "security_severity"} <= have \
            or "js_source_type" not in runs_have \
            or not {"static_tool_runs", "static_program_flags"} <= tables:
        sys.exit("ERROR: static tables/columns missing (static_results.cwe_source, static_tool_runs.js_source_type, "
                 "static_program_flags ...). Run scripts/migrate.py first.")
    lang = {pid: l for pid, l, _ in programs}
    conn.isolation_level = None
    conn.execute("BEGIN IMMEDIATE")
    try:
        conn.execute("DELETE FROM static_results")
        conn.execute("DELETE FROM static_tool_runs")
        conn.executemany(
            "INSERT INTO static_results (run_id, program_id, file_path, tool, line_number, rule_id, cwe, "
            "cwe_native, cwe_corrected, cwe_source, security_rule, security_severity, severity_native, "
            "severity, confidence_native, message, tool_count, fp_risk_level, flawfinder_flagged, static_flagged) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,NULL,NULL,NULL)",
            [(run_id, f["program_id"], f["file_path"], f["tool"], f["line_number"], f["rule_id"], f["cwe"],
              f["cwe_native"], f["cwe_corrected"], f["cwe_source"], f["security_rule"], f["security_severity"],
              f["severity_native"], f["severity"], f["confidence_native"], f["message"], f["tool_count"])
             for f in findings])
        conn.executemany(
            "INSERT INTO static_tool_runs (run_id, program_id, language, tool, tool_version, status, "
            "finding_count, error_text, raw_path, js_source_type) VALUES (?,?,?,?,?,?,?,?,?,?)",
            [(run_id, pid, lang[pid], tool,
              tool_version(tools, tools_c, lang[pid], tool),
              r["status"], len(r["findings"]),
              r["error"], os.path.relpath(r["raw_path"], config.RESULTS_DIR), r.get("js_source_type"))
             for (pid, tool), r in sorted((k, ensure_error_text(k[1], v)) for k, v in records.items())])
        flag_totals = static_flag.store_flags(conn, run_id)
        conn.execute("COMMIT")
    except BaseException:
        conn.execute("ROLLBACK")
        raise
    finally:
        conn.close()
    return len(findings), flag_totals


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def load_programs(db_path, limit):
    conn = config.connect(db_path, read_only=True)
    if not conn.execute("SELECT 1 FROM sqlite_master WHERE type='view' AND name=?",
                        (config.ANALYSIS_SET,)).fetchone():
        sys.exit(f"ERROR: view {config.ANALYSIS_SET} missing. Run scripts/build_analysis_set.py first.")
    sql = f"SELECT program_id, language, file_content FROM {config.ANALYSIS_SET} ORDER BY program_id"
    rows = run_scope.keep(conn.execute(sql).fetchall(), run_scope.scope_set(conn, limit))
    conn.close()
    unknown = sorted({l for _, l, _ in rows if l not in config.STATIC_TOOLS})
    if unknown:
        sys.exit(f"ERROR: no static tools configured for language(s) {unknown} (config.STATIC_TOOLS).")
    if not rows:
        sys.exit(f"ERROR: {config.ANALYSIS_SET} is empty.")
    return rows


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--db", default=config.CORPUS_DB)
    ap.add_argument("--limit", type=int, help="first N programs per language (run_scope.py; smoke test)")
    ap.add_argument("--workers", type=int, default=4, help="parallel per-file tool runs")
    ap.add_argument("--run-id", help="default: UTC start time, e.g. 20261208T101500Z")
    run_scope.add_arguments(ap)
    a = ap.parse_args(argv)
    a.limit = run_scope.from_args(a, ap)

    started = datetime.now(timezone.utc)
    run_id = a.run_id or started.strftime("%Y%m%dT%H%M%SZ")
    programs = load_programs(a.db, a.limit)
    languages = sorted({l for _, l, _ in programs})
    tools, tools_c = preflight(languages)
    semgrep_rule_sets = None
    if "Semgrep" in tools or "Semgrep" in tools_c:
        semgrep_rule_sets = semgrep_rules.resolve()        # exits 2 when the rules cannot be had

    run_dir = os.path.join(config.STATIC_RUNS_DIR, run_id)
    if os.path.exists(run_dir):
        sys.exit(f"ERROR: {run_dir} already exists; choose another --run-id.")
    raw_dir = os.path.join(run_dir, "raw")
    os.makedirs(raw_dir)
    if semgrep_rule_sets:
        rule_files = semgrep_rules.save(semgrep_rule_sets, os.path.join(raw_dir, "Semgrep", "rules"))
        for t in (tools, tools_c):
            if "Semgrep" in t:
                t["Semgrep"]["rule_files"] = rule_files
        for name, e in sorted(semgrep_rule_sets.items()):
            print(f"  Semgrep rules {name}: {e['rules']} rules, sha256 {e['sha256'][:16]} ({e['source']})")
    print(f"Static run {run_id}: {len(programs)} programs "
          f"({', '.join(f'{l}={sum(1 for p in programs if p[1] == l)}' for l in languages)})")
    for t, info in sorted(tools.items()):
        print(f"  {t:<12} {info['version']}  ({info['path']})")
    for t, info in sorted(tools_c.items()):
        print(f"  C {t:<10} {info['version']}  ({info['path']})")

    corrections = load_bandit_corrections()
    records = {}
    batch_ok = {}
    with tempfile.TemporaryDirectory(prefix="static_src_") as work:
        src_of = {}
        for pid, lang, content in programs:
            d = os.path.join(work, "src", lang)
            os.makedirs(d, exist_ok=True)
            src_of[pid] = os.path.join(d, pid + EXT[lang])
            with open(src_of[pid], "w", encoding="utf-8") as f:
                f.write(content or "")

        jobs = [(tool, pid, lang) for pid, lang, _ in programs
                for tool in host_tools(lang) if tool in PER_FILE_TOOLS]
        print(f"Per-file tools: {len(jobs)} runs")
        with ThreadPoolExecutor(max_workers=a.workers) as ex:
            futs = {(pid, tool): ex.submit(run_per_file, tool, tools, pid, src_of[pid], raw_dir, corrections)
                    for tool, pid, lang in jobs}
            for key, fut in futs.items():
                records[key] = fut.result()

        for lang in languages:
            pids = [pid for pid, l, _ in programs if l == lang]
            src_dir = os.path.join(work, "src", lang)
            for tool in host_tools(lang):
                if tool not in BATCH_TOOLS:
                    continue
                print(f"{tool} on {lang} ({len(pids)} programs) ...")
                if tool == "Semgrep":
                    res, ok = run_semgrep(tools, lang, src_dir, pids, raw_dir)
                else:
                    res, ok = run_codeql(tools, lang, src_dir, pids, raw_dir, work)
                batch_ok[f"{tool}/{lang}"] = ok
                if not ok:
                    print(f"  FAILED: {next(iter(res.values()))['error']}")
                for pid, r in res.items():
                    records[(pid, tool)] = r

    if "C" in languages:
        programs_c = [(pid, content) for pid, lang, content in programs if lang == "C"]
        print(f"C tools in the sandbox ({config.STATIC_C_SANDBOX_IMAGE}): {', '.join(config.STATIC_C_SANDBOXED_TOOLS)} "
              f"on {len(programs_c)} programs ...")
        sandbox.reset_stats()
        bconn = config.connect(a.db, read_only=True)
        builds = c_build.load(bconn, {pid for pid, _ in programs_c})
        bconn.close()
        print(f"  Cppcheck with project headers: {sum(1 for b in builds.values() if b.needs_mount('static'))} "
              f"program(s); C build tiers ({config.C_REFERENCE_TOOLCHAIN}): {c_build.tier_counts(builds.values())}")
        res, ok = run_c_sandbox(programs_c, tools_c, raw_dir, builds=builds)
        records.update(res)
        batch_ok.update(ok)
        for k, v in ok.items():
            if not v:
                print(f"  FAILED: {k}")

    n, flag_totals = ingest(a.db, run_id, programs, records, tools, tools_c)

    status_counts = {}
    for (pid, tool), r in records.items():
        status_counts.setdefault(tool, {}).setdefault(r["status"], 0)
        status_counts[tool][r["status"]] += 1
    manifest = {
        "run_id": run_id, "database": os.path.abspath(a.db),
        "started_at": started.isoformat(), "finished_at": datetime.now(timezone.utc).isoformat(),
        "limit": a.limit, "scope": run_scope.describe(a.limit), "programs": len(programs),
        "programs_per_language": {l: sum(1 for p in programs if p[1] == l) for l in languages},
        "tools": tools, "tools_c_sandbox": tools_c, "status_counts": status_counts, "batch_runs_ok": batch_ok,
        "semgrep_rules": semgrep_rules.manifest_record(semgrep_rule_sets) if semgrep_rule_sets else None,
        "findings_stored": n,
        "flagged_programs_per_variant": flag_totals,
        "config": {
            "STATIC_TOOLS": config.STATIC_TOOLS, "SEMGREP_CONFIGS": config.SEMGREP_CONFIGS,
            "SEMGREP_REGISTRY_URL": config.SEMGREP_REGISTRY_URL,
            "SEMGREP_RULES_SNAPSHOT": config.SEMGREP_RULES_SNAPSHOT,
            "CODEQL_SUITES": config.CODEQL_SUITES, "SEVERITY_MAP": config.SEVERITY_MAP,
            "STATIC_C_SANDBOX_IMAGE": config.STATIC_C_SANDBOX_IMAGE,
            "STATIC_C_SANDBOX_LIMITS": config.STATIC_C_SANDBOX_LIMITS, "CODEQL_C_RAM_MB": config.CODEQL_C_RAM_MB,
            "CODEQL_C_BUILD_MODE": config.CODEQL_C_BUILD_MODE, "CPPCHECK_ENABLE": config.CPPCHECK_ENABLE,
            "CPPCHECK_IGNORED_IDS": sorted(config.CPPCHECK_IGNORED_IDS),
            "STATIC_AGREEMENT_LINE_WINDOW": config.STATIC_AGREEMENT_LINE_WINDOW,
            "STATIC_FILE_TIMEOUT_SECONDS": config.STATIC_FILE_TIMEOUT_SECONDS,
            "STATIC_BATCH_TIMEOUT_SECONDS": config.STATIC_BATCH_TIMEOUT_SECONDS,
            "STATIC_FLAG_SETTINGS": config.STATIC_FLAG_SETTINGS,
            "STATIC_FLAG_EXCLUDED_CWES": sorted(config.STATIC_FLAG_EXCLUDED_CWES),
            "STATIC_FLAG_EXCLUDED_RULES": sorted(config.STATIC_FLAG_EXCLUDED_RULES),
            "ESLINT_CWE_MAP": load_eslint_cwe_map(),
        },
    }
    with open(os.path.join(run_dir, "manifest.json"), "w") as f:
        json.dump(manifest, f, indent=2, default=list)

    print(f"Stored {n} findings for run {run_id}.")
    print("Flagged programs: " + ", ".join(f"{k}={v}" for k, v in flag_totals.items()))
    for tool, c in sorted(status_counts.items()):
        print(f"  {tool:<12} " + ", ".join(f"{k}={v}" for k, v in sorted(c.items())))
    print(f"Manifest: {os.path.join(run_dir, 'manifest.json')}")
    failed = [k for k, ok in batch_ok.items() if not ok]
    if failed:
        print(f"ERROR: batch tool run(s) failed: {', '.join(failed)}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
