"""Phase 3: static pillar (run_static.py, static_flag.py, static_summary.py, taint_tracker.py)."""
import json
import os
import shutil
import sqlite3
import subprocess
import sys

import pytest

import build_analysis_set
import config
import run_static
import static_flag
import static_summary
import taint_tracker

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(REPO, "scripts")
FIX = os.path.join(REPO, "tests", "fixtures", "static")

BANDIT = shutil.which("bandit")
FLAWFINDER = shutil.which("flawfinder")
ESLINT = os.path.join(REPO, "node_modules", ".bin", "eslint")
ALL_TOOLS = all(shutil.which(t) for t in ("bandit", "flawfinder", "semgrep", "codeql")) and os.path.exists(ESLINT)


def copy_fixture(tmp_path, name, pid, ext):
    dst = tmp_path / "src" / f"{pid}{ext}"
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(os.path.join(FIX, name), dst)
    return str(dst)


def with_set(db):
    build_analysis_set.build(str(db))
    return db


# ---------------------------------------------------------------- real tools

@pytest.mark.skipif(BANDIT is None, reason="bandit not installed")
def test_bandit_flags_eval_and_sql_with_right_cwe(tmp_path):
    src = copy_fixture(tmp_path, "eval_sql.py", "prog_000004", ".py")
    r = run_static.run_per_file("Bandit", {"Bandit": {"path": BANDIT}}, "prog_000004", src,
                                str(tmp_path / "raw"), run_static.load_bandit_corrections())
    assert r["status"] == "OK", r["error"]
    got = {(f["rule_id"], f["cwe"]) for f in r["findings"]}
    assert ("B307", "CWE-95") in got          # eval(input())
    assert ("B608", "CWE-89") in got          # SQL string concatenation
    b307 = next(f for f in r["findings"] if f["rule_id"] == "B307")
    assert b307["cwe_native"] == "CWE-78" and b307["cwe_corrected"] == 1
    assert b307["severity"] in config.SEVERITY_ORDER and b307["severity_native"]
    assert os.path.getsize(r["raw_path"]) > 0


@pytest.mark.skipif(BANDIT is None, reason="bandit not installed")
def test_bandit_clean_file_not_flagged(tmp_path):
    src = copy_fixture(tmp_path, "clean.py", "prog_000004", ".py")
    r = run_static.run_per_file("Bandit", {"Bandit": {"path": BANDIT}}, "prog_000004", src,
                                str(tmp_path / "raw"), run_static.load_bandit_corrections())
    assert r["status"] == "OK", r["error"]
    assert r["findings"] == []


@pytest.mark.skipif(FLAWFINDER is None, reason="flawfinder not installed")
def test_flawfinder_flags_strcpy(tmp_path):
    src = copy_fixture(tmp_path, "strcpy_overflow.c", "prog_000001", ".c")
    r = run_static.run_per_file("Flawfinder", {"Flawfinder": {"path": FLAWFINDER}}, "prog_000001", src,
                                str(tmp_path / "raw"), {})
    assert r["status"] == "OK", r["error"]
    strcpy = [f for f in r["findings"] if f["rule_id"] == "strcpy"]
    assert strcpy and strcpy[0]["cwe"] == "CWE-120" and strcpy[0]["line_number"] == 8
    assert strcpy[0]["severity_native"] == "4" and strcpy[0]["severity"] == "HIGH"


@pytest.mark.skipif(not os.path.exists(ESLINT), reason="ESLint not installed (npm ci)")
def test_eslint_security_plugin(tmp_path):
    src = copy_fixture(tmp_path, "js_security.js", "prog_000010", ".js")
    r = run_static.run_per_file("ESLint", {"ESLint": {"path": ESLINT}}, "prog_000010", src,
                                str(tmp_path / "raw"), {})
    assert r["status"] == "OK", r["error"]
    by_rule = {f["rule_id"]: f for f in r["findings"]}
    cp = by_rule["security/detect-child-process"]
    assert cp["cwe"] == "CWE-78" and cp["cwe_source"] == "author_mapping" and cp["security_rule"] == 1


# ---------------------------------------------------------------- preflight

def run_static_cli(db, results, path_dirs):
    env = dict(os.environ, CORPUS_DB=str(db), RESULTS_DIR=str(results), PATH=os.pathsep.join(path_dirs))
    for v in ("BANDIT", "FLAWFINDER", "SEMGREP", "CODEQL", "ESLINT"):
        env.pop(v, None)
    return subprocess.run([sys.executable, os.path.join(SCRIPTS, "run_static.py")],
                          env=env, capture_output=True, text=True, cwd=str(results))


def test_missing_tools_exit_nonzero_and_write_nothing(db, tmp_path):
    with_set(db)
    empty = tmp_path / "emptybin"
    empty.mkdir()
    results = tmp_path / "results"
    results.mkdir()
    r = run_static_cli(db, results, [str(empty)])
    assert r.returncode != 0
    assert "preflight failed" in r.stderr
    for tool in ("Bandit", "Flawfinder", "Semgrep", "CodeQL"):
        assert tool in r.stderr
    assert not (results / "static").exists()
    c = sqlite3.connect(db)
    assert c.execute("SELECT COUNT(*) FROM static_tool_runs").fetchone()[0] == 0
    assert c.execute("SELECT COUNT(*) FROM static_results").fetchone()[0] == 0


@pytest.mark.skipif(BANDIT is None, reason="bandit not installed")
def test_one_tool_removed_from_path_exits_nonzero(db, tmp_path):
    with_set(db)
    onlybandit = tmp_path / "bin"
    onlybandit.mkdir()
    os.symlink(BANDIT, onlybandit / "bandit")
    results = tmp_path / "results"
    results.mkdir()
    r = run_static_cli(db, results, [str(onlybandit)])
    assert r.returncode != 0
    assert "Flawfinder" in r.stderr and "Bandit:" not in r.stderr


@pytest.mark.skipif(not ALL_TOOLS, reason="needs Bandit, Flawfinder, Semgrep, CodeQL and ESLint (npm ci)")
def test_full_run_on_fixture_db(db, tmp_path):
    with_set(db)
    results = tmp_path / "results"
    results.mkdir()
    env = dict(os.environ, CORPUS_DB=str(db), RESULTS_DIR=str(results))
    r = subprocess.run([sys.executable, os.path.join(SCRIPTS, "run_static.py")], env=env,
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stderr + r.stdout
    c = sqlite3.connect(db)
    progs = {p for (p,) in c.execute("SELECT program_id FROM analysis_set")}
    runs = c.execute("SELECT program_id, tool, status FROM static_tool_runs").fetchall()
    assert {p for p, _, _ in runs} == progs


# ---------------------------------------------------------------- parsers

def test_bandit_corrections_table():
    corr = run_static.load_bandit_corrections()
    assert corr["B102"] == corr["B307"] == "CWE-95"
    assert corr["B312"] == corr["B401"] == "CWE-319"
    assert corr["B506"] == "CWE-502"
    for rule in ["B101", "B110", "B112"] + [f"B{n}" for n in range(401, 414)]:
        assert ("Bandit", rule) in config.STATIC_FLAG_EXCLUDED_RULES
    for rule in ("security/detect-object-injection", "security/detect-bidi-characters"):
        assert ("ESLint", rule) in config.STATIC_FLAG_EXCLUDED_RULES
    assert config.STATIC_FLAG_EXCLUDED_CWES == {f"CWE-{n}" for n in (398, 561, 563, 570, 571, 617, 703, 710, 1164)}


def test_eslint_author_mapping_file():
    m = run_static.load_eslint_cwe_map()
    assert m == {
        "security/detect-eval-with-expression": "CWE-95", "security/detect-child-process": "CWE-78",
        "security/detect-non-literal-fs-filename": "CWE-22", "security/detect-non-literal-require": "CWE-829",
        "security/detect-non-literal-regexp": "CWE-1333", "security/detect-unsafe-regex": "CWE-1333",
        "security/detect-pseudoRandomBytes": "CWE-338", "security/detect-possible-timing-attacks": "CWE-208",
        "security/detect-buffer-noassert": "CWE-129", "security/detect-new-buffer": "CWE-908",
        "security/detect-no-csrf-before-method-override": "CWE-352",
        "security/detect-disable-mustache-escape": "CWE-79"}


def test_bandit_errors_give_error_status():
    text = json.dumps({"results": [], "errors": [{"filename": "x.py", "reason": "syntax error"}]})
    status, found, err = run_static.parse_bandit(text, "prog_1", {})
    assert status == "ERROR" and "syntax error" in err


def test_eslint_author_mapping_unmapped_rules_and_fatal_error():
    text = json.dumps([{"filePath": "/t/prog_000010.js", "messages": [
        {"ruleId": "security/detect-eval-with-expression", "severity": 1, "line": 3, "message": "eval"},
        {"ruleId": "security/detect-invisible-characters", "severity": 1, "line": 4, "message": "x"},
        {"ruleId": None, "fatal": True, "severity": 2, "line": 9, "message": "Parsing error"}]}])
    status, found, err = run_static.parse_eslint(text, "prog_000010")
    assert status == "ERROR" and "Parsing error" in err
    assert (found[0]["cwe"], found[0]["cwe_source"], found[0]["security_rule"]) == ("CWE-95", "author_mapping", 1)
    assert (found[1]["cwe"], found[1]["cwe_source"]) == (config.UNMAPPED_CWE, None)


def test_parse_semgrep_cwe_errors_and_unknown_paths():
    data = {"results": [
        {"check_id": "r.sqli", "path": "/tmp/x/Python/prog_000004.py", "start": {"line": 8},
         "extra": {"severity": "ERROR", "message": "sqli", "metadata": {"cwe": ["CWE-89: SQL Injection"]}}},
        {"check_id": "r.other", "path": "/tmp/x/Python/prog_000004.py", "start": {"line": 2},
         "extra": {"severity": "INFO", "message": "x", "metadata": {}}},
        {"check_id": "r.sqli", "path": "/tmp/x/Python/prog_999999.py", "start": {"line": 1},
         "extra": {"severity": "ERROR", "metadata": {"cwe": "CWE-89"}}}],
        "errors": [{"level": "error", "type": "Timeout", "path": "/tmp/x/Python/prog_000010.py", "message": "t"}]}
    found, problems = run_static.parse_semgrep(data, ["prog_000004", "prog_000010"])
    f = found["prog_000004"]
    assert [(x["rule_id"], x["cwe"], x["severity"], x["cwe_source"], x["security_rule"]) for x in f] == [
        ("r.sqli", "CWE-89", "HIGH", "tool", 1), ("r.other", config.UNMAPPED_CWE, "LOW", None, 1)]
    assert problems == {"prog_000010": ("TIMEOUT", "t")}


def test_parse_sarif_reads_cwe_tags_and_default_level():
    data = {"runs": [{
        "tool": {"driver": {"rules": [
            {"id": "py/sql-injection", "properties": {"tags": ["security", "external/cwe/cwe-089"],
                                                      "security-severity": "8.8"},
             "defaultConfiguration": {"level": "error"}},
            {"id": "py/unused", "properties": {"tags": ["maintainability"]}}]}},
        "results": [
            {"ruleId": "py/sql-injection", "message": {"text": "m"},
             "locations": [{"physicalLocation": {"artifactLocation": {"uri": "prog_000004.py"},
                                                 "region": {"startLine": 8}}}]},
            {"ruleId": "py/unused", "level": "note", "message": {"text": "m"},
             "locations": [{"physicalLocation": {"artifactLocation": {"uri": "prog_000004.py"},
                                                 "region": {"startLine": 3}}}]}]}]}
    found, problems = run_static.parse_sarif(data, ["prog_000004"])
    assert [(x["rule_id"], x["cwe"], x["severity_native"], x["severity"], x["security_rule"], x["security_severity"])
            for x in found["prog_000004"]] == [
        ("py/sql-injection", "CWE-89", "error", "HIGH", 1, 8.8),
        ("py/unused", config.UNMAPPED_CWE, "note", "LOW", 0, None)]
    assert problems == {}


def test_tool_count_is_distinct_tools_near_same_line():
    f = lambda tool, line, cwe="CWE-89", pid="p1": run_static.finding(pid, tool, "x", line, "r", cwe, None, "")
    rows = [f("Bandit", 8), f("Bandit", 8), f("Semgrep", 10), f("CodeQL", 30), f("Bandit", 50, cwe=None),
            f("TaintTracker", 8), f("Semgrep", 8, pid="p2")]
    run_static.agreement_counts(rows, window=3)
    assert [r["tool_count"] for r in rows] == [2, 2, 2, 1, None, None, 1]


def test_taint_tracker_exact_names_only():
    code = '''
import json, sqlite3, sys
query_url = "x"
with open("config.json") as fh:
    cfg = json.load(fh)
name = input()
cur = sqlite3.connect("a").cursor()
cur.execute("SELECT * FROM t WHERE n='" + name + "'")
cur.execute("SELECT " + query_url)
eval(sys.argv[1])
'''
    status, flows, err = taint_tracker.analyze_source(code)
    assert status == "OK"
    assert [(fl["sink"], fl["cwe"], fl["line"]) for fl in flows] == [
        ("*.execute", "CWE-89", 8), ("eval", "CWE-95", 10)]
    assert taint_tracker.analyze_source("def (:")[0] == "ERROR"


# ---------------------------------------------------------------- static flag decision (FIX_PLAN 3.9)

def F(tool, rule, cwe, sev=None, conf=None, line=1, pid="p1", sec=1, secsev=None, src=None):
    if src is None:
        src = "author_mapping" if tool == "ESLint" else "tool"
    return {"program_id": pid, "tool": tool, "rule_id": rule, "cwe": cwe,
            "cwe_source": None if cwe == config.UNMAPPED_CWE else src, "line_number": line,
            "severity_native": sev, "confidence_native": conf, "security_rule": sec, "security_severity": secsev}


def passes(f, setting, include_author_mapping=True):
    return bool(static_flag.qualifying([f], setting, include_author_mapping))


@pytest.mark.parametrize("f, main, strict, loose", [
    # Bandit: main needs severity and confidence MEDIUM+; strict severity HIGH
    (F("Bandit", "B307", "CWE-95", "MEDIUM", "HIGH"), True, False, True),
    (F("Bandit", "B307", "CWE-95", "HIGH", "MEDIUM"), True, True, True),
    (F("Bandit", "B307", "CWE-95", "HIGH", "LOW"), False, False, True),
    (F("Bandit", "B311", "CWE-338", "LOW", "HIGH"), False, False, True),
    # Semgrep: main WARNING/ERROR or MEDIUM+ (new scale); strict ERROR
    (F("Semgrep", "r", "CWE-89", "WARNING"), True, False, True),
    (F("Semgrep", "r", "CWE-89", "ERROR"), True, True, True),
    (F("Semgrep", "r", "CWE-89", "MEDIUM"), True, False, True),
    (F("Semgrep", "r", "CWE-89", "INFO"), False, False, True),
    # CodeQL: security-severity >= 4.0 (main), >= 7.0 (strict); missing value fails a threshold
    (F("CodeQL", "py/x", "CWE-89", "error", secsev=4.0), True, False, True),
    (F("CodeQL", "py/x", "CWE-89", "error", secsev=3.9), False, False, True),
    (F("CodeQL", "py/x", "CWE-89", "error", secsev=7.0), True, True, True),
    (F("CodeQL", "py/x", "CWE-89", "error", secsev=None), False, False, True),
    # CodeQL rule without the "security" tag never counts
    (F("CodeQL", "py/x", "CWE-89", "error", sec=0, secsev=9.0), False, False, False),
    # Flawfinder: level >= 3 (main), >= 4 (strict)
    (F("Flawfinder", "strcpy", "CWE-120", "4"), True, True, True),
    (F("Flawfinder", "memcpy", "CWE-120", "3"), True, False, True),
    (F("Flawfinder", "char", "CWE-119", "2"), False, False, True),
    # ESLint: every mapped security rule (main, loose); excluded in strict
    (F("ESLint", "security/detect-child-process", "CWE-78", "1"), True, False, True),
    # no CWE -> never
    (F("ESLint", "security/detect-invisible-characters", config.UNMAPPED_CWE, "1"), False, False, False),
    (F("Semgrep", "r", config.UNMAPPED_CWE, "ERROR"), False, False, False),
    # code-quality exclusions: rules and CWEs
    (F("Bandit", "B101", "CWE-617", "LOW", "HIGH"), False, False, False),
    (F("Bandit", "B110", "CWE-391", "HIGH", "HIGH"), False, False, False),
    (F("Bandit", "B112", "CWE-391", "HIGH", "HIGH"), False, False, False),
    (F("Bandit", "B401", "CWE-319", "HIGH", "HIGH"), False, False, False),
    (F("Bandit", "B413", "CWE-327", "HIGH", "HIGH"), False, False, False),
    (F("ESLint", "security/detect-object-injection", "CWE-73", "1"), False, False, False),
    (F("ESLint", "security/detect-bidi-characters", "CWE-94", "1"), False, False, False),
    (F("CodeQL", "py/unused", "CWE-563", "error", secsev=9.0), False, False, False),
    (F("Semgrep", "r", "CWE-710", "ERROR"), False, False, False),
    # candidate-only tool never
    (F("TaintTracker", "taint-candidate:eval", "CWE-95", "CANDIDATE", sec=0), False, False, False),
])
def test_finding_thresholds_per_setting(f, main, strict, loose):
    assert (passes(f, "main"), passes(f, "strict"), passes(f, "loose")) == (main, strict, loose)


def test_without_author_mapping_drops_eslint_mapped_findings():
    f = F("ESLint", "security/detect-eval-with-expression", "CWE-95", "1")
    assert passes(f, "main") and passes(f, "loose")
    assert not passes(f, "main", False) and not passes(f, "loose", False)
    g = F("Semgrep", "r", "CWE-95", "ERROR")
    assert passes(g, "main", False) and passes(g, "strict", False)


def test_strict_two_tool_agreement():
    ff = F("Flawfinder", "strcpy", "CWE-120", "2", line=10)          # below every strict threshold
    sg = F("Semgrep", "r", "CWE-120", "WARNING", line=12)            # below strict threshold
    far = F("Semgrep", "r", "CWE-120", "WARNING", line=20)
    other_cwe = F("Semgrep", "r", "CWE-787", "WARNING", line=10)
    same_tool = F("Flawfinder", "memcpy", "CWE-120", "2", line=11)
    es = F("ESLint", "security/detect-child-process", "CWE-120", "1", line=10)
    q = static_flag.qualifying([ff, sg], "strict")
    assert q == [ff, sg]                                             # two tools agree
    assert static_flag.qualifying([ff, far], "strict") == []         # outside the line window
    assert static_flag.qualifying([ff, other_cwe], "strict") == []   # different CWE
    assert static_flag.qualifying([ff, same_tool], "strict") == []   # one tool twice
    assert static_flag.qualifying([ff, es], "strict") == []          # ESLint excluded from strict
    assert static_flag.qualifying([ff, sg], "main") == [sg]          # agreement is strict-only
    other_prog = dict(sg, program_id="p2")
    assert static_flag.qualifying([ff, other_prog], "strict") == []


def test_program_counts_and_variants():
    q = [F("Bandit", "B307", "CWE-95", "HIGH", "HIGH"), F("Bandit", "B608", "CWE-89", "MEDIUM", "MEDIUM", line=8),
         F("Semgrep", "r", "CWE-89", "ERROR", line=8), F("Flawfinder", "strcpy", "CWE-120", "4", pid="p2")]
    assert static_flag.program_counts(q) == {"p1": (3, 2), "p2": (1, 1)}
    assert static_flag.variants() == [
        ("main", "main", True), ("main_without_author_mapping", "main", False),
        ("strict", "strict", True), ("strict_without_author_mapping", "strict", False),
        ("loose", "loose", True), ("loose_without_author_mapping", "loose", False)]


# ---------------------------------------------------------------- ingest, stored flags, summary

def fake_records(programs):
    rec = {}
    for pid, lang, _ in programs:
        for tool in config.STATIC_TOOLS[lang]:
            rec[(pid, tool)] = {"status": "OK", "findings": [], "error": None,
                                "raw_path": os.path.join(config.RESULTS_DIR, "static", "t", f"{pid}.json")}
    R = run_static.finding
    rec[("prog_000004", "Bandit")]["findings"] = [
        R("prog_000004", "Bandit", "x.py", 12, "B307", "CWE-95", "MEDIUM", "eval", confidence_native="HIGH",
          security_rule=1),
        R("prog_000004", "Bandit", "x.py", 3, "B101", "CWE-617", "LOW", "assert", confidence_native="HIGH",
          security_rule=1)]
    rec[("prog_000004", "TaintTracker")]["findings"] = [
        R("prog_000004", "TaintTracker", "x.py", 12, "taint-candidate:eval", "CWE-95", "CANDIDATE", "c",
          security_rule=0)]
    rec[("prog_000001", "Flawfinder")]["findings"] = [
        R("prog_000001", "Flawfinder", "x.c", 8, "strcpy", "CWE-120", "4", "strcpy", security_rule=1),
        R("prog_000001", "Flawfinder", "x.c", 6, "char", "CWE-119", "2", "char", security_rule=1)]
    rec[("prog_000010", "ESLint")]["findings"] = [
        R("prog_000010", "ESLint", "x.js", 3, "security/detect-child-process", "CWE-78", "1", "cp",
          security_rule=1, cwe_source="author_mapping")]
    rec[("prog_000003", "Semgrep")] = {"status": "ERROR", "findings": [], "error": "parse error",
                                       "raw_path": rec[("prog_000003", "Semgrep")]["raw_path"]}
    return rec


def ingest_fixture(db, monkeypatch, tmp_path):
    monkeypatch.setattr(config, "RESULTS_DIR", str(tmp_path / "results"))
    with_set(db)
    programs = run_static.load_programs(str(db), None)
    tools = {t: {"version": "test"} for lang in config.STATIC_TOOLS.values() for t in lang}
    n, totals = run_static.ingest(str(db), "testrun", programs, fake_records(programs), tools)
    return programs, totals


EXPECTED_FLAGGED = {
    "main": {"prog_000001", "prog_000004", "prog_000010"},
    "main_without_author_mapping": {"prog_000001", "prog_000004"},
    "strict": {"prog_000001"},
    "strict_without_author_mapping": {"prog_000001"},
    "loose": {"prog_000001", "prog_000004", "prog_000010"},
    "loose_without_author_mapping": {"prog_000001", "prog_000004"},
}


def test_ingest_stores_flags_for_every_variant(db, monkeypatch, tmp_path):
    programs, totals = ingest_fixture(db, monkeypatch, tmp_path)
    assert totals == {k: len(v) for k, v in EXPECTED_FLAGGED.items()}
    c = sqlite3.connect(db)
    rows = c.execute("SELECT program_id, setting, author_mapping_included, static_complete, flagged, "
                     "qualifying_findings, distinct_tools FROM static_program_flags").fetchall()
    assert len(rows) == len(programs) * 6
    for name, setting, inc in static_flag.variants():
        got = {r[0] for r in rows if r[1] == setting and r[2] == int(inc) and r[4]}
        assert got == EXPECTED_FLAGGED[name], name
    by = {(r[0], r[1], r[2]): r for r in rows}
    assert by[("prog_000001", "loose", 1)][5:] == (2, 1)      # strcpy + char, one tool
    assert by[("prog_000001", "main", 1)][5:] == (1, 1)       # char (level 2) below main threshold
    assert by[("prog_000003", "main", 1)][3] == 0             # Semgrep ERROR -> not complete
    assert by[("prog_000004", "main", 1)][3] == 1
    assert static_flag.flagged_programs(c) == EXPECTED_FLAGGED["main"]
    src = dict(c.execute("SELECT rule_id, cwe_source FROM static_results").fetchall())
    assert src["security/detect-child-process"] == "author_mapping" and src["B307"] == "tool"


def test_summary_reports_every_variant(db, monkeypatch, tmp_path):
    programs, _ = ingest_fixture(db, monkeypatch, tmp_path)
    c = sqlite3.connect(db)
    c.execute("INSERT INTO static_results (run_id, program_id, tool, rule_id, cwe, cwe_source, security_rule, "
              "severity_native, confidence_native) VALUES ('testrun', 'prog_000005', 'Bandit', 'B307', 'CWE-95', "
              "'tool', 1, 'HIGH', 'HIGH')")                    # outside the analysis set: ignored
    c.commit()
    c.close()
    s = static_summary.compute_summary(str(db))
    assert set(s["variants"]) == set(EXPECTED_FLAGGED)
    assert s["programs_with_every_static_tool_ok"] == len(programs) - 1
    for name, v in s["variants"].items():
        assert v["programs_flagged"] == len(EXPECTED_FLAGGED[name]), name
    main = s["variants"]["main"]
    assert main["qualifying_findings"] == 3
    assert main["qualifying_findings_by_cwe_source"] == {"tool": 2, "author_mapping": 1}
    assert main["flagged_programs_by_distinct_tools"] == {1: 3}
    assert main["programs_flagged_pct_of_static_complete"] == pytest.approx(75.0)
    assert s["variants"]["main_without_author_mapping"]["qualifying_findings_by_tool"] == {"Bandit": 1, "Flawfinder": 1}
    lines = {pid: static_summary.loc(content) for pid, _, content in programs}
    py = next(d for d in s["variants"]["loose"]["density"] if d["language"] == "Python")
    assert py["qualifying_findings_per_100_loc"] == pytest.approx(100.0 / lines["prog_000004"])
    assert s["unfiltered_tool_output"]["findings_total"] == 5          # candidate and out-of-set excluded
    assert s["unfiltered_tool_output"]["candidates"]["candidates"] == 1
    with open(os.path.join(config.RESULTS_DIR, "static_density.csv")) as f:
        assert len(f.readlines()) == 1 + 6 * 5                         # header + variants x 5 (tool, language)


def test_summary_stops_when_config_changed_after_run(db, monkeypatch, tmp_path):
    ingest_fixture(db, monkeypatch, tmp_path)
    changed = json.loads(json.dumps(config.STATIC_FLAG_SETTINGS))
    changed["main"]["tools"]["Flawfinder"] = {"min_level": 1}
    monkeypatch.setattr(config, "STATIC_FLAG_SETTINGS", changed)
    with pytest.raises(SystemExit, match="Rerun"):
        static_summary.compute_summary(str(db))
