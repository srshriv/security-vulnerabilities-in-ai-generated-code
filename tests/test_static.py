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
    rules = {f["rule_id"] for f in r["findings"]}
    assert "security/detect-child-process" in rules
    assert all(f["cwe"] == config.UNMAPPED_CWE for f in r["findings"])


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
    for rule in ["B101"] + [f"B{n}" for n in range(403, 414)]:
        assert ("Bandit", rule) in config.STATIC_FLAG_EXCLUDED_RULES


def test_bandit_errors_give_error_status():
    text = json.dumps({"results": [], "errors": [{"filename": "x.py", "reason": "syntax error"}]})
    status, found, err = run_static.parse_bandit(text, "prog_1", {})
    assert status == "ERROR" and "syntax error" in err


def test_eslint_fatal_is_error_and_no_cwe_is_unmapped():
    text = json.dumps([{"filePath": "/t/prog_000010.js", "messages": [
        {"ruleId": "security/detect-eval-with-expression", "severity": 1, "line": 3, "message": "eval"},
        {"ruleId": None, "fatal": True, "severity": 2, "line": 9, "message": "Parsing error"}]}])
    status, found, err = run_static.parse_eslint(text, "prog_000010")
    assert status == "ERROR" and "Parsing error" in err
    assert found[0]["cwe"] == config.UNMAPPED_CWE and found[0]["severity"] == "MEDIUM"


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
    assert [(x["rule_id"], x["cwe"], x["severity"]) for x in f] == [
        ("r.sqli", "CWE-89", "HIGH"), ("r.other", config.UNMAPPED_CWE, "LOW")]
    assert problems == {"prog_000010": ("TIMEOUT", "t")}


def test_parse_sarif_reads_cwe_tags_and_default_level():
    data = {"runs": [{
        "tool": {"driver": {"rules": [
            {"id": "py/sql-injection", "properties": {"tags": ["security", "external/cwe/cwe-089"]},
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
    assert [(x["rule_id"], x["cwe"], x["severity_native"], x["severity"]) for x in found["prog_000004"]] == [
        ("py/sql-injection", "CWE-89", "error", "HIGH"), ("py/unused", config.UNMAPPED_CWE, "note", "LOW")]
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


# ---------------------------------------------------------------- flag, ingest, summary

def fake_records(programs):
    rec = {}
    for pid, lang, _ in programs:
        for tool in config.STATIC_TOOLS[lang]:
            rec[(pid, tool)] = {"status": "OK", "findings": [], "error": None,
                                "raw_path": os.path.join(config.RESULTS_DIR, "static", "t", f"{pid}.json")}
    F = run_static.finding
    rec[("prog_000004", "Bandit")]["findings"] = [
        F("prog_000004", "Bandit", "x.py", 12, "B307", "CWE-95", "MEDIUM", "eval"),
        F("prog_000004", "Bandit", "x.py", 3, "B101", "CWE-617", "LOW", "assert")]
    rec[("prog_000004", "TaintTracker")]["findings"] = [
        F("prog_000004", "TaintTracker", "x.py", 12, "taint-candidate:eval", "CWE-95", "CANDIDATE", "c")]
    rec[("prog_000001", "Flawfinder")]["findings"] = [
        F("prog_000001", "Flawfinder", "x.c", 8, "strcpy", "CWE-120", "4", "strcpy"),
        F("prog_000001", "Flawfinder", "x.c", 6, "char", "CWE-119", "2", "char")]
    rec[("prog_000010", "ESLint")] = {"status": "ERROR", "findings": [], "error": "Parsing error",
                                      "raw_path": rec[("prog_000010", "ESLint")]["raw_path"]}
    return rec


def ingest_fixture(db, monkeypatch, tmp_path):
    monkeypatch.setattr(config, "RESULTS_DIR", str(tmp_path / "results"))
    with_set(db)
    programs = run_static.load_programs(str(db), None)
    tools = {t: {"version": "test"} for lang in config.STATIC_TOOLS.values() for t in lang}
    run_static.ingest(str(db), "testrun", programs, fake_records(programs), tools)
    return programs


def test_flag_refuses_without_config(db, monkeypatch, tmp_path):
    ingest_fixture(db, monkeypatch, tmp_path)
    c = sqlite3.connect(db)
    monkeypatch.setattr(config, "STATIC_FLAG_CWE_ALLOWLIST", None)
    monkeypatch.setattr(config, "STATIC_FLAG_MIN_SEVERITY", None)
    with pytest.raises(SystemExit, match="not configured"):
        static_flag.flagged_programs(c)


def test_flag_uses_allowlist_severity_and_exclusions(db, monkeypatch, tmp_path):
    ingest_fixture(db, monkeypatch, tmp_path)
    c = sqlite3.connect(db)
    # an extra finding for a program outside the analysis set (N-labelled) is ignored
    c.execute("INSERT INTO static_results (run_id, program_id, tool, rule_id, cwe, severity) "
              "VALUES ('testrun', 'prog_000005', 'Bandit', 'B307', 'CWE-95', 'HIGH')")
    allow = {"CWE-95", "CWE-120", "CWE-119", "CWE-617"}
    assert static_flag.flagged_programs(c, allow, "MEDIUM") == {"prog_000004", "prog_000001"}
    assert static_flag.flagged_programs(c, allow, "HIGH") == {"prog_000001"}
    # B101 (CWE-617, LOW) never counts, even at LOW; TaintTracker candidates never count
    assert static_flag.flagged_programs(c, {"CWE-617"}, "LOW") == set()
    c.execute("DELETE FROM static_results WHERE tool = 'Bandit'")
    assert static_flag.flagged_programs(c, {"CWE-95"}, "LOW") == set()


def test_ingest_stores_status_tool_count_and_summary_per_100_loc(db, monkeypatch, tmp_path):
    programs = ingest_fixture(db, monkeypatch, tmp_path)
    c = sqlite3.connect(db)
    st = dict(((p, t), s) for p, t, s in c.execute("SELECT program_id, tool, status FROM static_tool_runs"))
    assert st[("prog_000010", "ESLint")] == "ERROR" and st[("prog_000001", "Flawfinder")] == "OK"
    assert len(st) == sum(len(config.STATIC_TOOLS[l]) for _, l, _ in programs)
    tc = dict(((t, r), n) for t, r, n in c.execute("SELECT tool, rule_id, tool_count FROM static_results"))
    assert tc[("Bandit", "B307")] == 1 and tc[("TaintTracker", "taint-candidate:eval")] is None
    assert c.execute("SELECT COUNT(*) FROM static_results WHERE static_flagged IS NOT NULL").fetchone()[0] == 0
    c.execute("INSERT INTO static_results (run_id, program_id, tool, rule_id, cwe, severity) "
              "VALUES ('testrun', 'prog_000005', 'Bandit', 'B307', 'CWE-95', 'HIGH')")
    c.commit()
    c.close()

    s = static_summary.compute_summary(str(db))
    assert s["run_id"] == "testrun"
    assert s["findings_total"] == 4                     # candidate and out-of-set rows excluded
    assert s["findings_by_cwe"] == {"CWE-95": 1, "CWE-617": 1, "CWE-120": 1, "CWE-119": 1}
    assert s["candidate_tools"]["candidates"] == 1
    assert s["programs_with_every_static_tool_ok"] == len(programs) - 1     # prog_000010 ESLint ERROR
    assert s["static_flag"].startswith("NOT CONFIGURED")
    loc = {pid: static_summary.loc(content) for pid, _, content in programs}
    row = next(d for d in s["density_per_100_loc"] if d["language"] == "Python")
    assert row["loc"] == loc["prog_000004"] and row["findings"] == 2
    assert row["findings_per_100_loc"] == pytest.approx(200.0 / loc["prog_000004"])
    js = next(d for d in s["density_per_100_loc"] if d["language"] == "JavaScript")
    assert js["programs_static_complete"] == 0 and js["findings_per_100_loc"] is None
    assert os.path.exists(os.path.join(config.RESULTS_DIR, "static_summary.json"))
