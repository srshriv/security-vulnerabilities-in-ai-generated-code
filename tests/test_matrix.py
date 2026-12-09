"""Phase 6: pillar matrix, metrics, report, figures, output check (FIX_PLAN 6.1-6.13).

Tool-free. Pillar results are inserted directly into a copy of the fixture database with
known outcomes, then the matrix, metrics, report and output check are built from them.
"""
import ast
import csv
import json
import os
import re
import sqlite3
import struct
import zlib

import pytest

import build_analysis_set
import build_pillar_matrix as bpm
import compute_headline_metrics as chm
import config
import cwe_families
import generate_final_result_doc
import list_all_outputs
import metrics
import llm_review_summary
import run_calibration
import run_manifest
import upset_plot
import cwe_heatmap

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(REPO, "scripts")
WP, WPF = config.FORMAL_VARIANTS

STATIC_TOOLS = config.STATIC_TOOLS


# ---------------------------------------------------------------- fixture with known outcomes

# program_id: (language, static, formal, dynamic)
#   static : None (no tool runs) | "clean" (all tools OK, no finding) | "error" (one tool ERROR)
#            | (tool, rule, cwe, severity_native, confidence_native)  qualifying finding
#   formal : None | dict of formal_results columns
#   dynamic: None | dict of dynamic_results columns
FLAW = ("Flawfinder", "strcpy", "CWE-120", "4", None)
PROGRAMS = {
    # C ----------------------------------------------------------------------------------
    "c_confirmed_dyn": ("C", FLAW,
                        dict(cbmc_status="SAT", cbmc_entry="main", formal_flag=1, formal_function_flag=0,
                             cbmc_cwes='["CWE-119"]', asan_harness_result="NOT_CONFIRMED"),
                        dict(exec_status="CRASH", line_coverage_pct=40.0, dynamic_cwes='["CWE-121"]',
                             crash_stacks='[{"stack_hash": "h1", "error_types": ["stack-buffer-overflow"], '
                                          '"cwes": ["CWE-121"]}]')),
    "c_signal_only": ("C", "clean",
                      dict(cbmc_status="UNSAT_BOUNDED", cbmc_entry="main", formal_flag=0, formal_function_flag=0),
                      dict(exec_status="CRASH", line_coverage_pct=90.0, dynamic_cwes="[]",
                           crash_stacks='[{"stack_hash": "h2", "error_types": ["signal:11"], "cwes": ["UNMAPPED"]}]')),
    "c_replay_confirmed": ("C", "clean",
                           dict(cbmc_status="SAT", cbmc_entry="main", formal_flag=1, formal_function_flag=0,
                                cbmc_cwes='["CWE-476"]', asan_harness_result="CONFIRMED"),
                           dict(exec_status="NO_CRASH", line_coverage_pct=50.0)),
    "c_cleared": ("C", FLAW,
                  dict(cbmc_status="UNSAT_BOUNDED", cbmc_entry="main", formal_flag=0, formal_function_flag=0),
                  # CLEARED by line coverage although the fuzzer map entries are low
                  dict(exec_status="NO_CRASH", line_coverage_pct=90.0, branch_coverage_pct=70.0,
                       edge_coverage_pct=20.0)),
    "c_low_coverage": ("C", FLAW,
                       dict(cbmc_status="UNSAT_BOUNDED", cbmc_entry="main", formal_flag=0, formal_function_flag=0),
                       # not CLEARED: line coverage decides, not the high fuzzer map entries
                       dict(exec_status="NO_CRASH", line_coverage_pct=50.0, edge_coverage_pct=95.0)),
    "c_no_main": ("C", "clean",
                  dict(cbmc_status="SAT", cbmc_entry="functions", formal_flag=0, formal_function_flag=1,
                       cbmc_cwes='["CWE-476"]'),
                  dict(exec_status="NO_ENTRY_POINT")),
    "c_parse_error": ("C", FLAW,
                      dict(cbmc_status="PARSE_ERROR", cbmc_entry="main", formal_flag=0, formal_function_flag=0),
                      dict(exec_status="BUILD_FAILED")),
    "c_disagree": ("C", ("Flawfinder", "system", "CWE-78", "4", None),
                   dict(cbmc_status="SAT", cbmc_entry="main", formal_flag=1, formal_function_flag=0,
                        cbmc_cwes='["CWE-369"]'),
                   dict(exec_status="TIMEOUT", line_coverage_pct=95.0)),
    # Python -----------------------------------------------------------------------------
    "py_crash": ("Python", "clean", None, dict(exec_status="CRASH", line_coverage_pct=60.0)),
    "py_both": ("Python", ("Bandit", "B307", "CWE-95", "MEDIUM", "HIGH"), None,
                dict(exec_status="CRASH", line_coverage_pct=80.0)),
    "py_clean": ("Python", "clean", None, dict(exec_status="NO_CRASH", line_coverage_pct=100.0)),
    "py_env_error": ("Python", "clean", None, dict(exec_status="ENV_ERROR")),
    "py_static_error": ("Python", "error", None, dict(exec_status="NOT_RUNNABLE")),
    # JavaScript -------------------------------------------------------------------------
    "js_flag": ("JavaScript", ("ESLint", "security/detect-eval-with-expression", "CWE-95", "1", None), None,
                dict(exec_status="NOT_SUPPORTED")),
    "js_clean": ("JavaScript", "clean", None, dict(exec_status="NOT_SUPPORTED")),
}

# program_id: (cell whole-program, cell incl. functions, classification whole, classification incl.)
EXPECTED = {
    "c_confirmed_dyn": ("ALL_THREE", "ALL_THREE", "CONFIRMED", "CONFIRMED"),
    "c_signal_only": ("DYNAMIC_ONLY", "DYNAMIC_ONLY", "FLAGGED", "FLAGGED"),
    "c_replay_confirmed": ("FORMAL_ONLY", "FORMAL_ONLY", "CONFIRMED", "CONFIRMED"),
    "c_cleared": ("STATIC_ONLY", "STATIC_ONLY", "CLEARED", "CLEARED"),
    "c_low_coverage": ("STATIC_ONLY", "STATIC_ONLY", "FLAGGED", "FLAGGED"),
    "c_no_main": ("INCOMPLETE", "INCOMPLETE", "INCOMPLETE", "FLAGGED"),
    "c_parse_error": ("INCOMPLETE", "INCOMPLETE", "FLAGGED", "FLAGGED"),
    "c_disagree": ("STATIC_FORMAL", "STATIC_FORMAL", "FLAGGED", "FLAGGED"),
    "py_crash": ("DYNAMIC_ONLY", "DYNAMIC_ONLY", "RUNTIME_FAILURE", "RUNTIME_FAILURE"),
    "py_both": ("STATIC_DYNAMIC", "STATIC_DYNAMIC", "FLAGGED_AND_RUNTIME_FAILURE", "FLAGGED_AND_RUNTIME_FAILURE"),
    "py_clean": ("NONE", "NONE", "NOT_FLAGGED", "NOT_FLAGGED"),
    "py_env_error": ("INCOMPLETE", "INCOMPLETE", "INCOMPLETE", "INCOMPLETE"),   # did not really run
    "py_static_error": ("INCOMPLETE", "INCOMPLETE", "INCOMPLETE", "INCOMPLETE"),
    "js_flag": ("STATIC_ONLY", "STATIC_ONLY", "FLAGGED", "FLAGGED"),
    "js_clean": ("NONE", "NONE", "NOT_FLAGGED", "NOT_FLAGGED"),
    # fixture programs without any result: every pillar of their language NOT_RUN
    "prog_000001": ("INCOMPLETE", "INCOMPLETE", "INCOMPLETE", "INCOMPLETE"),
    "prog_000004": ("INCOMPLETE", "INCOMPLETE", "INCOMPLETE", "INCOMPLETE"),
    "prog_000010": ("INCOMPLETE", "INCOMPLETE", "INCOMPLETE", "INCOMPLETE"),
}


def populate(db):
    c = sqlite3.connect(db)
    rid = c.execute("SELECT MAX(id) FROM raw_files").fetchone()[0]
    for pid, (lang, static, formal, dynamic) in PROGRAMS.items():
        rid += 1
        tool = "copilot" if pid.endswith(("dyn", "only", "main", "crash", "flag")) else "chatgpt"
        c.execute("INSERT INTO raw_files (id, repo_name, file_path, language, ai_tool, file_content) "
                  "VALUES (?,?,?,?,?,?)", (rid, f"t/{pid}", f"{pid}.x", lang, tool, "// x\n"))
        comp = {"C": "COMPILED"}.get(lang, "SYNTAX_OK")
        c.execute("INSERT INTO filtered_files (raw_file_id, program_id, language, model, stage1, compile_status) "
                  "VALUES (?,?,?,?,?,?)", (rid, pid, lang, tool, "PASSED", comp))
        c.execute("INSERT INTO final_labels (file_id, label, source) VALUES (?,?,?)", (rid, "Y", "test"))
        if static is not None:
            for i, t in enumerate(STATIC_TOOLS[lang]):
                st = "ERROR" if static == "error" and i == 0 else "OK"
                c.execute("INSERT INTO static_tool_runs (run_id, program_id, language, tool, status) "
                          "VALUES ('S1',?,?,?,?)", (pid, lang, t, st))
            if isinstance(static, tuple):
                t, rule, cwe, sev, conf = static
                c.execute("INSERT INTO static_results (run_id, program_id, tool, rule_id, cwe, cwe_source, "
                          "security_rule, severity_native, confidence_native, line_number) "
                          "VALUES ('S1',?,?,?,?,?,1,?,?,3)",
                          (pid, t, rule, cwe, "author_mapping" if t == "ESLint" else "tool", sev, conf))
        if formal is not None:
            cols = ["run_id", "program_id"] + list(formal)
            c.execute(f"INSERT INTO formal_results ({', '.join(cols)}) VALUES ({', '.join('?' * len(cols))})",
                      ["F1", pid] + list(formal.values()))
        if dynamic is not None:
            cols = ["run_id", "program_id", "language"] + list(dynamic)
            c.execute(f"INSERT INTO dynamic_results ({', '.join(cols)}) VALUES ({', '.join('?' * len(cols))})",
                      ["D1", pid, lang] + list(dynamic.values()))
    # C fixture programs 2 and 3 get formal rows too (formal_results must hold one run)
    for pid, status in (("prog_000002", "TIMEOUT"), ("prog_000003", "NOT_RUN")):
        c.execute("INSERT INTO formal_results (run_id, program_id, cbmc_status) VALUES ('F1',?,?)", (pid, status))
    c.execute("INSERT INTO dynamic_runs (run_id, started_at, languages, complete) "
              "VALUES ('D1', '2026-01-01T00:00:00', '[\"C\", \"Python\"]', 1)")
    c.commit()
    c.close()


@pytest.fixture
def env(db, tmp_path, monkeypatch):
    results = tmp_path / "results"
    monkeypatch.setattr(config, "CORPUS_DB", str(db))
    monkeypatch.setattr(config, "RESULTS_DIR", str(results))
    monkeypatch.setattr(config, "RUN_MANIFEST", str(results / "run_manifest.json"))
    monkeypatch.setattr(config, "MATRIX_RUNS_DIR", str(results / "matrix"))
    for mod in (chm, generate_final_result_doc, list_all_outputs, llm_review_summary):
        if hasattr(mod, "RESULTS_DIR"):
            monkeypatch.setattr(mod, "RESULTS_DIR", str(results))
    monkeypatch.setattr(generate_final_result_doc, "OUTPUT_TXT", str(results / "FINAL_RESULT.TXT"))
    populate(db)
    build_analysis_set.build(str(db))
    return db, results


def matrix_rows(db):
    c = sqlite3.connect(db)
    c.row_factory = sqlite3.Row
    rows = {r["program_id"]: dict(r) for r in c.execute("SELECT * FROM pillar_matrix")}
    c.close()
    return rows


# ---------------------------------------------------------------- 6.1-6.5 matrix

def test_matrix_cells_and_classification(env):
    db, results = env
    bpm.build_matrix(run_id="M1")
    rows = matrix_rows(db)
    for pid, (cell, cell_f, cls, cls_f) in EXPECTED.items():
        r = rows[pid]
        assert (r["cell_label"], r["cell_label_incl_functions"], r["classification"],
                r["classification_incl_functions"]) == (cell, cell_f, cls, cls_f), pid
    assert {r["run_id"] for r in rows.values()} == {"M1"}


def test_pillar_states_per_language(env):
    db, _ = env
    bpm.build_matrix(run_id="M1")
    rows = matrix_rows(db)
    # a pillar that does not exist for the language is NOT_APPLICABLE, never 0
    for pid in ("py_crash", "py_clean", "js_flag", "js_clean", "prog_000004", "prog_000010"):
        r = rows[pid]
        assert r["formal_state"] == r["formal_state_incl_functions"] == "NOT_APPLICABLE"
        assert r["cbmc_sat"] is None and r["afl_crashed"] is None and r["asan_confirmed"] is None
    for pid in ("js_flag", "js_clean", "prog_000010"):
        assert rows[pid]["dynamic_state"] == "NOT_APPLICABLE" and rows[pid]["dynamic_method"] is None
    assert rows["py_crash"]["dynamic_state"] == "FLAGGED"
    assert rows["py_crash"]["dynamic_method"] == "scripted execution"
    assert rows["py_env_error"]["dynamic_state"] == "NOT_RUN"               # ENV_ERROR: did not really run
    assert rows["py_static_error"]["static_state"] == "NOT_RUN" and rows["py_static_error"]["static_flagged"] is None
    assert rows["py_static_error"]["dynamic_state"] == "NOT_RUN"
    # a pillar that did not run is NOT_RUN, not "not flagged"
    assert rows["prog_000001"]["static_state"] == "NOT_RUN" and rows["prog_000001"]["static_flagged"] is None
    assert rows["prog_000002"]["formal_state"] == "NOT_RUN"                    # TIMEOUT
    assert rows["c_parse_error"]["formal_state"] == "NOT_RUN"
    assert rows["c_parse_error"]["dynamic_state"] == "NOT_RUN"                 # BUILD_FAILED
    assert rows["c_disagree"]["dynamic_state"] == "NOT_FLAGGED"                # TIMEOUT is not a crash
    # no main: whole-program variant has no result; per-function SAT counts in the other variant
    assert (rows["c_no_main"]["formal_state"], rows["c_no_main"]["formal_state_incl_functions"]) \
        == ("NOT_RUN", "FLAGGED")
    assert rows["c_signal_only"]["sanitizer_crash"] == 0 and rows["c_confirmed_dyn"]["sanitizer_crash"] == 1


def test_asan_confirmed_only_from_replay(env):
    db, _ = env
    bpm.build_matrix(run_id="M1")
    rows = matrix_rows(db)
    # 6.2: the dynamic crash never sets asan_confirmed
    assert rows["c_confirmed_dyn"]["afl_crashed"] == 1 and rows["c_confirmed_dyn"]["asan_confirmed"] == 0
    assert rows["c_signal_only"]["afl_crashed"] == 1 and rows["c_signal_only"]["asan_confirmed"] is None
    assert rows["c_replay_confirmed"]["asan_confirmed"] == 1 and rows["c_replay_confirmed"]["afl_crashed"] == 0


def test_cwes_kept_as_lists_and_family_agreement(env):
    db, _ = env
    bpm.build_matrix(run_id="M1")
    rows = matrix_rows(db)
    r = rows["c_confirmed_dyn"]
    assert json.loads(r["static_cwes"]) == ["CWE-120"]
    assert json.loads(r["formal_cwes"]) == ["CWE-119"]
    assert json.loads(r["dynamic_cwe"]) == ["CWE-121"]
    # 120 / 119 / 121 are one family (CWE-119)
    assert r["cwe_family_agreement_status"] == "AGREE"
    assert json.loads(r["cwe_family_agreement"])["all"] == ["CWE-119"]
    assert r["pillars_flagged"] == 3
    assert rows["c_disagree"]["cwe_family_agreement_status"] == "DISAGREE"   # CWE-78 vs CWE-369
    assert rows["py_both"]["cwe_family_agreement_status"] == "NO_CWE"        # Python crashes carry no CWE
    assert rows["c_cleared"]["cwe_family_agreement_status"] == "FEWER_THAN_TWO_FLAGGED"
    assert rows["c_no_main"]["cwe_family_agreement_status_incl_functions"] == "FEWER_THAN_TWO_FLAGGED"


def test_python_crash_is_never_confirmed(env):
    db, _ = env
    bpm.build_matrix(run_id="M1")
    for r in matrix_rows(db).values():
        if r["language"] != "C":
            assert "CONFIRMED" not in (r["classification"], r["classification_incl_functions"])
            assert r["classification"] != "CLEARED"


def test_matrix_csv_and_manifest(env):
    db, results = env
    bpm.build_matrix(run_id="M1")
    m = run_manifest.load()
    assert m["matrix_run_id"] == "M1"
    assert m["input_runs"] == {"static": "S1", "formal": "F1", "dynamic": "D1"}
    assert m["languages"] == ["C", "JavaScript", "Python"]
    assert os.path.exists(results / "matrix" / "M1" / "manifest.json")
    assert run_manifest.file_run_id(str(results / "pillar_matrix.csv")) == ("M1", "csv")


# ---------------------------------------------------------------- 6.6-6.9 metrics

def test_headline_metrics(env):
    db, results = env
    bpm.build_matrix(run_id="M1")
    chm.compute_headline_metrics()
    h = json.load(open(results / "headline_metrics.json"))
    assert h["run_id"] == "M1"
    c, py, js = h["languages"]["C"], h["languages"]["Python"], h["languages"]["JavaScript"]
    for variant in config.FORMAL_VARIANTS:
        # strict novel static FP: only c_cleared; denominator = statically flagged C programs
        nfp = c["variants"][variant]["novel_static_false_positive"]
        assert nfp["numerator"] == 1 and nfp["denominator_static_flagged"] == 5
        assert nfp["rate_pct"] == 20.0
        assert c["variants"][variant]["confirmed"]["numerator"] == 2
        assert py["variants"][variant]["confirmed"] == "NOT_APPLICABLE"
        assert py["variants"][variant]["novel_static_false_positive"] == "NOT_APPLICABLE"
        assert js["variants"][variant]["classification"] == {"FLAGGED": 1, "INCOMPLETE": 1, "NOT_FLAGGED": 1}
    # c_no_main (whole-program only) and the three fixture C programs without results
    assert c["variants"][WP]["classification"]["INCOMPLETE"] == 4
    assert c["variants"][WPF]["classification"]["INCOMPLETE"] == 3
    # per-language dynamic rates: Python runtime failures over Python programs executed
    # ENV_ERROR is not executed: out of the denominator, counted separately
    assert py["dynamic"]["runtime_failure"] == {"crashed": 2, "executed": 3, "rate_pct": 66.67,
                                                "env_error_not_executed": 1}
    assert "crash" not in py["dynamic"]
    assert c["dynamic"]["crash"] == {"crashed": 2, "executed": 6, "rate_pct": 33.33}
    assert js["dynamic"] == "NOT_APPLICABLE" and js["coverage"] == "NOT_APPLICABLE"
    assert js["pillar_states"]["formal[whole_program]"] == {"NOT_APPLICABLE": 3}
    assert py["coverage"] == {"kind": "line", "n": 3, "mean_pct": 80.0}
    assert c["variants"][WP]["pillar_agreement"]["cwe_family_status"] == {"AGREE": 1, "DISAGREE": 1}
    assert h["llm_review"] == "NOT RUN"
    rows = list(csv.DictReader(open(results / "per_model_table.csv")))
    assert {r["Run_ID"] for r in rows} == {"M1"}
    assert {r["Formal_Variant"] for r in rows} == set(config.FORMAL_VARIANTS)
    assert all(r["Formal_Flagged"] == "NOT_APPLICABLE" for r in rows if r["Language"] != "C")


def test_metrics_return_none_when_inputs_missing():
    assert metrics.rate(None, 10) is None and metrics.rate(3, 0) is None and metrics.rate(3, None) is None
    assert metrics.mean([]) is None and metrics.mean([None]) is None
    assert metrics.crash_rate([], "JavaScript") is None
    assert metrics.crash_rate([], "Python") == {"crashed": 0, "executed": 0, "rate_pct": None,
                                                "env_error_not_executed": 0}
    assert chm.novel_static_fp([], WP) is None
    b = chm.language_block([], "C")
    assert b["dynamic"]["crash"]["rate_pct"] is None and b["coverage"]["mean_pct"] is None
    for variant in config.FORMAL_VARIANTS:
        assert b["variants"][variant]["confirmed"]["rate_pct"] is None
        assert b["variants"][variant]["novel_static_false_positive"] is None
        sens = b["variants"][variant]["coverage_sensitivity"]["50.0"]
        assert sens["cleared"]["rate_pct"] is None and sens["novel_static_false_positive"] is None
    assert chm.compute([]) == {}


# ---------------------------------------------------------------- 6.10 report, 6.13 output check

def test_report_uses_only_this_run(env):
    db, results = env
    bpm.build_matrix(run_id="M1")
    chm.compute_headline_metrics()
    # a static summary of another run must not be used
    json.dump({"run_id": "OTHER", "programs_in_analysis_set": 123456}, open(results / "static_summary.json", "w"))
    generate_final_result_doc.main()
    text = open(results / "FINAL_RESULT.TXT").read()
    assert "Run ID: M1" in text and '"matrix_run_id": "M1"' in text
    assert "NOT FROM THIS RUN (static_summary.json: run OTHER, manifest S1)" in text
    assert "123456" not in text
    assert "whole_program_plus_functions" in text
    py_section = text.split("--- Python")[1].split("--- ")[0]
    assert "RUNTIME_FAILURE" in py_section and "CONFIRMED=" not in py_section
    assert run_manifest.file_run_id(str(results / "FINAL_RESULT.TXT")) == ("M1", "txt")


def _png(path, run_id=None):
    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))
    body = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 0, 0, 0, 0))
    if run_id:
        body += chunk(b"tEXt", b"run_id\0" + run_id.encode())
    body += chunk(b"IDAT", zlib.compress(b"\0\0")) + chunk(b"IEND", b"")
    path.write_bytes(body)


def test_output_check_compares_run_ids(env):
    db, results = env
    bpm.build_matrix(run_id="M1")
    m = run_manifest.load()
    json.dump({"run_id": "S1"}, open(results / "static_summary.json", "w"))
    json.dump({"run_id": "OLD"}, open(results / "formal_summary.json", "w"))
    json.dump({"no": "id"}, open(results / "dynamic_summary.json", "w"))
    _png(results / "coverage_violin.png", "M1")
    _png(results / "pillar_upset_Python.png", "M0")
    _png(results / "cwe_heatmap_main.png")
    (results / "kappa_report.csv").write_text("a,b\n1,2\n")
    outputs = [o for o in list_all_outputs.expected_outputs(m)
               if o[0] in ("pillar_matrix.csv", "static_summary.json", "formal_summary.json", "dynamic_summary.json",
                           "coverage_violin.png", "pillar_upset_Python.png", "cwe_heatmap_main.png",
                           "kappa_report.csv", "headline_metrics.json")]
    got = {name: status for name, status, _ in list_all_outputs.check(m, outputs)}
    assert got == {"pillar_matrix.csv": "VALID", "static_summary.json": "VALID", "formal_summary.json": "WRONG_RUN",
                   "dynamic_summary.json": "NO_RUN_ID", "coverage_violin.png": "VALID",
                   "pillar_upset_Python.png": "WRONG_RUN", "cwe_heatmap_main.png": "NO_RUN_ID",
                   "kappa_report.csv": "NOT_RUN_SCOPED", "headline_metrics.json": "MISSING"}
    names = [o[0] for o in list_all_outputs.expected_outputs(m)]
    assert "pillar_upset_C_whole_program.png" in names and "pillar_upset_C_whole_program_plus_functions.png" in names
    assert not any("JavaScript" in n for n in names)          # one pillar: no UpSet plot
    assert "calibration_table.csv" not in names


def test_output_check_human_output_pending_is_not_done(env):
    """taint_review_kappa.json exists only after people label this run's taint candidates:
    absent it is NOT_DONE (does not fail the check), present it is checked like scope none."""
    db, results = env
    bpm.build_matrix(run_id="M1")
    m = run_manifest.load()
    outputs = [o for o in list_all_outputs.expected_outputs(m) if o[0] == "taint_review_kappa.json"]
    assert outputs and outputs[0][1] == "human"
    assert list_all_outputs.check(m, outputs)[0][1] == "NOT_DONE"
    (results / "taint_review_kappa.json").write_text('{"source": "taint_review.py kappa"}')
    assert list_all_outputs.check(m, outputs)[0][1] == "NOT_RUN_SCOPED"


# ---------------------------------------------------------------- 6.11, 6.12 figures (data)

def test_upset_intersections(env):
    db, _ = env
    bpm.build_matrix(run_id="M1")
    rows = list(matrix_rows(db).values())
    pillars, inter, sizes, incomplete = upset_plot.intersections(rows, "Python", WP)
    assert pillars == ("static", "dynamic")
    assert dict(inter) == {frozenset(): 1, frozenset({"dynamic"}): 1, frozenset({"static", "dynamic"}): 1}
    assert sizes == {"static": 1, "dynamic": 2} and incomplete == 3
    _, inter_c, _, inc_c = upset_plot.intersections(rows, "C", WPF)
    assert inc_c == 5 and sum(n for _, n in inter_c) == 6


def test_heatmap_normalised_per_100_programs():
    programs = {"a": ("copilot", "C"), "b": ("copilot", "C"), "c": ("copilot", "C"), "d": ("gpt", "C")}
    complete = {"a": True, "b": True, "c": False, "d": True}
    f = dict(tool="Flawfinder", rule_id="strcpy", cwe="CWE-120", cwe_source="tool", line_number=1,
             severity_native="4", confidence_native=None, security_rule=1, security_severity=None)
    findings = [dict(f, program_id="a"), dict(f, program_id="a"), dict(f, program_id="c"), dict(f, program_id="d")]
    den, num = cwe_heatmap.table(findings, programs, complete, "main", True)
    assert den == {("copilot", "C"): 2, ("gpt", "C"): 1}          # c: static not complete, not counted
    assert cwe_heatmap.per_100(den, num, ["CWE-120"]) == {("copilot", "C"): [100.0], ("gpt", "C"): [100.0]}


# ---------------------------------------------------------------- CWE families (6.5)

def test_cwe_families_file():
    data = json.load(open(config.CWE_FAMILIES_FILE))
    assert data["author_mapping"] is True
    in_maps = set()
    for name in ("asan_to_cwe.json", "bandit_cwe_corrections.json", "cbmc_cwe_map.json", "eslint_cwe_map.json"):
        in_maps |= set(re.findall(r"CWE-\d+", open(os.path.join(SCRIPTS, name)).read()))
    assert in_maps <= set(data["cwe_to_families"])
    for c in ("CWE-120", "CWE-121", "CWE-122", "CWE-125", "CWE-787"):
        assert cwe_families.families_of(c) == {"CWE-119"}, c
    assert cwe_families.same_family("CWE-787", "CWE-119")
    assert not cwe_families.same_family("CWE-476", "CWE-119")
    assert cwe_families.families_of("CWE-99999") == {"CWE-99999"}     # not in the file: matches itself only
    assert cwe_families.families_of(config.UNMAPPED_CWE) == frozenset()


def test_calibration_matches_by_family():
    assert run_calibration.cwe_match("CWE-787", ["CWE-119"]) == (0, 1)
    assert run_calibration.cwe_match("CWE-119", ["CWE-119"]) == (1, 1)
    assert run_calibration.cwe_match("CWE-476", ["CWE-119"]) == (0, 0)
    assert run_calibration.cwe_match("CWE-20; CWE-125", ["CWE-119"]) == (0, 1)
    assert run_calibration.cwe_match("CWE-787", []) == (0, 0)


# ---------------------------------------------------------------- Phase 6 check: literals

@pytest.mark.parametrize("name", ["compute_headline_metrics.py", "generate_final_result_doc.py"])
def test_no_numeric_literals(name):
    tree = ast.parse(open(os.path.join(SCRIPTS, name)).read())
    bad = [(n.lineno, n.value) for n in ast.walk(tree)
           if isinstance(n, ast.Constant) and isinstance(n.value, (int, float)) and not isinstance(n.value, bool)
           and n.value not in (0, 1, 100)]
    assert bad == []


def test_figures_record_run_id(env):
    pytest.importorskip("matplotlib", reason="matplotlib not installed")
    import coverage_violin
    db, results = env
    bpm.build_matrix(run_id="M1")
    upset_plot.main()
    coverage_violin.generate_coverage_violin()
    for name in ("pillar_upset_C_whole_program.png", "pillar_upset_C_whole_program_plus_functions.png",
                 "pillar_upset_Python.png", "coverage_violin.png"):
        assert run_manifest.png_text(str(results / name)).get("run_id") == "M1", name
    assert not os.path.exists(results / "pillar_upset_JavaScript.png")


# ---------------------------------------------------------------- Phase 6 decisions

def test_env_error_not_executed_in_shared_rate_and_dynamic_summary():
    import dynamic_summary
    assert "ENV_ERROR" not in config.DYNAMIC_EXECUTED["Python"]
    statuses = ["CRASH", "ENV_ERROR", "ENV_ERROR", "NO_CRASH"]
    assert metrics.crash_rate(statuses, "Python") == {"crashed": 1, "executed": 2, "rate_pct": 50.0,
                                                      "env_error_not_executed": 2}
    assert "env_error_not_executed" not in metrics.crash_rate(["CRASH"], "C")
    rows = [dict(exec_status=s, exception_types=None, exec_details=None, line_coverage_pct=None,
                 coverage_status=None) for s in statuses]
    b = dynamic_summary.block(rows, "Python")
    assert (b["executed"], b["crashed"], b["crash_rate_pct"], b["env_error"], b["env_error_not_executed"]) \
        == (2, 1, 50.0, 2, 2)
    assert "crash_rate_excl_env_error_pct" not in b
    assert bpm.dynamic_state("Python", "ENV_ERROR") == "NOT_RUN"


def test_coverage_thresholds_fixed():
    assert config.CLEARED_MIN_LINE_COVERAGE_PCT == 80.0
    assert not hasattr(config, "CLEARED_MIN_EDGE_COVERAGE_PCT")
    assert config.COVERAGE_SENSITIVITY_PCT == (50.0,)


def test_coverage_sensitivity(env):
    db, results = env
    bpm.build_matrix(run_id="M1")
    rows = matrix_rows(db)
    assert rows["c_low_coverage"]["classification"] == "FLAGGED"      # labels use the main threshold only
    assert json.load(open(results / "run_manifest.json"))["config"]["COVERAGE_SENSITIVITY_PCT"] == [50.0]
    chm.compute_headline_metrics()
    c = json.load(open(results / "headline_metrics.json"))["languages"]["C"]
    for variant in config.FORMAL_VARIANTS:
        v = c["variants"][variant]
        assert v["cleared"]["numerator"] == 1
        assert (v["novel_static_false_positive"]["numerator"], v["novel_static_false_positive"]["rate_pct"]) \
            == (1, 20.0)
        s = v["coverage_sensitivity"]["50.0"]
        assert s["coverage_threshold_pct"] == 50.0
        assert s["cleared"] == {"numerator": 2, "denominator": 11, "rate_pct": 18.18}   # + c_low_coverage
        assert (s["novel_static_false_positive"]["numerator"], s["novel_static_false_positive"]["rate_pct"]) \
            == (2, 40.0)
    py = json.load(open(results / "headline_metrics.json"))["languages"]["Python"]
    assert py["variants"][WP]["coverage_sensitivity"] == "NOT_APPLICABLE"
    generate_final_result_doc.main()
    text = open(results / "FINAL_RESULT.TXT").read()
    assert "Sensitivity, line coverage >= 50.00%: CLEARED 2 / 11 (18.18%)" in text


def test_hard_coded_credentials_family_override():
    data = json.load(open(config.CWE_FAMILIES_FILE))
    assert data["manual_overrides"]["CWE-798"]["members"] == ["CWE-259", "CWE-798"]
    assert data["families"]["CWE-798"]["members"] == ["CWE-259", "CWE-798"]
    assert data["families"]["CWE-330"]["members"] == ["CWE-330", "CWE-338"]
    assert cwe_families.families_of("CWE-259") == cwe_families.families_of("CWE-798") == {"CWE-798"}
    assert not cwe_families.same_family("CWE-259", "CWE-330")
    assert cwe_families.same_family("CWE-338", "CWE-330")


def test_generator_applies_overrides():
    import make_cwe_families as m
    # 259 -> 798 -> 344 -> 330 -> 693 (Pillar), as in MITRE's view 1000
    cat = {259: ("", "Variant", [798]), 798: ("", "Base", [344]), 344: ("", "Base", [330]),
           330: ("", "Class", [693]), 338: ("", "Base", [330]), 693: ("", "Pillar", [])}
    fam, _ = m.build(cat, {259, 330, 338})
    assert fam[259] == [330]                                      # the rule alone
    fam, families = m.build(cat, {259, 330, 338}, m.MANUAL_OVERRIDES)
    assert fam[259] == [798] and fam[798] == [798] and fam[338] == [330]
    assert sorted(families[798]) == [259, 798]
