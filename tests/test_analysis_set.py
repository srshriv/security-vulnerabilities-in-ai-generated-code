"""Phase 2.3-2.11: analysis_set views, Stage-1 filter hashing, dedup report, schema ownership."""
import glob
import hashlib
import os
import re
import sqlite3
import subprocess
import sys

import pytest

import config
import make_fixture_db as fx
import sandbox

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(REPO, "scripts")


def run(script, db, results, *args, extra_env=None):
    env = dict(os.environ, CORPUS_DB=str(db), RESULTS_DIR=str(results), **(extra_env or {}))
    return subprocess.run([sys.executable, os.path.join(SCRIPTS, script), *args],
                          env=env, capture_output=True, text=True, cwd=str(results))


def ids(conn, view):
    return {r[0] for r in conn.execute(f"SELECT program_id FROM {view}")}


def compiles(conn):
    tiers = ", ".join(f"'{t}'" for t in config.C_COMPILE_TIERS)
    return {r[0] for r in conn.execute(f"SELECT program_id FROM analysis_set_c WHERE build_tier IN ({tiers})")}


# ---------------------------------------------------------------- analysis_set

def test_analysis_set_contents(db, tmp_path):
    r = run("build_analysis_set.py", db, tmp_path)
    assert r.returncode == 0, r.stderr + r.stdout
    c = sqlite3.connect(db)
    in_set = ids(c, "analysis_set")
    assert in_set == fx.EXPECTED_ANALYSIS_SET
    # Phase 12: the single "runnable" view is replaced by build tiers (CBMC: any tier that compiles)
    assert compiles(c) == fx.EXPECTED_C_RUNNABLE
    assert not c.execute("SELECT 1 FROM sqlite_master WHERE name = 'analysis_set_c_runnable'").fetchone()
    # explicitly: N- and U-labelled, excluded, rejected, unlabelled rows are absent
    for absent in ("prog_000005", "prog_000006", "prog_000007", "rej_0000008", "prog_000009"):
        assert absent not in in_set
    # non-compiling C has tier NONE and is in no compile tier
    assert "prog_000003" not in compiles(c)
    assert c.execute("SELECT build_tier FROM analysis_set WHERE program_id='prog_000003'").fetchone()[0] == "NONE"


def test_analysis_set_exposes_repaired_source_and_attributed_tool(db, tmp_path):
    assert run("build_analysis_set.py", db, tmp_path).returncode == 0
    c = sqlite3.connect(db)
    content, original, tool = c.execute(
        "SELECT file_content, original_content, attributed_tool FROM analysis_set_c "
        "WHERE program_id='prog_000002'").fetchone()
    assert content == fx.HEADERS + fx.C_NEEDS_HEADERS
    assert original == fx.C_NEEDS_HEADERS
    assert tool == "chatgpt"
    content, = c.execute("SELECT file_content FROM analysis_set WHERE program_id='prog_000001'").fetchone()
    assert content == fx.C_CLEAN


def test_error_when_final_labels_missing(db, tmp_path):
    c = sqlite3.connect(db)
    c.execute("DROP TABLE final_labels")
    c.commit()
    c.close()
    r = run("build_analysis_set.py", db, tmp_path)
    assert r.returncode != 0
    assert "final_labels" in r.stderr
    c = sqlite3.connect(db)
    assert c.execute("SELECT COUNT(*) FROM sqlite_master WHERE type='view'").fetchone()[0] == 0


def test_error_when_final_labels_empty(db, tmp_path):
    c = sqlite3.connect(db)
    c.execute("DELETE FROM final_labels")
    c.commit()
    c.close()
    r = run("build_analysis_set.py", db, tmp_path)
    assert r.returncode != 0
    assert "final_labels is empty" in r.stderr


def test_error_when_repaired_source_missing(db, tmp_path):
    c = sqlite3.connect(db)
    c.execute("UPDATE filtered_files SET repaired_content = NULL WHERE program_id='prog_000002'")
    c.commit()
    c.close()
    r = run("build_analysis_set.py", db, tmp_path)
    assert r.returncode != 0
    assert "--backfill-repaired" in r.stderr
    c = sqlite3.connect(db)
    assert c.execute("SELECT COUNT(*) FROM sqlite_master WHERE type='view'").fetchone()[0] == 0


@pytest.mark.skipif(not sandbox.check(config.DYNAMIC_SANDBOX_IMAGE)[0],
                    reason="dynamic sandbox unavailable (compile_check.py compiles only in the sandbox)")
def test_compile_check_backfills_repaired_source(db, tmp_path):
    c = sqlite3.connect(db)
    c.execute("UPDATE filtered_files SET repaired_content = NULL WHERE program_id='prog_000002'")
    c.commit()
    c.close()
    r = run("compile_check.py", db, tmp_path, "--backfill-repaired")
    assert r.returncode == 0, r.stderr + r.stdout
    c = sqlite3.connect(db)
    got, = c.execute("SELECT repaired_content FROM filtered_files WHERE program_id='prog_000002'").fetchone()
    assert got == fx.HEADERS + fx.C_NEEDS_HEADERS


def test_analysis_scripts_select_from_views_only():
    # fetch_headers.py (Phase 12) fetches for every stage-1 C file, before the analysis set exists
    allowed = {"filter_stage1.py", "compile_check.py", "rater_tool.py", "attrib.py", "build_analysis_set.py",
               "fetch_headers.py"}
    pat = re.compile(r"stage1 *= *'PASSED'")
    offenders = []
    for p in glob.glob(os.path.join(SCRIPTS, "*")):
        if os.path.basename(p) in allowed or not os.path.isfile(p):
            continue
        with open(p, encoding="utf-8", errors="replace") as f:
            for i, line in enumerate(f, 1):
                if pat.search(line):
                    offenders.append(f"{os.path.basename(p)}:{i}")
    assert offenders == []


def test_only_schema_and_migrate_define_tables():
    schema = open(os.path.join(SCRIPTS, "schema.sql")).read()
    tables = re.findall(r"CREATE TABLE IF NOT EXISTS (\w+)", schema)
    assert {"final_labels", "corpus_exclusions", "recheck_log", "overconfidence_proxy"} <= set(tables)
    pat = re.compile(rf"\b(CREATE\s+TABLE(\s+IF\s+NOT\s+EXISTS)?|DROP\s+TABLE(\s+IF\s+EXISTS)?|ALTER\s+TABLE)\s+({'|'.join(tables)})\b",
                     re.IGNORECASE)
    offenders = []
    for p in glob.glob(os.path.join(SCRIPTS, "*.py")) + glob.glob(os.path.join(SCRIPTS, "*.sh")):
        if os.path.basename(p) == "migrate.py":
            continue
        for i, line in enumerate(open(p, encoding="utf-8", errors="replace"), 1):
            if pat.search(line):
                offenders.append(f"{os.path.basename(p)}:{i}")
    assert offenders == []


def test_removed_scripts_are_gone():
    for name in ("apply_stage2.py", "filter_stage1_pure.py", "run_uncalibrated_full_pipeline.py",
                 "collect_github_fast.py", "collect_c_targeted.py"):
        assert not os.path.exists(os.path.join(SCRIPTS, name)), name


def test_collector_uses_quoted_phrases_and_stores_commit():
    # Phase 10: the collector is collection v2 (staging database; query form
    # '"<phrase>" extension:<ext>'). It still searches quoted phrases and keeps the commit SHA.
    import collect_github
    import config
    assert all(" " in p for p, _, _ in config.collection_phrases())
    assert collect_github.build_query("Generated by ChatGPT", "C") == '"Generated by ChatGPT" extension:c'
    src = open(os.path.join(SCRIPTS, "collect_github.py")).read()
    assert "commit_sha" in src and "query" in src
    m = collect_github.BLOB_RE.match("https://github.com/o/r/blob/" + "a" * 40 + "/src/x.c")
    assert m.groups() == ("o/r", "a" * 40, "src/x.c")


# ---------------------------------------------------------------- Stage-1 filter hashing

def test_content_digest_ignores_whitespace():
    from filter_stage1 import content_digest
    a = "int main() {\n    return 0;\n}\n"
    b = "int  main()\t{\r\n return 0;\n\n}"
    assert content_digest(a) == content_digest(b)
    assert content_digest(a) != content_digest(a.replace("0", "1"))


def test_near_dup_signature_same_in_every_process():
    code = ("import sys\nfrom filter_stage1 import near_dup_signature\n"
            "print(near_dup_signature(open(sys.argv[1]).read()))")
    src = os.path.join(SCRIPTS, "filter_stage1.py")
    outs = set()
    for seed in ("1", "2", "random"):
        r = subprocess.run([sys.executable, "-c", code, src], cwd=SCRIPTS, capture_output=True, text=True,
                           env=dict(os.environ, PYTHONHASHSEED=seed))
        assert r.returncode == 0, r.stderr
        outs.add(r.stdout)
    assert len(outs) == 1 and outs.pop().strip() != "None"


def add_raw(db, rid, content, lang="Python"):
    c = sqlite3.connect(db)
    c.execute("INSERT INTO raw_files (id, repo_name, file_path, language, ai_tool, file_content, keyword_in_comment) "
              "VALUES (?,?,?,?,?,?,1)", (rid, f"new/repo{rid}", f"n{rid}.py", lang, "chatgpt", content))
    c.commit()
    c.close()


def test_filter_rejects_whitespace_duplicate_of_earlier_run(db, tmp_path):
    add_raw(db, 101, fx.PY.replace("\n", "\r\n").replace("    ", "\t"))
    r = run("filter_stage1.py", db, tmp_path)
    assert r.returncode == 0, r.stderr + r.stdout
    c = sqlite3.connect(db)
    assert c.execute("SELECT stage1, stage1_reason FROM filtered_files WHERE raw_file_id=101").fetchone() == \
        ("REJECTED", "DUPLICATE")


def test_dedup_report_lists_duplicates_without_changing_data(db, tmp_path):
    c = sqlite3.connect(db)
    c.execute("INSERT INTO raw_files (id, repo_name, file_path, language, ai_tool, file_content) "
              "VALUES (102, 'dup/repo', 'd.py', 'Python', 'chatgpt', ?)", (fx.PY.replace("    ", "  "),))
    c.execute("INSERT INTO filtered_files (raw_file_id, program_id, language, model, stage1) "
              "VALUES (102, 'prog_000102', 'Python', 'chatgpt', 'PASSED')")
    c.commit()
    c.close()
    assert run("build_analysis_set.py", db, tmp_path).returncode == 0
    before = hashlib.sha256(open(db, "rb").read()).hexdigest()
    out = tmp_path / "dedup.csv"
    r = run("dedup_report.py", db, tmp_path, "--out", str(out))
    assert r.returncode == 0, r.stderr
    assert hashlib.sha256(open(db, "rb").read()).hexdigest() == before
    rows = out.read_text().splitlines()
    exact = [l for l in rows if l.startswith("exact,")]
    assert {l.split(",")[2] for l in exact} == {"prog_000004", "prog_000102"}
    assert "Exact duplicates (whitespace-normalised): 1 groups" in r.stdout
