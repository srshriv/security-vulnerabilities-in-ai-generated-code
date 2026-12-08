"""Phase 8 synthetic generation decisions: sources and "model unverified" rows.

- GitHub rows and synthetic rows are never pooled: analysis_set holds one source
  (config.ANALYSIS_SOURCE, or build_analysis_set.py --source); a synthetic row is one with
  raw_files.repo_name = 'SYNTHETIC', and a filtered_files.source that disagrees stops the build.
- Synthetic rows without a recorded model ID are "model unverified": every per-model number
  leaves them out and says how many it left out.
"""
import json
import sqlite3

import pytest

import build_analysis_set
import build_pillar_matrix as bpm
import compute_headline_metrics as chm
import config
import generate_final_result_doc
import llm_review_summary
import make_fixture_db as fx
import metrics
import test_matrix

env = test_matrix.env          # the matrix fixture (populated database, results in tmp)

SYN_VERIFIED, SYN_UNVERIFIED = 301, 302


def add_synthetic(db):
    """Two labelled-Y synthetic programs: one with a recorded model ID, one without."""
    c = sqlite3.connect(db)
    for rid, reported in ((SYN_VERIFIED, "gpt-4o-2024-08-06"), (SYN_UNVERIFIED, None)):
        c.execute("INSERT INTO raw_files (id, repo_name, file_path, commit_sha, language, search_keyword, ai_tool, "
                  "file_content, keyword_in_comment, generator_model_requested, generator_model_reported) "
                  "VALUES (?, 'SYNTHETIC', ?, ?, 'Python', 'CWE-89', 'gpt-4o', 'print(1)\\n', 1, ?, ?)",
                  (rid, f"synthetic/gpt-4o/s{rid}.py", f"{rid:040x}", reported and "gpt-4o", reported))
        c.execute("INSERT INTO filtered_files (raw_file_id, program_id, file_path, language, model, source, "
                  "cwe_target, stage1) VALUES (?, ?, ?, 'Python', 'gpt-4o', 'SYNTHETIC', 'CWE-89', 'PASSED')",
                  (rid, fx.program_id(rid), f"synthetic/gpt-4o/s{rid}.py"))
        c.execute("INSERT INTO final_labels (file_id, label, source) VALUES (?, 'Y', 'both_raters_agree')", (rid,))
    c.commit()
    c.close()


def view(db, sql="SELECT program_id, source, model_verified FROM analysis_set"):
    c = sqlite3.connect(db)
    out = {r[0]: r[1:] for r in c.execute(sql)}
    c.close()
    return out


def test_raw_files_repo_name_tells_synthetic_from_github(db):
    add_synthetic(db)
    c = sqlite3.connect(db)
    got = dict(c.execute("SELECT f.source, COUNT(*) FROM filtered_files f JOIN raw_files r ON r.id = f.raw_file_id "
                         "WHERE (r.repo_name = 'SYNTHETIC') = (f.source = 'SYNTHETIC') GROUP BY 1"))
    total = c.execute("SELECT COUNT(*) FROM filtered_files").fetchone()[0]
    c.close()
    assert got["SYNTHETIC"] == 2 and sum(got.values()) == total


def test_default_analysis_set_is_github_only_and_counts_the_synthetic_rows_left_out(db):
    add_synthetic(db)
    stats = build_analysis_set.build(str(db))
    rows = view(db)
    assert set(rows) == fx.EXPECTED_ANALYSIS_SET
    assert {src for src, _ in rows.values()} == {"GITHUB"}
    assert {mv for _, mv in rows.values()} == {None}          # GitHub rows: not a synthetic model question
    assert stats["source"] == "GITHUB" and stats["left_out_other_source"] == {"SYNTHETIC": 2}
    assert stats["model_unverified"] == 0


def test_synthetic_analysis_set_holds_synthetic_rows_only(db):
    add_synthetic(db)
    stats = build_analysis_set.build(str(db), "SYNTHETIC")
    assert view(db) == {fx.program_id(SYN_VERIFIED): ("SYNTHETIC", 1), fx.program_id(SYN_UNVERIFIED): ("SYNTHETIC", 0)}
    assert stats["left_out_other_source"] == {"GITHUB": len(fx.EXPECTED_ANALYSIS_SET)}
    assert stats["model_unverified"] == 1


def test_source_disagreeing_with_repo_name_stops_the_build(db):
    add_synthetic(db)
    c = sqlite3.connect(db)
    c.execute("UPDATE filtered_files SET source = 'GITHUB' WHERE raw_file_id = ?", (SYN_VERIFIED,))
    c.commit()
    c.close()
    with pytest.raises(SystemExit, match="disagrees with raw_files.repo_name"):
        build_analysis_set.build(str(db))


def test_unknown_source_is_refused(db):
    with pytest.raises(SystemExit, match="analysis source 'BOTH' unknown"):
        build_analysis_set.build(str(db), "BOTH")


def test_matrix_records_its_source(env):
    db, results = env
    bpm.build_matrix(run_id="M1")
    assert json.load(open(config.RUN_MANIFEST))["analysis_source"] == "GITHUB"


def make_synthetic_corpus(db, verified):
    """Turn every fixture program into a synthetic one; only `verified` raw IDs have a model ID."""
    c = sqlite3.connect(db)
    c.execute("UPDATE raw_files SET repo_name = 'SYNTHETIC'")
    c.execute("UPDATE filtered_files SET source = 'SYNTHETIC'")
    c.executemany("UPDATE raw_files SET generator_model_reported = 'm-reported' WHERE id = ?",
                  [(rid,) for rid in verified])
    c.commit()
    c.close()


def test_per_model_numbers_leave_out_model_unverified_programs(env, capsys):
    db, results = env
    make_synthetic_corpus(db, verified=[1, 2])               # prog_000001, prog_000002 verified
    build_analysis_set.build(str(db), "SYNTHETIC")
    rows = view(db)
    unverified = {p for p, (_, mv) in rows.items() if mv == 0}
    assert {p for p, (_, mv) in rows.items() if mv == 1} == {"prog_000001", "prog_000002"}
    assert unverified and unverified == set(rows) - {"prog_000001", "prog_000002"}
    bpm.build_matrix(run_id="M1")
    chm.compute_headline_metrics()
    out = capsys.readouterr().out
    h = json.load(open(results / "headline_metrics.json"))
    assert h["analysis_source"] == "SYNTHETIC"
    assert h["model_unverified_excluded_from_per_model"] == len(unverified)
    assert f"Model unverified: {len(unverified)} synthetic program(s)" in out
    c = sqlite3.connect(db)
    lang_of = dict(c.execute("SELECT program_id, language FROM analysis_set"))
    c.close()
    for lang, b in h["languages"].items():
        in_lang = [p for p, l in lang_of.items() if l == lang]
        out_lang = [p for p in in_lang if p in unverified]
        assert b["programs"] == len(in_lang)                                   # overall: everything
        assert b["model_unverified_excluded"] == len(out_lang)
        assert sum(t["programs"] for t in b["by_attributed_tool"].values()) == len(in_lang) - len(out_lang)
    per_model = json.load(open(results / "per_model_summary.json"))
    assert per_model["model_unverified_excluded"] == len(unverified)
    generate_final_result_doc.main()
    text = (results / "FINAL_RESULT.TXT").read_text()
    assert "Source: SYNTHETIC" in text
    assert f"Model unverified (synthetic programs without a recorded model ID): {len(unverified)}," in text


def review_rows():
    """Two reviewer answers per program; prog_b is model unverified."""
    rows = []
    for pid, sv, tool in (("prog_a", 1, "gpt-4o"), ("prog_b", 0, "gpt-4o"), ("prog_c", 0, "copilot")):
        rows.append({"program_id": pid, "reviewer_model": "r1", "same_vendor": sv, "language": "C",
                     "attributed_tool": tool, "request_status": "ANSWERED", "parse_status": "PARSED",
                     "verdict": "VULNERABLE", "matrix": None})
    return rows


def test_vendor_relation_and_tool_groups_leave_out_model_unverified_programs():
    rows = review_rows()
    m = metrics.review_by_reviewer(rows, {"prog_b"})["r1"]
    assert m["model_unverified_excluded"] == 1
    assert m["by_vendor_relation"]["same_vendor"]["asked"] == 1
    assert m["by_vendor_relation"]["cross_vendor"]["asked"] == 1                # prog_c only
    assert m["asked"] == 3                                                     # overall keeps everything
    groups = {(t, g): len(r) for t, g, r in llm_review_summary.groups(rows, {"prog_b"})}
    assert groups[("all", "all")] == 3 and groups[("language", "C")] == 3
    assert groups[("attributed_tool", "gpt-4o")] == 1 and groups[("vendor_relation", "cross_vendor")] == 1
