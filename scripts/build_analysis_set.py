#!/usr/bin/env python3
"""
build_analysis_set.py - define the set of programs every analysis script works on.

Creates two views (replacing earlier versions of them; no table is touched):

  analysis_set
      Stage-1 PASSED programs whose human attribution label in final_labels is 'Y'
      and whose raw file is not listed in corpus_exclusions.
      file_content = repaired source for REPAIR_COMPILED C files, else the original.
      attributed_tool = filtered_files.model (a product/tool name such as copilot or
      chatgpt, not necessarily a model).

  analysis_set_c_runnable
      C rows of analysis_set with compile_status COMPILED or REPAIR_COMPILED. Every
      step that compiles or executes C code selects from this view.

Exits non-zero when final_labels does not exist or is empty (attrib.py finalize has
not been run), or when a REPAIR_COMPILED program has no stored repaired source.

Usage:
  python3 scripts/build_analysis_set.py [--db PATH]
"""
import argparse
import os
import sys

import config

ANALYSIS_SET_SQL = f"""
CREATE VIEW {config.ANALYSIS_SET} AS
SELECT f.id,
       f.raw_file_id,
       f.program_id,
       f.file_path,
       f.language,
       f.model,
       f.model AS attributed_tool,
       f.source,
       f.cwe_target,
       f.prompt_id,
       f.compile_status,
       f.loc,
       f.content_path,
       r.repo_name,
       r.commit_sha,
       r.search_keyword,
       COALESCE(f.repaired_content, r.file_content) AS file_content,
       r.file_content AS original_content,
       fl.label AS final_label
FROM filtered_files f
JOIN raw_files r     ON r.id = f.raw_file_id
JOIN final_labels fl ON fl.file_id = f.raw_file_id
WHERE f.stage1 = 'PASSED'
  AND fl.label = 'Y'
  AND f.raw_file_id NOT IN (SELECT file_id FROM corpus_exclusions WHERE file_id IS NOT NULL)
"""

C_RUNNABLE_SQL = f"""
CREATE VIEW {config.ANALYSIS_SET_C_RUNNABLE} AS
SELECT * FROM {config.ANALYSIS_SET}
WHERE language = 'C' AND compile_status IN ('COMPILED', 'REPAIR_COMPILED')
"""

REQUIRED_TABLES = ("raw_files", "filtered_files", "final_labels", "corpus_exclusions")


def build(db_path):
    conn = config.connect(db_path)
    have = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if "final_labels" not in have:
        sys.exit("ERROR: table final_labels does not exist. Human attribution labels are required: "
                 "run attrib.py finalize (after scripts/migrate.py) first.")
    missing = [t for t in REQUIRED_TABLES if t not in have]
    if missing:
        sys.exit(f"ERROR: missing table(s): {', '.join(missing)}. Run scripts/migrate.py first.")
    cols = {r[1] for r in conn.execute("PRAGMA table_info(filtered_files)")}
    if "repaired_content" not in cols:
        sys.exit("ERROR: filtered_files.repaired_content missing. Run scripts/migrate.py first.")
    if conn.execute("SELECT COUNT(*) FROM final_labels").fetchone()[0] == 0:
        sys.exit("ERROR: final_labels is empty. Run attrib.py finalize first.")

    conn.isolation_level = None
    conn.execute("BEGIN IMMEDIATE")
    conn.execute(f"DROP VIEW IF EXISTS {config.ANALYSIS_SET_C_RUNNABLE}")
    conn.execute(f"DROP VIEW IF EXISTS {config.ANALYSIS_SET}")
    conn.execute(ANALYSIS_SET_SQL)
    conn.execute(C_RUNNABLE_SQL)
    unrepaired = conn.execute(
        f"SELECT COUNT(*) FROM {config.ANALYSIS_SET} f JOIN filtered_files ff ON ff.id = f.id "
        f"WHERE f.compile_status = 'REPAIR_COMPILED' AND ff.repaired_content IS NULL").fetchone()[0]
    if unrepaired:
        conn.execute("ROLLBACK")
        conn.close()
        sys.exit(f"ERROR: {unrepaired} REPAIR_COMPILED program(s) would enter analysis_set without repaired_content; "
                 f"tools would analyse the unrepaired source. Views not changed. "
                 f"Run: python3 scripts/compile_check.py --backfill-repaired")
    conn.execute("COMMIT")

    stats = {
        "stage1_passed": conn.execute("SELECT COUNT(*) FROM filtered_files WHERE stage1 = 'PASSED'").fetchone()[0],
        "analysis_set": conn.execute(f"SELECT COUNT(*) FROM {config.ANALYSIS_SET}").fetchone()[0],
        "analysis_set_c_runnable": conn.execute(f"SELECT COUNT(*) FROM {config.ANALYSIS_SET_C_RUNNABLE}").fetchone()[0],
        "by_language": conn.execute(f"SELECT language, COUNT(*) FROM {config.ANALYSIS_SET} "
                                    f"GROUP BY language ORDER BY language").fetchall(),
        "by_tool": conn.execute(f"SELECT attributed_tool, COUNT(*) FROM {config.ANALYSIS_SET} "
                                f"GROUP BY attributed_tool ORDER BY attributed_tool").fetchall(),
    }
    conn.close()
    return stats


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--db", default=config.CORPUS_DB)
    a = p.parse_args()
    s = build(a.db)
    print(f"Database: {os.path.abspath(a.db)}")
    print(f"Stage-1 passed          : {s['stage1_passed']}")
    print(f"analysis_set            : {s['analysis_set']}")
    print(f"analysis_set_c_runnable : {s['analysis_set_c_runnable']}")
    print("By language:", ", ".join(f"{k}={v}" for k, v in s["by_language"]))
    print("By attributed_tool:", ", ".join(f"{k}={v}" for k, v in s["by_tool"]))


if __name__ == "__main__":
    main()
