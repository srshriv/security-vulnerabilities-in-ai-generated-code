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

  Rule-based exclusions (config.ANALYSIS_RULE_EXCLUSIONS, Phase 11 trial 2), applied next
  to corpus_exclusions (a human table, never written here): JavaScript-labelled files with
  a TypeScript ending (.ts, .tsx, .mts, .cts). Each rule's count and reason are printed.

  Source (author decision, Phase 8): only programs of one source, config.ANALYSIS_SOURCE
  (GITHUB or SYNTHETIC; --source overrides): GitHub and synthetic rows are never pooled. A row
  is SYNTHETIC when raw_files.repo_name = 'SYNTHETIC'; a filtered_files.source that disagrees
  stops the build. model_verified: synthetic rows 1 when the generating model ID was
  recorded (raw_files.generator_model_reported), 0 otherwise ("model unverified": left out
  of every per-model number); NULL for GitHub rows.

  Build tiers (Phase 12): analysis_set carries build_tier (the reference toolchain's tier,
  filtered_files.build_tier) and build_tier_<toolchain> for every toolchain of
  config.C_TOOLCHAINS (c_build_tiers), NULL for Python / JavaScript. The single "runnable"
  view of earlier phases (analysis_set_c_runnable, compile_status COMPILED / REPAIR_COMPILED)
  is gone (dropped when present): each step takes the C programs whose tier its use allows
  (config.C_TIER_USES, c_build.py / formal_common.c_programs).

  analysis_set_c
      C rows of analysis_set (every C program, whatever its tier).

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
       CASE WHEN r.repo_name = 'SYNTHETIC' THEN 'SYNTHETIC' ELSE 'GITHUB' END AS source,
       CASE WHEN r.repo_name = 'SYNTHETIC'
            THEN (r.generator_model_reported IS NOT NULL) END AS model_verified,
       r.generator_model_requested,
       r.generator_model_reported,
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
       fl.label AS final_label,
       f.build_tier,
       f.build_reason{{tier_columns}}
FROM filtered_files f
JOIN raw_files r     ON r.id = f.raw_file_id
JOIN final_labels fl ON fl.file_id = f.raw_file_id{{tier_joins}}
WHERE f.stage1 = 'PASSED'
  AND fl.label = 'Y'
  AND f.raw_file_id NOT IN (SELECT file_id FROM corpus_exclusions WHERE file_id IS NOT NULL)
  {{rule_exclusions}}
  AND (CASE WHEN r.repo_name = 'SYNTHETIC' THEN 'SYNTHETIC' ELSE 'GITHUB' END) = '{{source}}'
"""


def rule_exclusions_sql():
    return "\n  ".join(f"AND NOT ({cond})" for _, _, cond in config.ANALYSIS_RULE_EXCLUSIONS)

def tier_sql():
    """(columns, joins) adding build_tier_<toolchain> from c_build_tiers for every toolchain."""
    cols = "".join(f",\n       t_{tc}.tier AS build_tier_{tc},\n       t_{tc}.permissive AS build_permissive_{tc}"
                   for tc in config.C_TOOLCHAINS)
    joins = "".join(f"\nLEFT JOIN c_build_tiers t_{tc} ON t_{tc}.program_id = f.program_id AND t_{tc}.toolchain = '{tc}'"
                    for tc in config.C_TOOLCHAINS)
    return cols, joins


C_VIEW_SQL = f"""
CREATE VIEW {config.ANALYSIS_SET_C} AS
SELECT * FROM {config.ANALYSIS_SET}
WHERE language = 'C'
"""
# The single "runnable" view of Phase 1-11, dropped by build() when present.
OLD_C_RUNNABLE_VIEW = "analysis_set_c_runnable"

REQUIRED_TABLES = ("raw_files", "filtered_files", "final_labels", "corpus_exclusions", "c_build_tiers")


def build(db_path, source=None):
    """Create the views for one source (default config.ANALYSIS_SOURCE); returns statistics."""
    source = source or config.ANALYSIS_SOURCE
    conn = config.connect(db_path)
    have = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if "final_labels" not in have:
        sys.exit("ERROR: table final_labels does not exist. Human attribution labels are required: "
                 "run attrib.py finalize (after scripts/migrate.py) first.")
    missing = [t for t in REQUIRED_TABLES if t not in have]
    if missing:
        sys.exit(f"ERROR: missing table(s): {', '.join(missing)}. Run scripts/migrate.py first.")
    cols = {r[1] for r in conn.execute("PRAGMA table_info(filtered_files)")}
    raw_cols = {r[1] for r in conn.execute("PRAGMA table_info(raw_files)")}
    if "repaired_content" not in cols or "generator_model_reported" not in raw_cols or "build_tier" not in cols:
        sys.exit("ERROR: filtered_files.repaired_content / build_tier or raw_files.generator_model_reported missing. "
                 "Run scripts/migrate.py first.")
    if source not in config.ANALYSIS_SOURCES:
        sys.exit(f"ERROR: analysis source {source!r} unknown; choose one of {', '.join(config.ANALYSIS_SOURCES)}.")
    mismatch = conn.execute(
        "SELECT COUNT(*) FROM filtered_files f JOIN raw_files r ON r.id = f.raw_file_id "
        "WHERE f.source IS NOT NULL AND f.source != (CASE WHEN r.repo_name = 'SYNTHETIC' "
        "THEN 'SYNTHETIC' ELSE 'GITHUB' END)").fetchone()[0]
    if mismatch:
        sys.exit(f"ERROR: {mismatch} filtered_files row(s) have a source that disagrees with raw_files.repo_name "
                 f"('SYNTHETIC' = synthetic, anything else = GitHub). Views not changed.")
    if conn.execute("SELECT COUNT(*) FROM final_labels").fetchone()[0] == 0:
        sys.exit("ERROR: final_labels is empty. Run attrib.py finalize first.")

    conn.isolation_level = None
    conn.execute("BEGIN IMMEDIATE")
    conn.execute(f"DROP VIEW IF EXISTS {OLD_C_RUNNABLE_VIEW}")
    conn.execute(f"DROP VIEW IF EXISTS {config.ANALYSIS_SET_C}")
    conn.execute(f"DROP VIEW IF EXISTS {config.ANALYSIS_SET}")
    tcols, tjoins = tier_sql()
    conn.execute(ANALYSIS_SET_SQL.replace("{source}", source).replace("{rule_exclusions}", rule_exclusions_sql())
                 .replace("{tier_columns}", tcols).replace("{tier_joins}", tjoins))
    conn.execute(C_VIEW_SQL)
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

    other = conn.execute(
        "SELECT CASE WHEN r.repo_name = 'SYNTHETIC' THEN 'SYNTHETIC' ELSE 'GITHUB' END, COUNT(*) "
        "FROM filtered_files f JOIN raw_files r ON r.id = f.raw_file_id "
        "JOIN final_labels fl ON fl.file_id = f.raw_file_id "
        "WHERE f.stage1 = 'PASSED' AND fl.label = 'Y' "
        "AND f.raw_file_id NOT IN (SELECT file_id FROM corpus_exclusions WHERE file_id IS NOT NULL) "
        + " ".join(f"AND NOT ({cond}) " for _, _, cond in config.ANALYSIS_RULE_EXCLUSIONS)
        + "GROUP BY 1").fetchall()
    rule_excluded = {name: {"reason": reason, "programs": conn.execute(
        "SELECT COUNT(*) FROM filtered_files f JOIN raw_files r ON r.id = f.raw_file_id "
        "JOIN final_labels fl ON fl.file_id = f.raw_file_id "
        "WHERE f.stage1 = 'PASSED' AND fl.label = 'Y' "
        "AND f.raw_file_id NOT IN (SELECT file_id FROM corpus_exclusions WHERE file_id IS NOT NULL) "
        "AND (CASE WHEN r.repo_name = 'SYNTHETIC' THEN 'SYNTHETIC' ELSE 'GITHUB' END) = ? "
        f"AND ({cond})", (source,)).fetchone()[0]}
        for name, reason, cond in config.ANALYSIS_RULE_EXCLUSIONS}
    stats = {
        "source": source,
        "rule_excluded": rule_excluded,
        "left_out_other_source": {k: n for k, n in other if k != source},
        "model_unverified": conn.execute(f"SELECT COUNT(*) FROM {config.ANALYSIS_SET} "
                                         f"WHERE model_verified = 0").fetchone()[0],
        "stage1_passed": conn.execute("SELECT COUNT(*) FROM filtered_files WHERE stage1 = 'PASSED'").fetchone()[0],
        "analysis_set": conn.execute(f"SELECT COUNT(*) FROM {config.ANALYSIS_SET}").fetchone()[0],
        "analysis_set_c": conn.execute(f"SELECT COUNT(*) FROM {config.ANALYSIS_SET_C}").fetchone()[0],
        "c_build_tiers": {tc: conn.execute(f"SELECT IFNULL(build_tier_{tc}, 'NOT_CHECKED'), COUNT(*) FROM "
                                           f"{config.ANALYSIS_SET_C} GROUP BY 1 ORDER BY 1").fetchall()
                          for tc in config.C_TOOLCHAINS},
        "by_language": conn.execute(f"SELECT language, COUNT(*) FROM {config.ANALYSIS_SET} "
                                    f"GROUP BY language ORDER BY language").fetchall(),
        "by_tool": conn.execute(f"SELECT attributed_tool, COUNT(*) FROM {config.ANALYSIS_SET} "
                                f"WHERE model_verified IS NOT 0 GROUP BY attributed_tool ORDER BY attributed_tool").fetchall(),
    }
    conn.close()
    return stats


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--db", default=config.CORPUS_DB)
    p.add_argument("--source", choices=config.ANALYSIS_SOURCES, default=None,
                   help=f"programs of this source only (default: config.ANALYSIS_SOURCE = {config.ANALYSIS_SOURCE})")
    a = p.parse_args()
    s = build(a.db, a.source)
    print(f"Database: {os.path.abspath(a.db)}")
    print(f"Source                  : {s['source']} (GitHub and synthetic rows are never pooled)")
    for other, n in s["left_out_other_source"].items():
        print(f"Left out (source {other}): {n} labelled-Y program(s); analyse them in a separate run")
    if s["model_unverified"]:
        print(f"Model unverified        : {s['model_unverified']} synthetic program(s) without a recorded "
              f"model ID; left out of every per-model number")
    for name, x in s["rule_excluded"].items():
        print(f"Left out ({name}): {x['programs']} labelled-Y program(s); {x['reason']}")
    print(f"Stage-1 passed          : {s['stage1_passed']}")
    print(f"analysis_set            : {s['analysis_set']}")
    print(f"analysis_set_c          : {s['analysis_set_c']}")
    for tc, rows in s["c_build_tiers"].items():
        print(f"  C build tiers ({tc}): " + ", ".join(f"{k} {v}" for k, v in rows))
    print("By language:", ", ".join(f"{k}={v}" for k, v in s["by_language"]))
    print("By attributed_tool:", ", ".join(f"{k}={v}" for k, v in s["by_tool"])
          + (f" (model unverified left out: {s['model_unverified']})" if s["model_unverified"] else ""))


if __name__ == "__main__":
    main()
