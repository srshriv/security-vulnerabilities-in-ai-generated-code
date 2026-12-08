#!/usr/bin/env python3
"""
dedup_report.py - list duplicate programs among the Stage-1 passed files. Read-only.

Groups Stage-1 PASSED programs by
  exact : SHA-256 of whitespace-normalised content (filter_stage1.content_digest)
  near  : bottom-8 token 4-gram signature (filter_stage1.near_dup_signature)
and writes every group with more than one member to results/dedup_report.csv.
For each member it shows whether the program is in analysis_set (when that view exists).
The database is opened read-only; nothing is changed.

Usage:
  python3 scripts/dedup_report.py [--db PATH] [--out PATH]
"""
import argparse
import csv
import os
from collections import defaultdict

import config
from filter_stage1 import content_digest, near_dup_signature, stage1_passed_contents


def find_groups(conn):
    exact, near = defaultdict(list), defaultdict(list)
    for pid, raw_id, lang, content in stage1_passed_contents(conn):
        if content is None:
            continue
        exact[content_digest(content)].append((pid, raw_id, lang))
        sig = near_dup_signature(content)
        if sig:
            near[sig].append((pid, raw_id, lang))
    exact_groups = [m for m in exact.values() if len(m) > 1]
    exact_sets = {frozenset(p for p, _, _ in m) for m in exact_groups}
    # near-duplicate groups that are not simply an exact-duplicate group again
    near_groups = [m for m in near.values() if len(m) > 1 and frozenset(p for p, _, _ in m) not in exact_sets]
    return exact_groups, near_groups


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--db", default=config.CORPUS_DB)
    p.add_argument("--out", default=None, help="CSV path (default: results/dedup_report.csv)")
    a = p.parse_args()

    conn = config.connect(a.db, read_only=True)
    exact_groups, near_groups = find_groups(conn)
    has_view = conn.execute("SELECT 1 FROM sqlite_master WHERE type='view' AND name=?",
                            (config.ANALYSIS_SET,)).fetchone() is not None
    in_set = set()
    if has_view:
        in_set = {r[0] for r in conn.execute(f"SELECT program_id FROM {config.ANALYSIS_SET}")}
    conn.close()

    out = a.out or config.results_path("dedup_report.csv")
    os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)
    with open(out, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["kind", "group", "program_id", "raw_file_id", "language", "in_analysis_set"])
        for kind, groups in (("exact", exact_groups), ("near", near_groups)):
            for g, members in enumerate(groups, 1):
                for pid, raw_id, lang in members:
                    w.writerow([kind, g, pid, raw_id, lang,
                                ("yes" if pid in in_set else "no") if has_view else "view not built"])

    extra = lambda gs: sum(len(m) - 1 for m in gs)
    print(f"Exact duplicates (whitespace-normalised): {len(exact_groups)} groups, "
          f"{extra(exact_groups)} programs beyond the first of each group")
    print(f"Near duplicates (signature match, not exact): {len(near_groups)} groups, "
          f"{extra(near_groups)} programs beyond the first of each group")
    print(f"Written to {out}")


if __name__ == "__main__":
    main()
