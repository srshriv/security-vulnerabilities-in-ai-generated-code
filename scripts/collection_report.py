#!/usr/bin/env python3
"""
collection_report.py - report of collection v2 (FIX_PLAN Phase 10, item 8).

Reads the staging database only. Writes collection_report.json and collection_report.txt
under RESULTS_DIR/collection_v2/<UTC timestamp>/ (or --out-dir) and prints the text.

Contents:
  * the phrase list (config.collection_phrases()): phrase, group, attributed tool;
  * counts per language and per phrase, per group and per attributed tool at each step:
      found     distinct files (repository, path, commit) listed by the searches
      fetched   of those, downloaded as text
      passed    passed the content check
      new       not in raw_files and not a duplicate (selection run)
      limited   kept by the per-repository limit
      selected  in the final selection (C: all; Python / JavaScript: the sample)
    found / fetched / passed count a file under every phrase (group, tool) whose search
    found it or whose check it passed, so rows of one language can add up to more than the
    language total. new / limited / selected count a file once, under its primary phrase.
  * every query: query string, phrase, language, size range, status, reported count,
    results listed, incomplete flag, parent; and separately every SPLIT and CAPPED query
    and every query that listed fewer results than it reported (SHORT);
  * download outcomes, unparsed search results, selection run (seed, limits, skip reasons).

Usage:
  python3 scripts/collection_report.py [--staging PATH] [--run RUN_ID] [--out-dir DIR]
"""
import argparse
import json
import os
import sys
from collections import defaultdict
from datetime import datetime, timezone

import config
import staging

STEPS = ("found", "fetched", "passed", "new", "limited", "selected")
DIMENSIONS = {"phrase": "phrase", "group": "phrase_group", "tool": "attributed_tool"}


def step_sets(st, run_id):
    """{(language, dimension, value): {step: set of file keys}}."""
    out = defaultdict(lambda: defaultdict(set))
    for dim, col in DIMENSIONS.items():
        for lang, val, repo, path, sha, status in st.execute(
                f"SELECT q.language, q.{col}, h.repo_name, h.file_path, h.commit_sha, c.status FROM search_hits h "
                f"JOIN search_queries q ON q.id=h.query_id LEFT JOIN candidates c ON c.repo_name=h.repo_name "
                f"AND c.file_path=h.file_path AND c.commit_sha=h.commit_sha WHERE q.status IN ('DONE','CAPPED')"):
            out[(lang, dim, val)]["found"].add((repo, path, sha))
            if status == "FETCHED":
                out[(lang, dim, val)]["fetched"].add((repo, path, sha))
        for lang, val, cid in st.execute(
                f"SELECT c.language, k.{col}, c.id FROM content_checks k JOIN candidates c ON c.id=k.candidate_id "
                f"WHERE k.passed=1"):
            out[(lang, dim, val)]["passed"].add(cid)
        if run_id is not None:
            sel_col = {"phrase": "primary_phrase", "group": "phrase_group", "tool": "attributed_tool"}[dim]
            for lang, val, cid, skip, limited, selected in st.execute(
                    f"SELECT language, {sel_col}, candidate_id, skip_reason, kept_by_repo_limit, selected "
                    f"FROM selection WHERE run_id=?", (run_id,)):
                if skip is None:
                    out[(lang, dim, val)]["new"].add(cid)
                if limited == 1:
                    out[(lang, dim, val)]["limited"].add(cid)
                if selected == 1:
                    out[(lang, dim, val)]["selected"].add(cid)
    return out


def language_totals(st, run_id):
    tot = {}
    for lang in config.COLLECTION_LANGUAGES:
        found = st.execute("SELECT COUNT(*) FROM (SELECT DISTINCT h.repo_name, h.file_path, h.commit_sha FROM search_hits h "
                           "JOIN search_queries q ON q.id=h.query_id WHERE q.language=? AND q.status IN ('DONE','CAPPED'))",
                           (lang,)).fetchone()[0]
        fetched = st.execute("SELECT COUNT(*) FROM candidates WHERE language=? AND status='FETCHED'", (lang,)).fetchone()[0]
        passed = st.execute("SELECT COUNT(DISTINCT c.id) FROM candidates c JOIN content_checks k ON k.candidate_id=c.id "
                            "WHERE c.language=? AND k.passed=1", (lang,)).fetchone()[0]
        row = {"found": found, "fetched": fetched, "passed": passed}
        if run_id is not None:
            new, lim, sel = st.execute("SELECT SUM(skip_reason IS NULL), SUM(kept_by_repo_limit=1), SUM(selected=1) "
                                       "FROM selection WHERE run_id=? AND language=?", (run_id, lang)).fetchone()
            row.update({"new": new or 0, "limited": lim or 0, "selected": sel or 0})
        tot[lang] = row
    return tot


def build(st, run_id=None):
    if run_id is None:
        run_id = st.execute("SELECT MAX(run_id) FROM selection_runs").fetchone()[0]
    sets = step_sets(st, run_id)
    steps = STEPS if run_id is not None else STEPS[:3]
    counts = {}
    phrases = config.collection_phrases()
    values = {"phrase": [p for p, _, _ in phrases], "group": list(config.COLLECTION_GROUPS),
              "tool": sorted({t for _, _, t in phrases})}
    for lang in config.COLLECTION_LANGUAGES:
        counts[lang] = {dim: [dict({dim: v}, **{s: len(sets[(lang, dim, v)][s]) for s in steps}) for v in values[dim]]
                        for dim in DIMENSIONS}
    q_cols = ("id", "query", "phrase", "phrase_group", "attributed_tool", "language", "size_lo", "size_hi", "status",
              "reported_count", "items_retrieved", "incomplete_results", "parent_id")
    queries = [dict(zip(q_cols, r)) for r in st.execute(f"SELECT {', '.join(q_cols)} FROM search_queries ORDER BY id")]
    for q in queries:
        q["split"] = q["status"] == "SPLIT"
    run = None
    if run_id is not None:
        r = st.execute("SELECT run_id, seed, params, corpus_db, corpus_raw_files, corpus_max_id, created_at "
                       "FROM selection_runs WHERE run_id=?", (run_id,)).fetchone()
        if r is None:
            sys.exit(f"ERROR: selection run {run_id} not found.")
        run = {"run_id": r[0], "seed": r[1], "params": json.loads(r[2]), "corpus_db": r[3],
               "corpus_raw_files": r[4], "corpus_max_id": r[5], "created_at": r[6],
               "skip_reasons": dict(st.execute("SELECT skip_reason, COUNT(*) FROM selection WHERE run_id=? AND "
                                               "skip_reason IS NOT NULL GROUP BY 1 ORDER BY 1", (run_id,)).fetchall())}
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "phrases": [{"phrase": p, "group": g, "attributed_tool": t} for p, g, t in phrases],
        "languages": config.COLLECTION_LANGUAGES,
        "steps": list(steps),
        "totals": language_totals(st, run_id),
        "counts": counts,
        "queries": queries,
        "split_queries": [q["query"] for q in queries if q["status"] == "SPLIT"],
        "capped_queries": [{"query": q["query"], "reported": q["reported_count"], "listed": q["items_retrieved"]}
                           for q in queries if q["status"] == "CAPPED"],
        "short_queries": [{"query": q["query"], "reported": q["reported_count"], "listed": q["items_retrieved"]}
                          for q in queries if q["status"] == "DONE" and q["items_retrieved"] < q["reported_count"]],
        "incomplete_queries": [q["query"] for q in queries if q["incomplete_results"]],
        "unfinished_queries": [q["query"] for q in queries if q["status"] == "PENDING"],
        "downloads": {f"{lang} {status}": n for lang, status, n in st.execute(
            "SELECT language, status, COUNT(*) FROM candidates GROUP BY 1, 2 ORDER BY 1, 2")},
        "unparsed_hits": st.execute("SELECT COUNT(*) FROM unparsed_hits").fetchone()[0],
        "selection_run": run,
    }


def text(rep):
    L = ["COLLECTION V2 REPORT", f"generated {rep['generated_at']}", "", "PHRASES (phrase | group | attributed tool)"]
    L += [f"  {p['phrase']} | {p['group']} | {p['attributed_tool']}" for p in rep["phrases"]]
    steps = rep["steps"]
    L += ["", "Counts: found/fetched/passed count a file under every phrase (group, tool) that found it or that it",
          "passed; new/limited/selected count it once, under its primary phrase.", ""]
    for lang in rep["languages"]:
        t = rep["totals"][lang]
        L.append(f"== {lang}: " + ", ".join(f"{s} {t[s]}" for s in steps))
        for dim in DIMENSIONS:
            L.append(f"  by {dim}:" + "".join(f"{s:>10}" for s in steps))
            for row in rep["counts"][lang][dim]:
                if any(row[s] for s in steps):
                    L.append(f"    {row[dim]:<32}" + "".join(f"{row[s]:>10}" for s in steps))
        L.append("")
    L.append(f"QUERIES: {len(rep['queries'])} sent; {len(rep['split_queries'])} split; "
             f"{len(rep['capped_queries'])} capped; {len(rep['short_queries'])} listed fewer than reported; "
             f"{len(rep['incomplete_queries'])} incomplete; {len(rep['unfinished_queries'])} unfinished")
    for name, key in (("SPLIT", "split_queries"), ("UNFINISHED", "unfinished_queries"), ("INCOMPLETE", "incomplete_queries")):
        L += [f"  {name}: {q}" for q in rep[key]]
    for name, key in (("CAPPED", "capped_queries"), ("SHORT", "short_queries")):
        L += [f"  {name}: {q['query']} (reported {q['reported']}, listed {q['listed']})" for q in rep[key]]
    L += ["", "DOWNLOADS: " + ", ".join(f"{k} {v}" for k, v in rep["downloads"].items()),
          f"UNPARSED SEARCH RESULTS: {rep['unparsed_hits']}"]
    run = rep["selection_run"]
    if run:
        L += [f"SELECTION RUN {run['run_id']}: seed {run['seed']}, {json.dumps(run['params'], sort_keys=True)}",
              f"  compared with {run['corpus_db']} ({run['corpus_raw_files']} raw_files rows)",
              "  skipped: " + (", ".join(f"{k} {v}" for k, v in run["skip_reasons"].items()) or "none")]
    else:
        L.append("SELECTION: not run yet")
    return "\n".join(L) + "\n"


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--staging", default=None, help="staging database (default: COLLECTION_STAGING_DB)")
    p.add_argument("--run", type=int, default=None, help="selection run (default: the latest)")
    p.add_argument("--out-dir", default=None)
    a = p.parse_args(argv)
    st = staging.connect_read_only(a.staging)
    rep = build(st, a.run)
    st.close()
    out = a.out_dir or os.path.dirname(config.results_path(
        "collection_v2", datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ"), "x"))
    os.makedirs(out, exist_ok=True)
    with open(os.path.join(out, "collection_report.json"), "w") as f:
        json.dump(rep, f, indent=1)
    body = text(rep)
    with open(os.path.join(out, "collection_report.txt"), "w") as f:
        f.write(body)
    print(body)
    print(f"Written: {out}/collection_report.json, collection_report.txt")
    return out


if __name__ == "__main__":
    main()
