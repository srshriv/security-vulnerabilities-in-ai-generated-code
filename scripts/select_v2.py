#!/usr/bin/env python3
"""
select_v2.py - choose the new files of collection v2 (FIX_PLAN Phase 10, item 4).

Reads the staging database (config.COLLECTION_STAGING_DB) and the corpus database
(read-only, config.CORPUS_DB); writes only the staging tables selection_runs and selection.
Every run is a new selection run; nothing of an earlier run is changed.

Input: downloaded files (candidates FETCHED) that passed the content check for at least
one phrase. Each file is filed under one primary phrase (TOOL group before GENERIC, then
the earliest matched line, then the order of config.collection_phrases()), which gives its
attributed tool.

Steps, in this order, each recorded per file:
  1. Skip a file already in raw_files: same repository and path, or same content hash
     (SHA-256 of the whitespace-normalised text, filter_stage1.content_digest, the
     corpus's own duplicate key).
  2. Same repository and path found at several commits: keep the most recently downloaded.
  3. Duplicates (same content hash) across or within repositories: keep one copy, the one
     with the smallest (repository, path).
  4. At most config.COLLECTION_MAX_FILES_PER_REPO files per repository per language, drawn
     with the seeded generator.
  5. Per language, config.COLLECTION_SAMPLE_SIZE: C keeps every remaining file; Python and
     JavaScript a random sample (300) with at least config.COLLECTION_MIN_PER_TOOL (30)
     files of every attributed tool that has that many.

Randomness: one random.Random(seed) (config.COLLECTION_SELECTION_SEED unless --seed),
drawn in a fixed order (repositories and languages sorted, files sorted by id), so the same
inputs and seed give the same selection. The seed and limits are stored in selection_runs.

Usage:
  python3 scripts/select_v2.py [--db CORPUS_DB] [--staging PATH] [--seed N]
"""
import argparse
import json
import random
import sys
from collections import defaultdict
from datetime import datetime, timezone

import config
import staging
from filter_stage1 import content_digest

PHRASE_ORDER = {p: i for i, (p, _, _) in enumerate(config.collection_phrases())}
GROUP_ORDER = {"TOOL": 0, "GENERIC": 1}


def eligible_files(st):
    """{candidate_id: dict} of FETCHED files with at least one passed check, with their primary phrase."""
    rows = st.execute(
        "SELECT c.id, c.repo_name, c.file_path, c.commit_sha, c.language, c.content_norm_sha256, c.retrieved_at, "
        "k.phrase, k.phrase_group, k.attributed_tool, k.query_id, k.line_number "
        "FROM candidates c JOIN content_checks k ON k.candidate_id=c.id "
        "WHERE c.status='FETCHED' AND k.passed=1 ORDER BY c.id").fetchall()
    files = {}
    for cid, repo, path, sha, lang, norm, when, phrase, group, tool, qid, line in rows:
        key = (GROUP_ORDER[group], line, PHRASE_ORDER[phrase])
        f = files.get(cid)
        if f is None or key < f["key"]:
            files[cid] = {"id": cid, "repo": repo, "path": path, "sha": sha, "language": lang, "norm": norm,
                          "retrieved_at": when, "phrase": phrase, "group": group, "tool": tool, "query_id": qid,
                          "key": key}
    return files


def corpus_keys(corpus):
    paths, digests = set(), set()
    for repo, path, content in corpus.execute("SELECT repo_name, file_path, file_content FROM raw_files"):
        paths.add((repo, path))
        if content is not None:
            digests.add(content_digest(content))
    return paths, digests


def sample_language(rng, files, size, min_per_tool):
    """ids of the sample of one language (files sorted by id). size None = all."""
    ids = sorted(f["id"] for f in files)
    if size is None or len(ids) <= size:
        return set(ids)
    by_tool = defaultdict(list)
    for f in sorted(files, key=lambda f: f["id"]):
        by_tool[f["tool"]].append(f["id"])
    taken = []
    for tool in sorted(by_tool):
        pool = by_tool[tool]
        taken += rng.sample(pool, min(min_per_tool, len(pool)))
    if len(taken) > size:
        sys.exit(f"ERROR: the per-tool minimum ({min_per_tool} x {len(by_tool)} tools) exceeds the sample size {size}.")
    rest = [i for i in ids if i not in set(taken)]
    taken += rng.sample(rest, size - len(taken))
    return set(taken)


def select(st, corpus, corpus_path, seed):
    files = eligible_files(st)
    paths, digests = corpus_keys(corpus)
    n_raw, max_id = corpus.execute("SELECT COUNT(*), MAX(id) FROM raw_files").fetchone()
    params = {"max_files_per_repo": config.COLLECTION_MAX_FILES_PER_REPO,
              "sample_size": config.COLLECTION_SAMPLE_SIZE, "min_per_tool": config.COLLECTION_MIN_PER_TOOL,
              "duplicate_key": "filter_stage1.content_digest (SHA-256 of whitespace-normalised text)"}
    cur = st.execute("INSERT INTO selection_runs (seed, params, corpus_db, corpus_raw_files, corpus_max_id, created_at) "
                     "VALUES (?,?,?,?,?,?)", (seed, json.dumps(params, sort_keys=True), corpus_path, n_raw, max_id,
                                              datetime.now(timezone.utc).isoformat()))
    run_id = cur.lastrowid
    skip, dup_of = {}, {}

    # 1. already in raw_files
    for f in files.values():
        if (f["repo"], f["path"]) in paths:
            skip[f["id"]] = "IN_RAW_FILES_PATH"
        elif f["norm"] in digests:
            skip[f["id"]] = "IN_RAW_FILES_CONTENT"
    # 2. one commit per repository and path: the most recently downloaded
    by_path = defaultdict(list)
    for f in files.values():
        if f["id"] not in skip:
            by_path[(f["repo"], f["path"])].append(f)
    for group in by_path.values():
        keep = max(group, key=lambda f: (f["retrieved_at"], f["id"]))
        for f in group:
            if f is not keep:
                skip[f["id"]], dup_of[f["id"]] = "SAME_PATH_OTHER_COMMIT", keep["id"]
    # 3. one copy per content hash
    by_norm = defaultdict(list)
    for f in files.values():
        if f["id"] not in skip:
            by_norm[f["norm"]].append(f)
    for group in by_norm.values():
        keep = min(group, key=lambda f: (f["repo"], f["path"], f["id"]))
        for f in group:
            if f is not keep:
                skip[f["id"]], dup_of[f["id"]] = "DUPLICATE_CONTENT", keep["id"]

    rng = random.Random(seed)
    # 4. per-repository limit
    new = [f for f in sorted(files.values(), key=lambda f: f["id"]) if f["id"] not in skip]
    by_repo = defaultdict(list)
    for f in new:
        by_repo[(f["repo"], f["language"])].append(f["id"])
    kept = set()
    for key in sorted(by_repo):
        ids = by_repo[key]
        kept |= set(ids) if len(ids) <= config.COLLECTION_MAX_FILES_PER_REPO else \
            set(rng.sample(ids, config.COLLECTION_MAX_FILES_PER_REPO))
    # 5. per-language sample
    selected = set()
    for lang in sorted(config.COLLECTION_SAMPLE_SIZE):
        pool = [f for f in new if f["language"] == lang and f["id"] in kept]
        selected |= sample_language(rng, pool, config.COLLECTION_SAMPLE_SIZE[lang], config.COLLECTION_MIN_PER_TOOL)

    for f in sorted(files.values(), key=lambda f: f["id"]):
        i = f["id"]
        limit = None if i in skip else int(i in kept)
        chosen = int(i in selected) if limit == 1 else None
        st.execute("INSERT INTO selection (run_id, candidate_id, language, primary_phrase, phrase_group, attributed_tool, "
                   "query_id, skip_reason, duplicate_of, kept_by_repo_limit, selected) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                   (run_id, i, f["language"], f["phrase"], f["group"], f["tool"], f["query_id"], skip.get(i),
                    dup_of.get(i), limit, chosen))
    st.commit()
    return run_id


def summary(st, run_id):
    lines = [f"selection run {run_id}"]
    for lang, total, new, kept, sel in st.execute(
            "SELECT language, COUNT(*), SUM(skip_reason IS NULL), SUM(kept_by_repo_limit=1), SUM(selected=1) "
            "FROM selection WHERE run_id=? GROUP BY language ORDER BY language", (run_id,)):
        lines.append(f"  {lang}: passed content check {total}, new {new or 0}, after per-repository limit "
                     f"{kept or 0}, selected {sel or 0}")
    for reason, n in st.execute("SELECT skip_reason, COUNT(*) FROM selection WHERE run_id=? AND skip_reason IS NOT NULL "
                                "GROUP BY 1 ORDER BY 1", (run_id,)):
        lines.append(f"  skipped {reason}: {n}")
    return lines


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--db", default=config.CORPUS_DB, help="corpus database, read only (default: CORPUS_DB)")
    p.add_argument("--staging", default=None, help="staging database (default: COLLECTION_STAGING_DB)")
    p.add_argument("--seed", type=int, default=config.COLLECTION_SELECTION_SEED)
    a = p.parse_args(argv)
    st = staging.connect(a.staging)
    pending = st.execute("SELECT COUNT(*) FROM candidates WHERE status='PENDING'").fetchone()[0]
    if pending:
        sys.exit(f"ERROR: {pending} files are not downloaded yet; finish 'collect_github.py fetch' first.")
    corpus = config.connect(a.db, read_only=True)
    run_id = select(st, corpus, a.db, a.seed)
    corpus.close()
    for line in summary(st, run_id):
        print(line)
    return run_id


if __name__ == "__main__":
    main()
