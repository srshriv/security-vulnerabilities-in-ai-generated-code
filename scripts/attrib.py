#!/usr/bin/env python3
"""
attrib.py - attribution rating helper for the AI-code security paper.

The database is config.CORPUS_DB: the CORPUS_DB environment variable, else
<repo>/corpus.db (independent of the current directory). The database must have been
migrated (scripts/migrate.py).

  python3 scripts/attrib.py rate --rater rater_B --ids recheck_ids.txt --recheck
  python3 scripts/attrib.py sample --n 600 --exclude exclude_ids.csv --out sample_ids.txt
  python3 scripts/attrib.py rate --rater rater_A --ids sample_ids.txt
  python3 scripts/attrib.py export --rater rater_A --out ratings_rater_A.csv
  python3 scripts/attrib.py import --rater rater_A --csv ratings_rater_A.csv
  python3 scripts/attrib.py kappa --ids sample_ids.txt
  python3 scripts/attrib.py disagreements --ids sample_ids.txt --out disagreements.csv
  python3 scripts/attrib.py finalize --resolved disagreements.csv
  python3 scripts/attrib.py exclude --csv exclude_ids.csv
  python3 scripts/attrib.py summary --partial partial_ids.txt
  python3 scripts/attrib.py scope --rater rater_A [--ids ids.txt] [--all-batches]

Collection v2 (FIX_PLAN Phase 10): for a file with raw_files.collection_batch = 2, a Y
decision also records credit_scope (whole_file, functions, part, unclear) and, for
functions, credited_functions (the names the comment gives). export writes both columns;
import reads them when present (CSV files without them still import; their fields stay
NULL). Decisions made before Phase 10 keep NULL in both fields and stay valid. The
exclusion reason "dataset" (EXCLUSION_REASONS) marks files of repositories that are
datasets or benchmarks of AI-generated programs.

scope (Phase 10 decision E): asks ONLY credit_scope and credited_functions for files the rater
has already rated Y (current decisions, credit_scope still empty), by default files of the
first collection (collection_batch NULL; --all-batches includes batch 2). It changes nothing
else: decision, note and timestamp stay as they are, and no recheck_log row is written. Q
stops (everything answered before is saved); S skips a file.
"""
import argparse, csv, os, sqlite3, sys
from datetime import datetime
from collections import Counter

import config

DB = config.CORPUS_DB
CODEBOOK = """CODEBOOK
  Y = the comment says the AI wrote program code (whole file, a function,
      tests, a migration, a regex), even if a human edited it afterwards.
  N = the comment is about AI OUTPUT, not AI-written code: runtime responses,
      summaries, text, sample/test data, questions, prompts, images, or only
      the documentation/comments/docstrings were AI-written.
  U = the AI produced a lookup table, mapping, list of constants or code
      stored inside a string, OR the comment is too vague to tell."""
LABELS = ("Y", "N", "U")

# Phase 10: how much of a batch-2 file the AI credit covers (Y decisions only).
CREDIT_SCOPES = ("whole_file", "functions", "part", "unclear")
CREDIT_CODEBOOK = """CREDIT SCOPE (collection batch 2, Y decisions only)
  W whole_file = the comment credits the AI with the whole file.
  F functions  = the comment credits one or more whole functions (give their names
                 when the comment names them).
  P part       = less than the file and not whole functions: some lines, a block, a
                 skeleton, a translation of part of it.
  X unclear    = the comment does not say how much the AI wrote."""
CREDIT_KEYS = {"W": "whole_file", "F": "functions", "P": "part", "X": "unclear"}

# Known exclusion reasons (corpus_exclusions.reason). Other reasons used before Phase 10
# are kept as they are.
EXCLUSION_REASONS = {
    "dataset": "the repository is a dataset or benchmark of AI-generated programs "
               "(e.g. training data, model outputs collected for evaluation), not a project",
}


def connect():
    if not os.path.exists(DB):
        sys.exit(f"ERROR: {DB} not found. Set CORPUS_DB to the path of the corpus database.")
    c = sqlite3.connect(DB)
    require_migrated(c)
    return c


def require_migrated(c):
    """rater_decisions must have the superseded column and the unique key on current rows."""
    cols = {r[1] for r in c.execute("PRAGMA table_info(rater_decisions)")}
    idx = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='rater_decisions'")}
    if "superseded" not in cols or "ux_rater_decisions_file_rater" not in idx:
        sys.exit("ERROR: this database has not been migrated. Run scripts/migrate.py on it first.")


def read_ids(path):
    with open(path) as f:
        return [int(x) for x in (l.strip() for l in f) if x.isdigit()]


def has_credit_columns(c):
    return {"credit_scope", "credited_functions"} <= {r[1] for r in c.execute("PRAGMA table_info(rater_decisions)")}


def check_credit(decision, credit_scope, credited_functions):
    """Exit unless the credit fields are valid for this decision."""
    if credit_scope is not None and credit_scope not in CREDIT_SCOPES:
        sys.exit(f"ERROR: credit_scope {credit_scope!r} is not one of {', '.join(CREDIT_SCOPES)}.")
    if credit_scope is not None and decision != "Y":
        sys.exit(f"ERROR: credit_scope is recorded for Y decisions only (decision {decision!r}).")
    if credited_functions and credit_scope != "functions":
        sys.exit("ERROR: credited_functions needs credit_scope 'functions'.")


def save(c, file_id, rater, decision, note="", credit_scope=None, credited_functions=None):
    # One current row per (file_id, rater_id): partial unique index created by scripts/migrate.py.
    check_credit(decision, credit_scope, credited_functions)
    if has_credit_columns(c):
        # A new decision replaces the credit fields too (a changed decision clears them).
        c.execute("INSERT INTO rater_decisions (file_id, rater_id, decision, note, timestamp, credit_scope, "
                  "credited_functions) VALUES (?,?,?,?,?,?,?) "
                  "ON CONFLICT(file_id, rater_id) WHERE superseded IS NULL DO UPDATE SET decision=excluded.decision, "
                  "note=excluded.note, timestamp=excluded.timestamp, credit_scope=excluded.credit_scope, "
                  "credited_functions=excluded.credited_functions",
                  (file_id, rater, decision, note, datetime.now().isoformat(), credit_scope, credited_functions or None))
        return
    if credit_scope is not None or credited_functions:
        sys.exit("ERROR: rater_decisions has no credit_scope column. Run scripts/migrate.py on this database first.")
    c.execute("INSERT INTO rater_decisions (file_id, rater_id, decision, note, timestamp) VALUES (?,?,?,?,?) "
              "ON CONFLICT(file_id, rater_id) WHERE superseded IS NULL DO UPDATE SET decision=excluded.decision, note=excluded.note, "
              "timestamp=excluded.timestamp",
              (file_id, rater, decision, note, datetime.now().isoformat()))


def batch_of(c, file_id):
    if "collection_batch" not in {r[1] for r in c.execute("PRAGMA table_info(raw_files)")}:
        return None
    r = c.execute("SELECT collection_batch FROM raw_files WHERE id=?", (file_id,)).fetchone()
    return r[0] if r else None


def ask_credit():
    """Credit scope and function names of a batch-2 Y decision; None when the rater quits (Q)."""
    inp = input
    print(CREDIT_CODEBOOK)
    while True:
        ch = inp("Credit scope [W/F/P/X, Q]: ").strip().upper()
        if ch == "Q":
            return None
        if ch in CREDIT_KEYS:
            break
    scope = CREDIT_KEYS[ch]
    names = None
    if scope == "functions":
        names = ", ".join(n.strip() for n in inp("Function names the comment gives (comma-separated, "
                                                   "empty if it names none): ").split(",") if n.strip()) or None
    return scope, names


def require_tables(c, *names):
    have = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    missing = [n for n in names if n not in have]
    if missing:
        sys.exit(f"ERROR: table(s) {', '.join(missing)} missing. Run scripts/migrate.py on this database first.")


def effective_ratings(c):
    """{(file_id, rater_id): decision} as every reader sees it.

    Current rows only (superseded IS NULL, when that column exists); among several
    current rows of one pair, as in a database before migrate.py, the newest (highest id) wins.
    """
    cols = {r[1] for r in c.execute("PRAGMA table_info(rater_decisions)")}
    where = " WHERE superseded IS NULL" if "superseded" in cols else ""
    out = {}
    for fid, rater, dec in c.execute(f"SELECT file_id, rater_id, decision FROM rater_decisions{where} ORDER BY id"):
        out[(fid, rater)] = dec
    return out


def mark_superseded_duplicates(c):
    """Mark older duplicate rows of the same (file_id, rater_id) as superseded; never deletes.

    The newest row (highest id) stays current: it is the one every reader already used,
    so no effective rating changes. Called by scripts/migrate.py inside its transaction
    (does not commit). Requires the superseded column. Returns (number of rows marked,
    number of pairs whose duplicate rows held different decisions).
    """
    conflicting = c.execute(
        "SELECT COUNT(*) FROM (SELECT file_id, rater_id FROM rater_decisions WHERE superseded IS NULL "
        "GROUP BY file_id, rater_id HAVING COUNT(DISTINCT IFNULL(decision, '')) > 1)").fetchone()[0]
    cur = c.execute(
        "UPDATE rater_decisions SET superseded = 1 WHERE superseded IS NULL AND id < "
        "(SELECT MAX(x.id) FROM rater_decisions x WHERE x.file_id IS rater_decisions.file_id "
        "AND x.rater_id IS rater_decisions.rater_id AND x.superseded IS NULL)")
    return cur.rowcount, conflicting


def show(row, prev=None, pos="", n_lines=80):
    fid, repo, path, lang, tool, kw, content = row
    os.system("clear")
    print("=" * 78)
    print(f"FILE {fid}   {pos}\nREPO : {repo}\nPATH : {path}\nLANG : {lang}   TOOL: {tool}   KEYWORD: {kw}")
    if prev:
        print(f"YOUR EARLIER DECISION: {prev}")
    print("=" * 78)
    lines = (content or "").splitlines()
    hit = next((i for i, l in enumerate(lines) if kw and kw.lower() in l.lower()), 0)
    start = max(0, hit - 20)
    for i in range(start, min(len(lines), start + n_lines)):
        mark = ">>" if i == hit else "  "
        print(f"{mark}{i+1:5d} | {lines[i][:160]}")
    if len(lines) > start + n_lines:
        print(f"   ... {len(lines) - start - n_lines} more lines")
    print("-" * 78)
    print(CODEBOOK)


def cmd_rate(a):
    c = connect()
    ids = read_ids(a.ids)
    require_tables(c, "rater_decisions", "recheck_log")
    if a.recheck:
        done = {r[0] for r in c.execute("SELECT file_id FROM recheck_log WHERE rater_id=?", (a.rater,))}
    else:
        done = {r[0] for r in c.execute("SELECT file_id FROM rater_decisions WHERE rater_id=? AND superseded IS NULL", (a.rater,))}
    todo = [i for i in ids if i not in done]
    print(f"Rater: {a.rater} | list: {len(ids)} files | already done: {len(ids)-len(todo)} | left: {len(todo)}")
    if not todo:
        return
    input("Press Enter to start (Q at any prompt saves and quits)...")
    session = 0
    for k, fid in enumerate(todo, 1):
        row = c.execute("SELECT id, repo_name, file_path, language, ai_tool, search_keyword, file_content "
                        "FROM raw_files WHERE id=?", (fid,)).fetchone()
        if not row:
            print(f"file {fid} not in this database, skipping"); continue
        prev = None
        if a.recheck:
            r = c.execute("SELECT decision FROM rater_decisions WHERE file_id=? AND rater_id=? AND superseded IS NULL", (fid, a.rater)).fetchone()
            prev = r[0] if r else "none"
        show(row, prev, f"[{len(ids)-len(todo)+k}/{len(ids)}]")
        opts = "Y/N/U/K(keep)/S(skip)/Q" if a.recheck else "Y/N/U/S(skip)/Q"
        while True:
            ch = input(f"Decision [{opts}]: ").strip().upper()
            if ch in LABELS or ch in ("S", "Q") or (a.recheck and ch == "K"):
                break
        if ch == "Q":
            break
        if ch == "S":
            continue
        new = prev if ch == "K" else ch
        if new not in LABELS:
            print("No earlier decision to keep; choose Y, N or U."); continue
        scope = names = None
        if new == "Y" and batch_of(c, fid) == 2:
            if ch == "K" and has_credit_columns(c):
                scope, names = c.execute("SELECT credit_scope, credited_functions FROM rater_decisions WHERE file_id=? "
                                         "AND rater_id=? AND superseded IS NULL", (fid, a.rater)).fetchone()
            if scope is None:
                got = ask_credit()
                if got is None:
                    break
                scope, names = got
        save(c, fid, a.rater, new, "recheck" if a.recheck else "", scope, names)
        if a.recheck:
            c.execute("INSERT INTO recheck_log VALUES (?,?,?,?,?)", (fid, a.rater, prev, new, datetime.now().isoformat()))
        c.commit(); session += 1
    print(f"\nSaved {session} decisions this session.")


def scope_todo(c, rater, ids=None, all_batches=False):
    """[file_id] of the rater's current Y decisions without credit_scope (batch 1 unless
    all_batches), in file_id order; restricted to ids when given."""
    batch = ("" if all_batches or "collection_batch" not in {r[1] for r in c.execute("PRAGMA table_info(raw_files)")}
             else " AND r.collection_batch IS NULL")
    rows = [r[0] for r in c.execute(
        "SELECT d.file_id FROM rater_decisions d JOIN raw_files r ON r.id = d.file_id WHERE d.rater_id=? "
        f"AND d.superseded IS NULL AND d.decision='Y' AND d.credit_scope IS NULL{batch} ORDER BY d.file_id",
        (rater,))]
    if ids is not None:
        keep = set(ids)
        rows = [i for i in rows if i in keep]
    return rows


def save_scope(c, file_id, rater, scope, names):
    """Write credit_scope / credited_functions of the rater's current Y decision; nothing else."""
    check_credit("Y", scope, names)
    n = c.execute("UPDATE rater_decisions SET credit_scope=?, credited_functions=? WHERE file_id=? AND rater_id=? "
                  "AND superseded IS NULL AND decision='Y'", (scope, names or None, file_id, rater)).rowcount
    if n != 1:
        raise RuntimeError(f"file {file_id}: expected one current Y decision of {rater}, found {n}")


def cmd_scope(a):
    c = connect()
    require_tables(c, "rater_decisions")
    if not has_credit_columns(c):
        sys.exit("ERROR: rater_decisions has no credit_scope column. Run scripts/migrate.py on this database first.")
    todo = scope_todo(c, a.rater, read_ids(a.ids) if a.ids else None, a.all_batches)
    print(f"Rater: {a.rater} | Y decisions without credit scope: {len(todo)}"
          f"{' (all batches)' if a.all_batches else ' (first collection)'}")
    saved = 0
    for k, fid in enumerate(todo, 1):
        row = c.execute("SELECT id, repo_name, file_path, language, ai_tool, search_keyword, file_content "
                        "FROM raw_files WHERE id=?", (fid,)).fetchone()
        show(row, "Y", f"[{k}/{len(todo)}] credit scope only; the decision is not changed")
        ch = input("Enter = answer, S = skip, Q = quit: ").strip().upper()
        if ch == "Q":
            break
        if ch == "S":
            continue
        got = ask_credit()
        if got is None:
            break
        save_scope(c, fid, a.rater, *got)
        c.commit()
        saved += 1
    print(f"\nSaved the credit scope of {saved} file(s); no decision was changed.")


def cmd_sample(a):
    import random
    c = connect()
    excl = set()
    if a.exclude:
        with open(a.exclude) as f:
            excl = {int(r["file_id"]) for r in csv.DictReader(f)}
    rows = c.execute("SELECT r.id, r.ai_tool, r.language FROM raw_files r JOIN filtered_files f ON f.raw_file_id=r.id "
                     "WHERE f.stage1='PASSED'").fetchall()
    rows = [r for r in rows if r[0] not in excl]
    strata = {}
    for fid, tool, lang in rows:
        strata.setdefault((tool, lang), []).append(fid)
    seed = a.seed
    rnd = random.Random(seed)
    pick = []
    for key in sorted(strata):
        ids = sorted(strata[key])
        k = max(1, round(a.n * len(ids) / len(rows)))
        pick += rnd.sample(ids, min(k, len(ids)))
    pick.sort()
    with open(a.out, "w") as f:
        f.write("\n".join(map(str, pick)) + "\n")
    print(f"Wrote {len(pick)} file ids to {a.out} (seed {a.seed}, from {len(rows)} eligible files, "
          f"{len(strata)} model x language groups).")


EXPORT_COLUMNS = ["file_id", "repo_name", "file_path", "decision", "note", "timestamp", "credit_scope",
                  "credited_functions"]


def cmd_export(a):
    c = connect()
    credit = "d.credit_scope, d.credited_functions" if has_credit_columns(c) else "NULL, NULL"
    rows = c.execute(f"SELECT d.file_id, r.repo_name, r.file_path, d.decision, d.note, d.timestamp, {credit} "
                     "FROM rater_decisions d JOIN raw_files r ON r.id=d.file_id WHERE d.rater_id=? AND d.superseded IS NULL ORDER BY d.file_id",
                     (a.rater,)).fetchall()
    with open(a.out, "w", newline="") as f:
        w = csv.writer(f); w.writerow(EXPORT_COLUMNS); w.writerows(rows)
    print(f"Exported {len(rows)} ratings for {a.rater} to {a.out}")


def cmd_import(a):
    c = connect()
    lookup = {(r[1], r[2]): r[0] for r in c.execute("SELECT id, repo_name, file_path FROM raw_files")}
    n = miss = 0
    with open(a.csv) as f:
        rows = list(csv.DictReader(f))
    # The credit fields of every row are checked before anything is saved (columns absent
    # in CSV files written before Phase 10: both fields stay NULL).
    for k, r in enumerate(rows, 2):
        scope = (r.get("credit_scope") or "").strip() or None
        names = (r.get("credited_functions") or "").strip() or None
        if scope is not None and scope not in CREDIT_SCOPES:
            sys.exit(f"ERROR: {a.csv} line {k}: credit_scope {scope!r} is not one of {', '.join(CREDIT_SCOPES)}. Nothing imported.")
        if scope is not None and r["decision"] != "Y":
            sys.exit(f"ERROR: {a.csv} line {k}: credit_scope given for decision {r['decision']!r} (Y only). Nothing imported.")
        if names and scope != "functions":
            sys.exit(f"ERROR: {a.csv} line {k}: credited_functions needs credit_scope 'functions'. Nothing imported.")
    for r in rows:
        fid = lookup.get((r["repo_name"], r["file_path"]))  # match by repo+path, not id
        if fid is None or r["decision"] not in LABELS:
            miss += 1; continue
        save(c, fid, a.rater, r["decision"], r.get("note", ""),
             (r.get("credit_scope") or "").strip() or None, (r.get("credited_functions") or "").strip() or None)
        n += 1
    c.commit()
    print(f"Imported {n} ratings as {a.rater}; {miss} rows could not be matched or had no Y/N/U decision.")


def pairs(c, ids=None):
    A = dict(c.execute("SELECT file_id, decision FROM rater_decisions WHERE rater_id='rater_A' AND superseded IS NULL ORDER BY id").fetchall())
    B = dict(c.execute("SELECT file_id, decision FROM rater_decisions WHERE rater_id='rater_B' AND superseded IS NULL ORDER BY id").fetchall())
    common = sorted(set(A) & set(B) & (set(ids) if ids else set(A)))
    return [(i, A[i], B[i]) for i in common if A[i] in LABELS and B[i] in LABELS]


def kappa(p):
    n = len(p)
    po = sum(a == b for _, a, b in p) / n
    ca, cb = Counter(a for _, a, _ in p), Counter(b for _, _, b in p)
    pe = sum(ca[k] * cb[k] for k in set(ca) | set(cb)) / (n * n)
    return po, (po - pe) / (1 - pe) if pe < 1 else 1.0


def cmd_kappa(a):
    c = connect()
    p = pairs(c, read_ids(a.ids) if a.ids else None)
    if not p:
        sys.exit("No files rated by both rater_A and rater_B yet.")
    po, k = kappa(p)
    print(f"Files rated by both: {len(p)}")
    print(f"Percent agreement  : {po*100:.1f}%")
    print(f"Cohen's Kappa (Y/N/U): {k:.3f}   {'meets 0.80 target' if k >= 0.80 else 'BELOW 0.80 target'}")
    p2 = [(i, 'Y' if x == 'Y' else 'notY', 'Y' if y == 'Y' else 'notY') for i, x, y in p]
    print(f"Cohen's Kappa (Y vs not Y): {kappa(p2)[1]:.3f}")
    print("\nrows = rater_A, columns = rater_B")
    m = Counter((x, y) for _, x, y in p)
    print("      " + "".join(f"{l:>6}" for l in LABELS))
    for x in LABELS:
        print(f"{x:>6}" + "".join(f"{m[(x, y)]:>6}" for y in LABELS))


def cmd_disagree(a):
    c = connect()
    p = [t for t in pairs(c, read_ids(a.ids) if a.ids else None) if t[1] != t[2]]
    with open(a.out, "w", newline="") as f:
        w = csv.writer(f); w.writerow(["file_id", "repo_name", "file_path", "rater_A", "rater_B", "final_label", "reason"])
        for fid, x, y in p:
            repo, path = c.execute("SELECT repo_name, file_path FROM raw_files WHERE id=?", (fid,)).fetchone()
            w.writerow([fid, repo, path, x, y, "", ""])
    print(f"{len(p)} disagreements written to {a.out}. Fill final_label (Y/N/U) and reason after discussing.")


def cmd_finalize(a):
    c = connect()
    resolved = {}
    if a.resolved:
        with open(a.resolved) as f:
            for r in csv.DictReader(f):
                lab = r["final_label"].strip().upper()
                if lab not in LABELS:
                    sys.exit(f"file {r['file_id']} has no final_label (Y/N/U) in {a.resolved}. Fill every row first.")
                resolved[int(r["file_id"])] = lab
    A = dict(c.execute("SELECT file_id, decision FROM rater_decisions WHERE rater_id='rater_A' AND superseded IS NULL ORDER BY id").fetchall())
    B = dict(c.execute("SELECT file_id, decision FROM rater_decisions WHERE rater_id='rater_B' AND superseded IS NULL ORDER BY id").fetchall())
    require_tables(c, "final_labels")
    # final_labels is derived entirely from rater_decisions plus the resolved CSV,
    # so it is rebuilt in full (inside this transaction; rolled back on any error).
    c.execute("DELETE FROM final_labels")
    src = Counter(); unresolved = []
    for fid, b in B.items():
        if fid in A and A[fid] != b:
            if fid not in resolved:
                unresolved.append(fid); continue
            lab, s = resolved[fid], "resolved_by_discussion"
        elif fid in A:
            lab, s = b, "both_raters_agree"
        else:
            lab, s = b, "rater_B_only"
        c.execute("INSERT INTO final_labels VALUES (?,?,?)", (fid, lab, s)); src[s] += 1
    if unresolved:
        c.rollback(); sys.exit(f"{len(unresolved)} disagreements have no final_label. Run disagreements, fill them, retry.")
    c.commit()
    print("final_labels written:", dict(src))


def cmd_exclude(a):
    c = connect()
    require_tables(c, "corpus_exclusions")
    n = 0
    with open(a.csv) as f:
        for r in csv.DictReader(f):
            c.execute("INSERT INTO corpus_exclusions (file_id, reason) VALUES (?,?) "
                      "ON CONFLICT(file_id) DO UPDATE SET reason=excluded.reason",
                      (int(r["file_id"]), r["reason"])); n += 1
    c.commit()
    print(f"{n} files marked as excluded:", dict(c.execute("SELECT reason, COUNT(*) FROM corpus_exclusions GROUP BY 1").fetchall()))
    for reason, text in EXCLUSION_REASONS.items():
        print(f"  reason '{reason}': {text}")


def cmd_summary(a):
    c = connect()
    have_final = c.execute("SELECT COUNT(*) FROM sqlite_master WHERE name='final_labels'").fetchone()[0]
    if have_final:
        q = "SELECT f.file_id, f.label, r.language, r.ai_tool FROM final_labels f JOIN raw_files r ON r.id=f.file_id"
        print("Source: final_labels")
    else:
        q = ("SELECT d.file_id, d.decision, r.language, r.ai_tool FROM rater_decisions d JOIN raw_files r ON r.id=d.file_id "
             "WHERE d.rater_id='rater_B' AND d.superseded IS NULL")
        print("Source: rater_B (final_labels not built yet)")
    rows = c.execute(q).fetchall()
    excl = set()
    if c.execute("SELECT COUNT(*) FROM sqlite_master WHERE name='corpus_exclusions'").fetchone()[0]:
        excl = {r[0] for r in c.execute("SELECT file_id FROM corpus_exclusions")}
    rows = [r for r in rows if r[0] not in excl]
    part = set(read_ids(a.partial)) if a.partial else set()
    print(f"Files after exclusions: {len(rows)} ({len(excl)} excluded)")
    for name, idx in (("language", 2), ("model", 3)):
        print(f"\nBy {name}:  {'Y':>6}{'N':>6}{'U':>6}{'total':>7}")
        for key in sorted({r[idx] for r in rows}):
            cnt = Counter(r[1] for r in rows if r[idx] == key)
            print(f"  {key:<12}{cnt['Y']:>6}{cnt['N']:>6}{cnt['U']:>6}{sum(cnt.values()):>7}")
    tot = Counter(r[1] for r in rows)
    print(f"\nTOTAL: Y {tot['Y']}  N {tot['N']}  U {tot['U']}")
    if part:
        yp = sum(1 for r in rows if r[1] == 'Y' and r[0] in part)
        print(f"Y files where AI wrote only part of a larger file (flagged): {yp} of {tot['Y']}")


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    s = p.add_subparsers(dest="cmd", required=True)
    r = s.add_parser("rate"); r.add_argument("--rater", required=True); r.add_argument("--ids", required=True); r.add_argument("--recheck", action="store_true"); r.set_defaults(f=cmd_rate)
    r = s.add_parser("sample"); r.add_argument("--n", type=int, default=600); r.add_argument("--seed", type=int, default=42); r.add_argument("--exclude"); r.add_argument("--out", default="sample_ids.txt"); r.set_defaults(f=cmd_sample)
    r = s.add_parser("export"); r.add_argument("--rater", required=True); r.add_argument("--out", required=True); r.set_defaults(f=cmd_export)
    r = s.add_parser("import"); r.add_argument("--rater", required=True); r.add_argument("--csv", required=True); r.set_defaults(f=cmd_import)
    r = s.add_parser("kappa"); r.add_argument("--ids"); r.set_defaults(f=cmd_kappa)
    r = s.add_parser("disagreements"); r.add_argument("--ids"); r.add_argument("--out", default="disagreements.csv"); r.set_defaults(f=cmd_disagree)
    r = s.add_parser("finalize"); r.add_argument("--resolved"); r.set_defaults(f=cmd_finalize)
    r = s.add_parser("exclude"); r.add_argument("--csv", required=True); r.set_defaults(f=cmd_exclude)
    r = s.add_parser("summary"); r.add_argument("--partial"); r.set_defaults(f=cmd_summary)
    r = s.add_parser("scope"); r.add_argument("--rater", required=True); r.add_argument("--ids"); r.add_argument("--all-batches", action="store_true"); r.set_defaults(f=cmd_scope)
    a = p.parse_args(); a.f(a)


if __name__ == "__main__":
    main()
