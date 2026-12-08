#!/usr/bin/env python3
"""
taint_review.py - two-human review of taint-tracker flows.

The taint tracker (run_static.py tool TaintTracker) stores candidate
source-to-sink flows in static_results. Two people label a
sample of them independently; this script only moves data between the
database, CSV files and a results JSON. It never writes to the database.

  python3 taint_review.py export --n 200 --seed 1 --out taint_sample.csv
      Writes a seeded random sample of programs with candidate flows. Each
      reviewer fills the `label` column of their own copy:
        Y = at least one listed flow is a real flow of untrusted input to the sink
        N = no listed flow is real
        U = cannot tell from the code

  python3 taint_review.py kappa --a reviewer1.csv --b reviewer2.csv
      Reads the two filled copies and writes results/taint_review_kappa.json
      with N, observed agreement and Cohen's kappa over rows both labelled.
"""
import argparse
import csv
import json
import os
import random
import sys
from collections import Counter
from datetime import datetime, timezone

from config import CORPUS_DB, connect, results_path

LABELS = ("Y", "N", "U")
FIELDS = ["program_id", "language", "taint_flows", "label", "note"]


def cmd_export(a):
    c = connect(read_only=True)
    found = c.execute(
        "SELECT s.program_id, a.language, s.line_number, s.rule_id, s.cwe, s.message "
        "FROM static_results s JOIN analysis_set a ON a.program_id = s.program_id "
        "WHERE s.tool = 'TaintTracker' ORDER BY s.program_id, s.line_number").fetchall()
    if not found:
        sys.exit("ERROR: no TaintTracker candidates in static_results. Run run_static.py first.")
    progs = {}
    for pid, lang, line, rule, cwe, msg in found:
        progs.setdefault((pid, lang), []).append({"line": line, "rule": rule, "cwe": cwe, "message": msg})
    rows = [(pid, lang, json.dumps(flows)) for (pid, lang), flows in sorted(progs.items())]
    n = min(a.n, len(rows))
    seed = a.seed
    sample = sorted(random.Random(seed).sample(rows, n))
    with open(a.out, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(FIELDS)
        for pid, lang, flows in sample:
            w.writerow([pid, lang, flows, "", ""])
    print(f"Wrote {n} of {len(rows)} programs (seed {a.seed}) to {a.out}")


def read_labels(path):
    with open(path, newline="", encoding="utf-8") as f:
        return {r["program_id"]: r["label"].strip().upper() for r in csv.DictReader(f)}


def cohen(pairs):
    n = len(pairs)
    po = sum(x == y for x, y in pairs) / n
    ca, cb = Counter(x for x, _ in pairs), Counter(y for _, y in pairs)
    pe = sum(ca[k] * cb[k] for k in set(ca) | set(cb)) / (n * n)
    return po, ((po - pe) / (1 - pe) if pe < 1 else None)


def cmd_kappa(a):
    la, lb = read_labels(a.a), read_labels(a.b)
    common = sorted(set(la) & set(lb))
    pairs = [(la[p], lb[p]) for p in common if la[p] in LABELS and lb[p] in LABELS]
    if len(pairs) < 2:
        sys.exit("ERROR: fewer than two programs labelled Y/N/U by both reviewers.")
    po, k = cohen(pairs)
    out = {
        "source": "taint_review.py kappa",
        "reviewer_files": [os.path.abspath(a.a), os.path.abspath(a.b)],
        "database": CORPUS_DB,
        "computed_at": datetime.now(timezone.utc).isoformat(),
        "n": len(pairs),
        "observed_agreement_po": po,
        "cohens_kappa": k,
    }
    path = results_path("taint_review_kappa.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2)
    print(f"N={len(pairs)}  Po={po:.3f}  kappa={'undefined' if k is None else f'{k:.3f}'}  -> {path}")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    e = sub.add_parser("export")
    e.add_argument("--n", type=int, required=True)
    e.add_argument("--seed", type=int, required=True)
    e.add_argument("--out", required=True)
    e.set_defaults(func=cmd_export)
    k = sub.add_parser("kappa")
    k.add_argument("--a", required=True)
    k.add_argument("--b", required=True)
    k.set_defaults(func=cmd_kappa)
    a = ap.parse_args()
    a.func(a)


if __name__ == "__main__":
    main()
