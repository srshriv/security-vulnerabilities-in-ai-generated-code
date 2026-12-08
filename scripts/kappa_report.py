"""
kappa_report.py
---------------
Reports inter-rater agreement computed only from stored human ratings:

  1. Corpus attribution (Y/N/U): rater_A vs rater_B rows in rater_decisions.
  2. Static finding spot-check: no human-rating store exists yet -> NOT DONE.
  3. Taint review: results/taint_review_kappa.json written by taint_review.py.
  4. Crash categorisation: no human-rating store exists yet -> NOT DONE.

A score that cannot be computed from human data is reported as NOT DONE; no
number is ever filled in. Writes results/kappa_report.csv.

  python3 kappa_report.py [--ids sample_ids.txt]
"""

import argparse
import csv
import json
import os

from attrib import kappa as attrib_kappa, pairs as attrib_pairs, read_ids
from config import connect, results_path

NOT_DONE = "NOT DONE"


def attribution_kappa(conn, ids=None):
    p = attrib_pairs(conn, ids)
    if len(p) < 2:
        return None
    po, k = attrib_kappa(p)
    return {"n": len(p), "po": po, "kappa": k}


def taint_kappa():
    path = results_path("taint_review_kappa.json", make_dirs=False)
    if not os.path.exists(path):
        return None
    with open(path, encoding="utf-8") as f:
        d = json.load(f)
    if d.get("source") != "taint_review.py kappa" or d.get("cohens_kappa") is None:
        return None
    return {"n": d["n"], "po": d["observed_agreement_po"], "kappa": d["cohens_kappa"]}


def generate_kappa_report(ids=None):
    conn = connect()
    rows = [
        ("Kappa_1_Corpus_Attribution", "AI-attribution label (Y/N/U), rater_A vs rater_B",
         attribution_kappa(conn, ids)),
        ("Kappa_2_Static_SpotCheck", "Static finding spot-check", None),
        ("Kappa_3_Taint_Review", "Taint-flow review (taint_review.py)", taint_kappa()),
        ("Kappa_4_Crash_Categorization", "Crash categorisation", None),
    ]
    conn.close()

    csv_path = results_path("kappa_report.csv")
    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["Evaluation_Stage", "Description", "Sample_Size_N",
                    "Observed_Agreement_Po", "Cohens_Kappa", "Status"])
        for name, desc, r in rows:
            if r is None:
                w.writerow([name, desc, "", "", "", NOT_DONE])
            else:
                w.writerow([name, desc, r["n"], f"{r['po']:.4f}", f"{r['kappa']:.4f}", "OK"])

    print("COHEN'S KAPPA (from stored human ratings only)")
    for name, _, r in rows:
        if r is None:
            print(f"  {name:<30}: {NOT_DONE}")
        else:
            print(f"  {name:<30}: kappa = {r['kappa']:.4f}  Po = {r['po']*100:.1f}%  N = {r['n']}")
    print(f"Saved to {csv_path}")
    return rows


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Kappa report from human ratings")
    ap.add_argument("--ids", help="restrict attribution kappa to these raw_files ids (one per line)")
    a = ap.parse_args()
    generate_kappa_report(read_ids(a.ids) if a.ids else None)
