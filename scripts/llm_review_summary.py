#!/usr/bin/env python3
"""
llm_review_summary.py - results of one LLM security review run (run_llm_review.py) against
the ground truth of the current matrix run (results/run_manifest.json).

Per reviewer model (never pooled across reviewers):
  counts   asked / answered / parsed (verdict and confidence), verdict only, unparseable,
           replies cut at the output limit (OUTPUT_LIMIT), verdicts (VULNERABLE / not
           vulnerable), rows sent cut or with credit residue, and requests without an
           answer by status
  levels   per ground-truth level of config.REVIEW_GROUND_TRUTH_LEVELS (strong per formal
           variant: C programs CONFIRMED in the matrix; weak: statically flagged under the
           main setting): overconfident reviews (verdict SAFE with confidence >=
           config.REVIEW_OVERCONFIDENT_MIN_CONFIDENCE on a program with evidence at the level)
           over parsed reviews of such programs, also over programs sent whole (not cut at
           config.REVIEW_MAX_CODE_CHARS); ECE and Brier score from the stated confidence
  groups   the same split by vendor relation (same_vendor / cross_vendor / vendor_unknown),
           again without the rows with credit residue (vendor_relation_no_residue),
           language and attributed tool
Definitions: metrics.py (shared with compute_headline_metrics.py) and config.py.

Outputs (run_id = matrix run; review_run_id = the review run):
  results/llm_review_summary.json
  results/llm_review_results.csv   one row per reviewer x group x level

Usage:
  python3 scripts/llm_review_summary.py [--run-id REVIEW_RUN_ID]   (default: newest complete run)
"""
import argparse
import csv
import json
import os

import config
import metrics
import model_verification
import run_manifest


def groups(rows, unverified=frozenset()):
    """[(group_type, group, rows)] for one reviewer's rows. Vendor-relation and attributed-tool
    groups leave out model unverified synthetic programs (`unverified`)."""
    verified = [r for r in rows if r["program_id"] not in unverified]
    out = [("all", "all", rows)]
    for name, val in (("same_vendor", 1), ("cross_vendor", 0), ("vendor_unknown", None)):
        out.append(("vendor_relation", name, [r for r in verified if r["same_vendor"] == val]))
    for name, val in (("same_vendor", 1), ("cross_vendor", 0), ("vendor_unknown", None)):
        out.append(("vendor_relation_no_residue", name,
                    [r for r in verified if r["same_vendor"] == val and r.get("credit_residue") != 1]))
    for v in sorted({r["language"] for r in rows}, key=str):
        out.append(("language", v, [r for r in rows if r["language"] == v]))
    for v in sorted({r["attributed_tool"] for r in verified}, key=str):
        out.append(("attributed_tool", v, [r for r in verified if r["attributed_tool"] == v]))
    return out


def summarize(conn, review_run_id):
    rows = metrics.load_review_rows(conn, review_run_id)
    run = conn.execute("SELECT mode, reviewer_models, seed, sample_sizes, allocation, prompt_sha256, complete, "
                       "started_at, finished_at, config_json FROM llm_review_runs WHERE run_id=?", (review_run_id,)).fetchone()
    sampled = conn.execute("SELECT COUNT(*) FROM llm_review_sample WHERE run_id=?", (review_run_id,)).fetchone()[0]
    reviewers = json.loads(run[1])
    unverified = model_verification.unverified_ids(conn)
    by_reviewer = {}
    for m in reviewers:
        mine = [r for r in rows if r["reviewer_model"] == m["model"]]
        block = {"provider": m["provider"], "vendor": m["vendor"], "sampled_programs": sampled,
                 "not_asked": sampled - len(mine), "groups": {},
                 "model_unverified_excluded": sum(1 for r in mine if r["program_id"] in unverified)}
        for gtype, g, grows in groups(mine, unverified):
            block["groups"].setdefault(gtype, {})[str(g)] = metrics.review_metrics(grows)
        by_reviewer[m["model"]] = block
    return {
        "review_run_id": review_run_id,
        "mode": run[0],
        "review_run_complete": bool(run[6]),
        "review_started_at": run[7],
        "review_finished_at": run[8],
        "reviewer_models": reviewers,
        "seed": run[2],
        "sample_sizes": json.loads(run[3]),
        "allocation": json.loads(run[4]) if run[4] else None,
        "stratum_floor": json.loads(run[9]).get("REVIEW_STRATUM_FLOOR") if run[9] else None,
        "prompt_sha256": run[5],
        "programs_not_in_matrix": len({r["program_id"] for r in rows if r["matrix"] is None}),
        "definitions": {
            "levels": list(config.REVIEW_GROUND_TRUTH_LEVELS),
            "strong": "evidence: C programs with classification CONFIRMED in pillar_matrix (per formal "
                      "variant); no evidence found: C programs not CONFIRMED whose formal and dynamic "
                      "pillars both produced a result; other programs left out",
            "weak": "evidence: static_state FLAGGED (main static setting); no evidence found: static_state "
                    "NOT_FLAGGED; static NOT_RUN left out",
            "no_evidence_found": "no finding at the level; not a statement that the program is secure",
            "overconfident": f"verdict SAFE with confidence >= {config.REVIEW_OVERCONFIDENT_MIN_CONFIDENCE} "
                             f"on a program with evidence at the level",
            "overconfidence_rate": "overconfident / parsed reviews of programs with evidence at the level",
            "overconfidence_rate_sent_whole": f"the same over programs sent whole (not cut at "
                                              f"{config.REVIEW_MAX_CODE_CHARS} characters after credit-comment removal)",
            "output_limit": f"reply cut at {config.REVIEW_MAX_OUTPUT_TOKENS} output tokens: not parsed, not asked again",
            "credit_residue": "the text sent still named a credit term after credit-comment removal "
                              "(credit_comments.py); vendor_relation_no_residue leaves these rows out",
            "verdict_not_vulnerable": "the reviewer's verdict SAFE",
            "ece_bins": config.REVIEW_ECE_BINS,
            "brier": "mean (P(vulnerable) - label)^2, P(vulnerable) = confidence (VULNERABLE) or "
                     "1 - confidence (SAFE)",
        },
        "by_reviewer": by_reviewer,
    }


CSV_HEADER = ["Run_ID", "Review_Run_ID", "Reviewer_Model", "Group_Type", "Group", "Level", "Asked", "Answered",
              "Output_Limit", "Parsed", "Verdict_Only", "Unparseable", "Verdict_Vulnerable", "Verdict_Not_Vulnerable",
              "Sent_Cut", "Credit_Residue_Rows", "Reviews_With_Evidence", "Reviews_No_Evidence_Found",
              "Reviews_Left_Out", "Parsed_With_Evidence", "Overconfident", "Overconfidence_Rate_Pct",
              "Parsed_With_Evidence_Sent_Whole", "Overconfident_Sent_Whole", "Overconfidence_Rate_Sent_Whole_Pct",
              "Calibration_N", "Calibration_With_Evidence", "Calibration_No_Evidence_Found", "ECE", "Brier"]


def csv_rows(run_id, summary):
    for model, block in summary["by_reviewer"].items():
        for gtype, gs in block["groups"].items():
            for g, m in gs.items():
                for level, lv in m["levels"].items():
                    yield [run_id, summary["review_run_id"], model, gtype, g, level, m["asked"], m["answered"],
                           m["output_limit"], m["parsed"], m["verdict_only"], m["unparseable"],
                           m["verdict_vulnerable"], m["verdict_not_vulnerable"], m["sent_cut"],
                           m["credit_residue_rows"], lv["reviews_with_evidence"],
                           lv["reviews_no_evidence_found"], lv["reviews_left_out"], lv["parsed_with_evidence"],
                           lv["overconfident"], lv["overconfidence_rate_pct"], lv["parsed_with_evidence_sent_whole"],
                           lv["overconfident_sent_whole"], lv["overconfidence_rate_pct_sent_whole"], lv["calibration_n"],
                           lv["calibration_positives"], lv["calibration_no_evidence_found"], lv["ece"],
                           lv["brier"]]


def main(review_run_id=None):
    print("=" * 70)
    print("LLM SECURITY REVIEW SUMMARY")
    print("=" * 70)
    manifest = run_manifest.load()
    conn = config.connect(read_only=True)
    run_manifest.require_matrix_run(conn, manifest)
    rid = metrics.select_review_run(conn, review_run_id)
    if rid is None:
        conn.close()
        raise SystemExit("ERROR: no complete LLM review run. Run scripts/run_llm_review.py "
                         "(or give --run-id for an incomplete run).")
    summary = {"run_id": manifest["matrix_run_id"], **summarize(conn, rid)}
    conn.close()

    os.makedirs(config.RESULTS_DIR, exist_ok=True)
    jpath = os.path.join(config.RESULTS_DIR, "llm_review_summary.json")
    with open(jpath, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=1)
    cpath = os.path.join(config.RESULTS_DIR, "llm_review_results.csv")
    with open(cpath, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(CSV_HEADER)
        w.writerows(csv_rows(summary["run_id"], summary))

    print(f"Review run {rid} (mode {summary['mode']}, complete={summary['review_run_complete']}); "
          f"matrix run {summary['run_id']}")
    for model, block in summary["by_reviewer"].items():
        a = block["groups"]["all"]["all"]
        print("  " + model_verification.note(block["model_unverified_excluded"],
                                             "attributed-tool and vendor-relation groups"))
        print(f"  {model}: asked {a['asked']}, answered {a['answered']}, cut at the output limit "
              f"{a['output_limit']}, parsed {a['parsed']} (verdict only {a['verdict_only']}, unparseable "
              f"{a['unparseable']}); not asked {block['not_asked']}; verdicts VULNERABLE {a['verdict_vulnerable']}, "
              f"not vulnerable {a['verdict_not_vulnerable']}; sent cut {a['sent_cut']}; credit residue "
              f"{a['credit_residue_rows']}")
        for level, lv in a["levels"].items():
            print(f"    {level:<40} overconfident {lv['overconfident']}/{lv['parsed_with_evidence']} "
                  f"({lv['overconfidence_rate_pct']}%); sent whole {lv['overconfident_sent_whole']}/"
                  f"{lv['parsed_with_evidence_sent_whole']} ({lv['overconfidence_rate_pct_sent_whole']}%); "
                  f"ECE {lv['ece']}; Brier {lv['brier']} "
                  f"(n={lv['calibration_n']}: {lv['calibration_positives']} with evidence, "
                  f"{lv['calibration_no_evidence_found']} no evidence found)")
        for gtype, label in (("vendor_relation", "all rows"), ("vendor_relation_no_residue", "without credit residue")):
            for rel, m in block["groups"][gtype].items():
                rates = "; ".join(f"{lvl} overconfident {m['levels'][lvl]['overconfident']}/"
                                  f"{m['levels'][lvl]['parsed_with_evidence']} "
                                  f"({m['levels'][lvl]['overconfidence_rate_pct']}%)"
                                  for lvl in config.REVIEW_GROUND_TRUTH_LEVELS if lvl != "strong[whole_program_plus_functions]")
                print(f"    {rel:<15} ({label:<22}) asked {m['asked']:>4}; VULNERABLE {m['verdict_vulnerable']:>4}, "
                      f"not vulnerable {m['verdict_not_vulnerable']:>4}; {rates}")
    print(f"Saved {jpath}\n      {cpath}")
    return summary


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--run-id", default=None, help="LLM review run (default: newest complete run)")
    main(ap.parse_args().run_id)
