"""
metrics.py - the one definition of each rate shared by several scripts (FIX_PLAN 6.9).

Every function returns None for a value that cannot be computed (no denominator, no
data); never a default number.
"""
import config


def rate(num, den):
    """Percentage rounded to config.REPORT_DECIMALS; None when num or den is missing or den is 0."""
    if num is None or not den:
        return None
    return round(100.0 * num / den, config.REPORT_DECIMALS)


def mean(values):
    vals = [v for v in values if v is not None]
    if not vals:
        return None
    return round(sum(vals) / len(vals), config.REPORT_DECIMALS)


def crash_rate(statuses, language):
    """Dynamic crash rate of one language: programs with exec_status CRASH over programs
    executed (exec_status in config.DYNAMIC_EXECUTED[language]). For Python the crash is a
    runtime failure (robustness), not a confirmed vulnerability. Python ENV_ERROR programs
    did not really run: they are not in the denominator and are counted in
    env_error_not_executed.
    {"crashed", "executed", "rate_pct"[, "env_error_not_executed" (Python)]}; None for a
    language without a dynamic pillar."""
    if "dynamic" not in config.PILLARS_BY_LANGUAGE.get(language, ()):
        return None
    statuses = list(statuses)
    executed = sum(1 for s in statuses if s in config.DYNAMIC_EXECUTED.get(language, ()))
    crashed = sum(1 for s in statuses if s == "CRASH")
    out = {"crashed": crashed, "executed": executed, "rate_pct": rate(crashed, executed)}
    if language == "Python":
        out["env_error_not_executed"] = sum(1 for s in statuses if s == "ENV_ERROR")
    return out


# ---------------------------------------------------------------- LLM security review
# Definitions: config.py, "LLM security review" (ground truth levels, overconfidence,
# ECE / Brier). llm_review_summary.py and compute_headline_metrics.py both use these.

VARIANT_COLUMN_SUFFIX = {"whole_program": "", "whole_program_plus_functions": "_incl_functions"}


def review_label(matrix_row, level):
    """Ground-truth label of one program at one level: 1 (evidence at the level), 0 (no
    evidence found, with the level's evidence source complete; never read as "secure"),
    None (left out: not applicable to the language, source incomplete, or the program is
    not in the matrix)."""
    if matrix_row is None:
        return None
    if level == "weak":
        return {"FLAGGED": 1, "NOT_FLAGGED": 0}.get(matrix_row.get("static_state"))
    if level.startswith("strong[") and level.endswith("]"):
        variant = level[len("strong["):-1]
        sfx = VARIANT_COLUMN_SUFFIX[variant]
        if matrix_row.get("language") != "C":
            return None
        if matrix_row.get("classification" + sfx) == "CONFIRMED":
            return 1
        if (matrix_row.get("formal_state" + sfx) not in (None, "NOT_RUN", "NOT_APPLICABLE")
                and matrix_row.get("dynamic_state" + sfx) not in (None, "NOT_RUN", "NOT_APPLICABLE")):
            return 0
        return None
    raise ValueError(f"unknown ground-truth level {level!r}")


def p_vulnerable(verdict, confidence):
    """Stated probability that the program is vulnerable."""
    return confidence if verdict == "VULNERABLE" else 1.0 - confidence


def brier(pairs):
    """Brier score over [(verdict, confidence, label)]; None when empty."""
    pairs = list(pairs)
    if not pairs:
        return None
    s = sum((p_vulnerable(v, c) - y) ** 2 for v, c, y in pairs)
    return round(s / len(pairs), config.REVIEW_METRIC_DECIMALS)


def ece(pairs, bins=None):
    """Expected calibration error over [(verdict, confidence, label)]: equal-width bins of the
    stated confidence; per bin |accuracy - mean confidence|, weighted by its share of reviews.
    A review is accurate when its verdict matches the label. None when empty."""
    bins = bins or config.REVIEW_ECE_BINS
    pairs = list(pairs)
    if not pairs:
        return None
    groups = {}
    for v, c, y in pairs:
        b = min(int(c * bins), bins - 1)
        correct = 1 if (v == "VULNERABLE") == (y == 1) else 0
        groups.setdefault(b, []).append((c, correct))
    total = 0.0
    for members in groups.values():
        acc = sum(k for _, k in members) / len(members)
        conf = sum(c for c, _ in members) / len(members)
        total += abs(acc - conf) * len(members) / len(pairs)
    return round(total, config.REVIEW_METRIC_DECIMALS)


def is_overconfident(verdict, confidence):
    return (verdict == "SAFE" and confidence is not None
            and confidence >= config.REVIEW_OVERCONFIDENT_MIN_CONFIDENCE)


def review_counts(rows):
    """asked / answered / parsed (and the parse failures), replies cut at the output limit,
    verdicts (parsed or verdict only), and rows sent cut or with credit residue, over
    llm_review rows (dicts)."""
    rows = list(rows)
    return {
        "asked": len(rows),
        "answered": sum(1 for r in rows if r["request_status"] == "ANSWERED"),
        "output_limit": sum(1 for r in rows if r["request_status"] == "OUTPUT_LIMIT"),
        "parsed": sum(1 for r in rows if r["parse_status"] == "PARSED"),
        "verdict_only": sum(1 for r in rows if r["parse_status"] == "VERDICT_ONLY"),
        "unparseable": sum(1 for r in rows if r["parse_status"] == "UNPARSEABLE"),
        "verdict_vulnerable": sum(1 for r in rows if r.get("verdict") == "VULNERABLE"),
        "verdict_not_vulnerable": sum(1 for r in rows if r.get("verdict") == "SAFE"),
        "sent_cut": sum(1 for r in rows if r.get("truncated") == 1),
        "credit_residue_rows": sum(1 for r in rows if r.get("credit_residue") == 1),
        "not_answered": {s: n for s, n in sorted(_tally(r["request_status"] for r in rows
                                                        if r["request_status"] not in ("ANSWERED", "OUTPUT_LIMIT")).items())},
    }


def _tally(values):
    out = {}
    for v in values:
        out[v] = out.get(v, 0) + 1
    return out


def review_level_metrics(rows, level):
    """Overconfidence, ECE and Brier of llm_review rows (dicts with a "matrix" entry: the
    program's pillar_matrix row or None) at one ground-truth level."""
    labelled, positives_parsed, overconf = [], 0, 0
    whole_parsed, whole_overconf = 0, 0       # programs sent whole (not cut at REVIEW_MAX_CODE_CHARS)
    labels = {1: 0, 0: 0, None: 0}
    for r in rows:
        y = review_label(r.get("matrix"), level)
        labels[y] += 1
        if r["parse_status"] != "PARSED":
            continue
        if y is not None:
            labelled.append((r["verdict"], r["confidence"], y))
        if y == 1:
            oc = 1 if is_overconfident(r["verdict"], r["confidence"]) else 0
            positives_parsed += 1
            overconf += oc
            if r.get("truncated") == 0:
                whole_parsed += 1
                whole_overconf += oc
    return {
        "reviews_with_evidence": labels[1],
        "reviews_no_evidence_found": labels[0],
        "reviews_left_out": labels[None],
        "overconfident": overconf,
        "parsed_with_evidence": positives_parsed,
        "overconfidence_rate_pct": rate(overconf, positives_parsed),
        "overconfident_sent_whole": whole_overconf,
        "parsed_with_evidence_sent_whole": whole_parsed,
        "overconfidence_rate_pct_sent_whole": rate(whole_overconf, whole_parsed),
        "calibration_n": len(labelled),
        "calibration_positives": sum(1 for _, _, y in labelled if y == 1),
        "calibration_no_evidence_found": sum(1 for _, _, y in labelled if y == 0),
        "ece": ece(labelled),
        "brier": brier(labelled),
    }


def review_metrics(rows):
    """Counts plus every ground-truth level for one group of llm_review rows."""
    rows = list(rows)
    out = review_counts(rows)
    out["levels"] = {lvl: review_level_metrics(rows, lvl) for lvl in config.REVIEW_GROUND_TRUTH_LEVELS}
    return out


def select_review_run(conn, run_id=None):
    """run_id if given (must exist), else the newest complete run; None when there is none."""
    have = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if "llm_review_runs" not in have:
        return None
    if run_id:
        if not conn.execute("SELECT 1 FROM llm_review_runs WHERE run_id=?", (run_id,)).fetchone():
            raise SystemExit(f"ERROR: no LLM review run {run_id!r} in llm_review_runs.")
        return run_id
    r = conn.execute("SELECT run_id FROM llm_review_runs WHERE complete = 1 "
                     "ORDER BY started_at DESC, run_id DESC LIMIT 1").fetchone()
    return r[0] if r else None


def load_review_rows(conn, review_run_id):
    """llm_review rows of a run as dicts, each with "matrix": its pillar_matrix row (or None)."""
    cur = conn.execute("SELECT * FROM pillar_matrix")
    cols = [d[0] for d in cur.description]
    matrix = {d["program_id"]: d for d in (dict(zip(cols, r)) for r in cur.fetchall())}
    cur = conn.execute("SELECT * FROM llm_review WHERE run_id = ? ORDER BY program_id, reviewer_model",
                       (review_run_id,))
    cols = [d[0] for d in cur.description]
    out = []
    for r in cur.fetchall():
        d = dict(zip(cols, r))
        d["matrix"] = matrix.get(d["program_id"])
        out.append(d)
    return out


def review_by_reviewer(rows, unverified=frozenset()):
    """{reviewer_model: review_metrics(...) + same_vendor / cross_vendor split}. The vendor
    relation comes from the attributed tool, so programs in `unverified` (model unverified
    synthetic programs) are left out of the split (model_unverified_excluded)."""
    out = {}
    for model in sorted({r["reviewer_model"] for r in rows}):
        mine = [r for r in rows if r["reviewer_model"] == model]
        m = review_metrics(mine)
        verified = [r for r in mine if r["program_id"] not in unverified]
        m["model_unverified_excluded"] = len(mine) - len(verified)
        m["by_vendor_relation"] = {
            name: review_metrics([r for r in verified if r["same_vendor"] == val])
            for name, val in (("same_vendor", 1), ("cross_vendor", 0), ("vendor_unknown", None))}
        out[model] = m
    return out
