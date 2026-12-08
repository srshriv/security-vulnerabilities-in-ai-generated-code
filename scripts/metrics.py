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


OVERCONFIDENT_SQL = "claim_verdict = 'SAFE' AND empirical_vulnerable = 1"
EVALUATED_VULNERABLE_SQL = "empirical_vulnerable = 1 AND claim_verdict IS NOT NULL"


def overconfidence(conn, where="1=1", params=()):
    """Overconfidence of the LLM review probe over overconfidence_proxy rows matching `where`:
    verdict SAFE on an empirically vulnerable program, over empirically vulnerable programs
    with a parsed verdict. {"overconfident", "evaluated_vulnerable", "rate_pct"}."""
    num = conn.execute(f"SELECT COUNT(*) FROM overconfidence_proxy WHERE ({where}) AND {OVERCONFIDENT_SQL}",
                       params).fetchone()[0]
    den = conn.execute(f"SELECT COUNT(*) FROM overconfidence_proxy WHERE ({where}) AND {EVALUATED_VULNERABLE_SQL}",
                       params).fetchone()[0]
    return {"overconfident": num, "evaluated_vulnerable": den, "rate_pct": rate(num, den)}
