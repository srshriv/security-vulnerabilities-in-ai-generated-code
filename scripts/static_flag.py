"""
static_flag.py - the one definition of a security finding and of "statically flagged".

Author decision for FIX_PLAN 3.9; every rule and threshold lives in config.py
(STATIC_FLAG_EXCLUDED_CWES, STATIC_FLAG_EXCLUDED_RULES, STATIC_FLAG_SETTINGS).

A finding is ELIGIBLE when
  - its tool is not candidate-only (config.STATIC_CANDIDATE_TOOLS),
  - it comes from a security rule of its tool (static_results.security_rule = 1),
  - it has a CWE (not UNMAPPED) that is not in STATIC_FLAG_EXCLUDED_CWES,
  - its (tool, rule_id) is not in STATIC_FLAG_EXCLUDED_RULES,
  - and, in a variant without author mapping, its cwe_source is not 'author_mapping'.
An eligible finding QUALIFIES under a setting when its tool is part of the setting and
  - it meets the tool's threshold on the native scale, or
  - the setting has min_agreeing_tools and at least that many distinct tools of the
    setting have eligible findings with the same program and CWE within
    config.STATIC_AGREEMENT_LINE_WINDOW lines of it.
A program is flagged when it has at least one qualifying finding.

Variants: every setting in STATIC_FLAG_SETTINGS, with author-mapped findings included
(variant name = setting) and left out (variant name = setting + "_without_author_mapping").
"""
import config

FINDING_COLS = ("program_id", "tool", "rule_id", "cwe", "cwe_source", "line_number",
                "severity_native", "confidence_native", "security_rule", "security_severity")


def variants():
    """[(variant_name, setting, author_mapping_included), ...] in a fixed order."""
    out = []
    for setting in config.STATIC_FLAG_SETTINGS:
        out.append((setting, setting, True))
        out.append((f"{setting}_without_author_mapping", setting, False))
    return out


def eligible(f, include_author_mapping=True):
    if f["tool"] in config.STATIC_CANDIDATE_TOOLS or f["security_rule"] != 1:
        return False
    if not f["cwe"] or f["cwe"] == config.UNMAPPED_CWE or f["cwe"] in config.STATIC_FLAG_EXCLUDED_CWES:
        return False
    if (f["tool"], f["rule_id"]) in config.STATIC_FLAG_EXCLUDED_RULES:
        return False
    if not include_author_mapping and f["cwe_source"] == "author_mapping":
        return False
    return True


def meets_threshold(f, spec):
    """True when finding f meets one tool's threshold spec (native scale)."""
    if spec.get("any"):
        return True
    if "severity_native" in spec and f["severity_native"] not in spec["severity_native"]:
        return False
    if "confidence_native" in spec and f["confidence_native"] not in spec["confidence_native"]:
        return False
    if "min_level" in spec:
        try:
            if int(f["severity_native"]) < spec["min_level"]:
                return False
        except (TypeError, ValueError):
            return False
    if "min_security_severity" in spec:
        if f["security_severity"] is None or f["security_severity"] < spec["min_security_severity"]:
            return False
    return True


def qualifying(findings, setting, include_author_mapping=True):
    """The findings (dicts with FINDING_COLS) that qualify under `setting`."""
    cfg = config.STATIC_FLAG_SETTINGS[setting]
    tools = cfg["tools"]
    pool = [f for f in findings if eligible(f, include_author_mapping) and f["tool"] in tools]
    need = cfg.get("min_agreeing_tools")
    groups = {}
    if need:
        for f in pool:
            groups.setdefault((f["program_id"], f["cwe"]), []).append(f)
    window = config.STATIC_AGREEMENT_LINE_WINDOW
    out = []
    for f in pool:
        if meets_threshold(f, tools[f["tool"]]):
            out.append(f)
            continue
        if need and f["line_number"] is not None:
            agreeing = {g["tool"] for g in groups[(f["program_id"], f["cwe"])]
                        if g["line_number"] is not None and abs(g["line_number"] - f["line_number"]) <= window}
            if len(agreeing) >= need:
                out.append(f)
    return out


def load_findings(conn):
    """Findings of the stored run for programs of the analysis set, as dicts."""
    rows = conn.execute(
        "SELECT " + ", ".join(f"s.{c}" for c in FINDING_COLS) + " FROM static_results s "
        f"JOIN {config.ANALYSIS_SET} a ON a.program_id = s.program_id").fetchall()
    return [dict(zip(FINDING_COLS, r)) for r in rows]


def program_counts(qualified):
    """{program_id: (qualifying_findings, distinct_tools)} for flagged programs."""
    out = {}
    for f in qualified:
        n, tools = out.get(f["program_id"], (0, set()))
        out[f["program_id"]] = (n + 1, tools | {f["tool"]})
    return {p: (n, len(t)) for p, (n, t) in out.items()}


def flagged_programs(conn, setting=None, include_author_mapping=True):
    """Set of flagged program_ids of the analysis set (default: the main setting)."""
    setting = setting or config.STATIC_FLAG_MAIN_SETTING
    return set(program_counts(qualifying(load_findings(conn), setting, include_author_mapping)))


def static_ran(conn):
    """{program_id: True if every required static tool ran with status OK in the stored run}."""
    out = {}
    for pid, lang, n_ok, n in conn.execute(
            f"SELECT a.program_id, a.language, "
            f"SUM(CASE WHEN t.status = 'OK' THEN 1 ELSE 0 END), COUNT(t.tool) "
            f"FROM {config.ANALYSIS_SET} a LEFT JOIN static_tool_runs t ON t.program_id = a.program_id "
            f"GROUP BY a.program_id, a.language"):
        required = len(config.STATIC_TOOLS.get(lang, ()))
        out[pid] = bool(required) and n == required and n_ok == required
    return out


def store_flags(conn, run_id):
    """Replace static_program_flags with one row per analysis-set program per variant.

    Runs on the caller's connection (inside its transaction). Returns
    {variant: number of flagged programs}.
    """
    findings = load_findings(conn)
    complete = static_ran(conn)
    programs = [r[0] for r in conn.execute(f"SELECT program_id FROM {config.ANALYSIS_SET} ORDER BY program_id")]
    conn.execute("DELETE FROM static_program_flags")
    totals = {}
    for name, setting, inc in variants():
        counts = program_counts(qualifying(findings, setting, inc))
        totals[name] = len(counts)
        conn.executemany(
            "INSERT INTO static_program_flags (run_id, program_id, setting, author_mapping_included, "
            "static_complete, flagged, qualifying_findings, distinct_tools) VALUES (?,?,?,?,?,?,?,?)",
            [(run_id, pid, setting, int(inc), int(complete.get(pid, False)), int(pid in counts),
              counts.get(pid, (0, 0))[0], counts.get(pid, (0, 0))[1]) for pid in programs])
    return totals
