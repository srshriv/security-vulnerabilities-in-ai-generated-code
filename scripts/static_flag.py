"""
static_flag.py - the one definition of "statically flagged".

A finding counts toward the flag when
  - its tool is not a candidate-only tool (config.STATIC_CANDIDATE_TOOLS),
  - its (tool, rule) is not excluded (config.STATIC_FLAG_EXCLUDED_RULES),
  - its CWE is in config.STATIC_FLAG_CWE_ALLOWLIST, and
  - its mapped severity is at least config.STATIC_FLAG_MIN_SEVERITY.
A program is flagged when it has at least one such finding.

The allowlist and the minimum severity are research decisions (FIX_PLAN 3.9).
Until both are set in config.py, require_flag_config() exits with an error, so
no flag is ever computed from an unstated rule.
"""
import sys

import config


def require_flag_config(allowlist=None, min_severity=None):
    """Return (allowlist, min_severity), or exit if either is not configured."""
    allowlist = config.STATIC_FLAG_CWE_ALLOWLIST if allowlist is None else allowlist
    min_severity = config.STATIC_FLAG_MIN_SEVERITY if min_severity is None else min_severity
    if not allowlist or min_severity is None:
        sys.exit("ERROR: the static flag is not configured. Set STATIC_FLAG_CWE_ALLOWLIST and "
                 "STATIC_FLAG_MIN_SEVERITY in scripts/config.py (research decision, FIX_PLAN 3.9).")
    if min_severity not in config.SEVERITY_ORDER:
        sys.exit(f"ERROR: STATIC_FLAG_MIN_SEVERITY={min_severity!r} is not one of {config.SEVERITY_ORDER}.")
    return frozenset(allowlist), min_severity


def finding_counts(tool, rule_id, cwe, severity, allowlist, min_severity):
    """True when one finding counts toward the static flag."""
    if tool in config.STATIC_CANDIDATE_TOOLS:
        return False
    if (tool, rule_id) in config.STATIC_FLAG_EXCLUDED_RULES:
        return False
    if cwe not in allowlist:
        return False
    if severity not in config.SEVERITY_ORDER:
        return False
    return config.SEVERITY_ORDER.index(severity) >= config.SEVERITY_ORDER.index(min_severity)


def flagged_programs(conn, allowlist=None, min_severity=None):
    """Set of program_ids of the analysis set with at least one counting finding."""
    allowlist, min_severity = require_flag_config(allowlist, min_severity)
    rows = conn.execute(
        f"SELECT s.program_id, s.tool, s.rule_id, s.cwe, s.severity FROM static_results s "
        f"JOIN {config.ANALYSIS_SET} a ON a.program_id = s.program_id").fetchall()
    return {pid for pid, tool, rule, cwe, sev in rows
            if finding_counts(tool, rule, cwe, sev, allowlist, min_severity)}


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
