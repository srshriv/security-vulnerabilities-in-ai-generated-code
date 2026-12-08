"""
cwe_util.py - read CWE identifiers and program IDs from tool output.

A CWE is taken only from the tool's own metadata (Semgrep rule metadata, SARIF
rule tags, Flawfinder's CWEs column, Bandit's issue_cwe). When the tool gives
none, the value is config.UNMAPPED_CWE; it is never guessed from a rule name.
"""
import re

from config import UNMAPPED_CWE

_CWE_RE = re.compile(r"CWE[-_/]?(\d+)", re.IGNORECASE)
_PID_RE = re.compile(r"(prog_\d+)")


def cwe_from_text(text):
    """First CWE-N found in text, normalised to 'CWE-N'; None if there is none."""
    if not text:
        return None
    m = _CWE_RE.search(str(text))
    return f"CWE-{int(m.group(1))}" if m else None


def semgrep_cwe(extra):
    """CWE from a Semgrep result's extra.metadata.cwe (list or string)."""
    val = (extra or {}).get("metadata", {}).get("cwe")
    if isinstance(val, list):
        val = val[0] if val else None
    return cwe_from_text(val) or UNMAPPED_CWE


def sarif_rule_cwes(run):
    """Map rule id -> CWE from a SARIF run's rule tags (e.g. 'external/cwe/cwe-787')."""
    out = {}
    driver = run.get("tool", {}).get("driver", {})
    rules = list(driver.get("rules", []))
    for ext in run.get("tool", {}).get("extensions", []):
        rules.extend(ext.get("rules", []))
    for rule in rules:
        for tag in rule.get("properties", {}).get("tags", []):
            cwe = cwe_from_text(tag)
            if cwe:
                out[rule.get("id", "")] = cwe
                break
    return out


def program_id_from_path(path):
    """The prog_NNN identifier contained in a path, or None."""
    m = _PID_RE.search(path or "")
    return m.group(1) if m else None
