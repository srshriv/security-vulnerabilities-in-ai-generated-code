"""
cwe_families.py - CWE families (author mapping, scripts/cwe_families.json).

families_of(cwe): the family heads of a CWE from cwe_families.json; a CWE not in the file
belongs to its own family only (it matches only itself). UNMAPPED / empty values have no
family. Two CWE lists agree when their family sets intersect.
"""
import json
from functools import lru_cache

import config


@lru_cache(maxsize=None)
def _table():
    with open(config.CWE_FAMILIES_FILE, encoding="utf-8") as f:
        data = json.load(f)
    if not data.get("author_mapping"):
        raise SystemExit(f"ERROR: {config.CWE_FAMILIES_FILE} is not marked as an author mapping.")
    return {k: tuple(v) for k, v in data["cwe_to_families"].items()}


def families_of(cwe):
    """frozenset of family heads; empty for None / UNMAPPED."""
    if not cwe or cwe == config.UNMAPPED_CWE:
        return frozenset()
    return frozenset(_table().get(cwe, (cwe,)))


def families(cwes):
    out = set()
    for c in cwes or ():
        out |= families_of(c)
    return frozenset(out)


def same_family(a, b):
    """True when CWE a and CWE b share a family."""
    return bool(families_of(a) & families_of(b))


def in_table(cwe):
    return cwe in _table()
