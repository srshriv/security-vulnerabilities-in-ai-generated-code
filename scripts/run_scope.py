#!/usr/bin/env python3
"""
run_scope.py - which programs a --limit N run covers (FIX_PLAN Phase 11.7).

--limit N means the first N programs of the analysis set PER LANGUAGE, ordered by
program_id, and the same programs in every step (static, CBMC, KLEE, replays, seed
preparation, dynamic, LLM review). A step that cannot run a program of the scope records it
as it records any program it cannot run (for example CBMC: NOT_RUN for C programs whose
build tier does not compile); it never takes another program instead.

Trial run 20261209T131643Z: CBMC took the first N runnable programs and the other steps the
first N by id over all languages, so a limited run had few complete matrix rows and static
covered only C.
"""
import config
import formal_common as fc


def limited_ids(conn, limit):
    """{language: [program_id, ...]} of a --limit run, or None without a limit."""
    if limit is None:
        return None
    if limit < 1:
        raise ValueError("--limit must be at least 1")
    fc.require_view(conn, config.ANALYSIS_SET)
    out = {}
    for lang, pid in conn.execute(f"SELECT language, program_id FROM {config.ANALYSIS_SET} "
                                  f"ORDER BY language, program_id"):
        ids = out.setdefault(lang, [])
        if len(ids) < limit:
            ids.append(pid)
    return out


def scope_set(conn, limit, language=None):
    """Set of program_ids of a --limit run (of one language when given), or None without a limit."""
    ids = limited_ids(conn, limit)
    if ids is None:
        return None
    if language is not None:
        return set(ids.get(language, []))
    return {p for v in ids.values() for p in v}


def keep(rows, scope, key=0):
    """rows whose element `key` is in scope (all rows when scope is None)."""
    return list(rows) if scope is None else [r for r in rows if r[key] in scope]
