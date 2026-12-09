"""formal_common.py - helpers shared by the formal-pillar scripts."""
import json
import os
import sys

import config


def require_view(conn, view):
    if not conn.execute("SELECT 1 FROM sqlite_master WHERE type='view' AND name=?", (view,)).fetchone():
        sys.exit(f"ERROR: view {view} missing. Run scripts/build_analysis_set.py first.")


def require_columns(conn):
    """Exit unless the formal tables have the columns of scripts/schema.sql."""
    tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    cols = {r[1] for r in conn.execute("PRAGMA table_info(formal_results)")}
    need = {"run_id", "cbmc_status", "cbmc_entry", "cbmc_no_body_functions", "klee_status", "klee_error",
            "formal_flag", "formal_function_flag", "cbmc_failures", "cbmc_cwes", "cwe_source",
            "replay_sanitizer_summary"}
    if "formal_function_results" not in tables or not need <= cols:
        sys.exit("ERROR: formal tables/columns missing (formal_results.cbmc_status, "
                 "formal_function_results ...). Run scripts/migrate.py first.")


def current_run(conn):
    """run_id of the formal run held in formal_results; exits unless there is exactly one."""
    require_columns(conn)
    runs = [r[0] for r in conn.execute("SELECT DISTINCT run_id FROM formal_results")]
    if not runs:
        sys.exit("ERROR: formal_results is empty. Run scripts/run_cbmc_batch.py first.")
    if len(runs) != 1 or runs[0] is None:
        sys.exit(f"ERROR: formal_results holds rows of {len(runs)} run(s) ({runs}); expected rows of one "
                 f"run of run_cbmc_batch.py. Re-run scripts/run_cbmc_batch.py.")
    return runs[0]


def c_programs(conn, use):
    """C programs of analysis_set for one use of config.C_TIER_USES (Phase 12: replaces the single
    "runnable" view). Returns (allowed [(program_id, source)], refused [(program_id, reason)],
    builds {program_id: c_build.Build}), ordered by program_id."""
    import c_build
    require_view(conn, config.ANALYSIS_SET_C)
    rows = conn.execute(f"SELECT program_id, file_content FROM {config.ANALYSIS_SET_C} "
                        f"ORDER BY program_id").fetchall()
    builds = c_build.load(conn, {pid for pid, _ in rows})
    toolchain, tiers = config.C_TIER_USES[use]
    allowed, refused = [], []
    for pid, src in rows:
        b = builds.setdefault(pid, c_build.Build(pid))
        if b.allows(use):
            allowed.append((pid, src))
        else:
            refused.append((pid, f"{b.describe(use)} does not allow {use} (needs {' / '.join(tiers)})"))
    return allowed, refused, builds


def runnable_sources(conn, use="cbmc"):
    """[(program_id, source)] of the C programs whose build tier allows `use` (c_programs)."""
    return c_programs(conn, use)[0]


def rel_results(path):
    return os.path.relpath(path, config.RESULTS_DIR)


def dumps(value):
    return None if value is None else json.dumps(value, sort_keys=True)


def loads(text):
    return None if text is None else json.loads(text)


def input_adapted(details):
    """True when a replay (program details, or per-function details under "functions") fed a
    scanf %s value adapted from CBMC's choice."""
    if not details:
        return False
    if "functions" in details:
        return any(input_adapted(d) for d in (details["functions"] or {}).values())
    return bool(details.get("input_adapted"))


def adaptation_kinds(details):
    """Set of replay_inputs adaptation kinds in a replay's details (program details, or
    per-function details under "functions")."""
    if not details:
        return set()
    if "functions" in details:
        return set().union(*[adaptation_kinds(d) for d in (details["functions"] or {}).values()])
    return {k for a in details.get("adapted_inputs") or [] for k in a.get("kinds") or []}
