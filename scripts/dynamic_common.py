"""dynamic_common.py - helpers shared by the dynamic-pillar scripts."""
import sys


def require_tables(conn):
    tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    cols = {r[1] for r in conn.execute("PRAGMA table_info(dynamic_results)")}
    need = {"run_id", "language", "exec_status", "exec_method", "crash_stacks", "dynamic_cwes",
            "line_coverage_pct", "coverage_status", "exec_details", "fn_exec_status", "fn_counts"}
    if "dynamic_runs" not in tables or "dynamic_function_results" not in tables or not need <= cols:
        sys.exit("ERROR: dynamic tables/columns missing (dynamic_runs, dynamic_function_results, "
                 "dynamic_results.exec_status / fn_exec_status ...). "
                 "Run scripts/migrate.py first.")


def select_run(conn, run_id=None, required=True):
    """run_id of a dynamic run: the one given (must exist), else the newest complete run
    (whole analysis set, every language, no --limit). None when there is none and
    required is False."""
    require_tables(conn)
    if run_id:
        if not conn.execute("SELECT 1 FROM dynamic_runs WHERE run_id=?", (run_id,)).fetchone():
            sys.exit(f"ERROR: dynamic run {run_id} not found in dynamic_runs.")
        return run_id
    row = conn.execute("SELECT run_id FROM dynamic_runs WHERE complete = 1 "
                       "ORDER BY started_at DESC, run_id DESC LIMIT 1").fetchone()
    if row:
        return row[0]
    if required:
        sys.exit("ERROR: no complete dynamic run (run scripts/run_dynamic.py without --limit and "
                 "--language), or name one with --run-id.")
    return None
