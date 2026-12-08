"""model_verification.py - "model unverified" synthetic programs (author decision, Phase 8).

Synthetic programs generated before the generating model ID was stored have no
raw_files.generator_model_reported: their ai_tool label is not verified
(analysis_set.model_verified = 0). Every per-model number (per attributed tool, or per
vendor relation derived from it) leaves them out and says how many it left out. Overall
numbers (all programs of a language) keep them. GitHub rows (model_verified NULL) are never
affected.
"""
import sqlite3
import sys

import config


def unverified_ids(conn):
    """Program IDs of analysis_set with model_verified = 0."""
    try:
        return {r[0] for r in conn.execute(
            f"SELECT program_id FROM {config.ANALYSIS_SET} WHERE model_verified = 0")}
    except sqlite3.OperationalError as e:
        sys.exit(f"ERROR: {config.ANALYSIS_SET} has no model_verified column ({e}). "
                 f"Run scripts/migrate.py, then scripts/build_analysis_set.py.")


def split(rows, unverified, key="program_id"):
    """(rows whose program is not model unverified, number left out)."""
    kept = [r for r in rows if r[key] not in unverified]
    return kept, len(rows) - len(kept)


def note(n, what="per-model numbers"):
    return (f"Model unverified: {n} synthetic program(s) without a recorded model ID left out of the "
            f"{what}.")
