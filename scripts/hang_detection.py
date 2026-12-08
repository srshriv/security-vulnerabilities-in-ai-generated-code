"""
hang_detection.py
-----------------
Collects hangs observed during dynamic execution. A hang is recorded only when
the execution step wrote a hang log (an observed timeout) for the program in
results/afl_targets/<program_id>/crashes/hang_*.txt. Source code is never
inspected to guess a hang.
"""

import os
import glob
import argparse

from config import RESULTS_DIR, connect

AFL_TARGETS_DIR = os.path.join(RESULTS_DIR, 'afl_targets')

def analyze_hangs(limit=None):
    print("=" * 70)
    print("DYNAMIC HANG COLLECTION (observed timeouts only)")
    print("=" * 70)
    
    conn = connect()
    cur = conn.cursor()
    
    query = """
    SELECT f.program_id
    FROM filtered_files f
    WHERE f.language = 'C' AND f.stage1 = 'PASSED'
    ORDER BY f.id ASC
    """
    if limit:
        query += f" LIMIT {limit}"
        
    cur.execute(query)
    rows = cur.fetchall()
    print(f"Collecting hang logs for {len(rows)} C programs...")
    
    hang_results = {}
    confirmed_hangs = 0

    for (pid,) in rows:
        target_dir = os.path.join(AFL_TARGETS_DIR, pid)
        crashes_dir = os.path.join(target_dir, "crashes")
        
        hang_files = glob.glob(os.path.join(crashes_dir, "hang_*.txt"))
        has_hang_log = len(hang_files) > 0
        is_hang = 1 if has_hang_log else 0
        # An observed timeout does not identify a weakness; no CWE is assigned.
        hang_cwe = None

        if is_hang:
            confirmed_hangs += 1
            
        hang_results[pid] = {
            "afl_hang": 1 if has_hang_log else 0,
            "hang_confirmed": is_hang,
            "hang_cwe": hang_cwe
        }

    print("\n" + "=" * 70)
    print("HANG DETECTION SUMMARY:")
    print(f"  Total Evaluated:     {len(rows)}")
    print(f"  Observed Hangs:      {confirmed_hangs}")
    print("=" * 70)
    
    conn.close()
    return hang_results

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--limit", type=int, default=None)
    args = parser.parse_args()
    analyze_hangs(args.limit)
