import model_verification
from config import CORPUS_DB, connect

DB_PATH = CORPUS_DB
MIN_PER_MODEL = 100
MIN_PER_CWE   = 50

def run_stratification_check():
    conn = connect()
    c = conn.cursor()

    print("=" * 70)
    print("STRATIFICATION CHECK")
    print("=" * 70)

    # Count analysis-set C programs per attributed tool
    print("\n--- C PROGRAMS PER ATTRIBUTED TOOL (need >= 100 each) ---")
    model_counts = c.execute('''
        SELECT attributed_tool, COUNT(*) as cnt
        FROM analysis_set
        WHERE language = 'C'
        AND compile_status IN ('COMPILED', 'REPAIR_COMPILED')
        AND model_verified IS NOT 0
        GROUP BY attributed_tool
        ORDER BY cnt DESC
    ''').fetchall()

    print("  " + model_verification.note(len(model_verification.unverified_ids(c)), "per attributed tool counts"))
    if not model_counts:
        print("  No C programs in analysis_set yet.")
    else:
        for model, cnt in model_counts:
            flag = "OK" if cnt >= MIN_PER_MODEL else f"UNDERFILLED (need {MIN_PER_MODEL - cnt} more)"
            print(f"  {model:<15} : {cnt:>5}  [{flag}]")

    # Count analysis-set Python programs per attributed tool
    print("\n--- PYTHON PROGRAMS PER ATTRIBUTED TOOL (need >= 100 each) ---")
    py_counts = c.execute('''
        SELECT attributed_tool, COUNT(*) as cnt
        FROM analysis_set
        WHERE language = 'Python'
        AND compile_status = 'SYNTAX_OK'
        GROUP BY attributed_tool
        ORDER BY cnt DESC
    ''').fetchall()

    if not py_counts:
        print("  No Python programs in analysis_set yet.")
    else:
        for model, cnt in py_counts:
            flag = "OK" if cnt >= MIN_PER_MODEL else f"UNDERFILLED (need {MIN_PER_MODEL - cnt} more)"
            print(f"  {model:<15} : {cnt:>5}  [{flag}]")

    # Count synthetic programs per CWE target
    print("\n--- SYNTHETIC PROGRAMS PER CWE (need >= 50 each) ---")
    cwe_counts = c.execute('''
        SELECT cwe_target, attributed_tool, COUNT(*) as cnt
        FROM analysis_set
        WHERE source = 'SYNTHETIC'
        AND cwe_target IS NOT NULL
        AND model_verified IS NOT 0
        GROUP BY cwe_target, attributed_tool
        ORDER BY cwe_target, attributed_tool
    ''').fetchall()

    if not cwe_counts:
        print("  No synthetic programs in analysis_set yet.")
        print("  This is populated by synthetic_generate.py")
    else:
        current_cwe = None
        for cwe, model, cnt in cwe_counts:
            if cwe != current_cwe:
                print(f"\n  CWE: {cwe}")
                current_cwe = cwe
            flag = "OK" if cnt >= MIN_PER_CWE else f"UNDERFILLED (need {MIN_PER_CWE - cnt} more)"
            print(f"    {model:<15} : {cnt:>4}  [{flag}]")

    # Summary
    print("\n--- SUMMARY ---")
    total_passed = c.execute(
        'SELECT COUNT(*) FROM analysis_set'
    ).fetchone()[0]
    total_c = c.execute(
        'SELECT COUNT(*) FROM analysis_set '
        'WHERE language = "C"'
    ).fetchone()[0]
    total_py = c.execute(
        'SELECT COUNT(*) FROM analysis_set '
        'WHERE language = "Python"'
    ).fetchone()[0]
    total_synth = c.execute(
        'SELECT COUNT(*) FROM analysis_set '
        'WHERE source = "SYNTHETIC"'
    ).fetchone()[0]

    print(f"  Analysis-set files : {total_passed}")
    print(f"  C programs         : {total_c}")
    print(f"  Python programs    : {total_py}")
    print(f"  Synthetic programs : {total_synth}")

    underfilled_models = [
        m for m, cnt in (model_counts + py_counts)
        if cnt < MIN_PER_MODEL
    ]
    if underfilled_models:
        print(f"\n  UNDERFILLED ATTRIBUTED TOOLS: {', '.join(set(underfilled_models))}")
        print("  Action: top up with synthetic programs for these tools")
    else:
        if model_counts or py_counts:
            print("\n  All attributed tools have sufficient programs.")

    conn.close()

if __name__ == '__main__':
    run_stratification_check()
