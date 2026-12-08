"""
build_pillar_matrix.py
----------------------
Reconstructs the Three-Pillar Matrix (Static, Formal, Dynamic) across all analyzed programs:
1. Performs three-way LEFT JOIN:
   - analysis_set (view built by build_analysis_set.py)
   - static_results, through static_flag.flagged_programs (main setting of
     config.STATIC_FLAG_SETTINGS)
   - formal_results (CBMC status; KLEE errors kept in their own column)
   - dynamic_results of the newest complete dynamic run (dynamic_common.select_run):
     Dynamic=1 when exec_status = 'CRASH' (AFL++ crash on C, unhandled exception or
     signal in scripted Python execution). dynamic_cwe = JSON list of mapped CWEs.
     edge_coverage_pct: C edge coverage only. Without a complete dynamic run every
     program has Dynamic=0 and a warning is printed (three-state pillars: Phase 6).
2. Classifies each program into one of 8 mutually exclusive cells:
   (Formal=1 means formal_results.formal_flag = 1: a whole-program CBMC run is SAT.
   cell_label_incl_functions also counts formal_function_flag, SAT of --function runs
   on files without main. KLEE errors do not count.)
   - ALL_THREE        (Static=1, Formal=1, Dynamic=1)
   - STATIC_FORMAL    (Static=1, Formal=1, Dynamic=0)
   - STATIC_DYNAMIC   (Static=1, Formal=0, Dynamic=1)
   - FORMAL_DYNAMIC   (Static=0, Formal=1, Dynamic=1)
   - STATIC_ONLY      (Static=1, Formal=0, Dynamic=0) -> Candidate Static FP
   - FORMAL_ONLY      (Static=0, Formal=1, Dynamic=0)
   - DYNAMIC_ONLY     (Static=0, Formal=0, Dynamic=1) -> Dynamic-only discovery
   - NONE             (Static=0, Formal=0, Dynamic=0)
3. Assigns definitive research classification label:
   - CONFIRMED_VULNERABLE (>= 2 pillars agree or dynamic crash confirmed)
   - STATIC_FP_RISK (Static only, formal UNSAT and dynamic clean)
   - PROVEN_SAFE (No tool flagged, formal verified, dynamic clean)
   - DYNAMIC_DISCOVERY (Dynamic finding without static signature)
4. Populates `pillar_matrix` table in `corpus.db`.
"""

import csv

from config import connect, results_path
import dynamic_common
import static_flag

def cell_of(s, f, d):
    """One of the 8 Venn / UpSet cells from the static, formal and dynamic flags."""
    name = "_".join(n for n, flag in (("STATIC", s), ("FORMAL", f), ("DYNAMIC", d)) if flag)
    return {"STATIC_FORMAL_DYNAMIC": "ALL_THREE", "STATIC": "STATIC_ONLY", "FORMAL": "FORMAL_ONLY",
            "DYNAMIC": "DYNAMIC_ONLY", "": "NONE"}.get(name, name)


def classify_cell(cell):
    if cell in ('ALL_THREE', 'STATIC_FORMAL', 'STATIC_DYNAMIC', 'FORMAL_DYNAMIC'):
        return 'CONFIRMED_VULNERABLE'
    return {'STATIC_ONLY': 'STATIC_FP_RISK', 'DYNAMIC_ONLY': 'DYNAMIC_DISCOVERY',
            'FORMAL_ONLY': 'FORMAL_SAT_UNFLAGGED'}.get(cell, 'PROVEN_SAFE')


def build_matrix():
    print("=" * 70)
    print("BUILDING THREE-PILLAR MATRIX")
    print("=" * 70)
    
    conn = connect()
    cur = conn.cursor()
    
    # Statically flagged = at least one security finding under the main setting
    # (static_flag.py, config.STATIC_FLAG_SETTINGS).
    flagged = static_flag.flagged_programs(conn)

    cur.execute("DELETE FROM pillar_matrix")
    conn.commit()
    
    query = """
    SELECT 
        f.program_id, f.model, f.language,
        fr.cbmc_status as cbmc_status,
        fr.cbmc_entry as cbmc_entry,
        fr.formal_flag as formal_flag,
        fr.formal_function_flag as formal_function_flag,
        fr.klee_error as klee_error,
        COALESCE(d.dynamic_flagged, 0) as dynamic_flagged,
        d.dynamic_cwe as dynamic_cwe,
        d.edge_coverage_pct as edge_coverage_pct

    FROM analysis_set f
    LEFT JOIN formal_results fr ON f.program_id = fr.program_id
    LEFT JOIN (
        SELECT
            program_id,
            CASE WHEN exec_status = 'CRASH' THEN 1 ELSE 0 END as dynamic_flagged,
            dynamic_cwes as dynamic_cwe,
            edge_coverage_pct
        FROM dynamic_results
        WHERE run_id = ?
    ) d ON f.program_id = d.program_id
    GROUP BY f.program_id
    ORDER BY f.id ASC
    """
    
    dyn_run = dynamic_common.select_run(conn, required=False)
    if dyn_run is None:
        print("WARNING: no complete dynamic run in dynamic_runs; Dynamic = 0 for every program.")
    else:
        print(f"Dynamic run: {dyn_run}")
    cur.execute(query, (dyn_run,))
    rows = cur.fetchall()
    print(f"Classifying {len(rows)} passed programs across 3 pillars...")
    
    cell_counts = {}
    classification_counts = {}
    
    cell_counts_incl_functions = {}

    for row in rows:
        pid, model, lang, cbmc_status, cbmc_entry, formal_flag, formal_function_flag, klee_error, d, dyn_cwe, edge = row
        s = 1 if pid in flagged else 0
        # Formal flag = CBMC SAT of a whole-program run only (FIX_PLAN 4.12; Phase 4
        # decision 3). SAT from --function runs sets formal_function_flag and counts
        # only in cell_label_incl_functions. KLEE errors (klee_error) never set either.
        # cbmc_sat: whole-program runs: 1 SAT, 0 UNSAT_BOUNDED, NULL otherwise.
        f_sat = 1 if formal_flag == 1 else 0
        f_any = 1 if (formal_flag == 1 or formal_function_flag == 1) else 0
        cbmc_sat = {'SAT': 1, 'UNSAT_BOUNDED': 0}.get(cbmc_status) if cbmc_entry == 'main' else None
        cell = cell_of(s, f_sat, d)
        cell_incl = cell_of(s, f_any, d)
        cell_counts_incl_functions[cell_incl] = cell_counts_incl_functions.get(cell_incl, 0) + 1
        classification = classify_cell(cell)

        cell_counts[cell] = cell_counts.get(cell, 0) + 1
        classification_counts[classification] = classification_counts.get(classification, 0) + 1
        
        cur.execute("""
            INSERT INTO pillar_matrix
            (program_id, model, language, static_flagged, cbmc_sat, cbmc_status, klee_error, formal_function_flag, asan_confirmed, afl_crashed, dynamic_cwe, edge_coverage_pct, classification, cell_label, cell_label_incl_functions)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(program_id) DO UPDATE SET
                model = excluded.model, language = excluded.language,
                static_flagged = excluded.static_flagged, cbmc_sat = excluded.cbmc_sat,
                cbmc_status = excluded.cbmc_status, klee_error = excluded.klee_error,
                formal_function_flag = excluded.formal_function_flag,
                cell_label_incl_functions = excluded.cell_label_incl_functions,
                asan_confirmed = excluded.asan_confirmed, afl_crashed = excluded.afl_crashed,
                dynamic_cwe = excluded.dynamic_cwe, edge_coverage_pct = excluded.edge_coverage_pct,
                classification = excluded.classification, cell_label = excluded.cell_label
        """, (pid, model, lang, s, cbmc_sat, cbmc_status, klee_error, formal_function_flag, d, d, dyn_cwe, edge, classification, cell, cell_incl))
        
    conn.commit()
    
    # Export pillar_matrix.csv
    csv_matrix_path = results_path("pillar_matrix.csv")
    
    cur.execute("""
    SELECT program_id, model, language, static_flagged, cbmc_status, klee_error, formal_function_flag, afl_crashed, dynamic_cwe, edge_coverage_pct, classification, cell_label, cell_label_incl_functions
    FROM pillar_matrix
    ORDER BY program_id ASC
    """)
    matrix_export_rows = cur.fetchall()
    
    with open(csv_matrix_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["Program_ID", "Attributed_Tool", "Language", "Static_Flagged", "CBMC_Status", "KLEE_Error", "Formal_Function_Flag", "Dynamic_Crashed", "Dynamic_CWE", "Edge_Coverage_Pct", "Classification", "Cell_Label", "Cell_Label_Incl_Functions"])
        writer.writerows(matrix_export_rows)

    print(f"Pillar Matrix CSV saved to: {csv_matrix_path}")
    print("\n" + "=" * 70)
    print("PILLAR MATRIX RECONSTRUCTION COMPLETE:")
    print("  8-Cell Matrix Distribution:")
    for c, cnt in sorted(cell_counts.items(), key=lambda x: x[1], reverse=True):
        print(f"    - {c:<16}: {cnt:>5} ({cnt/max(len(rows),1)*100:.1f}%)")
    print("  8-Cell Matrix Distribution, formal flag incl. per-function SAT:")
    for c, cnt in sorted(cell_counts_incl_functions.items(), key=lambda x: x[1], reverse=True):
        print(f"    - {c:<16}: {cnt:>5} ({cnt/max(len(rows),1)*100:.1f}%)")
    print("\n  Research Classifications:")
    for cl, cnt in sorted(classification_counts.items(), key=lambda x: x[1], reverse=True):
        print(f"    - {cl:<22}: {cnt:>5} ({cnt/max(len(rows),1)*100:.1f}%)")
    print("=" * 70)
    
    conn.close()

if __name__ == "__main__":
    build_matrix()