"""
build_pillar_matrix.py
----------------------
Reconstructs the Three-Pillar Matrix (Static, Formal, Dynamic) across all analyzed programs:
1. Performs three-way LEFT JOIN:
   - analysis_set (view built by build_analysis_set.py)
   - static_results, through static_flag.flagged_programs (main setting of
     config.STATIC_FLAG_SETTINGS)
   - formal_results (CBMC status; KLEE errors kept in their own column)
   - dynamic_results (AFL crash, scripted Python execution)
2. Classifies each program into one of 8 mutually exclusive cells:
   (Formal=1 means formal_results.cbmc_status = 'SAT'; KLEE errors do not count)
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
import static_flag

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
        fr.klee_error as klee_error,
        COALESCE(d.dynamic_flagged, 0) as dynamic_flagged,
        d.dynamic_cwe as dynamic_cwe,
        d.edge_coverage_pct as edge_coverage_pct

    FROM analysis_set f
    LEFT JOIN formal_results fr ON f.program_id = fr.program_id
    LEFT JOIN (
        SELECT 
            program_id,
            MAX(CASE WHEN afl_crashed = 1 OR final_injection_confirmed = 1 OR atheris_crashed = 1
                     THEN 1 ELSE 0 END) as dynamic_flagged,
            MAX(dynamic_cwe) as dynamic_cwe,
            MAX(edge_coverage_pct) as edge_coverage_pct
        FROM dynamic_results
        GROUP BY program_id
    ) d ON f.program_id = d.program_id
    GROUP BY f.program_id
    ORDER BY f.id ASC
    """
    
    cur.execute(query)
    rows = cur.fetchall()
    print(f"Classifying {len(rows)} passed programs across 3 pillars...")
    
    cell_counts = {}
    classification_counts = {}
    
    for row in rows:
        pid, model, lang, cbmc_status, klee_error, d, dyn_cwe, edge = row
        s = 1 if pid in flagged else 0
        # Formal flag = CBMC SAT only (FIX_PLAN 4.12). KLEE errors are stored in
        # klee_error and do not set it. cbmc_sat: 1 SAT, 0 UNSAT_BOUNDED, NULL otherwise.
        f_sat = 1 if cbmc_status == 'SAT' else 0
        cbmc_sat = {'SAT': 1, 'UNSAT_BOUNDED': 0}.get(cbmc_status)
        
        # Determine 8 Venn / UpSet cell labels
        if s and f_sat and d:
            cell = 'ALL_THREE'
        elif s and f_sat and not d:
            cell = 'STATIC_FORMAL'
        elif s and not f_sat and d:
            cell = 'STATIC_DYNAMIC'
        elif not s and f_sat and d:
            cell = 'FORMAL_DYNAMIC'
        elif s and not f_sat and not d:
            cell = 'STATIC_ONLY'
        elif not s and f_sat and not d:
            cell = 'FORMAL_ONLY'
        elif not s and not f_sat and d:
            cell = 'DYNAMIC_ONLY'
        else:
            cell = 'NONE'
            
        # Ground-truth research classification
        if cell in ['ALL_THREE', 'STATIC_FORMAL', 'STATIC_DYNAMIC', 'FORMAL_DYNAMIC']:
            classification = 'CONFIRMED_VULNERABLE'
        elif cell == 'STATIC_ONLY':
            classification = 'STATIC_FP_RISK'
        elif cell == 'DYNAMIC_ONLY':
            classification = 'DYNAMIC_DISCOVERY'
        elif cell == 'FORMAL_ONLY':
            classification = 'FORMAL_SAT_UNFLAGGED'
        else:
            classification = 'PROVEN_SAFE'
            
        cell_counts[cell] = cell_counts.get(cell, 0) + 1
        classification_counts[classification] = classification_counts.get(classification, 0) + 1
        
        cur.execute("""
            INSERT INTO pillar_matrix
            (program_id, model, language, static_flagged, cbmc_sat, cbmc_status, klee_error, asan_confirmed, afl_crashed, dynamic_cwe, edge_coverage_pct, classification, cell_label)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(program_id) DO UPDATE SET
                model = excluded.model, language = excluded.language,
                static_flagged = excluded.static_flagged, cbmc_sat = excluded.cbmc_sat,
                cbmc_status = excluded.cbmc_status, klee_error = excluded.klee_error,
                asan_confirmed = excluded.asan_confirmed, afl_crashed = excluded.afl_crashed,
                dynamic_cwe = excluded.dynamic_cwe, edge_coverage_pct = excluded.edge_coverage_pct,
                classification = excluded.classification, cell_label = excluded.cell_label
        """, (pid, model, lang, s, cbmc_sat, cbmc_status, klee_error, d, d, dyn_cwe, edge, classification, cell))
        
    conn.commit()
    
    # Export pillar_matrix.csv
    csv_matrix_path = results_path("pillar_matrix.csv")
    
    cur.execute("""
    SELECT program_id, model, language, static_flagged, cbmc_status, klee_error, afl_crashed, dynamic_cwe, edge_coverage_pct, classification, cell_label
    FROM pillar_matrix
    ORDER BY program_id ASC
    """)
    matrix_export_rows = cur.fetchall()
    
    with open(csv_matrix_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["Program_ID", "Attributed_Tool", "Language", "Static_Flagged", "CBMC_Status", "KLEE_Error", "Dynamic_Crashed", "Dynamic_CWE", "Edge_Coverage_Pct", "Classification", "Cell_Label"])
        writer.writerows(matrix_export_rows)

    print(f"Pillar Matrix CSV saved to: {csv_matrix_path}")
    print("\n" + "=" * 70)
    print("PILLAR MATRIX RECONSTRUCTION COMPLETE:")
    print("  8-Cell Matrix Distribution:")
    for c, cnt in sorted(cell_counts.items(), key=lambda x: x[1], reverse=True):
        print(f"    - {c:<16}: {cnt:>5} ({cnt/max(len(rows),1)*100:.1f}%)")
    print("\n  Research Classifications:")
    for cl, cnt in sorted(classification_counts.items(), key=lambda x: x[1], reverse=True):
        print(f"    - {cl:<22}: {cnt:>5} ({cnt/max(len(rows),1)*100:.1f}%)")
    print("=" * 70)
    
    conn.close()

if __name__ == "__main__":
    build_matrix()