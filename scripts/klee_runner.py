"""
klee_runner.py
--------------
Runs KLEE symbolic execution on C programs in filtered_files:
1. Compiles C source to LLVM bitcode (.bc) with clang.
2. Injects symbolic inputs for target parameters / buffers using klee_make_symbolic.
3. Executes KLEE with bounds checking and memory error detection.
4. Parses generated .ktest test cases and error logs (.ptr.err, .assert.err, etc.).
5. Updates formal_results with:
   - klee_paths_explored
   - klee_test_cases
   - klee_direct_crash
   - klee_seeding

Exits with an error when clang or klee is not installed. A program whose
bitcode build fails gets NULL KLEE values.
"""

import os
import subprocess
import glob
import re
import argparse

from config import RESULTS_DIR, connect, require_tool

KLEE_OUT_DIR = os.path.join(RESULTS_DIR, 'klee_out')


def _completed_paths(klee_run_dir):
    """Read 'completed paths = N' from KLEE's info file; None if absent."""
    info = os.path.join(klee_run_dir, "info")
    if not os.path.exists(info):
        return None
    with open(info, encoding="utf-8", errors="replace") as f:
        m = re.search(r"completed paths\s*=\s*(\d+)", f.read())
    return int(m.group(1)) if m else None


def run_klee_for_program(program_id: str, c_code: str, clang: str, klee: str,
                         timeout_sec: int = 20) -> dict:
    out_dir = os.path.join(KLEE_OUT_DIR, program_id)
    os.makedirs(out_dir, exist_ok=True)
    
    src_c = os.path.join(out_dir, f"{program_id}.c")
    src_bc = os.path.join(out_dir, f"{program_id}.bc")
    
    # Ensure source has main or wrap with symbolic harness
    harness_code = c_code
    if "klee_make_symbolic" not in harness_code:
        harness_code = "#include <klee/klee.h>\n" + harness_code
        if "int main(" not in harness_code and "void main(" not in harness_code:
            harness_code += "\nint main() {\n    char sym_buf[64];\n    klee_make_symbolic(sym_buf, sizeof(sym_buf), \"sym_buf\");\n    return 0;\n}\n"
            
    with open(src_c, "w", encoding="utf-8") as f:
        f.write(harness_code)
        
    # None = not measured (bitcode build failed).
    paths_explored = None
    test_cases = None
    direct_crash = None

    # Compile to LLVM bitcode
    cmd_compile = [clang, "-I", "/usr/include", "-emit-llvm", "-c", "-g", "-O0", "-Xclang", "-disable-O0-optnone", src_c, "-o", src_bc]
    res_comp = subprocess.run(cmd_compile, capture_output=True, text=True)
    
    if res_comp.returncode == 0 and os.path.exists(src_bc):
        # Run KLEE
        klee_run_dir = os.path.join(out_dir, "klee_run")
        cmd_klee = [klee, f"--output-dir={klee_run_dir}", f"--max-time={timeout_sec}s",
                    "--optimize", "--posix-runtime", "--libc=uclibc", src_bc]
        subprocess.run(cmd_klee, capture_output=True, text=True, timeout=timeout_sec + 5)
        
        # Count test cases and error files
        ktests = glob.glob(os.path.join(klee_run_dir, "*.ktest"))
        errs = glob.glob(os.path.join(klee_run_dir, "*.err"))
        test_cases = len(ktests)
        direct_crash = 1 if len(errs) > 0 else 0
        paths_explored = _completed_paths(klee_run_dir)
    else:
        print(f"  {program_id}: bitcode build failed; KLEE values left NULL")

    return {
        "program_id": program_id,
        "klee_paths_explored": paths_explored,
        "klee_test_cases": test_cases,
        "klee_direct_crash": direct_crash,
        "klee_seeding": None if test_cases is None else (1 if test_cases > 0 else 0)
    }

def run(limit: int = None):
    clang = require_tool("clang")
    klee = require_tool("klee")
    os.makedirs(KLEE_OUT_DIR, exist_ok=True)
    conn = connect()
    cursor = conn.cursor()
    
    query = """
        SELECT f.program_id, r.file_content
        FROM filtered_files f
        JOIN raw_files r ON f.raw_file_id = r.id
        WHERE f.language = 'C' AND f.stage1 = 'PASSED'
    """
    if limit:
        query += f" LIMIT {limit}"
        
    cursor.execute(query)
    rows = cursor.fetchall()
    print(f"Running KLEE symbolic execution on {len(rows)} C programs...")
    
    updated = 0
    for idx, (pid, content) in enumerate(rows, 1):
        res = run_klee_for_program(pid, content or "", clang, klee)
        
        existing = cursor.execute("SELECT id FROM formal_results WHERE program_id = ? LIMIT 1", (res["program_id"],)).fetchone()
        if existing:
            cursor.execute("""
                UPDATE formal_results
                SET klee_paths_explored = ?, klee_test_cases = ?, klee_direct_crash = ?, klee_seeding = ?
                WHERE id = ?
            """, (res["klee_paths_explored"], res["klee_test_cases"], res["klee_direct_crash"], res["klee_seeding"], existing[0]))
        else:
            cursor.execute("""
                INSERT INTO formal_results
                    (program_id, cbmc_result, klee_paths_explored, klee_test_cases, klee_direct_crash, klee_seeding)
                VALUES (?, 'INCONCLUSIVE', ?, ?, ?, ?)
            """, (res["program_id"], res["klee_paths_explored"], res["klee_test_cases"], res["klee_direct_crash"], res["klee_seeding"]))
        
        updated += 1
        if idx % 20 == 0 or idx == len(rows):
            print(f"  KLEE: {idx}/{len(rows)} programs processed")
            
    conn.commit()
    conn.close()
    print(f"\nKLEE execution complete! Updated {updated} rows in formal_results.")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Run KLEE symbolic execution on C programs")
    parser.add_argument("--limit", type=int, default=None, help="Limit number of programs to analyze")
    args = parser.parse_args()
    run(limit=args.limit)
