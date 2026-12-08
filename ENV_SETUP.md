# Environment Setup Guide

## Overview

The pipeline has two environments:
- **Windows** (this machine): corpus collection, filtering, DB management, script development
- **Linux** (`linux_env/` virtual env or WSL/remote): CBMC, AFL++, ASAN, CodeQL, Semgrep, Bandit, Flawfinder

---

## 1. Python Environment

### Windows
```powershell
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
```

### Linux
```bash
source linux_env/bin/activate
pip install -r requirements.txt
# Additional Linux tools:
pip install bandit semgrep flawfinder
```

---

## 2. Static Analysis Tools

| Tool | Version | Status | Install |
|------|---------|--------|---------|
| Python | 3.12.3 | ✅ | — |
| clang | 18.1.3 | ✅ Linux | `apt install clang` |
| gcc | 13.3.0 | ✅ Linux | `apt install gcc` |
| ESLint | 6.4.0 | ✅ | `npm install -g eslint eslint-plugin-security` |
| CodeQL | 2.26.1 | ✅ Linux | CodeQL CLI bundle; put `codeql` on PATH or set `CODEQL` |
| cbmc | 5.95.1 | ✅ Linux | `apt install cbmc` |
| afl-clang-fast | 17.0.6 | ✅ Linux | `apt install afl++` |
| bandit | — | ⚠️ Missing | `pip install bandit` |
| semgrep | — | ⚠️ Missing | `pip install semgrep` |
| flawfinder | — | ⚠️ Missing | `pip install flawfinder` |
| klee | — | ⚠️ Missing | Build from source |

---

## 3. CBMC Usage

```bash
# Calibration run (unwind 10, timeout 30s)
cbmc calibration_set/CWE-121_example.c \
    --unwind 10 --timeout 30 --xml-ui \
    --bounds-check --signed-overflow-check \
    --pointer-check --div-by-zero-check --nil-pointer-check \
    > results/cbmc_out/prog_000001.xml 2>&1

# Parse results
python scripts/parse_cbmc_xml.py

# Generate ASAN harnesses from SAT counterexamples
python scripts/generate_asan_harness.py

# Compile and run harness
gcc -fsanitize=address,undefined -g -O0 \
    -o results/asan_harnesses/prog_000001/harness \
    results/asan_harnesses/prog_000001/harness.c \
    <source_file.c>
./results/asan_harnesses/prog_000001/harness
```

---

## 4. AFL++ Usage

```bash
# Pick 5 C programs from calibration_set
# Write a trivial harness (read from stdin, call vulnerable function)
# Compile with AFL++:
afl-clang-fast -g -O1 -o fuzz_target harness.c target.c

# Run AFL++ for 30 seconds:
AFL_SKIP_CPUFREQ=1 timeout 30 \
    afl-fuzz -i corpus_in/ -o corpus_out/ -- ./fuzz_target @@

# Check for crashes:
ls corpus_out/crashes/

# Get stack frame from crash:
addr2line -e fuzz_target -f <address>
afl-tmin -i corpus_out/crashes/id:000000 -o minimised -- ./fuzz_target @@
```

---

## 5. Static analysis (one runner)

All static tools run through `scripts/run_static.py`, which reads the `analysis_set`
view, checks that every required tool is installed (and exits non-zero otherwise),
saves raw output per program under `results/static/<run_id>/raw/`, and replaces
`static_results` / `static_tool_runs` with that run in one transaction.

| Language   | Tools |
|------------|-------|
| C          | Flawfinder, Semgrep |
| Python     | Bandit, Semgrep, CodeQL `python-security-extended`, TaintTracker (candidates only) |
| JavaScript | ESLint + eslint-plugin-security, Semgrep, CodeQL `javascript-security-extended` |

```bash
pip install -r requirements.txt     # bandit, flawfinder, semgrep
npm ci                               # eslint, eslint-plugin-security (package.json)
# CodeQL CLI on PATH, or CODEQL=/path/to/codeql
python3 scripts/run_static.py        # --limit N for a smoke test (use the fixture database)
python3 scripts/static_summary.py    # results/static_summary.json, results/static_density.csv
```

Tool lookup: PATH, or the variables `BANDIT`, `FLAWFINDER`, `SEMGREP`, `CODEQL`, `ESLINT`
(ESLint is also found in `node_modules/.bin`). The static flag (security rule, CWE,
code-quality exclusions, native-scale thresholds) is defined in `scripts/config.py`
(`STATIC_FLAG_SETTINGS`: main, strict, loose) and `scripts/eslint_cwe_map.json`;
`run_static.py` stores it per program in `static_program_flags`, and every static
number is reported under each setting, with and without author-mapped findings.

---

## 6. Database Path

All scripts use:
```python
BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
DB_PATH  = os.path.join(BASE_DIR, 'corpus.db')
```

The database is at: `security-vulnerabilities-in-ai-generated-code/corpus.db`

---

## 7. Phase 1 Completion Checklist

- [x] Schema applied (`schema.sql`)
- [x] Raw collection (11,768 files: C=2568, JS=4600, Py=4600)
- [x] Stage 1 filter (3,578 passed; near-dup detection active)
- [x] `securityeval_extended.json` (80 prompts, 10 CWEs)
- [x] `cwe_to_property.json` + `asan_to_cwe.json`
- [x] `bandit_cwe_corrections.json` (73 rules)
- [x] `final_corpus` view in DB (2,459 rows)
- [ ] `scripts/run_static.py` on the real database (replaces the ingest_* scripts)
- [x] `parse_cbmc_xml.py` (fixed)
- [x] `generate_asan_harness.py` (Jinja2, --dry-run)
- [ ] `scripts/migrate.py` (de-duplicate, unique indexes, new columns) on the real database
- [ ] `attrib.py finalize` -> `final_labels`, then `scripts/build_analysis_set.py` (views `analysis_set`, `analysis_set_c_runnable`)
- [x] `rater_tool.py` (--rater flag, cross-rater agreement table)
- [ ] CBMC calibration on 50 Big-Vul files (Linux)
- [ ] AFL++ smoke test on 5 calibration SATs (Linux)
- [ ] Static tool smoke test on 20-program sample (Linux)
- [ ] `synthetic_generate.py` API run (needs LLM API keys)
- [ ] Stage 2 rating sessions (rater_A + rater_B)
