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
| cbmc | 5.95.1 | in sandbox image | `docker/formal/Dockerfile` |
| afl-clang-fast, afl-fuzz | AFL++ 4.21c | in sandbox image | `docker/dynamic/Dockerfile` |
| bandit | — | ⚠️ Missing | `pip install bandit` |
| semgrep | — | ⚠️ Missing | `pip install semgrep` |
| flawfinder | — | ⚠️ Missing | `pip install flawfinder` |
| klee | 3.1 | in sandbox image | `docker/formal/Dockerfile` (base `klee/klee:3.1`) |

---

## 3. Formal pillar (CBMC, KLEE, ASan/UBSan replay)

Corpus code is compiled and run only inside the Docker sandbox (`scripts/sandbox.py`:
no network, read-only root, tmpfs `/work`, non-root user, CPU/memory/pids limits,
wall-clock timeout). CBMC, KLEE, clang and gcc run inside the image
`config.FORMAL_SANDBOX_IMAGE` (default `vuln-study-formal:latest`; override with the
`FORMAL_SANDBOX_IMAGE` environment variable), not on the host.

```bash
# Build the sandbox image once (needs Docker and network access)
docker build -t vuln-study-formal:latest docker/formal

# 1. CBMC on analysis_set_c_runnable -> formal_results (new run_id each time)
python3 scripts/run_cbmc_batch.py
# 2. KLEE on the same run (symbolic argv/stdin; per-function harness when there is no main)
python3 scripts/klee_runner.py
# 3. Replay SAT counterexamples with ASan/UBSan -> formal_results.asan_harness_result
python3 scripts/replay_cbmc.py
# 4. AFL++ seeds from KLEE test cases (seed_type klee/default)
python3 scripts/klee_seed_prep.py
# 5. Counts per status
python3 scripts/formal_summary.py
# Calibration on calibration_set/ (prints "NOT RUN: add files" while it is empty)
python3 scripts/run_calibration.py
```

CBMC runs as `cbmc prog.c --xml-ui --trace --unwind 10 --unwinding-assertions
--bounds-check --pointer-check --signed-overflow-check --div-by-zero-check`
(settings in `scripts/config.py`); the time limit is enforced by the sandbox, not a
CBMC flag. Status values: `SAT`, `ASSERTION_ONLY` (only the program's own `assert` fails;
stored, never a formal flag), `UNSAT_BOUNDED` (no violation within the bound; not a
proof of safety), `PARSE_ERROR`, `NO_ENTRY_POINT`, `TIMEOUT`, `TOOL_ERROR`, `NOT_RUN`.
CWEs come from `scripts/cbmc_cwe_map.json` (`cwe_source = 'author_mapping'`), else
`UNMAPPED`. `formal_flag` is set only by whole-program runs (programs with `main`);
SAT from `--function` runs sets `formal_function_flag`. `formal_summary.py` reports
every number twice: whole-program only, and whole-program plus per-function.
Raw output: `results/formal/<run_id>/`.

---

## 4. Dynamic pillar (AFL++ on C, scripted Python execution) and compile checks

Every compile and execute step runs in the image `config.DYNAMIC_SANDBOX_IMAGE`
(default `vuln-study-dynamic:latest`; override with `DYNAMIC_SANDBOX_IMAGE`), never
on the host: AFL++ (`afl-clang-fast`, `afl-fuzz`, `afl-showmap`), llvm-symbolizer,
gcc, python3 + coverage, node. Without Docker or the image the scripts exit non-zero
and run nothing.

```bash
# Build the sandbox image once (needs Docker and network access)
docker build -t vuln-study-dynamic:latest docker/dynamic

# Syntax / compile checks of new rows (compile_status NULL), in the sandbox
python3 scripts/compile_check.py
# Smoke test on the fixture database, never on the corpus
python3 tests/make_fixture_db.py /tmp/smoke.db && python3 scripts/build_analysis_set.py --db /tmp/smoke.db
RESULTS_DIR=/tmp/smoke_results python3 scripts/run_dynamic.py --db /tmp/smoke.db --fuzz-seconds 10
# Full run (new run_id each time; --seed-run uses KLEE seeds of a formal run)
python3 scripts/run_dynamic.py [--seed-run <formal run_id>]
python3 scripts/dynamic_summary.py
```

C (`analysis_set_c_runnable`): `afl-clang-fast` build with ASan + UBSan (no build
without sanitizers: `BUILD_FAILED`), `NO_ENTRY_POINT` when there is no `main`,
`afl-fuzz -V 60` on stdin, replay of seeds, crash and hang inputs with symbolized
sanitizer output. Crashes are de-duplicated by the top three program frames; the CWE
comes from the sanitizer error type via `scripts/asan_to_cwe.json`, else `UNMAPPED`.
Edge coverage = `afl-showmap` edges over the AFL++ queue / instrumented locations.
Python (`compile_status` `SYNTAX_OK`): each of five fixed stdin inputs, 10 s each, under
coverage.py; statuses `CRASH`, `TIMEOUT`, `ENV_ERROR`, `INPUT_ERROR`, `EXIT_NONZERO`,
`NO_CRASH`; line coverage over all inputs. `ENV_ERROR` = an exception caused by the
sandbox: every `OSError` and `ImportError` subclass (by the exception's MRO, recorded
in the sandbox), any exception of `requests` / `httpx` / `aiohttp`, `tkinter.TclError`
and "no display" errors (rules in `scripts/config.py`). The exception type of every
run is stored, so the counts can be recomputed. Python runs get `QT_QPA_PLATFORM=offscreen`,
`SDL_VIDEODRIVER=dummy` and `MPLBACKEND=Agg`; a run still killed by a signal with a Qt
"could not connect to display" / "no Qt platform plugin could be initialized" message
is `ENV_ERROR` (rule `qt_display`). Python / JavaScript with `SYNTAX_FAIL` are
`NOT_RUNNABLE` and never executed; other JavaScript is `NOT_SUPPORTED`.
`dynamic_results` holds one row per program per run; readers use the newest complete
run (`dynamic_runs.complete = 1`). Raw output: `results/dynamic/<run_id>/`.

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

## 5b. Matrix, metrics, report, figures

Run after the static, formal and dynamic steps (no tool needed, no sandbox):

```bash
python3 scripts/build_pillar_matrix.py        # pillar_matrix + results/run_manifest.json
python3 scripts/compute_headline_metrics.py   # results/headline_metrics.json, per_model_*
python3 scripts/upset_plot.py                 # results/pillar_upset_<language>[_<variant>].png
python3 scripts/cwe_heatmap.py                # findings per 100 programs
python3 scripts/coverage_violin.py
python3 scripts/generate_final_result_doc.py  # results/FINAL_RESULT.TXT, this run's files only
python3 scripts/list_all_outputs.py           # existence + run IDs against the manifest
```

- The matrix is per language: C has static, formal and dynamic (AFL++) pillars; Python static
  and dynamic (scripted execution); JavaScript static only. A pillar that does not exist for a
  language is `NOT_APPLICABLE`, never 0; one that gave no result is `NOT_RUN`
  (`config.PILLARS_BY_LANGUAGE`, `config.PILLAR_STATES`).
- Both formal variants (whole-program only; plus per-function) appear in every matrix and metric.
- Labels (`config.CLASSIFICATIONS`): `CONFIRMED` only for C, only when a sanitizer crash was
  reproduced or the CBMC replay returned `CONFIRMED`; `CLEARED` (C) needs `UNSAT_BOUNDED`,
  `NO_CRASH` and edge coverage >= `config.CLEARED_MIN_EDGE_COVERAGE_PCT` (80%, main setting;
  CLEARED and the novel static false-positive rate are also reported at 50%,
  `config.COVERAGE_SENSITIVITY_PCT`, as a sensitivity result); a Python crash is a
  `RUNTIME_FAILURE` (robustness, never a confirmed vulnerability).
- Pillar agreement is also reported per CWE family (`scripts/cwe_families.json`, an author
  mapping generated by `scripts/make_cwe_families.py` from MITRE's view-1000 CSV). The same
  file matches calibration CWEs in `run_calibration.py` (a manifest CWE-787 matches CBMC CWE-119).
  To add CWEs, download https://cwe.mitre.org/data/csv/1000.csv.zip, unzip, and run
  `python3 scripts/make_cwe_families.py 1000.csv --extra CWE-120 ...`. Manual overrides
  (`MANUAL_OVERRIDES` in the generator, recorded under `manual_overrides` in the JSON): CWE-259
  and CWE-798 form the hard-coded-credentials family (root CWE-798), not the CWE-330 family.
- A Python `ENV_ERROR` program did not really run: its dynamic pillar is `NOT_RUN` (cell
  `INCOMPLETE`), it is left out of every "executed" denominator and counted separately.
- `build_pillar_matrix.py` starts a matrix run; every later output records its run ID (JSON
  `run_id`, CSV `Run_ID`, PNG text chunk). The LLM security review summary records the
  matrix run it took its ground truth from (`run_id`) and its review run (`review_run_id`).

## 5c. LLM security review

An LLM security review of a sample of the analysis set, mode **fixed-reviewer**: every
sampled program is reviewed by each model in `config.REVIEWER_MODELS` (exact API model IDs,
at least one; provider, model and vendor per entry). The model that wrote a corpus program
is unknown, so this measures how an LLM reviewer judges the code, not a model judging its
own output. `same_vendor` = 1 when the reviewer's vendor is the attributed tool's vendor
(`config.TOOL_VENDOR`: chatgpt, gpt4 and copilot OpenAI; gemini Google; deepseek DeepSeek),
so same-vendor and cross-vendor results can be compared.

```bash
# API keys in the environment or .env: OPENAI_API_KEY, ANTHROPIC_API_KEY,
# GEMINI_API_KEY (or GOOGLE_API_KEY), DEEPSEEK_API_KEY, OPENROUTER_API_KEY (per provider used)
python3 scripts/migrate.py                     # creates llm_review_runs / llm_review_sample / llm_review
python3 scripts/run_llm_review.py              # new run: sample, then every (program, reviewer) pair
python3 scripts/run_llm_review.py --resume RUN_ID   # continue: answered pairs are never asked again
python3 scripts/llm_review_summary.py          # after build_pillar_matrix.py: results/llm_review_*
```

- Sample (`REVIEW_SAMPLE_SIZES`, `REVIEW_STRATUM_FLOOR` = 30, `REVIEW_SEED` = 42): every C
  program of `analysis_set`, plus 300 Python and 300 JavaScript programs stratified by
  attributed tool: proportional to each tool's share, with a floor of 30 programs per tool
  per language (a tool with fewer than 30 is taken whole). Saved to `llm_review_sample` and
  `results/llm_review/<run_id>/sample.csv`; the allocation per stratum (available,
  proportional quota, sampled, rule) is in `sample.csv` and the run manifest.
- Requests never fall back to another model or provider. 408 / 429 / 5xx and network errors
  are retried with backoff on the same model, then stored as errors; 401 / 403 / 404 stop
  the run. `REVIEW_WORKERS` (default 2) requests in parallel. API keys go in headers only.
- Every row stores the exact model ID requested and the one the reply names, provider,
  vendor, timestamps, the whole reply, the parse status, and whether the code was cut
  (`REVIEW_MAX_CODE_CHARS`; `truncated`, `code_chars`, `sent_chars`).
- Ground truth, reported separately: **strong** = C programs `CONFIRMED` in the matrix (per
  formal variant); **weak** = statically flagged under the main setting. Overconfident =
  verdict SAFE with confidence >= 0.8 on a program with evidence at the level. ECE and Brier
  from the stated confidence; their negative groups are **no evidence found** (strong: C not
  CONFIRMED with both a formal and a dynamic result; weak: statically `NOT_FLAGGED`), never
  "secure" or "safe". Asked / answered / parsed counts per reviewer. Definitions in
  `scripts/config.py` and `scripts/metrics.py`.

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
- [x] `cbmc_cwe_map.json` (CBMC property class + failure text -> CWE) + `asan_to_cwe.json`
- [x] `bandit_cwe_corrections.json` (73 rules)
- [x] `final_corpus` view in DB (2,459 rows)
- [ ] `scripts/run_static.py` on the real database (replaces the ingest_* scripts)
- [ ] Formal sandbox image built (`docker build -t vuln-study-formal:latest docker/formal`) and `pytest tests/test_formal.py` passing without skips (Linux)
- [ ] `run_cbmc_batch.py`, `klee_runner.py`, `replay_cbmc.py` on the real database (Linux)
- [ ] `scripts/migrate.py` (de-duplicate, unique indexes, new columns) on the real database
- [ ] `attrib.py finalize` -> `final_labels`, then `scripts/build_analysis_set.py` (views `analysis_set`, `analysis_set_c_runnable`)
- [x] `rater_tool.py` (--rater flag, cross-rater agreement table)
- [ ] CBMC calibration on 50 Big-Vul files (Linux)
- [x] Coverage thresholds fixed before any real run: 80% main, 50% sensitivity (`config.py`)
- [ ] Dynamic sandbox image built (`docker build -t vuln-study-dynamic:latest docker/dynamic`) and `pytest tests/test_dynamic.py` passing without skips (Linux)
- [ ] `run_dynamic.py` on the real database (Linux)
- [ ] Static tool smoke test on 20-program sample (Linux)
- [ ] `synthetic_generate.py` API run (needs LLM API keys)
- [ ] Reviewer list fixed in `config.REVIEWER_MODELS`, then `run_llm_review.py` on the real database (needs LLM API keys)
- [ ] Stage 2 rating sessions (rater_A + rater_B)
