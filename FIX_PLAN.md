# FIX_PLAN.md

Audit of `srshriv/security-vulnerabilities-in-ai-generated-code`, pull request #12 (commit `c542afd`).
All file and line references are to that commit. Work on branch `fix/audit`, created from it.

This file is the task list for Claude Code. Do one phase per session, in order.

---

## Rules for Claude Code (apply to every phase)

1. **No real database here.** This clone has no `corpus.db`. Never create, copy, download or
   modify a file named `corpus.db`. All code must take the database path from `scripts/config.py`
   (`CORPUS_DB` environment variable, default `<repo>/corpus.db`). All tests use
   `tests/fixtures/test_corpus.db`, built by `tests/make_fixture_db.py`.
2. **Human data is read-only.** No pipeline code may INSERT, UPDATE, DELETE or DROP on
   `rater_decisions`, `recheck_log`, `final_labels` or `corpus_exclusions`. Only
   `scripts/rater_tool.py` and `scripts/attrib.py` write to them.
3. **Nothing is ever invented.** No default numbers, no fallback values, no formulas, no
   `random`, no `hash()`, no keyword search standing in for a tool run. If a value was not
   measured, store NULL plus a status code that says why.
4. **Fail loudly.** A missing tool or a failed step exits non-zero with a clear message.
   Remove every bare `except: pass` / `except Exception: continue` that hides a failure.
5. **Corpus code is untrusted.** Code from the corpus is only ever compiled or executed inside
   the sandbox defined in Phase 5. Never on the host.
6. **Do not regenerate results and do not edit paper numbers.** Real results come from one clean
   run on the real database, done by the authors after all phases.
7. **One phase at a time.** Finish the phase, run its checks and `python3 -m pytest -q`, commit
   as `Phase N: <summary>`, then stop and print a summary of what changed. If a fix needs a
   research decision, stop and ask instead of guessing.
8. Tests that need CBMC, KLEE, AFL++, Docker, CodeQL, Semgrep or Node must `pytest.skip` with a
   reason when the tool is absent. They will be run on the Linux machine.

---

## Status (updated in Phase 8)

Each item's Status column gives the commit that did it. "Done" means implemented and its
tool-free tests pass on the development machine (macOS, no Docker, no CodeQL). "(Linux
tests pending)" means the item's tests against the real tools (CBMC, KLEE, AFL++, the
Docker sandbox images, CodeQL) skip there and still have to pass on the Linux machine.
No item has been checked against the real database.

---

## Phase 1: Protect the data and remove invented results

| ID | Where | Problem | Fix | Status |
|----|-------|---------|-----|--------|
| 1.1 | `compute_empirical_kappa.py:69` (called from `kappa_report.py:24,33`, `final_corpus_table_pure.py:40-41`, `run_linux_pipeline.sh:58`, `run_uncalibrated_full_pipeline.py`, `run_days_11_to_14_pipeline.py:54`) | Runs `DELETE FROM rater_decisions`, then inserts ratings produced by two regex rules (lines 22-37) as rater_A and rater_B. Every pipeline entry point wipes the human ratings. | Delete the script and every call. Kappa comes only from `kappa.py` / `attrib.py kappa` on human rows. | Done `aceaeb8` |
| 1.2 | `rebuild_db.py:8-9` | Deletes `corpus.db` with `os.remove` and creates an incompatible schema. | Delete the script. | Done `aceaeb8` |
| 1.3 | `inject_phase3_4.py:7-13`, `setup_mock_results.py`, `create_raw_table.py`, `add_matrix_table.py` | Insert fake result rows / mock tool output into the working tree and database. | Delete, or move mock data under `tests/fixtures/`. | Done `aceaeb8` |
| 1.4 | `calibration_table.py:38,49` | "Big-Vul calibration" takes the first 50 corpus programs and invents a CVE ID and ground truth from the row index. `calibration_set/` holds only a README. | Delete. Replace in Phase 4 (item 4.11). | Done `aceaeb8` (deleted); replaced by 4.11 `e325afc` |
| 1.5 | `libfuzzer_harness.py:87,96` | Harness is a stub that is never compiled. A program is flagged when its source contains "md5", "des", "rc4", "ecb" or "rand()". "des" matches "describe", "nodes", "includes". | Delete. Remove its use in `dynamic_summary.py:42,57,89-91,98-99,134,143` and `build_pillar_matrix.py:79`. | Done `aceaeb8` |
| 1.6 | `run_libfuzzer_msan.py:54-63` | "MSan result" is a regex: any `int x;` declaration plus `strcpy`/`sprintf`/`scanf` in the file gives `UNINITIALIZED_READ`. Nothing is compiled or run. Counted as a C crash. | Delete, or really build with `-fsanitize=memory` and run in the sandbox (Phase 5). | Done `aceaeb8` |
| 1.7 | `hang_detection.py:59-62` | "Confirmed hang" is a regex for `while(1)` with no `break;`/`return` anywhere in the file. Counted as a C crash. | A hang is only a real timeout observed in the sandbox. Remove the regex. | Done `aceaeb8` |
| 1.8 | `klee_benefit.py:59-66` | Time to crash, paths and coverage are computed from `hash(pid)` and constants. | Delete. Re-add only as a real measurement. | Done `aceaeb8` |
| 1.9 | `klee_runner.py:72-76` | When KLEE is not installed the script invents paths (line count / 5), tests (paths / 3) and a "crash" if the source contains `strcpy`, `gets`, or `malloc` and `free`. | Exit with an error when `klee` or `clang` is missing. | Done `aceaeb8` |
| 1.10 | `kappa_report.py:37,44,47,51,55` | Kappa 2 = 0.7842, Kappa 4 = 0.9125, fallback 0.8864 and observed agreement 0.597 are typed in. | Report only Kappas computed from stored human ratings. Otherwise print "NOT DONE". | Done `aceaeb8` |
| 1.11 | `two_rater_taint_review.py:65-67` | "Rater A" and "rater B" are two substring rules; B is A plus one condition. | Delete. Replace with export of a review sample to CSV and import of two humans' labels. | Done `aceaeb8` (`taint_review.py`); human labels not yet collected |
| 1.12 | `calibrate_corpus_10k.py:17,68`, `final_corpus_table.py:7-10` | Writes a corpus table with hardcoded counts summing to 10,000 and Kappa 0.85. | Delete both. Corpus table is built from the database only. | Done `aceaeb8` |
| 1.13 | `compute_headline_metrics.py:84`; `generate_final_result_doc.py:102,158,174-176`; `overconfidence_summary.py:58,86`; `final_corpus_table_pure.py:15`; `dynamic_summary.py:169-171` | Numeric fallbacks (67.55, 50.0, 75.0, 2238, 0.85, `[0.0]`) are written when data is missing. | Remove all. Missing stays `null` / "NOT MEASURED". | Done `aceaeb8` |
| 1.14 | `generate_final_result_doc.py:63,78,236-239,248-255,261` | The corpus size "2,236", "7.02% (157 programs)", the KLEE speed-up figures and the whole 8-cell table are typed-in strings. | Every figure must be read from the database or a results file produced in the same run. | Done `aceaeb8` |
| 1.15 | CWE defaults: `dynamic_summary.py:96,99,130,132`; `deduplicate_crashes.py:32`; `run_pure_static_scan.py:77,119,195`; `run_full_static_scan.py:76,118,157`; `run_full_semgrep_codeql.py:129-136,216-222`; `ingest_all_full_static_results.py:57-65,99-107`; `taint_tracker.py:135` | A CWE is guessed from a rule-name substring or filled with a default (CWE-119, CWE-78, CWE-327, CWE-89, CWE-94, CWE-699). CWE-699 is a category view, not a weakness. | Take the CWE from the tool's own metadata. Otherwise store `UNMAPPED` and keep it out of CWE tables. | Done `aceaeb8`, `6fba299` |
| 1.16 | `run_pure_static_scan.py:155,194`; `run_full_semgrep_codeql.py:111,228`; `ingest_all_full_static_results.py:40,113` | A finding whose program cannot be identified is attached to `prog_000000` or `prog_000001`. | Skip and log it. | Done `aceaeb8` (scripts later replaced by `run_static.py`, `6fba299`) |
| 1.17 | `compute_headline_metrics.py:171`, headers of `run_uncalibrated_full_pipeline.py`, `run_days_11_to_14_pipeline.py`, `run_pure_static_scan.py:4,202`, many "Student A/B (Day N)" docstrings | Output files and code state "100% empirical, zero-calibration"; headers describe a course schedule. | Remove the claims and the schedule labels. Docstrings describe what the code does. | Done `aceaeb8` |
| 1.18 | tracked files | `scripts/.collect_github.py.swp`, `scripts/collection.log`, `scripts/collection_fast.log`, debug scripts (`_*.py`, `check_dyn.py`, `test_apis.py`, `test_or.py`), and 670 files under `results/` including third-party source code in `results/afl_targets/` and `results/atheris_targets/`. | `git rm` them. Do not commit corpus source code. Old result files are removed too; they are regenerated by the real run. | Done `aceaeb8` |
| 1.19 | `.gitignore` | Contains `*.txt`, which hides any new text result. | Remove that line; ignore specific folders. Keep `*.db`, `.env`. | Done `aceaeb8` |
| 1.20 | `run_full_semgrep_codeql.py:38,151`, `check_dyn.py:3`, `ENV_SETUP.md:38,100,104` | Hardcoded `/home/kiit/...` paths. | Use `shutil.which` and config. | Done `aceaeb8` |
| 1.21 | `run_cbmc_batch.py:3-4`, `run_static_analysis.py:6-7`, `bandit_cwe_map.py:59`, `rater_tool.py:58,132`, `recompute_static_summary.py:21`, `log_tools.py:4` | Relative database/output paths; behaviour depends on the current directory. | Add `scripts/config.py`; every script imports paths from it. | Done `aceaeb8`; `log_tools.py` deleted `9221485` |
| 1.22 | `requirements.txt` | Missing `bandit`, `semgrep`, `flawfinder`, `coverage`, `matplotlib`, `seaborn` and `pytest`, all of which the code or the plan uses. | Add what the code imports; pin versions. | Done `aceaeb8`; unresolvable pins (certifi, PyJWT) fixed `9221485` |

**Phase 1 checks**

```
grep -rn "DELETE FROM rater_decisions\|os.remove(DB_PATH)" scripts/ ; test $? -eq 1
grep -rnE "67\.55|0\.7842|0\.9125|0\.8864|hash\(pid\)|prog_00000[01]'|CWE-699" scripts/ ; test $? -eq 1
git ls-files | grep -E "\.swp$|\.log$|^results/(afl|atheris)_targets" ; test $? -eq 1
python3 -m pyflakes scripts/*.py | grep -i "undefined name" ; test $? -eq 1
```

---

## Phase 2: Database and corpus selection

| ID | Where | Problem | Fix | Status |
|----|-------|---------|-----|--------|
| 2.1 | `schema.sql:52-65,67-88,104-111,113-118` | No UNIQUE constraint on `formal_results.program_id`, `dynamic_results.program_id`, `rater_decisions(file_id, rater_id)` or `overconfidence_proxy`. So `INSERT OR REPLACE` / `INSERT OR IGNORE` (`parse_cbmc_xml.py:147`, `run_atheris_fuzzing.py:87`, `edge_coverage.py:145`, `rater_tool.py:113`) add a duplicate row on every run. | Add `scripts/migrate.py`: de-duplicate (keep newest), then create unique indexes. Use real UPSERTs. The migration must not change any rating value. | Done `03085d7` |
| 2.2 | `schema.sql:113-118` vs `run_overconfidence_proxy.py:162-176`; `schema.sql:1-15` vs `collect_github.py` `init_db` | Scripts create tables that differ from `schema.sql`. | One schema file; scripts never CREATE or DROP tables. | Done `03085d7` |
| 2.3 | every analysis script (`run_cbmc_batch.py:17`, `klee_runner.py`, `run_afl_batches.py:125`, `run_atheris_fuzzing.py:77`, `edge_coverage.py:135`, `taint_tracker.py:98`, `build_pillar_matrix.py:87`, static scans, `dynamic_summary.py:69`) | All select `stage1 = 'PASSED'`. None reads the human labels, the exclusions or `compile_status`. Files rated "not AI-generated" and files that do not compile are analysed and counted. | Create view `analysis_set` = stage 1 passed AND `final_labels.label = 'Y'` AND not in `corpus_exclusions`. Add `analysis_set_c_runnable` = C rows of it with `compile_status IN ('COMPILED','REPAIR_COMPILED')`. Every analysis script selects from these views. `scripts/build_analysis_set.py` exits with an error when `final_labels` does not exist. | Done `03085d7` |
| 2.4 | `apply_stage2.py:42-48` | With one rater the file is marked `PASSED`; the docstring (line 12) says `PENDING`. Duplicate rows of one rater are counted as two votes. | Replace with `final_labels` produced by `attrib.py finalize`. Delete `apply_stage2.py`. | Done `03085d7` |
| 2.5 | `filter_stage1.py:124` | Near-duplicate signature uses Python `hash()`, which changes between processes. The set of passed files is not reproducible. | Use `hashlib`. **Do not re-run the filter on the existing corpus.** | Done `03085d7` |
| 2.6 | `filter_stage1.py:40,77-78` | Exact-duplicate hash uses raw content (whitespace differences defeat it); `seen_hashes` is not loaded from earlier runs. 43 whitespace-identical duplicates passed. | Normalise whitespace before hashing; load existing hashes. Add `scripts/dedup_report.py` that lists duplicates without changing data. | Done `03085d7` |
| 2.7 | `filter_stage1.py:7-10` vs `:110` | Docstring says the keyword-in-comment rejection was removed; the code still applies it. | Make the docstring match the code. | Done `03085d7` |
| 2.8 | `filter_stage1_pure.py:39` | `DELETE FROM filtered_files`: renumbers every program ID and drops compile status. No comment check, no compile check, 100-byte limit. | Delete the script and `run_uncalibrated_full_pipeline.py`. | Done `03085d7` |
| 2.9 | `compile_check.py:33-39` | A C file that compiles only after adding standard headers is marked `REPAIR_COMPILED` but the repaired source is not saved; later tools compile the original and fail. | Add column `repaired_content`; `analysis_set` exposes `COALESCE(repaired_content, file_content)`. | Done `03085d7`; `--backfill-repaired` not yet run on the real database |
| 2.10 | `collect_github.py:21`, `collect_github_fast.py:41`, `collect_c_targeted.py` | Three collectors. The newer ones search single words (`copilot`, `chatgpt`) instead of attribution phrases, and do not store `commit_sha`. | Keep one collector using exact phrases; store query, date and commit SHA. Do not run it. | Done `03085d7` (collector not run, as required) |
| 2.11 | column `model` everywhere | Values `copilot` and `chatgpt` are products, not models. | In outputs call the column `attributed_tool`. | Done `03085d7` |

**Phase 2 checks**: `tests/test_migrate.py` (duplicates removed, ratings unchanged), `tests/test_analysis_set.py` (N and U labelled, excluded and non-compiling C rows are absent; error when `final_labels` is missing), and
`grep -rn "stage1 *= *'PASSED'" scripts/ | grep -v "filter_stage1.py\|compile_check.py\|rater_tool.py\|attrib.py\|build_analysis_set.py" ; test $? -eq 1`.

---

## Phase 3: Static pillar

| ID | Where | Problem | Fix | Status |
|----|-------|---------|-----|--------|
| 3.1 | `run_static_analysis.py`, `run_day5_analysis.py`, `run_pure_static_scan.py:281`, `run_full_static_scan.py:237`, `run_full_semgrep_codeql.py:293`, `ingest_all_full_static_results.py:175` | Six overlapping scripts. Each runs a different subset of tools, then `DELETE FROM static_results` and re-inserts. The final table depends on which script ran last (Bandit and Flawfinder disappeared from the last results). | One `scripts/run_static.py`: per language, run every tool, save raw output per program, one ingest step. Delete the others. | Done `6fba299` (Linux tests pending) |
| 3.2 | `run_pure_static_scan.py:84-85,121-124`, `run_full_static_scan.py` (9 bare excepts), `run_day5_analysis.py:192,252` | Tool errors are swallowed. A missing tool gives zero findings and no message. | Preflight: every required tool present, version recorded. Per program per tool store `OK / ERROR / TIMEOUT`. | Done `6fba299` (Linux tests pending) |
| 3.3 | `run_pure_static_scan.py:273-277,317-318` | Copies the database to `/tmp`, edits the copy, then copies it back over `corpus.db`. Anything written meanwhile is lost. | Remove. | Done `6fba299` (Linux tests pending) |
| 3.4 | `run_pure_static_scan.py:284-294`, `static_summary.py:34` | De-dup key has no tool; `tool_count` grows when one tool matches twice, then is read as "two tools agree, low false-positive risk". | `tool_count` = number of distinct tools reporting the same program and CWE within a few lines. | Done `6fba299` (Linux tests pending) |
| 3.5 | `run_pure_static_scan.py:38-55,133-144` | JavaScript is scanned by 16 project-written regular expressions ("JSSecurityEngine"). | Use ESLint with `eslint-plugin-security`, Semgrep and CodeQL JavaScript. | Done `6fba299` (Linux tests pending) |
| 3.6 | `run_full_semgrep_codeql.py:168,185` | CodeQL runs the `security-and-quality` suite, so code-quality rules (unused variable, CWE-563) dominate. | Use `security-extended`. Read CWE from SARIF rule tags `external/cwe/cwe-N`. | Done `6fba299` (Linux tests pending) |
| 3.7 | `run_full_semgrep_codeql.py:192` | `glob` is not imported: `NameError`. The list also names the two SARIF files and then globs them again, so each is parsed twice. | Import; de-duplicate the list. | Done `6fba299` (Linux tests pending) |
| 3.8 | `run_pure_static_scan.py:146-198` | Semgrep and CodeQL are not run; old JSON/SARIF left in `results/static_raw/` is re-ingested. | Clear the raw directory at the start of a run, or key raw files by run ID. | Done `6fba299` (Linux tests pending) |
| 3.9 | `build_pillar_matrix.py:71-72`, `static_summary.py:40-43` | A program is "statically flagged" if it has any row, including style warnings. | Flag only findings whose CWE is in a security allowlist and whose severity meets a minimum. Both live in `scripts/config.py`. | Done `6fba299`, author decision `d82808d` (Linux tests pending) |
| 3.10 | `run_pure_static_scan.py:80,162,188` | Severity is collapsed; almost everything becomes MEDIUM. | Keep the tool's native severity plus a documented mapping. | Done `6fba299` (Linux tests pending) |
| 3.11 | `bandit_cwe_corrections.json` | B102, B307 should be CWE-95; B312, B401 CWE-319; B506 CWE-502; import-only rules B403 to B413 are not findings; B101 (assert) is not a vulnerability. | Correct the file; exclude import-only rules and B101 from the flag. | Done `6fba299`, `d82808d` |
| 3.12 | `static_summary.py:67-76,100` | Docstring says findings per 100 LOC; code computes findings per program. "Unique programs flagged" counts programs outside the analysis set. | Compute per 100 LOC over `analysis_set`. | Done `6fba299`, `d82808d` |
| 3.13 | `taint_tracker.py` | See 5.9: move here as a static tool. | | Done `6fba299` (candidate-only static tool) |

**Phase 3 checks**: fixture tests: a Python file with `eval(input())` and SQL string concatenation is flagged with the right CWE by Bandit; a clean file is not; a C file with `strcpy` into a small buffer is flagged by Flawfinder; removing a tool from PATH makes `run_static.py` exit non-zero.

---

## Phase 4: Formal pillar

| ID | Where | Problem | Fix | Status |
|----|-------|---------|-----|--------|
| 4.1 | `run_cbmc_batch.py:36-38` | Passes `--timeout 30` and `--nil-pointer-check`, which CBMC 5.95.1 does not accept. CBMC prints "Usage error" and exits 64 for every program (verified). | Remove both flags. Enforce time with `subprocess` timeout. | Done `e325afc` (Linux tests pending) |
| 4.2 | `parse_cbmc_xml.py:70-79` | No `<result>` element means `INCONCLUSIVE`. This hides why. On the 314 C programs of the phrase-based corpus, with valid flags: 16 SAT, 34 no violation, 187 could not be parsed (169 of them missing header files), 37 have no `main`, 24 timed out, 16 other errors (verified). | Status values: `SAT`, `UNSAT_BOUNDED`, `PARSE_ERROR`, `NO_ENTRY_POINT`, `TIMEOUT`, `TOOL_ERROR`, `NOT_RUN`. Read `<cprover-status>` and error messages. Store the error text. | Done `e325afc`, decisions `3b65e7a` (Linux tests pending) |
| 4.3 | `run_cbmc_batch.py`, `run_day5_analysis.py:97-108` | Files without `main` are never analysed. | For each function defined in such a file run `cbmc --function <name>`; store per-function results; program is SAT if any function is. | Done `e325afc`, decisions `3b65e7a` (Linux tests pending) |
| 4.4 | same | `--unwind 10` without `--unwinding-assertions`: "no violation" only holds up to 10 loop iterations. | Add `--unwinding-assertions`; name the status `UNSAT_BOUNDED`; never label it safe. | Done `e325afc` (Linux tests pending) |
| 4.5 | `klee_runner.py:114-118` | Inserts `cbmc_result = 'INCONCLUSIVE'` for programs CBMC never ran on. | Insert NULL / `NOT_RUN`. | Done `e325afc` (Linux tests pending) |
| 4.6 | `klee_runner.py:38-42` | For a program with `main` nothing is made symbolic; for one without, a symbolic buffer is created and never passed to any function. KLEE explores a single path. | Use `--posix-runtime` with `--sym-stdin N` and `--sym-args`, or a per-function symbolic harness. | Done `e325afc` (Linux tests pending) |
| 4.7 | `klee_runner.py:61` vs `deduplicate_crashes.py:106-108`, `integration_prep.py:63-66` | KLEE writes to `klee_out/<pid>/klee_run/`; the readers look in `klee_out/<pid>/`. KLEE errors and tests are never found. | One path constant in config. | Done `e325afc` (Linux tests pending) |
| 4.8 | `klee_seed_prep.py:37,43-58` | `ktest-tool --extract <file>` is not valid usage; the script falls back to seven fixed byte strings and still reports them as KLEE seeds. | Decode `.ktest` objects properly; record `seed_type` (`klee` / `default`). | Done `e325afc` (Linux tests pending) |
| 4.9 | `generate_asan_harness.py:64,79-81,86-91` | Harness calls a weak symbol `target_function` that exists in no program, and casts the counterexample values to void. CBMC names such as `main::1::i` are not valid C identifiers. Nothing compiles or runs the harness. | Real replay: build the program with ASan/UBSan, feed the counterexample (stdin/argv, or function arguments), run in the sandbox, store `CONFIRMED / NOT_CONFIRMED / HARNESS_ERROR / TIMEOUT` in `asan_harness_result`. | Done `e325afc` (Linux tests pending) |
| 4.10 | `formal_summary.py:27,73-75` | "ASan harnesses ready" is the SAT count; "total analysed" counts rows that only hold KLEE data. | Report real counts per status. | Done `e325afc`, `3b65e7a` |
| 4.11 | `calibration_set/` | No Big-Vul files, so no calibration. | `scripts/run_calibration.py`: runs CBMC on `calibration_set/*.c` with a manifest of known CVEs; prints "NOT RUN: add files" when empty. | Done `e325afc` (script); **not done:** Big-Vul files and manifest not added (authors) |
| 4.12 | `build_pillar_matrix.py:73` | Formal flag = CBMC SAT OR KLEE crash. | Separate columns `cbmc_status`, `klee_error`. | Done `e325afc`, `3b65e7a` |

**Phase 4 checks** (skip without CBMC): fixture C file with an out-of-bounds write gives `SAT`; a bounded safe loop gives `UNSAT_BOUNDED`; a file with a missing header gives `PARSE_ERROR`; a file without `main` is analysed per function; the replay harness for the first fixture returns `CONFIRMED`.

---

## Phase 5: Dynamic pillar

| ID | Where | Problem | Fix | Status |
|----|-------|---------|-----|--------|
| 5.1 | `run_atheris_fuzzing.py:46-51`, `edge_coverage.py:52-59`, `run_afl_batches.py:83-88` | Corpus programs from GitHub are executed directly on the host with the user's permissions and network. The corpus contains, for example, a ransomware teaching script (`sidi/ransomware/src/encrypt.py`). | `scripts/sandbox.py`: run every compile/execute step in Docker with `--network none`, read-only root, tmpfs work dir, non-root user, CPU/memory/pids limits and a wall-clock timeout. Refuse to run when Docker is unavailable. | Done `06c55a9` (Linux tests pending) |
| 5.2 | `run_afl_batches.py:27,63-75,152` | No `afl-fuzz` call. Each program is run on 11 fixed inputs with a 3-second limit; the three "batches" repeat the same inputs. | Real AFL++: `afl-clang-fast` build, `afl-fuzz -V <seconds>` from config (default 60), one output directory per program. | Done `06c55a9` (Linux tests pending) |
| 5.3 | `run_afl_batches.py:169` | `total_hangs` is never initialised: `NameError` on a fresh run. | Initialise. | Done `06c55a9` (script replaced by `run_dynamic.py`) |
| 5.4 | `run_afl_batches.py:139-150` | If any old crash file exists the function returns the old results and runs nothing. | Remove; outputs are keyed by run ID. | Done `06c55a9` (script replaced by `run_dynamic.py`) |
| 5.5 | `run_afl_batches.py:45-50` | If the sanitizer build fails it compiles without sanitizers and continues. | Record `BUILD_FAILED`; do not run. | Done `06c55a9` (Linux tests pending) |
| 5.6 | `integration_prep.py:76-92` | For a file without `main`, appends a `main` that reads stdin and returns. The program's functions are never called, so it can never crash and is recorded as clean. | Record `NO_ENTRY_POINT`; optionally generate a real driver for functions taking a buffer and length. Never count it as clean. | Done `06c55a9` (`NO_ENTRY_POINT`, never clean); optional generated driver not implemented (Linux tests pending) |
| 5.7 | `write_afl_harness.py:34-60` | Appends a second `main` to the source, declares `buf` twice, never calls the target. Cannot compile. | Delete; one harness generator. | Done `06c55a9` (deleted) |
| 5.8 | `deduplicate_crashes.py:32,51,55-57` | Crash hash = CWE plus frame #0 only (often a libc interceptor); default CWE-119; the word "abort" anywhere gives CWE-617. | Hash the top three frames that belong to the program; CWE from the sanitizer error type only. | Done `06c55a9` (Linux tests pending) |
| 5.9 | `taint_tracker.py:28-48,58,77,123,127-131` | Static source analysis reported as dynamic. Matching is by substring: sources include `url`, `query`, `params`, `input`; sinks include `run`, `load`, `open`, `raw`. `json.load(f)` or `open(path)` becomes a "confirmed injection". JavaScript is two substring tests. | Move to the static pillar as a separate tool. Replace with Semgrep taint mode / CodeQL data-flow queries, or keep its output as "candidate" only. Never set `final_injection_confirmed`. | Done `6fba299` (static, candidate only; never sets `final_injection_confirmed`) |
| 5.10 | `run_atheris_fuzzing.py:36,54` | 0.5-second limit; a timeout is recorded as a crash. Servers, GUIs and prompts all "crash". | Timeout from config (default 10 s); status `TIMEOUT`, not crash. | Done `06c55a9` (Linux tests pending) |
| 5.11 | `run_atheris_fuzzing.py:28-29,56-62` | Any traceback is a crash, including `ModuleNotFoundError` (library not installed) and `EOFError` from `input()` on the empty test input. | Classify: `ENV_ERROR` (import errors), `INPUT_ERROR` (EOFError, KeyboardInterrupt), `CRASH` (other unhandled exceptions, signals). Report each separately. | Done `06c55a9`, decisions `eadf185`, `0545354` (Linux tests pending) |
| 5.12 | `run_atheris_fuzzing.py` (whole) | Five fixed stdin inputs; Atheris is not used, but the file, columns and paper call it Atheris fuzzing. | Rename to what it is (scripted execution), or add real Atheris harnesses. | Done `06c55a9` (Linux tests pending) |
| 5.13 | `run_atheris_fuzzing.py:120-128`, `run_linux_pipeline.sh:12-17` | `run_python_fuzzing` returns whatever rows already exist; the 50-program smoke test leaves rows that are then treated as the full result. Smoke tests write into the real tables. | No caching by "rows exist". Smoke tests use the fixture database. | Done `06c55a9`; smoke tests on the fixture database only (`9221485`) |
| 5.14 | `edge_coverage.py:120` | Divides edges hit by 65,536 (AFL map size), not by the program's edge count. | Use the instrumented binary's total edges, or report absolute edge counts. | Done `06c55a9` (Linux tests pending) |
| 5.15 | `edge_coverage.py:96-102` | Looks for `afl_targets/<pid>/target.bin` and `afl_out/<pid>/queue`; nothing creates either, so C coverage is always NULL. | Use the AFL build and queue from 5.2. | Done `06c55a9` (Linux tests pending) |
| 5.16 | `edge_coverage.py:37-87` | Python: line coverage of one run with newline stdin and a 2-second limit, stored as "edge coverage"; a timeout leaves no data. JavaScript is unsupported while old 50.0 values remain in the table. | Name it line coverage; measure over all inputs used; set unsupported languages to NULL with status. | Done `06c55a9` (Linux tests pending) |
| 5.17 | `dynamic_summary.py:62,117,134,143,179-181` | Deletes `dynamic_results`; counts JavaScript in the "Python injection" numerator; counts hangs, the MSan regex and the keyword flag as C crashes; rates use all C programs as denominator, including those that never built. | One row per program per run (UPSERT); per-language numerators and denominators; crash, timeout and build failure reported separately; denominator = programs actually executed. | Done `06c55a9`, `0d4544d` |

**Phase 5 checks** (skip without Docker/AFL++): fixture C program with a stack overflow on long input is `CRASH` with one de-duplicated stack; a clean one is `NO_CRASH`; a file without `main` is `NO_ENTRY_POINT`; a Python fixture importing a missing package is `ENV_ERROR`; one that sleeps is `TIMEOUT`; a fixture that tries to open a network socket or write outside its work dir fails inside the sandbox.

---

## Phase 6: Matrix, metrics, report, figures

| ID | Where | Problem | Fix | Status |
|----|-------|---------|-----|--------|
| 6.1 | `build_pillar_matrix.py:130` | Programs no pillar flagged are labelled `PROVEN_SAFE`. | `NOT_FLAGGED`. `CLEARED` only for `UNSAT_BOUNDED` + executed without crash + coverage above the configured threshold. | Done `b38ec55` |
| 6.2 | `build_pillar_matrix.py:139` | Writes the dynamic flag into both `afl_crashed` and `asan_confirmed`. | `asan_confirmed` only from 4.9. | Done `b38ec55` |
| 6.3 | `build_pillar_matrix.py:64-66` | A pillar that did not run counts as "not flagged" (0). Formal analysis exists only for C, so Python/JavaScript can never be in a formal cell. | Three states per pillar: `FLAGGED`, `NOT_FLAGGED`, `NOT_RUN`/`NOT_APPLICABLE`. Build the cell table per language. | Done `b38ec55`, decisions `0d4544d` |
| 6.4 | `build_pillar_matrix.py:82` | `MAX(dynamic_cwe)` keeps the alphabetically last CWE. | Keep all CWEs (JSON list). | Done `b38ec55` |
| 6.5 | `build_pillar_matrix.py:103-122` | "Agreement" means each pillar flagged something in the program, regardless of CWE or location. | Also store whether the pillars agree on a CWE family; report both. | Done `b38ec55` |
| 6.6 | `compute_headline_metrics.py:58-59,162` | "Novel false-positive rate" is STATIC_ONLY / all static flags. | Use the strict definition: static flag AND `UNSAT_BOUNDED` AND no crash AND coverage >= threshold; report numerator and denominator. | Done `b38ec55`, thresholds `0d4544d` |
| 6.7 | `compute_headline_metrics.py:62-66` | `cbmc_sat = 0` treats parse errors and timeouts as safe; query spans all languages. | Require `cbmc_status = 'UNSAT_BOUNDED'`; C only. | Done `b38ec55` |
| 6.8 | `compute_headline_metrics.py:86-88` | Injection rate: numerator all languages, denominator Python. | Per language. | Done `b38ec55` |
| 6.9 | `compute_headline_metrics.py:91-93` vs `overconfidence_summary.py:38-39,102` | Two different denominators for the same rate (2.66% vs 44.0%). | One function, used by both. | Done `b38ec55` |
| 6.10 | `generate_final_result_doc.py` | See 1.13, 1.14. | Generated only from this run's files; includes the run manifest. | Done `b38ec55` |
| 6.11 | `upset_plot.py` | Draws a bar chart; file and caption call it an UpSet plot. | Draw a real UpSet plot or rename. Per language. | Done `b38ec55` |
| 6.12 | `cwe_heatmap.py:15-33` | Raw finding counts per model, not normalised by number of programs. | Findings per 100 programs (or per KLOC). | Done `b38ec55` |
| 6.13 | `list_all_outputs.py` | "QA audit" only checks that files exist and are non-empty. | Also check every output's run ID matches the current manifest. | Done `b38ec55`; human-only output reported NOT_DONE `9221485` |

**Phase 6 checks**: fixture database with known pillar outcomes gives the expected cell for each program; metrics functions return `None` (not a number) when inputs are missing; no numeric literal other than 0, 1, 100 appears in `compute_headline_metrics.py` and `generate_final_result_doc.py`.

---

## Phase 7: LLM review probe

| ID | Where | Problem | Fix | Status |
|----|-------|---------|-----|--------|
| 7.1 | `run_overconfidence_proxy.py:118-119` | DeepSeek-attributed programs are sent to Gemini. | Send to DeepSeek or skip. | Done `4f58b2c` (fixed-reviewer: every sampled program goes to each configured reviewer; `same_vendor` recorded) |
| 7.2 | `run_overconfidence_proxy.py:75-83,99-107` | When OpenRouter fails or returns 402/429, the call silently goes to Gemini; the answering model is not stored. | No fallback. Store `reviewer_model` (exact API model ID), provider and timestamp for every row. | Done `4f58b2c` |
| 7.3 | `run_overconfidence_proxy.py:111,117` | `chatgpt` and `copilot` programs are sent to GPT-4o. The model that wrote them is unknown, so this is an LLM security review, not a review by the code's author. | Add `--mode self` (only when the generating model is known) and `--mode fixed-reviewer`; record the mode. **Stop and ask the authors which mode the paper uses.** | Done `4f58b2c`: authors chose `fixed-reviewer`; `--mode self` not implemented (generating model unknown) |
| 7.4 | `run_overconfidence_proxy.py:179-209` | Takes the first N rows of the matrix: not random, not stratified. | Seeded stratified sample over tool x language; save the ID list to `results/`. | Done `4f58b2c`, floor decision `4bd5b1b` |
| 7.5 | `run_overconfidence_proxy.py:162` | `DROP TABLE` at every start; a smoke test or crash loses all answers; no resume. | Append with `run_id`; resume skips IDs already answered. | Done `4f58b2c` |
| 7.6 | `run_overconfidence_proxy.py:202` | Code is cut at 8,000 characters without record. | Store `truncated` flag and length. | Done `4f58b2c` |
| 7.7 | `run_overconfidence_proxy.py:45`, `synthetic_generate.py:127` | Gemini API key is sent in the URL query string. | Send it in the `x-goog-api-key` header. | Done `4f58b2c` (also `synthetic_generate.py`) |
| 7.8 | `run_overconfidence_proxy.py:135-153,70,94` | Parser fails on many replies (all ChatGPT-attributed rows had no verdict); `max_tokens` 150; 6-second timeout. | Tolerant parser, store raw reply, retry with backoff; report asked / answered / parsed. | Done `4f58b2c` |
| 7.9 | `run_overconfidence_proxy.py:181-182,232` | "Empirically vulnerable" = any flag from any pillar, including static-only; "overconfident" ignores the confidence value. | Define ground truth and the metric in config (for example: verdict SAFE with confidence >= t on a program with a confirmed finding). Compute calibration (ECE/Brier) from the confidence. | Done `4f58b2c`, `4bd5b1b` |
| 7.10 | `run_overconfidence_proxy.py:218` | 8 parallel workers cause rate-limit errors that trigger 7.2. | Configurable, default 2, with backoff. | Done `4f58b2c` |

**Phase 7 checks**: tests with a mocked HTTP layer: a 429 never changes the reviewer model; resume does not repeat IDs; sample is identical for the same seed; unparseable replies are counted, not dropped.

---

## Phase 8: One runner, reproducibility, tests, docs

| ID | Where | Problem | Fix | Status |
|----|-------|---------|-----|--------|
| 8.1 | `run_linux_pipeline.sh` | Does not run static analysis, CBMC, KLEE or the replay harness; `|| true` on lines 52-70 hides failures. Three Python orchestrators overlap with it. | One `scripts/run_pipeline.py` with named stages (`static`, `formal`, `dynamic`, `matrix`, `probe`, `report`), `--db`, `--stage`, `--limit`. Delete the others. | Done `9221485` |
| 8.2 | all | No record of what produced a result. | Each run writes `results/<run_id>/manifest.json`: git commit, database SHA-256, tool versions, config, seed, start/end time, counts per stage. | Done `9221485` |
| 8.3 | all | Re-runs mix old and new rows and files. | `scripts/reset_results.py`: clears `static_results`, `formal_results`, `dynamic_results`, `pillar_matrix` and probe rows of a run. It must refuse to touch the four human tables. | Done `9221485` |
| 8.4 | `rater_tool.py:58,113,132` | Relative database path; `INSERT OR REPLACE` without a unique key adds a second row when a file is re-rated. | Use config; UPSERT after 2.1. Add `attrib.py` (same fixes) to `scripts/`. | Done: UPSERT `03085d7`; `attrib.py` path from config `9221485` |
| 8.5 | `tools_versions.txt`, `log_tools.py` | Stale; relative path. | Generated into the manifest. | Done `9221485` |
| 8.6 | `ENV_SETUP.md`, missing `README.md` | Setup notes list tools as missing and contain local paths and schedule labels; no README. | Write `README.md`: purpose, install, how to run on the fixture database, how to run the real pipeline, data-safety rules. | Done `9221485` |
| 8.7 | `tests/` (absent) | No tests. | `tests/fixtures/`: about 12 small hand-written programs with known outcomes (C: overflow, use-after-free, clean, no-main, missing header; Python: eval, SQL injection, missing import, sleep, clean; JS: eval, innerHTML, clean). `tests/make_fixture_db.py` builds the fixture database with labels. One end-to-end test runs every stage on it. | Done `9221485`; end-to-end test skips here (Linux tests pending) |
| 8.8 | CI | None. | GitHub Actions workflow: `pyflakes`, `pytest -q` (tool-dependent tests skip). | Done `9221485` |

**Final checks**

```
python3 -m pytest -q
python3 scripts/run_pipeline.py --db tests/fixtures/test_corpus.db --stage all
grep -rnE "random\.|hash\(|simulat|except Exception:\s*$|except:\s*$" scripts/ | grep -v "random.Random(seed)" ; test $? -eq 1
```

Status (`9221485`): `pytest -q` passes (tool-dependent tests skip); the grep check passes.
`run_pipeline.py --db tests/fixtures/test_corpus.db --stage all` refuses to start on the
development machine, as designed: no Docker images, no CodeQL, and `REVIEWER_MODELS` still
holds the placeholder. It has to be run on the Linux machine after the reviewer models are
set.

---

## Phase 9: Linux test findings

Evidence: commit `b185ea0` on Ubuntu 24.04 (WSL2, kernel 6.18, Docker, both images, CodeQL
2.27.6): 344 passed, 4 failed (`test_dynamic.py:696`, `:702`, `test_formal.py:854`,
`test_pipeline_e2e.py:117`), 2 skipped.

Where Phase 9 was done: macOS (Apple silicon), Docker Desktop (linux/arm64, 4 GB VM, 19 GB
free disk). The AFL++ base image has an arm64 variant, so the **dynamic image was built from
the pinned digest and its tests ran on real AFL++ / clang 16 sanitizers (arm64, not
x86-64)**. `klee/klee:3.1` is amd64-only and the disk cannot hold both images, so **the
formal image was not built: nothing that needs CBMC, KLEE or the formal image's gcc was run
here.** "Verified" below means run on real tools here; everything else is unit-tested only
and has to be checked on the Linux machine.

| # | Item | Fix | Commit | Status |
|---|------|-----|--------|--------|
| 1 | kitware apt source; base images not pinned | Dockerfile drops the kitware source before `apt-get update`; both bases pinned by digest (`config.FORMAL_BASE_IMAGE`, `DYNAMIC_BASE_IMAGE`); built image carries label `org.vuln-study.base-image`; `sandbox.check()` refuses another base; all manifests record it | `144aca4` | Dynamic: digest pulled, image built, label read back. Formal: **not built here** (kitware fix is the user's verified fix) |
| 2 | `edges_total` never captured | Total from `fuzzer_stats` `total_edges`, else afl-showmap `map size N`; both must agree (`EDGES_TOTAL_MISMATCH`); never the rounded "out of N existing". Unit fixture changed to real-run shape (it imitated a build log a real run never writes) | `753f0e5` | **Verified** on AFL++: clean.c 3/13 = 23.08 % `MEASURED`; `test_dynamic.py:696`, `:702` pass |
| 3 | Coverage diluted by sanitizers? | Measured only; **no change. Waiting for an author decision** (numbers below) | none | Measured on AFL++ (arm64) |
| 4a | Random sanitizer start-up crashes | Self-test: trivial program, stage's compiler + flags, 50 starts in the sandbox; any failure refuses with the `vm.mmap_rnd_bits=28` instruction; result in step and pipeline manifests | `dc01d55` | Dynamic **verified** (50/50 pass; failing program refused). The crash itself could not be reproduced here (arm64 kernel). Formal not run |
| 4b | Bare signal counted as crash | Bare signal in a sanitizer build is never CRASH/CONFIRMED: 3 re-runs, a re-run's report is used, else `UNEXPLAINED_SIGNAL` with counts (seeds, AFL++ crash and hang inputs, `replay_cbmc.py`). C `UNEXPLAINED_SIGNAL` is not executed (pillar NOT_RUN); precedence CRASH > UNEXPLAINED_SIGNAL > TIMEOUT. Old unit test expecting "signal = crash" replaced (decision changed) | `dc01d55`, `8448c48` | Dynamic **verified** (both re-run paths on real ASan). `replay_cbmc.py` path not run |
| 5 | UBSan reports before ASan | `test_formal.py:854` accepts either sanitizer (evidence: UBSan's bounds check fires first; reproduced with gcc and clang). Author mapping: `UBSan:out-of-bounds-index` → CWE-119, `UBSan:integer-divide-by-zero` → CWE-369 (strings from a real run) | `8492143` | Strings and mapping **verified** on AFL++ clang (dynamic). Formal replay test not run |
| 6 | KLEE "sandbox output lacks exit status" | a. `--max-memory=1024 --only-output-states-covering-new` (`config.KLEE_BOUND_OPTIONS`). b. Wrapper status files on a separate 1 MB tmpfs `/sb`; full `/work` gives `WORK_DIR_FULL` (`klee_status WORK_DIR_FULL`); wrapper uses `timeout -k` and one tar root | `f6b7077` | Mechanism **verified** in Docker: on a full tmpfs `echo $? >/work/.sb_rc` leaves an empty file, which is exactly "lacks exit status"; `/sb` survives; real `WORK_DIR_FULL` test passes. **That KLEE filled /work is not confirmed** (no KLEE here); the KLEE flags are not run |
| 7 | One sandbox failure stops the pipeline | Retry once; store and continue; step fails only above `SANDBOX_ERROR_MAX_SHARE` (0.01); counts printed, in step manifests and pipeline manifest (`step.sandbox`); applies to cbmc, klee, replay, dynamic, calibration, compile_check; a dynamic run within the share is complete | `f349146` | Unit-tested; counts **verified** in a real dynamic run (9 calls, 0 errors). e2e test not run (needs formal image) |
| 8 | Semgrep rules downloaded at run time | `semgrep_rules.py`: fetch once per run or read snapshot (`SEMGREP_RULES_SNAPSHOT`, SHA-256 checked), save to `raw/Semgrep/rules/`, Semgrep runs on those files; manifest: rule count + SHA-256 per config; clear exit 2 when unreachable. PyYAML pinned | `71eabef` | Unit-tested only (no Semgrep here; host DNS failed, so the registry URL format `https://semgrep.dev/c/<config>` is **not checked**) |
| 9 | Two tests skip without host clang | Both use the formal sandbox's clang | `960be0f` | Not run (no formal image); they skip here now |
| 10 | `.venv/` not ignored | Added | `5fd0ffe` | Done |
| 11 | README install | Ubuntu 24.04 Python/venv, Node 22, CodeQL outside home root, ~25 GB, mmap_rnd_bits, Semgrep snapshot, WSL2 (DNS, `sudo service docker start`) | `6f665df` | Done |

**Item 3 numbers** (AFL++ v4.21c, clang 16, arm64; binary edge map size from afl-showmap;
`-fno-omit-frame-pointer -g -O1`, with or without `-fsanitize=address,undefined
-fno-sanitize-recover=all`):

| fixture | plain | ASan+UBSan | ASan only | UBSan only |
|---|---|---|---|---|
| dynamic/clean | 10 | 13 | 10 | 13 |
| dynamic/stack_overflow | 10 | 17 | 10 | 17 |
| formal/bounded_safe | 7 | 11 | 7 | 11 |
| formal/oob_write | 7 | 11 | 7 | 11 |
| formal/ptr_out_of_bounds | 7 | 9 | 7 | 9 |
| formal/use_after_free | 9 | 10 | 9 | 10 |
| formal/dead_object | 8 | 8 | 8 | 8 |
| static/strcpy_overflow | 9 | 21 | 9 | 21 |
| formal/div_by_zero, null_deref, signed_overflow | 7 | n/a* | 7 | n/a* |

\* aborts at start, so afl-showmap reports no real map size. The added edges come from
UBSan only (ASan adds none). The compiler's own count (AFL_DEBUG, measurement only) is 6
lower on every fixture (clean.c: 4 plain / 7 sanitizer), so `total_edges` includes 6 map
entries that are not edges of prog.c. Fuzzing the sanitizer build 60 s and replaying the
queue on both builds: clean.c 3 of 13 (23 %) vs 3 of 10 (30 %); stack_overflow.c 4 of 17
(24 %) vs 4 of 10 (40 %). A sanitizer-free coverage build raises the percentages but leaves
both far below the 80 % CLEARED threshold. Decided: see "Phase 9: decisions" below.

Other findings: prog_000202 (use_after_free.c) gets `SHOWMAP_ERROR` in a real run
(afl-showmap fails on a queue holding crashing inputs). UBSan error types seen in the
fixtures without a mapping: `null-pointer-use` (`asan_to_cwe.json` had
`UBSan:null-pointer-dereference`, a string UBSan never prints) and
`insufficient-object-size`; `UBSan:shift-exponent` is also not a string UBSan prints
(`invalid-shift-exponent`). Both resolved by the decisions below.

### Phase 9: decisions

| Decision | Implementation | Run on real tools here? |
|---|---|---|
| Coverage: clang source-based coverage on a third build (no sanitizers, no AFL++), replaying the final queue in the sandbox; llvm-profdata / llvm-cov in the dynamic image | `run_dynamic.py` driver step 6, `source_coverage()`; `config.DYNAMIC_COV_*`; Dockerfile links llvm-profdata / llvm-cov of clang's LLVM and checks them at build time | **Yes** (dynamic image rebuilt, arm64): clean.c 9/9 lines (100 %); unreachable_function.c 6/26 (23.08 %), 1 of 2 functions |
| Store line, branch, region, function coverage of prog.c only | `dynamic_results` `lines_*`, `branches_*`, `regions_*`, `functions_*` + `*_coverage_pct` (migrate adds them); only the `prog.c` entry of the llvm-cov export is read | **Yes**: stored by a real run on a copy of the fixture DB |
| A crashing or timed-out input is skipped and counted; replaces SHOWMAP_ERROR | Driver drops its profile; `exec_details.coverage_replay` counts; `coverage_status` comes from llvm-cov only (`MEASURED`, `NO_QUEUE`, `COV_BUILD_FAILED`, `NO_PROFILE`, `COV_TOOL_ERROR`, `COV_REPLAY_INCOMPLETE`); the AFL++ status moved to `exec_details.fuzzer_map_status` | **Yes**: use_after_free.c (was SHOWMAP_ERROR) now 7/8 lines, 3 crashing queue inputs skipped |
| CLEARED on line coverage: 80 % main, 50 % sensitivity; branch beside it; AFL++ edges secondary, "fuzzer map entries" | `config.CLEARED_MIN_LINE_COVERAGE_PCT` (replaces `CLEARED_MIN_EDGE_COVERAGE_PCT`); `build_pillar_matrix.cleared`; `pillar_matrix.branch_coverage_pct`; headline metrics, dynamic summary (JSON + CSV), FINAL_RESULT.TXT, coverage violin | Unit-tested; summary checked on the real run. Matrix fixtures now give edge values that would decide the opposite way, so the tests show edges never decide CLEARED |
| Fuzz time 60 s; thresholds not tuned | Unchanged (`DYNAMIC_AFL_SECONDS` 60; 80 / 50); a test pins them | n/a |
| UNEXPLAINED_SIGNAL not executed; count printed and stored | Already NOT_RUN; count now always printed and stored (`unexplained_signal_not_executed` in the dynamic manifest, `unexplained_signal` in the replay manifest) | Dynamic: **yes** (printed and stored, 0 in the fixture run). Replay: not run (formal image) |
| KLEE flags stay; exact command line in the formal manifest | `klee_runner.klee_command()` builds the line the script runs; manifest `klee_command` {main, function} | **Not run** (no KLEE image) |
| Mapping strings (author mapping) | `asan_to_cwe.json`: `UBSan:null-pointer-use` → CWE-476, `UBSan:invalid-shift-exponent` → CWE-1335, `UBSan:insufficient-object-size` → CWE-119; `_author_mapping`, `_not_yet_observed` = [`UBSan:invalid-shift-exponent`]. `cwe_families.json` regenerated with `make_cwe_families.py` from the MITRE view 1000 CSV with the recorded SHA-256 (209e189b...; regenerating before the change reproduced the file byte for byte): CWE-1335 is its own family | **Yes**: a real run of all C fixtures in the dynamic sandbox produces every other UBSan key (null-pointer-use: null_deref.c; insufficient-object-size: ptr_out_of_bounds.c; out-of-bounds-index: oob_write.c; integer-divide-by-zero: div_by_zero.c; signed-integer-overflow: signed_overflow.c) |

Tests: `tests/test_phase9_decisions.py`, fixture `tests/fixtures/dynamic/unreachable_function.c`.
Changed expectations (decision changed what they check): `test_dynamic.py` coverage and
driver tests, `test_linux_fixes.py` edge-total tests (`fuzzer_map_status`), `test_matrix.py`
CLEARED fixtures and the threshold constant.

---

## Phase 10: Collection v2 (wider phrases)

Built and tested with fixtures and mocked GitHub replies only (`tests/fake_github.py`);
**the real collection has not been run.** Order of the real run: README, "Collection v2".

| # | Item | Implementation | Commit | Status |
|---|------|----------------|--------|--------|
| 10.1 | Phrase list | `config.collection_phrases()`: 30 TOOL (5 wordings x 6 tools) + 3 GENERIC (`unspecified`); used by the collector, printed in the report | `d4c1fef` | Done (unit-tested) |
| 10.2 | Search | `collect_github.py search` (replaces the batch-1 collector; one collector, 2.10): `gh api` through `gh_api.py` (pacing, rate-limit waits, retries), `"<phrase>" extension:<ext>`, split by `size:` until every part reports <= 1,000, every query stored (`search_queries`), resumable; staging DB outside the repo (`staging.py`, `staging_schema.sql`) | `234acaa` | Done (mocked) |
| 10.3 | Content check | `collect_github.py fetch` + `content_check.py`: text only, phrase as written, standalone "AI" for GENERIC; repository, path, commit, licence, phrase, group, tool, retrieval time, SHA-256 (bytes and normalised), matched line | `c30195c` | Done (mocked) |
| 10.4 | Selection | `select_v2.py`: skip raw_files path / content hash, one commit per path, one copy per hash, <= 10 per repository per language, C all, Python / JS 300 with >= 30 per tool; seed and limits in `selection_runs` | `d9e899f` | Done (fixture DB) |
| 10.5 | Staging and import | `import_v2.py`: batch-2 `raw_files` rows only; `--dry-run`; refuses without a current backup; existing rows and human tables compared before commit; counts before / after. New `raw_files` columns via `schema.sql` + `migrate.py` | `ab6ca41` | Done (fixture DB) |
| 10.6 | Snapshots | `snapshot_projects.py`: whole repository at the commit if <= 100 MB, else headers, build files and the credited directory's sources; no SHA: default branch only if the content matches, else `CONTEXT_UNAVAILABLE`; type and size in `snapshots` / `snapshot_files`; never extracted on the host | `0a4a99c` | Done (mocked) |
| 10.7 | Rating support | `attrib.py`: `credit_scope`, `credited_functions` (batch-2 Y decisions), export / import carry them, old CSV and old decisions stay valid; exclusion reason `dataset` | `80002b8` | Done (unit-tested) |
| 10.8 | Report | `collection_report.py`: JSON + text, counts per phrase, group, language, tool at found / fetched / passed / new / limited / selected; split, capped, short, incomplete queries | `10d595c` | Done (mocked) |
| 10.9 | Tests, docs | `tests/test_collection_v2_*.py` (one file per item + end-to-end in README order), README section, this section | this commit | Done |

### Phase 10: decisions (accepted, with changes A-H)

All decisions below are accepted except where the changes A-H (commit "Phase 10 decisions")
replace them; the replaced text is marked **Changed (X)**.

| | Change | Implementation |
|---|--------|----------------|
| A | Stage 1 for batch 2: the phrase must be inside a comment | `verify_comment_location.phrase_in_comment`: the batch-1 rule (`keyword_in_python_comment` / `keyword_in_c_comment`, C rule also for JS) on every text of the file that passes the content check for the phrase (its spacing and case as written). `import_v2.py` sets `keyword_in_comment` and prints the failures per language and tool; `verify_comment_location.py --batch2` back-fills NULL batch-2 rows (the batch-1 run skips batch 2); `filter_stage1.py` treats both batches the same, warns about unset rows and prints KEYWORD_NOT_IN_COMMENT per batch. Count on real data: not known until the collection runs (fixtures only) |
| B | `gpt4` vs `gpt`; name as written | `content_check.tool_written` (tool name with attached characters, plus up to 3 following words that contain a digit or are model words such as Sonnet / Pro / Turbo) into `content_checks.tool_written` and `raw_files.tool_as_written`; `content_check.label_tool`: `gpt4` when it matches `config.COLLECTION_GPT4_RE` (GPT-4, GPT4, GPT-4o, GPT-4.1, GPT-4-turbo, -mini, -nano, dated versions), else `gpt` |
| C | Tool name followed by a digit passes | TOOL group only: end boundary `(?![A-Za-z_])` ("GPT4", "ChatGPT4", "Claude3" pass; "ClaudeBot", "GPT_4" fail); GENERIC unchanged |
| D | Oversample before download (Python, JS) | `collect_github.py fetch` draws once per language, after the search is complete, `5 x 300` files with `>= 5 x 30` per tool (stratum: tool of the file's first phrase), seed `COLLECTION_FETCH_SAMPLE_SEED = 20261210` (separate from the selection seed); `fetch_samples` stores listing and sample size per tool and for the language; others `NOT_SAMPLED`; files listed after the draw stop the fetch. C downloads all |
| E | Scope for batch 1 | `attrib.py scope --rater R [--ids] [--all-batches]`: current Y decisions without `credit_scope`, batch 1 by default; UPDATE of the two credit columns only (decision, note, timestamp, `recheck_log` untouched) |
| F | `--smoke` | `collect_github.py --smoke`: temporary folder, first TOOL phrase ("Generated by ChatGPT"), C, page 1, 5 downloads, FULL snapshot of the smallest fetched repository; prints READING gh api OUTPUT and FOLLOWING THE TARBALL REDIRECT, exit 0 only if both OK. **Run here on real GitHub: PASSED** (total_count 202, 100 items, 5 fetched, tarball 19,385 bytes gzip) |
| G | Python snapshots | `snapshot_projects.py` for C and Python rows; PARTIAL for Python = every `.py`/`.pyi` and Python project file of the tree; same `snapshots` / `snapshot_files` tables that `run_dynamic.project_snapshots` (11.5c) reads; archive names carry a content hash so a later snapshot of the same commit never overwrites one |
| H | Commands | README "Collection v2", steps 0-11 |

Tests: `tests/test_p10_decisions.py`. Changed expectations: `test_collection_v2_import.py`
(`keyword_in_comment` now set; `import_v2.run` returns the failure counts too),
`test_collection_v2_snapshots.py` and `_e2e.py` (Python files are snapshotted).

Decisions of mine in A-H (to confirm): the GPT-4 pattern and the model-word list (config);
"as written" keeps the case and drops trailing `.`/`-`; the oversample stratum is the tool of
the first phrase (as in selection); the sample seed is new; the digit rule is TOOL only; the
batch-2 comment check uses the passing texts of the phrase, not `search_keyword` verbatim;
JavaScript uses the C comment rule (batch 1 had no JavaScript); Python PARTIAL takes every
Python file of the tree (imports can be anywhere); smoke snapshots the smallest repository.

### Phase 10: C-first collection

The real search ran out of order with Python and JavaScript: C finished first (33 queries,
all DONE), while Python and JavaScript kept hitting GitHub's secondary rate limits. To handle C
without waiting, commit "Phase 10: C-first collection" adds:

- `collect_github.py fetch --languages C`: only the search queries of the given languages
  must be finished; only they are planned, sampled and downloaded.
- `select_v2.py --languages C`: selects only those languages; refuses a language whose search
  is unfinished, whose listed files were never planned or are not all downloaded, or that
  already has batch-2 rows in the corpus (so each language is selected for import once and
  the per-repository limit cannot be applied twice). `import_v2.py` and
  `collection_report.py` are unchanged (they work per selection run).
- **One generator per language replaces the decision "one `random.Random(seed)` draws in a
  fixed order"** (Phase 10 decisions, list below), for both random draws:
  - fetch oversample: `random.Random("20261210:JavaScript")`, `random.Random("20261210:Python")`
    (`COLLECTION_FETCH_SAMPLE_SEED` + `":<Language>"`; stored in `fetch_samples.seed_string`);
  - selection: `random.Random("20261209:C")`, `"20261209:JavaScript"`, `"20261209:Python"`
    (`COLLECTION_SELECTION_SEED` + `":<Language>"`; stored in `selection_runs.params`, keys
    `languages`, `seed_strings`). C draws only for the per-repository limit.
  - Why: with one shared generator, the Python / JavaScript draws depend on how many draws
    came before them (the C per-repository limit, and which languages are in the same run),
    so selecting C first and Python / JavaScript later would give a different sample than one
    run over all three. With one generator per language, a language's sample depends only on
    its own files and the seed: C-first and all-at-once give the same samples (test
    `test_c_first_gives_the_same_samples_as_all_at_once`; it fails with the shared generator).
    Nothing had been drawn on real data before this change. Python seeds a string
    deterministically (SHA-512), so no `hash()` is involved and no new seed number is added.
  - Remaining difference (accepted): a Python or JavaScript file whose normalised content
    equals a C file imported first is skipped as already in the corpus, where one run over
    all languages would keep the copy with the smallest (repository, path).
- `GH_SEARCH_INTERVAL_SECONDS` overrides the 7 s search interval (must be > 0). Each
  rate-limit wait now logs the reply that set it (`Retry-After`, or `X-RateLimit-Reset` with
  `X-RateLimit-Resource`, or only a "rate limit" message).

Code versions of the real collection:
- search (until it was stopped on 2026-12-10 at 137 DONE, 50 SPLIT, 25 PENDING; JavaScript 5
  and Python 20 pending): commit `127b420`;
- C fetch, C selection, report and import, and the resumed search: this commit
  ("Phase 10: C-first collection"; hash given in its push and in the session report).
The staging database does **not** store the code version of any stage (no column in
`search_queries`, `candidates`, `fetch_samples` or `selection_runs`); this list is the
record.

#### Original list (accepted except where marked)

- Commits are named `Phase 10.N: ...`, one per item (rule 7 names one commit per phase).
- `collect_github.py` is replaced by the v2 collector (2.10: one collector). It writes only to
  the staging database. The batch-1 phrase list is in git history (`03085d7`).
- GitHub through `gh api` (subprocess). The token never passes through the code, and
  `requests` is not needed.
- Query qualifier `extension:c|py|js` (batch 1 used `language:`).
- Tool label `gpt` for "GPT" phrases, separate from batch 1's `gpt4`. "Generated by GPT" also
  passes on "Generated by GPT-4", because the hyphen ends a word. **Changed (B):** `gpt4` when
  the name as written is a GPT-4 family name.
- Splitting: the root splits into the two halves of 0..384 KiB (GitHub indexes only smaller
  files) plus `size:>393216`, then each part is halved again. A one-byte range still over
  1,000 is CAPPED: its 1,000 listed results are kept, and the search exits with status 3 after
  everything else. A query that lists fewer results than it reports is shown as SHORT and is
  not retried.
- Pacing: 7 s between searches and 0.75 s between other calls. Up to 6 attempts with back-off
  5 x 2^n s. Up to 30 rate-limit waits per request; 60 s for a secondary limit with no header.
  A query interrupted mid-way starts again at page 1.
- Content check "as written": case-insensitive; the words on one line separated only by spaces
  or tabs; whole words at both ends for both groups (so "Generated by GPT4" and
  "Generated by ClaudeBot" fail); lowercase "ai" also counts as the standalone word. The phrase
  does not have to be in a comment. **Changed (C):** a digit may follow the tool name
  ("GPT4" passes). **Changed (A):** stage 1 requires the phrase inside a comment.
- Text only: a file with a NUL byte or invalid UTF-8 is NOT_TEXT and its content is not kept.
  No other encoding is tried.
- Licence: the repository's current SPDX id from the API, not the licence at the commit;
  `NONE` when the API names none. The star count is stored too.
- Duplicate key: SHA-256 of the whitespace-normalised text (`filter_stage1.content_digest`),
  used against raw_files and between staged files (also within one repository). The SHA-256 of
  the bytes is stored as well.
- A file found by several phrases is one row, filed under one primary phrase: TOOL before
  GENERIC, then the earliest line, then list order. Every check is kept in staging.
- The same path at several commits: the latest download is kept. Duplicates: the copy with the
  smallest (repository, path) is kept. Neither choice is random.
- **Changed (C-first collection): one generator per language, see above.**
  Seed `20261209`. One `random.Random(seed)` draws in a fixed order: first the per-repository
  limit (per repository and language, after de-duplication), then each language's sample. The
  per-tool minimum is drawn first and the rest is filled after; a language with <= 300 files
  keeps all of them.
- Staging defaults `~/vuln-study-data/collection_v2/{staging.db,snapshots}`; environment
  variables `COLLECTION_STAGING_DB`, `SNAPSHOT_DIR`, `COLLECTION_DATA_DIR`. The scripts create
  staging tables from `staging_schema.sql`; "scripts never create tables" (2.2) is kept for the
  corpus.
- New `raw_files` columns: `collection_batch`, `licence`, `phrase_group`, `matched_line`,
  `matched_line_number`, `content_sha256`, `staging_candidate_id`, `selection_run_id`.
  Batch-1 rows keep `collection_batch` NULL (not back-filled with 1). Imported rows get
  `keyword_in_comment` NULL and no `filtered_files` row. **Changed (A, B):** `keyword_in_comment`
  is set at import; new column `tool_as_written`.
- Import: the backup is required in `--dry-run` too. "Current" means equal raw_files count and
  highest id and equal human-table row counts, not byte-identical files. A selected file that
  the corpus already holds (it changed since the selection) stops the whole import. Re-running
  skips the rows the same selection run already imported.
- Snapshots: "100 MB" = 100 MiB of the API's repository size (the repository now, not at the
  commit). FULL is GitHub's tarball, stored as downloaded. PARTIAL takes header files
  (`.h .hh .hpp .hxx`) and build files (list in config) from the whole tree, plus
  `.c .h .inc .s .S` files directly in each credited file's directory (not its
  subdirectories). Symbolic links and submodules are skipped. There is one snapshot per
  repository and commit. A truncated tree listing is recorded, not treated as a failure.
  Default-branch match = equal text after CRLF -> LF. Synthetic rows are skipped. Records go in
  the staging database. **Changed (G):** Python files too.
- Rating: the credit scope is asked only for Y decisions on batch-2 files; function names only
  for `functions`. A changed decision clears both fields, K keeps them, and Q at the
  credit prompt saves nothing for that file. The four scope definitions in `CREDIT_CODEBOOK`
  are my wording. `dataset` is a documented reason, and other reasons are still accepted.
  Batch-1 rating works on a database without the new columns.
- The report goes to `results/collection_v2/<timestamp>/` (git-ignored). found / fetched /
  passed count a file under every phrase it matched; new / limited / selected under its
  primary phrase only.

## Phase 11: Fixes from the first trial on real data

Evidence: run 20261209T131643Z, real database copy, `--limit 30`, Ubuntu 24.04 on WSL2, both
images built from `0da61c9`. Built and tested on macOS (Docker Desktop, arm64) with the fixture
database. **None of these fixes has run on the real database or on Linux.**

| # | Item | Implementation | Commit | Not checked on this machine |
|---|------|----------------|--------|-----------------------------|
| 11.1 | KLEE seeds | `config.klee_tests_dir` (= `<klee dir>/klee-out`, where `klee_runner.py` writes); `klee_seed_prep.py` globs there, records `ktests_read` per program and in total, a count that differs from `formal_results.klee_test_cases` is a problem | `0c05227` | Real KLEE output (no formal image here) |
| 11.2 | CBMC TOOL_ERROR | Sandbox reads the container's `memory.events` (`oom_kill`), `memory.peak`, `memory.max` before/after; `OUT_OF_MEMORY` status for CBMC, KLEE, replays, compile check, dynamic; CBMC stores exit code, stderr tail, elapsed seconds, kills, peak; `diagnose_kills.py` reruns killed programs with the configured and doubled memory and gives a verdict | `d15a49b` | The cause of exit 137 on prog_000084/096/111 (needs Linux: run `diagnose_kills.py`); cgroup v1 path |
| 11.3 | Replay | Stdin bytes from scanf / getchar / fgets / read values in the trace, argv from argc'/argv'; functions without a body linked from libc, CONFIRMED only with the same failure class at the same line; `FILE_INPUT` reason; `replay_klee.py` replays KLEE error tests; `confirmation_source` in the matrix | `47f8272` | Real CBMC traces (shapes are hand-written from CBMC's XML writer; real-CBMC test skips) |
| 11.4 | Interpreters | Dynamic image: Python 3.12.16, Node 22.24.0, coverage 7.18.0 (pinned with SHA-256); version check in every step that uses them; JS checked as `.cjs` then `.mjs` (`js_source_type`); `compile_check.py --recompute`, README step 5 | `4ec7a35` | The image build (DNS failures here); the real-image test skips |
| 11.5a | ENV_ERROR subtypes | `MISSING_THIRD_PARTY` / `MISSING_LOCAL` / `NETWORK` / `DISPLAY` / `OTHER` per run and program, evidence recorded; summary counts | `d70729d` | Checked in the current (old) dynamic image only |
| 11.5c | Project folder importable | Programs with a Phase 10 snapshot run with it mounted read-only (Docker volume filled by a separate container; nothing unpacked on the host) | `7fac8ee` | Python snapshots exist since "Phase 10 decisions" (G) but none made on real data yet; tested with built archives |
| 11.6 | C static pillar | cppcheck + CodeQL (cpp, build-mode none, security-extended) with Flawfinder and Semgrep, all in `docker/static_c`; cppcheck main / strict / loose rules; C tool agreement in `static_summary.py` | `665069c` | The image build (registry unreachable); the real-image test skips |
| 11.7 | `--limit` | `run_scope.py`: first N per language of the analysis set, the same in every step | `a248d8d` | A limited pipeline run end to end with real tools |
| 11.5b | Import list | `list_python_imports.py` (AST only). Run on the fixture database only | this commit | The list for the real database: run it on Linux and choose packages |

### Phase 11: decisions made in implementation (not in the request; to confirm)

- 11.5b was done last, after 11.6 and 11.7, so that stopping after it did not leave items undone.
- OUT_OF_MEMORY is only claimed from the kill counter: a run that did not finish while
  `oom_kill` rose. Exit 137 without a kill is reported as SIGKILL with the counter value,
  never as memory. Python OUT_OF_MEMORY is not counted as executed (like ENV_ERROR).
  `diagnose_kills.py` doubles the memory limit (`--memory-factor 2`).
- Replay class match (`config.REPLAY_CLASS_MATCH`): array_bounds = ASan bounds errors or UBSan
  out-of-bounds-index; pointer_dereference = bounds errors, use-after-free/return/scope, SEGV,
  UBSan null-pointer-use; overflow = UBSan signed-integer-overflow; division-by-zero = UBSan
  integer-divide-by-zero. "Same place" = the top prog.c frame (or UBSan's line) equals the
  failure line in prog.c, or the call site when the failure is inside a library model. The
  same match is required on the stdin and argv routes, not only for libc functions.
- gcc's UBSan prints no SUMMARY with `-fno-sanitize-recover`: the type is read from the
  runtime-error message (`config.UBSAN_MESSAGE_TYPES`); `REPLAY_ENV` gains `report_error_type=1`.
- argv values are never invented: argc' > 1 needs every argv'[i] in the trace (ARGV_UNKNOWN
  otherwise). scanf return values must equal the number of conversions; fgets adds the
  newline only when the line is shorter than the buffer; reading after EOF is refused.
- KLEE replay: POSIX-runtime programs (`main` entry) only, at most `KLEE_REPLAY_MAX_TESTS` = 20
  error tests per program; TIMEOUT / UNEXPLAINED_SIGNAL / OUT_OF_MEMORY stay their own statuses.
- Interpreters: CPython from python-build-standalone (not deadsnakes), Node from nodejs.org;
  exact versions are required (an older image is refused with a rebuild message). A C-only
  compile check does not require them. `--recompute` sets files without a result to NULL.
- ENV_ERROR: a program's subtype is that of its first ENV_ERROR run. MISSING_THIRD_PARTY needs a
  ModuleNotFoundError, a module not in the image Python's stdlib, and no local evidence; without
  a snapshot the only local evidence is the corpus paths of the same repository (at most 10
  files per repository), recorded as `local_check`. Without the excepthook record the subtype is
  OTHER. TimeoutError counts as NETWORK.
- Snapshot runs: PYTHONPATH = the program's folder in the snapshot, then the project root; the
  working directory stays the writable `/work/in`. The unpacking container runs as root with
  only DAC_OVERRIDE.
- cppcheck: `--enable=warning,portability`, defaults otherwise; every finding is a security rule
  (as for Flawfinder); the CWE requirement applies to all three settings. CodeQL C runs offline
  from the bundle (8g memory, 3g /work, `--ram 4096`). Semgrep in the image is pinned to
  1.188.0 (build-arg to match the host); image and host CodeQL versions are recorded, not
  forced equal. Kappa is None when undefined.
- `--limit 0` is refused. The LLM review in a limited run asks only its sampled programs inside
  the scope.
- The import list counts programs, not import statements; it gives import names, not PyPI
  distributions, and uses the host Python's `sys.stdlib_module_names` (version recorded).

### Phase 11: Linux round 1

Evidence: `127b420` on Linux, formal and dynamic images built (static C image not yet):
605 passed, 10 failed, 2 skipped. On macOS every pytest run now uses `.venv` (requirements.txt
installed, `.venv/bin` on PATH), so only tests needing a Docker image (and CodeQL) skip here.

| # | Failure | Fix |
|---|---------|-----|
| 1 | `test_formal.py` real replay tests, `test_linux_fixes.py` replay of a bare signal: old `replay(source, out, harness)` 4-tuple form | Callers build the plan with `c_functions.plan_replay` (as `replay_cbmc.analyse_program` does) and take the 5-tuple; `replay()` raises TypeError for a non-dict plan |
| 2 | `test_llm_review.py` resume test expected 5 asked programs for `--limit 5` | Expects the 13 programs of the first 5 per language (C 5, JavaScript 3, Python 5) by name |
| 3 | `limit=0` used as "no limit" | `limit=None`; `run_llm_review.run` checks the limit before it writes the run row (new test) |
| 4 | Second `DROP COLUMN` on rater_decisions: "incomplete input" (SQLite 3.45.1; reproduced with macOS's 3.39.4) | Cause: dropping the last column, SQLite cuts back to the nearest comma, which was inside a `--` comment of the column list, so `)` ended up commented out. Comments inside column lists of `schema.sql` now carry no comma (rater_decisions, raw_files, dynamic_results; test in `test_migrate.py`). `migrate.py` checked on a Phase 9 database with SQLite 3.39.4. The test builds the Phase 9 table with CREATE / INSERT / DROP / RENAME instead of DROP COLUMN |
| 5 | Real CBMC: "STDIN_UNCONVERTIBLE: no call of __isoc99_scanf found at line 5" | `replay_inputs.GLIBC_NAMES`: `__isoc99_` / `__isoc23_` + scanf, fscanf, sscanf, vscanf, vfscanf, vsscanf and `_IO_getc` map to the source name; the source is searched for the source name (then the traced one), the trace for the traced one; details record both. Fixture `tests/fixtures/formal/cbmc_trace_isoc99_scanf.xml` (hand-written in CBMC 5.95.1's format with glibc names: no network here to capture a real one) |
| 6 | `test_static.py:136`: static C image not built | No code change |

### Phase 11: Linux round 2

Evidence: `8b3118d` on Linux: 624 passed, 3 failed, 1 skipped. On macOS (arm64), with the static C
image now built here and the dynamic image present (formal image not: CBMC .deb and KLEE base are
amd64): 612 passed, 29 skipped, 0 failed.

| # | Failure | Cause | Fix |
|---|---------|-------|-----|
| A1 | `test_real_static_c_image`, `test_full_run_on_fixture_db`, skip at `test_pipeline_e2e.py:46`: Semgrep 1.188.0 in the static C image: "No usable temporary directory found" (read-only root) | Linux: Semgrep found no writable temp directory. macOS: with no network, Semgrep's version check made `semgrep --version` hang until the 60 s timeout (exit 124, empty output). Checking the other tools found a third problem: `codeql database analyze` failed with "Could not create temp directory ... /tmp/codeql-packaging...: Read-only file system", because Java ignores TMPDIR | `config.STATIC_C_TOOL_ENV` = HOME=/work, TMPDIR=/work, SEMGREP_ENABLE_VERSION_CHECK=0, JAVA_TOOL_OPTIONS=-Djava.io.tmpdir=/work, added by `sandbox.image_env` to every command in the static C image (preflight version checks, Flawfinder/cppcheck, Semgrep, CodeQL); each variable is passed once (`sandbox.DEFAULT_ENV` merged). Checked on macOS in the real image: Flawfinder, cppcheck and CodeQL exit 0, CodeQL writes its SARIF, /dev/shm stays empty, and nothing outside /work is written (the root is read-only). Formal and dynamic images unchanged (only the static C image showed the problem) |
| A3 | Preflight said "no output" | `tool_version` printed only one stream, and a timeout leaves both streams empty | `sandbox.failure_text`: the exit status (or timeout / sandbox error), the last 12 lines of stderr and of stdout (each said to be empty when it is), and a memory note when a process was killed at the memory limit |
| A4 | Semgrep versions | requirements.txt pins `semgrep==1.188.0` and the image installs 1.188.0: same version, no change | Test that the two pins agree; `run_static.preflight` refuses a run when the host's and the image's `semgrep --version` differ |
| B | `test_real_cbmc_scanf_trace_replays_through_stdin`: "STDIN_UNCONVERTIBLE: %s value is empty or holds white space" | **(ii)**: CBMC really chose `name = {0,0,0,0,0,0,0,0}` (an empty string; name does not matter for `b[n]`). The parser took the right values, the hidden writes inside `__isoc99_vfscanf` (n = -2147483648, name all NUL), not the values from the declarations. The real trace also showed a parser weakness: the element writes `name[0l]`..`name[7l]` and `goto_symex::return_value::__isoc99_vfscanf` each counted as a target, so a third conversion would have read `name[0l]` | Fixture replaced by the real CBMC 5.95.1 Linux trace (header says so; it parses to exactly the counterexample in that run's result.json). `replay_inputs.target_objects`: one target per object (last whole value, then later element writes); `goto_symex::*` is not a target. %s adaptation: cut at the first NUL, white space → 'A'; `adapted` per read (conversion, target, original and delivered bytes as hex); `plan["input_adapted"]` / `plan["adapted_inputs"]`; `replay_details` (existing JSON column, so no migration) carries both. Empty after the cut stays STDIN_UNCONVERTIBLE. CONFIRMED rule unchanged. `formal_summary.py` replay: `adapted_input` (programs, result counts, functions) and `trace_input_result_counts`; `replay_cbmc.py` manifest `adapted_input_status_counts` |

Decision after round 2 (empty %s): an empty %s value is delivered as the single byte "A".

| # | Decision | Change |
|---|----------|--------|
| D1 | Empty %s after the cut becomes "A" | `replay_inputs.render`: each adapted value records `kinds` (`replay_inputs.ADAPTATION_KINDS`): `empty_filled`, `whitespace_replaced`, and `after_nul_dropped` (non-zero bytes after the first NUL; part of the round 2 cut), with the original and delivered bytes, in the read's details, `plan["adapted_inputs"]` and `replay_details`. The real trace of `SCANF_SRC` now gives stdin `-2147483648 A`, and in the dynamic image here it replays CONFIRMED (UBSan index -2147483648 at line 6), so `test_real_cbmc_scanf_trace_replays_through_stdin` should pass on Linux unchanged |
| D2 | Count adapted replays by kind | `formal_summary.py` replay `adapted_input.by_kind` (programs, result counts, functions per kind; a replay with several kinds counts under each); `replay_cbmc.py` manifest `adapted_input_status_counts_by_kind` |
| D3 | %s only | %c and %[ unchanged. For %s, STDIN_UNCONVERTIBLE remains only for a value longer than the width and for an unreadable value (both tested) |

### Phase 11: Trial 2

Evidence: trial 2 on Linux at `e19787c` (30 files per language, copy of real data): pipeline
finished, 0 sandbox errors. Done on macOS (arm64): ESLint 10.16.0 / espree 11.2.0 from
node_modules and the dynamic image (rebuilt here) are real; Semgrep, CodeQL and the formal
image are not available here.

| # | Finding | Fix | Checked here on real tools? |
|---|---------|-----|-----------------------------|
| A1 | ESLint ERROR on 19 of 30 JavaScript files (18: "'import' and 'export' may appear only with 'sourceType: module'") | `js_parse.mjs` (shared modes: ES module with JSX, then script with JSX; `config.JS_SOURCE_TYPES`); `eslint.config.mjs` takes the mode from `VULN_STUDY_JS_SOURCE_TYPE` (no default: fails without it) and lints .js/.jsx/.mjs/.cjs; `run_static.run_eslint` runs module, and script only when module gives a fatal parse error; ERROR only when both fail (both messages kept); `static_tool_runs.js_source_type` (new column, migrate adds it); a failed module attempt is kept as `<pid>.module.json` | **Yes**: ES module, JSX in .js, .jsx, `with` script, broken file |
| A2 | compile_check --recompute: 179 JavaScript files SYNTAX_OK -> SYNTAX_FAIL (JSX rejected by `node --check`) | `compile_check.py` runs `js_syntax_check.mjs` in the sandbox with espree and the same modes and order; espree, acorn, acorn-jsx and eslint-visitor-keys are copied from node_modules into each container, so the sandbox parses with ESLint's own parser files (exits when `npm ci` was not run); a "parsed" result without a readable mode is no result, never a guess; espree version in recompute.json | **Yes** (dynamic sandbox): same modes as ESLint on every fixture; empty file and BOM + shebang parse |
| A3 | 1 .ts file labelled JavaScript | Rule exclusion `TYPESCRIPT_FILE_LABELLED_JAVASCRIPT` (`config.ANALYSIS_RULE_EXCLUSIONS`) in the analysis_set view next to `corpus_exclusions` (a human table: not written); .ts/.tsx/.mts/.cts, case-insensitive, NULL-safe (a first version dropped every JavaScript row whose `filtered_files.file_path` is NULL; caught by an existing test); count and reason printed by build_analysis_set.py | Fixture DB |
| A4 | One ESLint ERROR stored with an empty error_text | `run_static.ensure_error_text` on every record at ingest (any tool): else the end of the raw output, else a sentence saying there was none; `run_tool` says "no output on stderr or stdout" instead of an empty tail. The exact cause of the trial case could not be reproduced without the file | Unit tests |
| A6 | Semgrep / CodeQL with JSX or modules | No change: neither has a source-type or JSX option (Semgrep picks the parser from the .js ending; CodeQL's JavaScript extractor detects module / script and JSX itself), and in trial 2 only ESLint reported errors on these files | **No** (neither installed here) |
| B1-3 | 25 of 30 Python programs ENV_ERROR (20 MISSING_THIRD_PARTY) | `docker/dynamic/requirements-sandbox.in` (the 27 packages) and `.txt` (pip-compile 7.7.0 with the image's Python 3.12.16: 83 exact pins with hashes); Dockerfile installs with `--require-hashes --only-binary=:all:`, imports each package and fails if torch / torchvision / tensorflow / transformers import (comment: they need model files or network access); `run_dynamic.preflight` records `pip freeze --all` (`tools.python_packages`) and refuses an image that differs from the pins (`sandbox.require_python_packages`) | **Yes** (arm64 build): every pin installed and matched; pandas + scikit-learn program runs; torch stays MISSING_THIRD_PARTY |
| B4 | MPLBACKEND | Already in `PYTHON_HEADLESS_ENV`; now also `ENV MPLBACKEND=Agg` in the image | **Yes**: backend is Agg, a plot saves |
| B5 | Framework files run outside their project counted as CRASH | Rule `framework`, subtype `FRAMEWORK_CONTEXT`: `django.core.exceptions.ImproperlyConfigured`, `AppRegistryNotReady` (class in MRO or traceback name); Flask `RuntimeError` "Working outside of application context." / "... request context." (type and message). Strings from real runs in the image | **Yes**: Django settings / models / apps, DRF views, Flask request / session / g / current_app / url_for |
| B5 | Others of this kind (reported, not classified) | FastAPI: none (an app file defines the app and exits 0; `uvicorn.run` needs uvicorn, not installed: MISSING_THIRD_PARTY). SQLAlchemy: a missing driver (psycopg2, pymysql) is already MISSING_THIRD_PARTY; `OperationalError` "no such table" / "unable to open database file" stays CRASH (can be a program bug). Also seen: nltk `LookupError` (data not downloaded), openai `OpenAIError` "Missing credentials" and `APIConnectionError` (no network); all CRASH now. **Decision needed** | Yes (probes) |
| B6 | Image size | 5.74 GB (current Dockerfile without packages, built here) -> 6.66 GB (+0.92 GB), arm64. The image that was present before (5.41 GB) was older than the Phase 11.4 Dockerfile (Node 12, Python 3.10) | Yes |
| C | CBMC OUT_OF_MEMORY at 2 GB (prog_000084, 000096, 000111) | No code change: `run_cbmc_batch.apply_memory` stores OUT_OF_MEMORY (not TOOL_ERROR) when the memory-kill counter rose; `formal_state` gives NOT_RUN, so the cell is INCOMPLETE; `formal_summary` counts it under its own key `OUT_OF_MEMORY` in `status_counts` (printed on the status_counts line). Limit stays 2 GB. New test ties the three together | Fake sandbox (CBMC not here) |

Tests: `tests/test_p11_trial2.py`, fixtures `tests/fixtures/javascript/`. Changed expectations
(decision changed what they check): `test_p11_4_interpreters.py` (module before script,
espree instead of node --check; a CommonJS file now parses as a module first),
`test_p11_5a_env_subtypes.py` (FRAMEWORK_CONTEXT counted).

### Phase 11: Trial 2 decisions

| # | Decision | Change | Checked here on real tools? |
|---|----------|--------|-----------------------------|
| 1 | nltk "resource not found" -> ENV_ERROR MISSING_RESOURCE | `config.PYTHON_SANDBOX_RULES` (class + message prefix + stderr marker; rule `missing_resource`): `LookupError` whose stderr holds "Please use the NLTK Downloader to obtain the resource" (the message starts on the next line, so stderr is checked; `env_error_rule` now receives it) | **Yes** (punkt_tab, stopwords) |
| 1 | sqlite / SQLAlchemy "no such table", "unable to open database file" -> MISSING_RESOURCE | `sqlite3.OperationalError` and `sqlalchemy.exc.OperationalError` with a message starting "no such table:" / "unable to open database file" (SQLAlchemy prefixes "(sqlite3.OperationalError) "). An SQL syntax error or "database is locked" stays CRASH | **Yes** (raw sqlite3 and SQLAlchemy, both messages; syntax error stays CRASH) |
| 1 | openai "Missing credentials" -> CREDENTIALS | `openai.OpenAIError` with message "Missing credentials" (rule `credentials`), sync and async client. Other API clients: none is installed (the pinned list has only openai), so their programs end MISSING_THIRD_PARTY before any key is read; no real message to match, nothing added. A program reading `os.environ["..._KEY"]` itself raises KeyError: stays CRASH | **Yes** |
| 1 | openai "Connection error" -> NETWORK | `openai.APIConnectionError` (and its subclass `APITimeoutError`), rule `client_network` | **Yes** |
| 2 | No uvicorn | Not added (comment in config) | n/a |
| 4 | LLM review on a second machine | Before: not possible. A run of only the first four stages is not full, `run_pipeline.py` refuses an existing run ID, and a review under another ID is "mixed run IDs". Change: `run_pipeline.py --continue-run R --stage probe,report` runs the next stages under run ID R, appends the steps (each marked `continuation`) to results/R/manifest.json and adds `continuations[]` with the machine (hostname, system, release, arch), `different_machine`, the first part's machine, its own host and image tool versions, git state, start / end dates and database SHA-256. Refused unless R finished OK, without --limit, ran the first stages in order, the requested stages are exactly the next ones, and the database's SHA-256 equals R's `sha256_at_end`. The run's `stages` become all stages, so `full_run` and `run_manifest.full_run_status` accept it. Every pipeline manifest now records `tools.host.machine`; the review's own manifest records `host` | Fake steps (real subprocesses) and the real full-run check |

Item 3 (for the paper, no code change). A Python program runs as `python3 prog.py` with no
arguments, once for each of five stdin inputs: empty, 1024 x "A", `'; DROP TABLE users; --`,
`../../../../etc/passwd` and `-1`, 10 s each, in a sandbox without network and with a read-only
file system outside its work directory. The dynamic pillar flags the program (exec_status
CRASH) when at least one run ends with an unhandled exception or is killed by a signal. Every
exception type counts except: EOFError and KeyboardInterrupt (INPUT_ERROR), and exceptions
caused by the sandbox (ENV_ERROR: OSError and ImportError subclasses including
ModuleNotFoundError, network-library errors of requests / httpx / aiohttp, no-display errors,
Django / Flask files outside their project, missing nltk data or database, a missing openai key
or connection). A timeout, a memory-limit kill, a non-zero exit without a traceback, an
ENV_ERROR or an INPUT_ERROR never flags a program; ENV_ERROR and OUT_OF_MEMORY programs count as
not executed.

## Phase 12: Build C files with their project headers

Trial 3: only 124 of 314 C files compiled by themselves, mostly because of `#include "x.h"`
files of their own project; a file that does not compile gets no formal or dynamic result.
We do not build projects: only the one credited file is compiled, alone or with its project's
header files.

Snapshot check (before building): `snapshot_projects.py` keeps the whole repository (GitHub
tarball at the commit) when the repository is at most 100 MB, else every header and build file
plus the sources of the credited file's directory. For about 750 repositories that is up to
about 75 GB, not measurable here (fixtures only). The sparse fetch below takes only the headers
a file needs, at most 5 MB per file: at most about 1 GB for the ~190 failing files, in practice
tens of MB.

| # | Item | Change | Checked here on real tools? |
|---|------|--------|-----------------------------|
| A1 | Header fetch, resumable | `fetch_headers.py fetch`: for each stage-1 C file (both batches) that does not compile alone (`build_tier` not ALONE / ALONE_GNU, or no tier and `compile_status` NULL / COMPILE_FAIL; `--all`: every one), the tree at `raw_files.commit_sha` (one call per repository and commit) and only the header files the file needs, transitively. A row without a commit uses the default branch only when the file there equals the stored content. Finished files are skipped on a re-run. Records in the staging database: `header_fetch_runs`, `header_programs`, `header_includes` (every include with its rule), `header_files`, `header_program_files` | Mocked GitHub only |
| A2 | Resolution rules | `c_includes.resolve`: quoted form: the including directory (REL_DIR), each parent to the root (REL_PARENT), a unique tree path ending in `/a/b.h` (TREE_SUFFIX; several: longest shared prefix, then the smallest path, `ambiguous` = 1). Angle form: SYSTEM when every recorded toolchain has it (`scripts/system_headers.json`), else like the quoted form, not found = THIRD_PARTY_NOT_INSTALLED. Quoted not found = NOT_IN_PROJECT (SYSTEM if the compiler would find it there). Also NOT_A_HEADER (e.g. `.inc`, never fetched), SYMLINK, MACRO_INCLUDE. Limits per file: depth 10, 200 headers, 5 MB (LIMIT_DEPTH / LIMIT_COUNT / LIMIT_BYTES, recorded). The `-I` list is derived from the resolved paths; when the compiler would open a different file than the one resolved, it is recorded (`search_mismatches`) | Unit tests; gcc/clang search order checked in the dynamic image |
| A3 | Store | `HEADER_STORE_DIR` (default `SNAPSHOT_DIR/headers`, refused inside the repository): `<owner>__<repo>/<commit>/<repository path>`; `index.json` lists each file's SHA-256, size and the repository's licence (its current licence, as the API gives it) and each program's headers, include directories, limits and missing headers | Mocked GitHub only |
| A4 | Pack / unpack / verify | `pack ARCHIVE` (checks every file first, writes ARCHIVE.sha256), `unpack ARCHIVE --store DIR` (empty store only; only index.json and the regular files it lists, no links or `..`; files read-only; then verifies), `verify` (missing, changed, unlisted files) | Yes (fixture store) |
| A5 | Untrusted headers | Read on the host only as text and hashed. `c_build.header_mount` checks every file against `index.json` and the include directories against the database, then unpacks them into a Docker volume mounted read-only at `/hdr/<raw_file_id>/` | Yes (dynamic image: writing fails, only listed files exist) |
| A6 | System header list | `fetch_headers.py system-headers`: each image's compiler search directories (`-E -v`), listed with `find -L`. Recorded here: gcc11 6661 and clang16 6833 headers, aarch64. clang13 not recorded (formal image not built on this Mac) | gcc11, clang16 only |
| B1 | Build ladder | `c_build.py`, `compile_check.py`: per toolchain (gcc11, clang13, clang16) the first of ALONE, ALONE_GNU (`-D_GNU_SOURCE`), WITH_HEADERS (without, then with `-D_GNU_SOURCE`), WITH_HEADERS_COMPILE_ONLY (`-c` only), else NONE with MISSING_PROJECT_HEADER / MISSING_THIRD_PARTY_HEADER / OTHER_ERROR (from the compiler's "file not found" and the fetch record). Linking: `-lm`; a file without `main` links as a shared object with `-Wl,--no-undefined`. The repaired source (Phase 1 preamble) is used only when its tier is at least as good under every toolchain and better under one. Stored in `c_build_tiers` (one row per program and toolchain, with every attempt) and `filtered_files.build_tier`, `build_reason`, `build_include_dirs`, `build_headers` (reference toolchain gcc11). `compile_status` follows the gcc11 tier (NONE = COMPILE_FAIL). Before: compile-only (`-fsyntax-only`); ALONE is stricter (it must link) | gcc11, clang16 in the dynamic image (every tier, incl. memmem: gcc11 ALONE, clang16 ALONE_GNU); clang13 not run |
| B3 | Same flags everywhere | `c_build.Build.flags(use)` gives each tool the macros and `-I` paths of its toolchain's tier: compile check, CBMC (`-D`/`-I`, whole program and per function), the function list (clang13 AST), KLEE (clang13), CBMC / KLEE replays (gcc11, now linked with `-lm`), AFL++ and coverage builds (clang16), Cppcheck, `diagnose_kills.py` | Flags: unit tests. CBMC / KLEE with headers: not run (formal image) |
| B4 | Pillar rules | `config.C_TIER_USES`: fuzz, coverage (clang16), KLEE (clang13), replays (gcc11) need a linking tier; CBMC and the function list need a compiling tier (COMPILE_ONLY included); static runs on every file. Refused programs: CBMC NOT_RUN, KLEE NOT_RUN, replay NOT_LINKABLE, dynamic NOT_RUNNABLE, each with the tier as the reason. Does not hold as asked: Flawfinder, Semgrep and CodeQL do not take the headers (Flawfinder and Semgrep read one file and have no include path; CodeQL `build-mode=none` takes none); only Cppcheck uses them, and its findings located in a header are dropped. KLEE links to LLVM bitcode, not with the system linker; the link rule is applied anyway, as asked | Unit tests |
| B5 | Tier instead of "runnable" | View `analysis_set_c_runnable` removed; `analysis_set` has `build_tier` and `build_tier_<toolchain>`, view `analysis_set_c`. Matrix: `build_tier`, `build_tiers` (JSON). Counts per tier in the matrix manifest, `headline_metrics.json`, formal / dynamic / static summaries and the report; `sensitivity_build_tiers` repeats the C results for ALONE and ALONE_GNU only (by the gcc11 tier) | Fixtures |
| B6 | Schema | `schema.sql`: `c_build_tiers`, the four `filtered_files` columns, two `pillar_matrix` columns; `staging_schema.sql`: the five header tables; `migrate.py` adds them | Unit test |
| C1 | JavaScript CommonJS | Trial 3: 2 files went SYNTAX_OK -> SYNTAX_FAIL. A top-level `return` parses only as `commonjs` (espree). Modes are now module, commonjs, script in `js_parse.mjs`, ESLint and the syntax check | Yes (ESLint, espree) |
| C2 | ESLint ERROR message | An ERROR keeps each mode's parser message (`static_tool_runs.error_text`; `ensure_error_text` as before). Expected to stay unparsable: TypeScript or Flow annotations in a `.js` file, decorators, template files (`<%= %>`), merge-conflict markers, snippets with `...` placeholders | Yes (ESLint) |

Not verified on this Mac: the formal image (clang13 tiers, CBMC and KLEE with headers, the
clang13 system-header list), the Linux amd64 images (header lists recorded on aarch64), a real
GitHub fetch, CodeQL. Tests: `tests/test_p12_build_ladder.py`.

Final-run question (D, answer only): the slow stages could run on every stage-1 file that at
least one rater labelled Y, with the analysis set applied only when the matrix and report are
built. It needs: a run scope view (Y by any rater, not excluded) used by the stages instead of
`analysis_set`; stored results keyed by `program_id` only (already so); `build_pillar_matrix.py`,
metrics, summaries and the report filtering by the final `analysis_set` at build time (summaries
and the LLM review sample now read `analysis_set` directly); the manifest recording both the run
scope and the set used, and the check that every program of the final set has results. The
LLM review sample would have to be drawn from the final set, or drawn from the wider scope and
filtered (smaller samples).

### Phase 12b: commits for batch-1 C files

Evidence: the real header fetch gave DONE 661, CONTEXT_UNAVAILABLE 204 (COMMIT_NOT_FOUND 200,
REPO_NOT_FOUND 4). Read-only check of ~/research/corpus.db: of the 1134 stage-1 C files, the 314
with `collection_batch` NULL (first collection) all have `commit_sha` equal to the git blob SHA-1
of their stored content (`git hash-object`), and their `raw_url` holds a different 40-hex ref; for
the 820 batch-2 files `raw_url`'s ref equals `commit_sha` and is not the blob SHA. The 204 C files
of batch 1 that do not compile are exactly the rows the fetch could not do.

| Change | Where |
|--------|-------|
| A row whose `commit_sha` equals the git blob SHA of its content is resolved to a commit whose file at that path has that blob: the commit in `raw_url` (not asked for, added because batch-1 `raw_url`s carry a 40-hex ref; same blob check), the default branch head, then at most 30 default-branch commits that changed the path, newest first; else `CONTEXT_UNAVAILABLE BLOB_NOT_RESOLVED` with every step in `resolution` | `fetch_headers.Fetcher.resolve_blob`, `config.HEADER_RESOLVE_HISTORY_MAX` |
| `raw_files` is not written; `header_programs.basis` (`URL_COMMIT_BLOB_MATCH`, `DEFAULT_BRANCH_BLOB_MATCH`, `PATH_HISTORY_BLOB_MATCH`), `recorded_sha`, `recorded_sha_kind`, `resolution`; the same in `index.json` | `staging_schema.sql`, `build_index` |
| `fetch` again redoes only rows recorded `COMMIT_NOT_FOUND` by the Phase 12 fetch whose stored SHA is a blob SHA | `fetch_headers.fetch` |
| Mocked GitHub: a tree per commit, blob SHAs in trees and contents JSON, commits of a path | `tests/fake_github.py`, `tests/test_p12b_resolve_commits.py` |

## Phase 13: Function-level fuzzing and file input

Evidence (user's real numbers, GCC 11, 1134 stage-1 C files): ALONE 275, ALONE_GNU 1, WITH_HEADERS 107,
WITH_HEADERS_COMPILE_ONLY 235, NONE 516 (MISSING_PROJECT_HEADER 231, MISSING_THIRD_PARTY_HEADER 186,
OTHER_ERROR 99). Trial: 4 of 6 CBMC counterexamples not replayable (FILE_INPUT 3, INPUT_UNKNOWN 1);
the same programs reached 10-18% fuzzing coverage. Programs without `main` stopped at NO_ENTRY_POINT.

| Part | Change | Where | Status |
|------|--------|-------|--------|
| A | Function-level AFL++ for linking-tier C programs without `main`: the driver includes the unchanged program, builds scalars, strings, length-bounded buffers and single objects from the fuzz bytes; every other parameter type makes the function NOT_FUZZABLE with the reason stored | `c_fuzz_driver.py`, `run_dynamic.analyse_functions` | Done `89903a4`, real AFL++ test passes on the Mac |
| A | Budget: the program's 60 s shared by at most 8 fuzzable functions, 15 s floor (60-120 s of fuzzing per program plus 5-15 s of builds per function; about 150 programs: about 5 h, at most about 10 h, at --jobs 1) | `config.DYNAMIC_FN_*` | Done `89903a4` |
| A | Per-function rows and coverage; results only in the whole-program-plus-functions view; a function crash with a sanitizer report confirms CBMC when that function is SAT | `dynamic_function_results`, `build_pillar_matrix` (`*_incl_functions`, `function_fuzzing`), `dynamic_summary.function_level` | Done `89903a4` |
| B | Input route per program: STDIN, ARGV_FILE, FIXED_FILE (a name the program writes is not input); AFL++ `@@` / `-f NAME`; replays and the coverage replay use the route | `c_input_route.py`, `run_dynamic.route_commands`, `dynamic_results.input_route` | Done `1531e0d`, real AFL++ tests pass on the Mac |
| B | CBMC replay writes the trace's reads of the route's file to the file (failed fopen: no file); new reason STDIN_AND_FILE; the CONFIRMED rule unchanged | `replay_inputs.stdin_bytes`, `c_functions.plan_replay`, `replay_cbmc` | Done `1531e0d`, real replay test passes in the dynamic image; formal image not on the Mac |
| B | KLEE: ARGV_FILE programs run with `A --sym-files 1 64`; replay writes `A-data` to `A`; seeds take `A-data`; FIXED_FILE tests NOT_REPLAYED with reason | `klee_runner`, `replay_klee`, `klee_seed_prep` | Done `1531e0d`; KLEE itself not run on the Mac |
| C | Nine Ubuntu dev packages (X11, SDL2, SDL 1.2, readline, GL/GLU/GLUT, protobuf-c, Criterion) in all three images; list in config, Dockerfiles, label and manifests | `config.C_DEV_PACKAGES`, `docker/*/Dockerfile`, `sandbox.image_info`, `run_pipeline.image_versions` | Done `5253a4a`; dynamic and static images rebuilt and checked on the Mac (arm64); formal image not built here |
| C | Read-only report of top missing third-party headers and OTHER_ERROR messages and classes | `build_failure_report.py` | Done `5253a4a` |
| C | Decided: clang16 only, the very last resort: after every tier has failed without them, the ladder is walked again with `-Wno-error=implicit-function-declaration -Wno-error=int-conversion -Wno-error=incompatible-function-pointer-types`; `c_build_tiers.permissive` per program and toolchain, carried into the tools' flags; counted in the tier summaries; `pillar_matrix.build_permissive`; the sensitivity results leave these programs out. A clean build at any tier (and of either source) wins over a permissive one | `config.C_PERMISSIVE_*`, `c_build.attempts`, `compile_check`, `build_pillar_matrix`, `compute_headline_metrics.sensitivity_block` | Done; real gcc11 / clang16 ladder test passes on the Mac |
| D | `--sample N --seed S` in run_pipeline and every scoped step: N random programs per language, reproducible; scope, batches, tiers and gaps in the manifest; `--limit` unchanged | `run_scope.py`, `run_pipeline.py` | Done `74aad5a` |
| D | `--jobs N` (default 1, at most 6) becomes `--workers` of CBMC, KLEE, both replays and dynamic | `run_pipeline.steps_for`, `config.PIPELINE_MAX_JOBS` | Done `74aad5a` |
| E | Sittings: static,formal then dynamic,matrix on Linux, probe,report on the Mac; the formal seed run is found from the run's own earlier stage; `stages_done` in the manifest | `run_pipeline.continue_run`, `run_stages` | Done `74aad5a`, tested with stub steps |
| E | A failed or interrupted stage (lock free, manifest RUNNING) is redone by the same --continue-run command: output set aside, partial dynamic rows of the run deleted, review resumed; a step during which the machine slept fails its timed stage | `run_pipeline.set_aside`, `run_lock`, `suspend_clock` | Done `74aad5a`; sleep detection uses CLOCK_BOOTTIME, Linux only |

---

## Not fixable in code (authors must do these)

- **Not done.** Add the 50 Big-Vul files and their manifest to `calibration_set/` (4.11).
- **Not done.** Two people independently label the static spot-check sample, the taint candidates and the crash categories (1.10, 1.11).
- **Not done.** Finish the second rater's attribution ratings; build `final_labels`.
- **Done.** Decide the probe mode (7.3: fixed-reviewer, `4f58b2c`) and the static CWE allowlist and severity threshold (3.9: `d82808d`).
- **Not done.** Set the final reviewer models in `config.REVIEWER_MODELS` (the shipped entry is a placeholder; the pipeline refuses to start until it is replaced).
- **Not done.** Run the fixed pipeline once on the real database on the Linux machine (order in `README.md`), then replace every number in the paper from that run's files.
- **Not done.** Run collection v2 (Phase 10; order in `README.md`, "Collection v2") and check the report's CAPPED / SHORT / INCOMPLETE queries.
- **Not done.** Phase 11 on Linux: rebuild the dynamic image and build `docker/static_c`, run `diagnose_kills.py` on prog_000084, prog_000096, prog_000111, run `compile_check.py --recompute`, and run `list_python_imports.py` on the real database, then choose the packages to install.
- **Not done.** Phase 12: fetch headers on the Mac, pack, unpack and verify on Linux, `compile_check.py --recompute --header-store`, then a trial (commands in `README.md`, "C build ladder").
- **Not done.** Phase 13 on Linux: rebuild the three images (dev packages), `compile_check.py --recompute`, `build_analysis_set.py`, a `--sample` trial, then the final run in sittings (commands in `README.md`, step 7).
- **Not decided.** Whether to add `-I`/`-l` flags (pkg-config) for MPI, glib/GTK, `SDL.h` and `Python.h`.
- **Not decided.** How batch-2 rows enter stage 1 (`filter_stage1.py` needs `keyword_in_comment`, which nothing sets for batch 2).
