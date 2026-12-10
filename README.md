# Security vulnerabilities in AI-generated code

Code for a study of security weaknesses in source files from public GitHub repositories
whose comments say an AI tool (ChatGPT, Copilot, Gemini, DeepSeek, ...) wrote them. The
corpus (C, Python, JavaScript) is collected and filtered, two people rate whether each file
is really AI-generated, and the files labelled "Y" are analysed by three pillars:

| Pillar  | C | Python | JavaScript |
|---------|---|--------|------------|
| static  | Flawfinder, Semgrep, cppcheck, CodeQL (no build), all in the static C sandbox | Bandit, Semgrep, CodeQL, TaintTracker (candidates only) | ESLint + eslint-plugin-security, Semgrep, CodeQL |
| formal  | CBMC (bounded), KLEE, ASan/UBSan replay of CBMC counterexamples | - | - |
| dynamic | AFL++ fuzzing with ASan/UBSan | scripted execution (5 fixed stdin inputs) | - |

The results are combined per program in a pillar matrix, compared with an LLM security
review of a sample of the programs, and written to `results/`.

**No result in this repository is final.** Every number is produced by one clean run of
`scripts/run_pipeline.py` on the real database (see [Running on the real database](#running-on-the-real-database)).

---

## Data-safety rules

1. **The database is never in git.** `corpus.db` lives outside version control (`*.db` is
   ignored). Every script takes its path from `scripts/config.py`: the `CORPUS_DB`
   environment variable, else `<repo>/corpus.db`. Results go to `RESULTS_DIR`
   (default `<repo>/results`).
2. **Human data is read-only for the pipeline.** Only `scripts/rater_tool.py` and
   `scripts/attrib.py` write to `rater_decisions`, `recheck_log`, `final_labels` and
   `corpus_exclusions`. `scripts/migrate.py` never changes a rating (it checks this and
   rolls back otherwise); `scripts/reset_results.py` refuses to touch these tables.
3. **Nothing is invented.** A value that was not measured is stored as NULL with a status
   that says why (`NOT_RUN`, `TIMEOUT`, `UNMAPPED`, ...) and is reported as "NOT RUN" /
   "NOT DONE", never as a number.
4. **Failures are loud.** A missing tool, a missing image or a failed step exits non-zero.
5. **Corpus code is untrusted.** It is compiled and executed only inside the Docker sandbox
   (`scripts/sandbox.py`: no network, read-only root, tmpfs work directory, non-root user,
   CPU / memory / pids limits, wall-clock timeout). Static tools read it on the host but
   never run it.
6. **Smoke tests use the fixture database** (`tests/fixtures/test_corpus.db`), never the
   corpus: a `--limit` run on the real database would write partial results into it.

---

## Install

The full pipeline needs Linux (x86-64) with Docker; it was tested on Ubuntu 24.04 (also
under WSL2). Everything except the formal and dynamic stages (and their tests) also works
on macOS.

```bash
# Python (Ubuntu 24.04 ships 3.12; pip installs only into a virtual environment)
sudo apt install python3-venv python3-pip
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt        # bandit, flawfinder, semgrep, coverage, matplotlib, pytest, ...

# Node.js 22 (Ubuntu 24.04's own nodejs package is older; use NodeSource or nvm), then
# ESLint and eslint-plugin-security, versions pinned in package-lock.json
npm ci

# CodeQL CLI (Python and JavaScript query packs included in the bundle):
#   https://github.com/github/codeql-action/releases  (codeql-bundle-linux64.tar.gz)
# Unpack it outside the root of your home directory, e.g.
sudo tar -xzf codeql-bundle-linux64.tar.gz -C /opt
export PATH=/opt/codeql:$PATH          # or set CODEQL=/opt/codeql/codeql

# Docker sandbox images (need Docker and network access; build once; about 25 GB of disk)
docker build -t vuln-study-formal:latest docker/formal      # cbmc, gcc, clang, klee
docker build -t vuln-study-dynamic:latest docker/dynamic    # AFL++, llvm-cov, gcc, Python 3.12, coverage 7.18, Node 22
docker build -t vuln-study-static-c:latest docker/static_c  # cppcheck, Flawfinder, Semgrep, CodeQL 2.27.6 bundle
```

Every static tool that reads C runs in the static C image (Phase 11.6): the host's
Flawfinder is no longer used for C, and the host's Semgrep and CodeQL analyse only Python and
JavaScript. CodeQL analyses C with `--build-mode=none` and the cpp security-extended suite
from the bundle (no network in the sandbox). The image's Semgrep is pinned to 1.188.0; to
analyse C with the same Semgrep as the host, build with
`--build-arg SEMGREP_VERSION=$(semgrep --version)`.

Tool lookup: `PATH`, or the variables `BANDIT`, `FLAWFINDER`, `SEMGREP`, `CODEQL`, `ESLINT`
(ESLint is also found in `node_modules/.bin`). Image names can be changed with
`FORMAL_SANDBOX_IMAGE` / `DYNAMIC_SANDBOX_IMAGE` / `STATIC_C_SANDBOX_IMAGE`. The Dockerfiles pin
their base image by digest (`config.FORMAL_BASE_IMAGE`, `config.DYNAMIC_BASE_IMAGE`,
`config.STATIC_C_BASE_IMAGE`); a built image records
its base in a label, and the pipeline refuses an image built from another base (rebuild it).

**Sanitizer start-up (`vm.mmap_rnd_bits`).** On kernels with high mmap ASLR entropy
(`vm.mmap_rnd_bits=32`, the default of recent Ubuntu kernels) programs built with ASan /
UBSan die at start-up with a bare `Segmentation fault` on some starts (Linux test: 8 of
40). Every step that runs sanitizer builds first starts a trivial sanitizer build 50 times
in the sandbox and refuses to run if any start fails. The fix, on the host:

```bash
sudo sysctl -w vm.mmap_rnd_bits=28
echo vm.mmap_rnd_bits=28 | sudo tee /etc/sysctl.d/90-mmap-rnd-bits.conf   # keep it after reboot
```

**Semgrep rules.** Semgrep's registry rule sets are downloaded at the start of each static
run, saved with the run's raw output and recorded (rule count, SHA-256) in its manifest.
Without network access, make a frozen snapshot where the network works and point the run
at it:

```bash
python3 scripts/semgrep_rules.py snapshot /path/to/semgrep-rules
export SEMGREP_RULES_SNAPSHOT=/path/to/semgrep-rules
```

**WSL2.** Start Docker in the distribution with `sudo service docker start` (after each
start of WSL). If downloads fail with name-resolution errors (apt, pip, `docker build`,
Semgrep rules), DNS inside WSL2 is broken: check `/etc/resolv.conf`, and if WSL rewrites
it, set `generateResolvConf = false` under `[network]` in `/etc/wsl.conf` and write a
working `nameserver` line yourself.

LLM security review: API keys in the environment or in `<repo>/.env` (ignored by git), one per
provider used in `config.REVIEWER_MODELS`: `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`,
`GEMINI_API_KEY` (or `GOOGLE_API_KEY`), `DEEPSEEK_API_KEY`, `OPENROUTER_API_KEY`.

---

## Tests and the fixture database

```bash
python3 -m pytest -q
```

Tests that need a tool that is absent (CBMC, KLEE, AFL++, Docker images, CodeQL, Semgrep,
ESLint, ...) are skipped with the reason; run `python3 -m pytest -q -rs` to list them. On
the Linux machine with everything installed (both images built, CodeQL, `npm ci`) no test
should skip. No test calls an LLM API: the review's HTTP layer is replaced by a fake.

`tests/make_fixture_db.py` builds `tests/fixtures/test_corpus.db` from `scripts/schema.sql`:
labelled rows for the analysis-set rules plus 13 small hand-written programs with known
outcomes (C: stack overflow, use-after-free, clean, no `main`, missing header; Python: eval,
SQL injection, missing import, sleep, clean; JavaScript: eval, innerHTML, clean). The table
of expected outcomes is in the script's docstring. `tests/test_pipeline_e2e.py` runs every
stage on it (Linux only; skipped when a tool or image is missing).

Run the pipeline on the fixture database:

```bash
python3 tests/make_fixture_db.py
python3 scripts/build_analysis_set.py --db tests/fixtures/test_corpus.db
RESULTS_DIR=/tmp/fixture_results python3 scripts/run_pipeline.py --db tests/fixtures/test_corpus.db --stage all
```

The probe stage sends the 18 fixture programs to the reviewer models (a few cents), so
it needs the final `config.REVIEWER_MODELS` and the API keys. Without them, leave the
probe stage out: `--stage static,formal,dynamic,matrix`.

---

## The pipeline

```bash
python3 scripts/run_pipeline.py [--db PATH] [--stage all|STAGE[,STAGE...]] [--limit N] [--run-id ID]
```

| Stage   | Steps (scripts in `scripts/`) |
|---------|-------------------------------|
| static  | `run_static.py`, `static_summary.py` |
| formal  | `run_cbmc_batch.py`, `klee_runner.py`, `replay_cbmc.py`, `replay_klee.py`, `klee_seed_prep.py`, `formal_summary.py`, `run_calibration.py` |
| dynamic | `run_dynamic.py` (KLEE seeds of the formal run), `dynamic_summary.py` |
| matrix  | `build_pillar_matrix.py` |
| probe   | `run_llm_review.py`, `llm_review_summary.py` |
| report  | `compute_headline_metrics.py`, `kappa_report.py`, `final_corpus_table_pure.py`, `coverage_violin.py`, `upset_plot.py`, `cwe_heatmap.py`, `static_overlap.py`, `generate_final_result_doc.py`, `list_all_outputs.py` |

Stages always run in this order; the first step that fails stops the run (exit 1). A
failed sandbox call is retried once; if it fails again the error is stored with its
program and the step goes on. A step fails only when such errors exceed
`config.SANDBOX_ERROR_MAX_SHARE` (1%) of its sandbox calls; the counts are in each step's
manifest and with the step in the pipeline manifest.

**Refusals.** Before anything runs, the pipeline checks what the selected stages need and
refuses to start (exit 2, nothing run or written, every problem printed with what to do) when:

- table `final_labels` is missing or empty (every stage), or the `analysis_set` views are missing;
- `config.REVIEWER_MODELS` still holds the placeholder entry (probe), or an API key is missing;
- a Docker sandbox image is not built, was built from another base image, or Docker is not
  running (formal, dynamic);
- the sanitizer start-up self-test fails (formal, dynamic; see Install, `vm.mmap_rnd_bits`);
- a program of the analysis set has no `compile_status` (formal, dynamic);
- a static tool is missing (static); matplotlib / pandas are missing (report).

With `--stage all` every check applies.

**Run record.** Every run has one run ID (default: the UTC start time). The static, formal,
dynamic, matrix and probe runs carry that ID, and `results/<run_id>/manifest.json`
records the git commit, the database SHA-256 at start and end, host tool versions and the
sandbox images with their tool versions, the whole configuration, the seed, start and end
times, every step with its exit status and duration, and counts per stage. It is rewritten
after every step, so a failed run is recorded too. Each stage also writes its own manifest
(`results/static/<run_id>/`, `results/formal/<run_id>/`, `results/dynamic/<run_id>/`,
`results/matrix/<run_id>/`, `results/llm_review/<run_id>/`).

**Full run.** Numbers for the paper may only come from a *full run*: one
`run_pipeline.py --stage all` run, without `--limit`, in which every step succeeded and the
report read only that run's results (the matrix, static, formal, dynamic and LLM review runs
all carry its run ID). The run manifest records `"full_run": true` only then (otherwise
`false` with `full_run_reasons`). When the report stage reads a limited run or mixed run IDs,
it prints `WARNING: NOT A FULL RUN` and writes `"full_run": false` with the reasons into
`headline_metrics.json` and `per_model_summary.json`; `FINAL_RESULT.TXT` then starts with
`Full run: NO. NOT A SOURCE OF NUMBERS FOR THE PAPER.`

**Clearing results.** `static`, `formal` and `matrix` replace their tables on every run;
dynamic and probe runs are kept per run ID. To clear the result tables before a fresh run:

```bash
python3 scripts/reset_results.py               # prints what would be deleted
python3 scripts/reset_results.py --yes         # static, formal, dynamic, matrix tables
python3 scripts/reset_results.py --pillars none --probe-run RUN_ID --yes   # one LLM review run
```

---

## Running on the real database

**A rater who is mid-way through rating must finish with their existing scripts before
anyone migrates.** The migration changes `rater_decisions` (it adds the `superseded`
column and a unique key on current rows and marks older duplicate rows as superseded),
and the new `rater_tool.py` / `attrib.py` refuse to work on a database that has not been
migrated. Do not rate with the old scripts on a migrated database, and do not migrate
while anyone is still rating: finish every rating session, close the scripts, and then
follow these steps in this exact order, on the Linux machine, after [Install](#install):

```bash
export CORPUS_DB=/path/to/corpus.db          # every script reads this

# 1. Back up the database (nothing may write to it meanwhile)
sqlite3 "$CORPUS_DB" ".backup '/path/to/backups/corpus-$(date +%Y%m%d-%H%M%S).sqlite3'"

# 2. Check the migration: prints what it would change, then rolls everything back
python3 scripts/migrate.py --dry-run

# 3. Migrate: new tables and columns, duplicate result rows removed (saved under
#    results/migrate/<timestamp>/), unique indexes; stops if any rating would change
python3 scripts/migrate.py

# 4. Final attribution labels from both raters' decisions (after kappa and the
#    disagreements file has a final_label in every row; see "Attribution ratings" below)
python3 scripts/attrib.py finalize --resolved disagreements.csv

# 5. Recompute EVERY file's compile_status in the dynamic sandbox (Phase 11.4: the image
#    now holds Python 3.12.16, Node 22.24.0 and coverage 7.18.0; statuses from the old
#    Python 3.10 / Node 12 are not valid, e.g. prog_000372 was SYNTAX_OK but fails under
#    3.10). JavaScript is parsed with ESLint's parser (espree, from node_modules: run npm ci
#    first) as an ES module, then as CommonJS (top-level return allowed), then as a script,
#    each with JSX, the order ESLint uses (js_source_type); Node is not asked, since
#    JavaScript has only the static pillar.
#    C files go through the build ladder (Phase 12, "C build ladder" below) with the
#    project headers fetched on the Mac and unpacked here; --header-store names the
#    unpacked store (default HEADER_STORE_DIR), --no-headers runs without it.
#    Rebuild the dynamic image first (pinned Python packages, Phase 11 trial 2).
#    Old -> new per file: results/compile_check/<time>/recompute.json. Exit 1 lists files
#    without a result: run python3 scripts/compile_check.py again for those.
#    This also stores repaired_content, so --backfill-repaired is no longer needed here.
python3 scripts/compile_check.py --recompute --header-store "$HEADER_STORE_DIR"

# 6. Define the analysis set (views analysis_set, analysis_set_c; build tiers per toolchain). JavaScript-
#    labelled files ending .ts/.tsx/.mts/.cts are left out by a rule exclusion
#    (config.ANALYSIS_RULE_EXCLUSIONS; corpus_exclusions is not written); the count is printed.
python3 scripts/build_analysis_set.py

# 7. The pipeline (hours to days: AFL++ runs 60 s per C program, the LLM review asks
#    every sampled program of each reviewer model)
python3 scripts/run_pipeline.py --stage all

# 7 (alternative, Phase 13 E). In sittings: pillars on the Linux machine in two sittings,
#    LLM review and report on the Mac, all under one run ID. Run each sitting inside tmux
#    (a closed terminal then does not stop it) and under systemd-inhibit (no sleep):
#    Linux, sitting 1:
#      tmux new -s run
#      systemd-inhibit --what=sleep:idle:handle-lid-switch --why="pipeline" \
#        python3 scripts/run_pipeline.py --stage static,formal --run-id FINAL --jobs 4
#    Linux, sitting 2 (same machine, database unchanged in between):
#      systemd-inhibit --what=sleep:idle:handle-lid-switch --why="pipeline" \
#        python3 scripts/run_pipeline.py --continue-run FINAL --stage dynamic,matrix --jobs 4
#    copy corpus.db (unchanged) and the whole results/ folder to the Mac, then there:
#      python3 scripts/run_pipeline.py --continue-run FINAL --stage probe,report
#    Each part is appended to results/FINAL/manifest.json ("continuations": machine, host and
#    image tool versions, git state, dates, database SHA-256, different_machine, jobs).
#    A continuation is refused for a --limit/--sample run, for stages that are not the next
#    ones, while another process is running the run (results/FINAL/.pipeline.lock), and when
#    the database's SHA-256 is not the one the run ended with.
#    If a stage fails, or the terminal closes / the machine is switched off during it (the
#    manifest then still says RUNNING), fix the cause and give the same --continue-run
#    command again: that stage is redone from its start (its result folders are renamed
#    *.interrupted-<time> and kept; the dynamic stage's partial rows of this run are deleted;
#    the LLM review continues its own run and keeps its answers), then the next stages run.
#    If the machine sleeps during a static, formal or dynamic step, the step fails on wake-up
#    ("suspended_seconds" in the manifest: in-sandbox time limits and AFL++ budgets run on wall
#    time, so the results of that step are not kept); redo it the same way.
#    The run is a full run when all its parts together ran every stage.
#
# Trial before the final run (Phase 13 D): N random programs per language (both batches,
#    every tier; any batch or tier the sample misses is printed and saved as scope_gaps):
#      python3 scripts/run_pipeline.py --stage static,formal,dynamic,matrix --sample 20 --seed 1 \
#        --jobs 4 --run-id TRIAL
#    The step times in results/TRIAL/manifest.json ("seconds") times (programs / 20) per
#    language estimate the full run's stage times.
```

Before step 7: the final reviewer models are set in `scripts/config.py` (`REVIEWER_MODELS`);
check them with `python3 scripts/run_llm_review.py --check-models` and price the run with
`--estimate` (no network). Put the API keys in place, add the calibration files
(below) if they are to be part of the run, and run the pipeline once on the fixture
database. If a run fails or is interrupted, fix the cause and continue it with
`python3 scripts/run_pipeline.py --continue-run RUN_ID --stage <the stage that did not finish>,...`
(the stage is redone, see 7 above); an interrupted LLM review alone can be continued with
`python3 scripts/run_llm_review.py --resume RUN_ID`.

Phase 13: rebuild all three images first (`docker build -t vuln-study-dynamic:latest
docker/dynamic`, the same for `docker/formal` as `vuln-study-formal:latest` and
`docker/static_c` as `vuln-study-static-c:latest`): they now hold nine user-space library dev
packages (`config.C_DEV_PACKAGES`), so step 5 (`compile_check.py --recompute`) and step 6 must
run again after the rebuild. `python3 scripts/build_failure_report.py --headers-db
/path/to/headers_staging.db` lists the most frequent missing third-party headers and OTHER_ERROR
messages of the files still at tier NONE (read only).

After the run: check that `results/<run_id>/manifest.json` says `"full_run": true` and that
`FINAL_RESULT.TXT` says `Full run: YES`. The numbers for the paper come only from `results/` of that run
(`results/<run_id>/manifest.json`, `results/FINAL_RESULT.TXT`, `results/*.json|csv|png`).
`list_all_outputs.py` reports `taint_review_kappa.json` as NOT DONE until two people have
labelled the taint candidates of the run (`scripts/taint_review.py`); then re-run
`python3 scripts/run_pipeline.py --stage report`.

### Collection v2 (second collection, FIX_PLAN Phase 10)

A second, wider collection: 30 TOOL phrases (every combination of "Generated by",
"Generated with", "Written by", "Written with", "Created by" with ChatGPT, Copilot, Claude,
Gemini, DeepSeek, GPT) and 3 GENERIC phrases ("generated by AI", "written by AI",
"AI-generated code", attributed tool `unspecified`), in C (`.c`), Python (`.py`) and
JavaScript (`.js`); the list is `config.collection_phrases()`. Everything up to the import
goes to a **staging database outside the repository** (`COLLECTION_STAGING_DB`, default
`~/vuln-study-data/collection_v2/staging.db`); snapshots go to `SNAPSHOT_DIR` (default
`~/vuln-study-data/collection_v2/snapshots`). Scripts refuse either path inside the
repository. Only `import_v2.py` writes to the corpus, and only new `raw_files` rows with
`collection_batch = 2`. GitHub is reached through the authenticated `gh` CLI (`gh auth login`;
code search is limited to 10 requests per minute, so the search takes hours). Every step can
be stopped and re-run; it continues where it stopped.

Exact order (after the main steps 1-3 above, so the database is backed up and migrated):

```bash
export CORPUS_DB=/path/to/corpus.db
export COLLECTION_STAGING_DB=$HOME/vuln-study-data/collection_v2/staging.db
export SNAPSHOT_DIR=$HOME/vuln-study-data/collection_v2/snapshots
gh auth status                                   # gh must be logged in

# 0. Smoke test against real GitHub (temporary folder; one phrase, C, page 1, 5 files,
#    1 snapshot). Must end "SMOKE TEST: PASSED" (reading gh api output and the tarball
#    redirect both OK)
python3 scripts/collect_github.py --smoke

# 1. Search: every phrase x language; queries over 1,000 results are split by file size.
#    Exit status 3 = some part could not be split below 1,000 (CAPPED; listed in the output
#    and in the report). Re-run the same command after any stop.
python3 scripts/collect_github.py search

# 2. Download (text only, never run) and check that the phrase is in it: C every listed
#    file; Python and JavaScript a seeded oversample of 5 x 300 (>= 150 per tool) drawn from
#    the complete listing (sizes in fetch_samples; the rest NOT_SAMPLED, never downloaded)
python3 scripts/collect_github.py fetch
python3 scripts/collect_github.py status

# 3. Migrate (adds raw_files.collection_batch, tool_as_written and the other batch-2 columns, and
#    rater_decisions.credit_scope / credited_functions; no existing value changes)
python3 scripts/migrate.py --dry-run
python3 scripts/migrate.py

# 4. Select the new files (reads the corpus read-only; seed config.COLLECTION_SELECTION_SEED)
python3 scripts/select_v2.py

# 5. Report (JSON and text under results/collection_v2/<timestamp>/); check the CAPPED,
#    SHORT and INCOMPLETE query lists before importing
python3 scripts/collection_report.py

# 6. Fresh backup right before the import (import_v2.py refuses a backup whose raw_files and
#    human-table row counts differ from the corpus)
BACKUP=/path/to/backups/corpus-$(date +%Y%m%d-%H%M%S).sqlite3
sqlite3 "$CORPUS_DB" ".backup '$BACKUP'"

# 7. Import: dry run first (prints row counts before and after, then rolls back), then for real.
#    Sets keyword_in_comment with the batch-1 comment rule and prints how many batch-2 files
#    have the phrase outside a comment (they fail stage 1)
python3 scripts/import_v2.py --backup "$BACKUP" --dry-run
python3 scripts/import_v2.py --backup "$BACKUP"

# 8. Stage 1, both batches the same way (prints KEYWORD_NOT_IN_COMMENT per batch)
python3 scripts/filter_stage1.py

# 9. Project snapshots of every C and Python file, both collections (archives are never
#    extracted on the host; open them only inside the sandbox)
python3 scripts/snapshot_projects.py

# 10. Rate the batch-2 files (a Y decision asks for the credit scope; exclusion reason
#     "dataset" for repositories that are datasets or benchmarks of AI-generated programs)
sqlite3 "$CORPUS_DB" "SELECT id FROM raw_files WHERE collection_batch = 2 ORDER BY id" > batch2_ids.txt
python3 scripts/attrib.py rate --rater rater_A --ids batch2_ids.txt

# 11. Credit scope of batch-1 files already rated Y (asks only scope and function names;
#     no decision changes)
python3 scripts/attrib.py scope --rater rater_A
python3 scripts/attrib.py scope --rater rater_B
```

Languages one at a time (C-first collection): `collect_github.py fetch --languages C` needs
only the C search to be finished, and `select_v2.py --languages C` selects only C; Python and
JavaScript follow later with `--languages Python JavaScript`. Each language has its own
generator (`"<seed>:<Language>"`), so the samples equal those of a run over all languages,
and a language already imported is refused. `GH_SEARCH_INTERVAL_SECONDS=20` slows the search
(default 7 s). Fetch and search must not run at the same time (the search holds the staging
database's write lock for each query).

Batch-2 rows imported before `import_v2.py` set `keyword_in_comment` get it with
`python3 scripts/verify_comment_location.py --batch2` (only rows where it is NULL).

### C build ladder (Phase 12)

Only about 40% of the C files compiled by themselves (124 of 314 in trial 3), mostly because
they include header files of their own project. **We do not build projects: only the one
credited file is compiled**, alone or with its project's header files; no other source file of
the project is ever fetched or compiled. Each C file gets a build tier per toolchain (gcc11 and
clang16 in the dynamic image, clang13 in the formal image), the first of these that works:

| Tier | Meaning |
|------|---------|
| `ALONE` | compiles and links by itself (a file without `main` links as a shared object with `-Wl,--no-undefined`) |
| `ALONE_GNU` | the same with `-D_GNU_SOURCE` (e.g. `memmem`: GCC 11 accepts the implicit declaration, Clang 16 does not) |
| `WITH_HEADERS` | compiles and links with the fetched project headers (`-I` paths) |
| `WITH_HEADERS_COMPILE_ONLY` | compiles to an object file but does not link (it needs other project files) |
| `NONE` | none of these; reason `MISSING_PROJECT_HEADER`, `MISSING_THIRD_PARTY_HEADER` or `OTHER_ERROR` |

Every tool uses the tier, macros and include paths of the toolchain it compiles with
(`config.C_TIER_USES`): AFL++ / coverage build and KLEE need a tier that links; CBMC
(whole program and per function) takes any tier that compiles, `WITH_HEADERS_COMPILE_ONLY`
included; Cppcheck runs on every file, with the headers when there are any (findings inside a
header are dropped); Flawfinder, Semgrep and CodeQL read the file alone. Results are counted
per tier in the matrix (`build_tier`, `build_tiers`), the summaries and the report; the main
results are repeated for `ALONE` and `ALONE_GNU` only as a sensitivity check.

Headers are fetched on the Mac (network) and copied to Linux as one archive. Headers are
untrusted: on the host they are only read as text and hashed; compilers and analysers read
them inside the sandbox from a read-only volume.

```bash
# On the Mac (network; corpus database read only, records in the staging database,
# headers under SNAPSHOT_DIR/headers). Resumable: run it again after an interruption.
python3 scripts/fetch_headers.py fetch            # C files that do not compile alone (--all: every stage-1 C file)
python3 scripts/fetch_headers.py pack ~/headers.tar.gz   # also writes ~/headers.tar.gz.sha256

# On Linux, after copying both files
sha256sum -c headers.tar.gz.sha256
python3 scripts/fetch_headers.py unpack headers.tar.gz --store "$HEADER_STORE_DIR"   # unpacks and verifies
python3 scripts/fetch_headers.py verify --store "$HEADER_STORE_DIR"                  # any later time
```

Resolution of `#include "a/b.h"`: the including file's directory, then each parent up to the
repository root, then a unique path in the tree ending in `/a/b.h` (several: the longest
shared path prefix, recorded as ambiguous). `#include <a/b.h>` is skipped when every sandbox
toolchain provides it (`scripts/system_headers.json`, from `fetch_headers.py system-headers`),
else resolved like the quoted form. Limits per file: depth 10, 200 headers, 5 MB, each hit
recorded. Headers not found are recorded as not in the project or as a third-party library
that is not installed. Conditional includes (`#ifdef`) are not evaluated: every include line
is followed.

Commit of each file: `raw_files.commit_sha`, except in the first collection
(`collection_batch` NULL), where that column holds the file's git blob SHA (code search's
item `sha`), not a commit. For such a row the fetch uses the first commit whose file at that
path has exactly that blob: the commit in `raw_url`, else the default branch head, else the
newest of at most 30 default-branch commits that changed the path
(`HEADER_RESOLVE_HISTORY_MAX`); otherwise the file is `CONTEXT_UNAVAILABLE BLOB_NOT_RESOLVED`.
`raw_files` is not changed; `header_programs` (`basis`, `recorded_sha`, `recorded_sha_kind`,
`resolution`) and `index.json` record the commit used and how it was found. Rows that an
earlier fetch recorded `COMMIT_NOT_FOUND` because of a blob SHA are fetched again by the next
`fetch`; every other recorded row is kept.

### Attribution ratings

```bash
python3 scripts/attrib.py sample --n 600 --exclude exclude_ids.csv --out sample_ids.txt
python3 scripts/attrib.py rate --rater rater_A --ids sample_ids.txt
python3 scripts/attrib.py kappa --ids sample_ids.txt
python3 scripts/attrib.py disagreements --ids sample_ids.txt --out disagreements.csv
# fill final_label (Y/N/U) in every row of disagreements.csv, then:
python3 scripts/attrib.py finalize --resolved disagreements.csv
```

The codebook is printed by `attrib.py` and kept in its source. `kappa_report.py` reports
every inter-rater agreement from stored human ratings only.

### Synthetic samples

`scripts/synthetic_generate.py` takes the model IDs it cannot fix in code from config, with no
default: `SYNTHETIC_DEEPSEEK_MODEL` and `SYNTHETIC_DEEPSEEK_PROVIDER` (`deepseek` or
`openrouter`) for DeepSeek, `SYNTHETIC_GEMINI_MODEL` for Gemini. A run is refused only when it
would generate with a model whose values are unset (a GPT-only run needs none of them), or
when an `ai_tool` label does not name its configured model (label `deepseek-coder` with model
`deepseek-chat` is refused). There is no fallback between providers or models: a failed call
is reported and nothing else is tried. Every generated file stores the model ID requested and
the model ID the API reply names (`raw_files.generator_model_requested`,
`generator_model_reported`; run `scripts/migrate.py` first on an existing database). A reply
that names no model is not stored.

**GitHub and synthetic programs are never pooled.** A row is synthetic when
`raw_files.repo_name = 'SYNTHETIC'` (`filtered_files.source` must agree, or
`build_analysis_set.py` stops). `analysis_set` holds one source only: `ANALYSIS_SOURCE`
(environment, default `GITHUB`) or `build_analysis_set.py --source SYNTHETIC`. It prints how many
labelled programs of the other source it left out. A synthetic analysis is a separate run on its
own copy of the database with its own `RESULTS_DIR`; the matrix manifest, `headline_metrics.json`
and `FINAL_RESULT.TXT` record the source.

**Model unverified.** Synthetic rows generated before the model ID was stored have no
`generator_model_reported` (`analysis_set.model_verified = 0`). They are not renamed or
regenerated. Overall numbers keep them; every per-model number (per attributed tool, the
vendor-relation split of the LLM review, the static density table and the CWE heatmap) leaves
them out and prints how many it left out.

### Calibration set

`calibration_set/` must hold the 50 known-vulnerable Big-Vul C files and `manifest.csv`
(see `calibration_set/README.md`). While it is empty, `run_calibration.py` prints
`NOT RUN: add files` and the formal stage continues.

---

## Pillar reference

All settings named here are in `scripts/config.py`.

### Static (`run_static.py`)

Reads `analysis_set`, checks that every required tool is installed (exit non-zero
otherwise), saves raw output per program under `results/static/<run_id>/raw/`, and replaces
`static_results` / `static_tool_runs` with that run in one transaction. Per program and
tool the status is `OK`, `ERROR` or `TIMEOUT`. CWEs come from the tool's own metadata, from
`bandit_cwe_corrections.json`, or from the author mapping `eslint_cwe_map.json`; otherwise
`UNMAPPED` (kept out of CWE tables). The static flag (security rule, CWE, code-quality
exclusions, native-scale thresholds: `STATIC_FLAG_SETTINGS` main, strict, loose) is stored
per program in `static_program_flags`; every static number is reported under each setting,
with and without author-mapped findings. TaintTracker output is a candidate for human
review, never a finding.

### Formal (`run_cbmc_batch.py`, `klee_runner.py`, `replay_cbmc.py`)

CBMC runs in the formal sandbox as `cbmc prog.c --xml-ui --trace --unwind 10
--unwinding-assertions --bounds-check --pointer-check --signed-overflow-check
--div-by-zero-check`; the time limit is enforced by the sandbox. Statuses: `SAT`,
`ASSERTION_ONLY` (only the program's own `assert` fails; never a formal flag),
`UNSAT_BOUNDED` (no violation within the bound; not a proof of safety), `PARSE_ERROR`,
`NO_ENTRY_POINT`, `TIMEOUT`, `OUT_OF_MEMORY`, `TOOL_ERROR`, `NOT_RUN`. Every run stores its exit
code, stderr tail, elapsed time, memory-kill count and peak memory (`cbmc_exit_code`,
`cbmc_stderr_tail`, `cbmc_elapsed_seconds`, `cbmc_oom_kills`, `cbmc_memory_peak_bytes`).
The sandbox wrapper reads the container's own cgroup counter (`memory.events` `oom_kill`) before
and after every command; a run of any tool that did not finish while it rose is
`OUT_OF_MEMORY`. To find out why runs were killed (exit 137):
`python3 scripts/diagnose_kills.py [--program ID ...]` runs each program's CBMC command twice
(configured limits, then twice the memory) and prints a verdict per program
(`OUT_OF_MEMORY`, `TIME_LIMIT`, `SIGKILL_NOT_MEMORY`, `FINISHED`, `UNDETERMINED`) to
`results/diagnostics/<time>/`. Files without `main` are analysed per
function (`cbmc --function`); that result sets `formal_function_flag`, kept apart from the
whole-program `formal_flag`, and every formal number is reported twice (whole program;
plus functions). KLEE uses the POSIX runtime with symbolic arguments and stdin, or a
per-function harness, bounded by `--max-memory` and `--only-output-states-covering-new`
(`config.KLEE_BOUND_OPTIONS`); output that fills the sandbox work directory gives
`WORK_DIR_FULL`. SAT counterexamples are replayed with ASan/UBSan
(`asan_harness_result`: `CONFIRMED`, `UNEXPLAINED_SIGNAL`, `NOT_CONFIRMED`, `HARNESS_ERROR`,
`TIMEOUT`, `OUT_OF_MEMORY`). A run killed by a signal without a sanitizer report is never `CONFIRMED`: it is
run three more times, and a re-run's report is used, else `UNEXPLAINED_SIGNAL`. Values the
trace reads through stdin functions (scanf family, getchar / getc / fgetc, fgets / gets,
read / fread on stdin) become stdin bytes and argv strings from the trace become arguments
(`replay_inputs.py`); a function without a body in CBMC runs as the real C library function
(a link failure is `HARNESS_ERROR` `NO_BODY_NOT_LIBRARY`). Such a replay is `CONFIRMED` only
when the sanitizer reports the same failure class (`config.REPLAY_CLASS_MATCH`) at the failure's
line in prog.c, otherwise `NOT_CONFIRMED` (`MISMATCH`). A trace that reads a file stays
`HARNESS_ERROR` (`FILE_INPUT`); `not_confirmed_reason` starts with its reason code and
`replay_details` records the route. `replay_klee.py` replays KLEE's error test cases (stdin and
arguments from each `.ktest`) on the same sanitizer build: any sanitizer report is `CONFIRMED`
(`klee_replay_result`). The matrix records what confirmed a program
(`confirmation_source`: `fuzzing`, `cbmc_replay`, `klee_replay`). KLEE test
cases become AFL++ seeds (`klee_seed_prep.py`, `seed_type` klee / default).

### Dynamic (`run_dynamic.py`)

C programs whose clang16 build tier links (ALONE, ALONE_GNU, WITH_HEADERS; the others are
`NOT_RUNNABLE` with the tier as the reason): `afl-clang-fast` build, with the tier's macros and
include paths, with ASan + UBSan (a failed
build is `BUILD_FAILED`; never built without sanitizers), `NO_ENTRY_POINT` without `main`,
`afl-fuzz -V 60` on stdin, replay of seeds, crash and hang inputs with symbolized sanitizer
output. A replay killed by a signal without a sanitizer report is never a crash: it is run
three more times; a re-run's report is used, else the program is `UNEXPLAINED_SIGNAL` (not
counted as executed). Crashes are de-duplicated by the top three program frames; the CWE
comes from the sanitizer error type (`asan_to_cwe.json`, author mapping), else `UNMAPPED`.
Coverage: a third build of prog.c (clang `-fprofile-instr-generate -fcoverage-mapping`, no
sanitizers, no AFL++ instrumentation) replays the final AFL++ queue in the sandbox; an
input that crashes or times out is skipped and counted. `llvm-cov` gives line, branch,
region and function coverage of prog.c only; CLEARED uses line coverage. AFL++ edges
(`afl-showmap` over `total_edges` of `fuzzer_stats`) are kept as a secondary column,
"fuzzer map entries". Python (`SYNTAX_OK`): each of five fixed stdin inputs,
10 s each, under coverage.py; statuses `CRASH`, `TIMEOUT`, `ENV_ERROR` (caused by the
sandbox: `OSError` / `ImportError` subclasses, network-library and no-display errors, and
Django / Flask files run outside their project, subtype `FRAMEWORK_CONTEXT`; not counted as
executed). The sandbox's Python holds the pinned packages of
`docker/dynamic/requirements-sandbox.txt` (not torch, torchvision, tensorflow or
transformers: they need model files or network access); the run manifest records `pip
freeze` and a run refuses an image that differs, `INPUT_ERROR`, `EXIT_NONZERO`, `NO_CRASH`; line coverage over all
inputs. JavaScript has no dynamic step (`NOT_SUPPORTED`). `dynamic_results` holds one row
per program per run; readers use the newest complete run.

Function-level fuzzing (Phase 13 A): a C program in a linking tier without `main`
(`NO_ENTRY_POINT`) has its functions fuzzed one by one (`c_fuzz_driver.py`). The driver
`#include`s the unchanged program (static functions are reachable) and builds each argument from
the fuzz bytes: integer and floating scalars; `char *` as a NUL-terminated string; a pointer
followed by an integer length parameter as a buffer of exactly that length; a lone pointer to a
scalar as one object. Struct, double, function, `FILE` and `void` pointers, struct values, arrays
and varargs make the function `NOT_FUZZABLE` (reason stored). The program's 60 s are shared among
at most 8 fuzzable functions, at least 15 s each. Rows: `dynamic_function_results` (per function,
with its own line and region coverage); `dynamic_results.fn_*`. These results enter only the
"whole program plus functions" view of the matrix (`dynamic_state_incl_functions`); a function
crash with a sanitizer report confirms a CBMC finding (`function_fuzzing`) when CBMC found that
function SAT. The program's own `exec_status` stays `NO_ENTRY_POINT`.

Input route (Phase 13 B, `c_input_route.py`): `STDIN`, `ARGV_FILE` (argv[1] opened for reading:
AFL++ `@@`, file `input.bin`) or `FIXED_FILE` (a relative literal name opened for reading and
never written by the program: AFL++ `-f NAME`). Stored as `dynamic_results.input_route`. CBMC
replay writes the trace's reads of that file to the file (a failed `fopen` in the trace: no file);
KLEE runs `ARGV_FILE` programs with `A --sym-files 1 64` and replays the `A-data` object as
file `A`; `FIXED_FILE` KLEE tests are `NOT_REPLAYED` (`FIXED_FILE: ...`). A trace that reads
both stdin and the file is `STDIN_AND_FILE`; any other file stays `FILE_INPUT`.

### Matrix, metrics, report

Per language, each pillar is `FLAGGED`, `NOT_FLAGGED`, `NOT_RUN` (exists but gave no
result) or `NOT_APPLICABLE` (does not exist for the language; never 0). Classifications:
`CONFIRMED` (C only: a reproduced sanitizer crash or a confirmed CBMC replay), `CLEARED`
(C: `UNSAT_BOUNDED`, `NO_CRASH` and source line coverage of prog.c >= 80%, with 50% as a
sensitivity result; branch coverage is reported beside it and AFL++ edge numbers only as
"fuzzer map entries"), `FLAGGED`, `RUNTIME_FAILURE` (a Python crash: robustness, not a confirmed
vulnerability), `NOT_FLAGGED`, `INCOMPLETE`. Pillar agreement is also reported per CWE
family (`cwe_families.json`, built by `make_cwe_families.py` from MITRE's view 1000).
Every output records the matrix run ID; `list_all_outputs.py` checks them against
`results/run_manifest.json`.

### LLM security review (`run_llm_review.py`)

Mode **fixed-reviewer**: each sampled program is reviewed by every model in
`REVIEWER_MODELS`. The model that wrote a corpus program is unknown (the attributed tool is
a product), so this measures how an LLM reviewer judges the code. Sample: every C program
plus 300 Python and 300 JavaScript programs stratified by attributed tool (proportional,
floor 30 per tool, seed 42), saved per run. No fallback to another model or provider;
retries with backoff on the same model; every row stores the exact model ID, provider,
vendor, timestamps, the whole reply, parse status and truncation.

Before a file is sent, every comment that names a collection phrase, a tool or a vendor is
removed (`credit_comments.py`, stage-1 comment rules; a run of full-line comments on
consecutive lines counts as one comment). The text left is cut at 24,000 characters, and
the text sent is scanned for the same terms (`credit_residue`, with the terms found; "Google"
is left out of this scan because it is an ordinary word in code). Files with residue are
still sent. The output limit is 4,096 tokens, reasoning included; a reply cut there is stored
as `OUTPUT_LIMIT` (not parsed, not asked again). `finish_reason`, `input_tokens` and
`output_tokens` are stored per row. Each reviewer's model ID is checked against its
provider's model list before anything is written (`--check-models` does only this). The
first 3 requests of a reviewer all answering HTTP 400 stop the run with the provider's text.
`--estimate` prints programs, calls, characters and estimated input tokens per reviewer
without network; `--max-calls N` stops after N calls (`--resume` continues). The summary
reports overconfidence also over programs sent whole, and per vendor relation with and
without the rows with credit residue. Ground truth, reported
separately: strong = C programs `CONFIRMED`; weak = statically flagged (main setting). The
negative groups are labelled "no evidence found", never "secure". Overconfident = SAFE with
confidence >= 0.8 on a program with evidence; ECE and Brier from the stated confidence.

---

## Repository layout

```
scripts/            pipeline scripts; config.py holds every path, setting and author decision
scripts/schema.sql  the one database schema (migrate.py applies it)
scripts/staging_schema.sql  schema of the collection v2 staging database (outside the repo)
docker/             Dockerfiles of the formal and dynamic sandbox images
tests/              pytest suite, fixture programs, make_fixture_db.py
calibration_set/    known-vulnerable C files for the CBMC calibration (to be added)
FIX_PLAN.md         the audit and its fix list, with the status of every item
```
