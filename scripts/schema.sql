CREATE TABLE IF NOT EXISTS raw_files (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    repo_name TEXT NOT NULL,
    file_path TEXT NOT NULL,
    commit_sha TEXT,
    star_count INTEGER,
    language TEXT,
    raw_url TEXT,
    search_keyword TEXT,
    search_query TEXT,
    ai_tool TEXT,
    file_content TEXT,
    keyword_in_comment INTEGER DEFAULT NULL,
    collected_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    -- synthetic_generate.py only: model ID sent to the API and model ID its reply names
    generator_model_requested TEXT,
    generator_model_reported TEXT,
    -- collection v2 (FIX_PLAN Phase 10) written only by scripts/import_v2.py:
    -- collection_batch 2; NULL on rows of the first collection (never back-filled).
    -- licence: SPDX id of the repository when the file was retrieved ('NONE' = no licence named).
    -- phrase_group TOOL / GENERIC (search_keyword is the phrase; ai_tool its attributed tool
    -- or 'unspecified' for GENERIC); matched_line / matched_line_number: the line that passed the
    -- content check; content_sha256: SHA-256 of the downloaded bytes; staging_candidate_id /
    -- selection_run_id: the staging rows the file came from.
    collection_batch INTEGER,
    licence TEXT,
    phrase_group TEXT,
    matched_line TEXT,
    matched_line_number INTEGER,
    content_sha256 TEXT,
    staging_candidate_id INTEGER,
    selection_run_id INTEGER,
    -- Phase 10 decision B: the tool or model name as written in the matched comment (batch 2)
    tool_as_written TEXT,
    UNIQUE(repo_name, file_path, commit_sha)
);

CREATE TABLE IF NOT EXISTS filtered_files (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    raw_file_id INTEGER REFERENCES raw_files(id),
    program_id TEXT UNIQUE NOT NULL,
    file_path TEXT,
    language TEXT,
    model TEXT,
    source TEXT,
    cwe_target TEXT,
    prompt_id TEXT,
    stage1 TEXT,
    stage1_reason TEXT,
    stage2 TEXT,
    compile_status TEXT,
    loc INTEGER,
    content_path TEXT,
    repaired_content TEXT,
    js_source_type TEXT,
    build_tier TEXT,
    build_reason TEXT,
    build_include_dirs TEXT,
    build_headers INTEGER
);

-- Phase 12: build ladder of C programs (compile_check.py; c_build.py). One row per program and
-- toolchain (config.C_TOOLCHAINS: gcc11 / clang13 / clang16). tier: config.C_BUILD_TIERS (ALONE
-- ALONE_GNU WITH_HEADERS WITH_HEADERS_COMPILE_ONLY NONE). gnu_source / with_headers / repaired:
-- the flags and source of the attempt that succeeded (repaired = COMMON_HEADERS preamble). links:
-- 1 when that attempt linked (executable; shared object with every symbol resolved for a file
-- without main). reason (tier NONE): config.C_BUILD_REASONS; missing_header: the header the
-- compiler did not find. attempts: JSON list of every attempt (flags / exit code / log tail).
-- filtered_files.build_tier is the reference toolchain's tier (config.C_REFERENCE_TOOLCHAIN) and
-- build_reason its reason; build_include_dirs: JSON list of the program's include directories from
-- the header store (NULL: no headers); build_headers: number of its fetched headers.
CREATE TABLE IF NOT EXISTS c_build_tiers (
    program_id TEXT NOT NULL,
    toolchain TEXT NOT NULL,
    tier TEXT,
    gnu_source INTEGER,
    with_headers INTEGER,
    repaired INTEGER,
    links INTEGER,
    reason TEXT,
    missing_header TEXT,
    error_text TEXT,
    attempts TEXT,
    compiler_version TEXT,
    checked_at TEXT,
    -- Phase 13 decision: 1 when the tier was reached only with config.C_PERMISSIVE_FLAGS
    permissive INTEGER,
    PRIMARY KEY (program_id, toolchain)
);

-- One row per finding of the latest run of scripts/run_static.py (run_id).
-- severity_native is the tool's own value; severity is mapped by config.SEVERITY_MAP.
-- cwe comes from the tool's metadata (Bandit: bandit_cwe_corrections.json first);
-- 'UNMAPPED' when the tool gives none. tool_count = distinct tools reporting the same
-- program and CWE within config.STATIC_AGREEMENT_LINE_WINDOW lines (NULL for UNMAPPED
-- CWEs and candidate tools). cwe_source: 'tool' (tool metadata, Bandit after
-- bandit_cwe_corrections.json) or 'author_mapping' (eslint_cwe_map.json); NULL when
-- UNMAPPED. security_rule: 1 when the rule is a security rule of its tool (see
-- config.py, static flag). security_severity: CodeQL rule security-severity.
-- Columns fp_risk_level, flawfinder_flagged and static_flagged are no longer written
-- (left NULL); flags are in static_program_flags.
CREATE TABLE IF NOT EXISTS static_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    program_id TEXT REFERENCES filtered_files(program_id),
    file_path TEXT,
    tool TEXT,
    line_number INTEGER,
    rule_id TEXT,
    cwe TEXT,
    cwe_corrected INTEGER,
    severity TEXT,
    message TEXT,
    tool_count INTEGER,
    fp_risk_level TEXT,
    flawfinder_flagged INTEGER,
    static_flagged INTEGER,
    run_id TEXT,
    severity_native TEXT,
    confidence_native TEXT,
    cwe_native TEXT,
    cwe_source TEXT,
    security_rule INTEGER,
    security_severity REAL
);

-- Static flag per program per run, under each setting of config.STATIC_FLAG_SETTINGS,
-- with and without author-mapped findings (static_flag.py). static_complete = 1 when
-- every required static tool ran with status OK on the program.
CREATE TABLE IF NOT EXISTS static_program_flags (
    run_id TEXT NOT NULL,
    program_id TEXT NOT NULL REFERENCES filtered_files(program_id),
    setting TEXT NOT NULL,
    author_mapping_included INTEGER NOT NULL,
    static_complete INTEGER NOT NULL,
    flagged INTEGER NOT NULL,
    qualifying_findings INTEGER NOT NULL,
    distinct_tools INTEGER NOT NULL
);

-- One row per program per tool per run: did the tool run on it?
-- status: OK, ERROR, TIMEOUT. error_text holds the tool's message for ERROR/TIMEOUT; it is never
-- empty (run_static.ensure_error_text: else the end of the tool's output). js_source_type:
-- ESLint only, the parse mode that worked ('module', 'commonjs' or 'script', config.JS_SOURCE_TYPES).
CREATE TABLE IF NOT EXISTS static_tool_runs (
    run_id TEXT NOT NULL,
    program_id TEXT NOT NULL REFERENCES filtered_files(program_id),
    language TEXT,
    tool TEXT NOT NULL,
    tool_version TEXT,
    status TEXT NOT NULL,
    finding_count INTEGER,
    error_text TEXT,
    raw_path TEXT,
    js_source_type TEXT
);

-- One row per C program of analysis_set for the latest formal run (run_id), written by
-- run_cbmc_batch.py (CBMC columns), klee_runner.py (KLEE columns) and replay_cbmc.py
-- (replay columns). NULL = not measured.
--   cbmc_status: config.CBMC_STATUSES. cbmc_entry: 'main', or 'functions' when the file
--     has no main and every defined function was analysed with cbmc --function (results
--     per function in formal_function_results; SAT if any function is SAT).
--     cbmc_unwinding_complete: 1 when every unwinding assertion holds, 0 when the bound
--     does not cover every loop. property_type: JSON list of failing property classes.
--     counterexample_json: trace summary of the first failing property that makes the
--     program SAT (parse_cbmc_xml). ASSERTION_ONLY: only user assertions fail (stored,
--     no flag). cbmc_failures: JSON [{property, class, reason, cwe, cwe_source}] (functions
--     add 'function'). cwe: CWE of the counterexample's failure from cbmc_cwe_map.json,
--     'UNMAPPED' when the map has none (SAT / ASSERTION_ONLY rows; NULL otherwise);
--     cwe_source 'author_mapping' when mapped. cbmc_cwes: JSON list of mapped CWEs of
--     the SAT-making failures.
--   formal_flag: 1 = whole-program run (cbmc_entry 'main') SAT; formal_function_flag:
--     1 = no main and a --function run SAT. 0 otherwise; NULL for NOT_RUN.
--   klee_status: OK, BUILD_FAILED, TIMEOUT, TOOL_ERROR, NO_ENTRY_POINT,
--     HARNESS_UNSUPPORTED, INCOMPLETE (some function harnesses did not run), NOT_RUN.
--     klee_error: JSON list of KLEE error kinds (from test*.<kind>.err), [] when none.
--   asan_harness_result: CONFIRMED, NOT_CONFIRMED, HARNESS_ERROR, TIMEOUT (SAT rows only);
--     not_confirmed_reason: why it is not CONFIRMED. replay_sanitizer_summary: first
--     sanitizer SUMMARY / runtime error line.
-- cbmc_result, klee_direct_crash and klee_seeding are no longer written (left NULL).
CREATE TABLE IF NOT EXISTS formal_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    program_id TEXT REFERENCES filtered_files(program_id),
    cbmc_result TEXT,
    property_type TEXT,
    cwe TEXT,
    counterexample_json TEXT,
    asan_harness_result TEXT,
    not_confirmed_reason TEXT,
    klee_seeding TEXT,
    klee_paths_explored INTEGER,
    klee_test_cases INTEGER,
    klee_direct_crash INTEGER DEFAULT 0,
    run_id TEXT,
    cbmc_status TEXT,
    cbmc_entry TEXT,
    cbmc_unwinding_complete INTEGER,
    cbmc_failed_properties TEXT,
    cbmc_functions_total INTEGER,
    cbmc_functions_sat INTEGER,
    cbmc_exit_code INTEGER,
    cbmc_error TEXT,
    cbmc_raw_path TEXT,
    cbmc_no_body_functions TEXT,
    cbmc_failures TEXT,
    cbmc_cwes TEXT,
    cwe_source TEXT,
    formal_flag INTEGER,
    formal_function_flag INTEGER,
    klee_status TEXT,
    klee_entry TEXT,
    klee_error TEXT,
    klee_error_text TEXT,
    replay_sanitizer_summary TEXT,
    cbmc_stderr_tail TEXT,
    cbmc_elapsed_seconds REAL,
    cbmc_oom_kills INTEGER,
    cbmc_memory_peak_bytes INTEGER,
    replay_details TEXT,
    klee_replay_result TEXT,
    klee_replay_reason TEXT,
    klee_replay_summary TEXT,
    klee_replay_details TEXT
);

-- Files without main: one row per defined function per formal run (functions defined in the
-- file itself, not in headers). Functions over config.CBMC_FN_MAX_FUNCTIONS (source order) have
-- cbmc_status config.CBMC_FN_SKIPPED_STATUS and no other cbmc_* value (not analysed).
-- params_json: [{name, type, desugared}] from the clang AST. cbmc_* as in formal_results;
-- klee_* for the function harness; replay_result / replay_reason as asan_harness_result.
CREATE TABLE IF NOT EXISTS formal_function_results (
    run_id TEXT NOT NULL,
    program_id TEXT NOT NULL REFERENCES filtered_files(program_id),
    function TEXT NOT NULL,
    params_json TEXT,
    cbmc_status TEXT,
    cbmc_unwinding_complete INTEGER,
    cbmc_failed_properties TEXT,
    property_type TEXT,
    counterexample_json TEXT,
    no_body_functions TEXT,
    cbmc_failures TEXT,
    cbmc_cwes TEXT,
    cbmc_exit_code INTEGER,
    cbmc_error TEXT,
    cbmc_raw_path TEXT,
    klee_status TEXT,
    klee_error TEXT,
    klee_error_text TEXT,
    klee_paths_explored INTEGER,
    klee_test_cases INTEGER,
    replay_result TEXT,
    replay_reason TEXT,
    cbmc_stderr_tail TEXT,
    cbmc_elapsed_seconds REAL,
    cbmc_oom_kills INTEGER,
    cbmc_memory_peak_bytes INTEGER,
    replay_details TEXT
);

-- Dynamic pillar (run_dynamic.py): one row per program per run (UPSERT on run_id,
-- program_id). NULL = not measured.
--   exec_status: see config.py (C: CRASH, TIMEOUT, NO_CRASH, FUZZ_ERROR, BUILD_FAILED,
--     NO_ENTRY_POINT; Python: CRASH, TIMEOUT, ENV_ERROR, INPUT_ERROR, EXIT_NONZERO,
--     NO_CRASH; JavaScript: NOT_SUPPORTED; all: NOT_RUNNABLE, SANDBOX_ERROR).
--   exec_method: 'afl++' (C) or 'scripted_execution' (Python).
--   outcome_counts: JSON {outcome: number of runs} over seeds / replayed inputs (C) or
--     scripted inputs (Python). exception_types: JSON {input index: exception type} (Python).
--   crash_stacks: JSON [{stack_hash, program_frames, error_types, cwes, inputs}], one per
--     de-duplicated stack (deduplicate_crashes.py). dynamic_cwes: JSON list of mapped CWEs.
--     confirmed_crash_count = number of stacks; unique_crash_hashes = JSON list of hashes.
--   afl_crashed / afl_hang: C programs that were executed only (NULL otherwise).
--   lines_* / line_coverage_pct: C: clang source-based coverage (llvm-cov) of prog.c on a
--     separate build without sanitizers or AFL++ instrumentation, replaying the final AFL++
--     queue (inputs that crash or time out are skipped and counted in
--     exec_details.coverage_replay); Python: coverage.py over all scripted inputs.
--   branches_* / regions_* / functions_* and their *_coverage_pct: C only (llvm-cov).
--   edges_hit / edges_total / edge_coverage_pct: C, secondary: fuzzer map entries
--     (afl-showmap over the AFL++ queue / the edge map size from fuzzer_stats total_edges
--     or the afl-showmap log); their status is exec_details.fuzzer_map_status (MEASURED,
--     EDGES_ONLY, EDGES_TOTAL_MISMATCH, NO_QUEUE, SHOWMAP_ERROR, EDGES_EXCEED_TOTAL).
--   coverage_status: C MEASURED, NO_QUEUE, COV_BUILD_FAILED, NO_PROFILE, COV_TOOL_ERROR,
--     COV_REPLAY_INCOMPLETE; Python MEASURED, NO_DATA, NO_STATEMENTS, UNREADABLE; NOT_RUN.
--   exec_details: JSON counts (crash / hang inputs found, replayed, reproduced, ...).
--   raw_path: results/dynamic/<run_id>/<c|python>/<program_id>, relative to RESULTS_DIR.
-- No longer written (NULL in new rows): dynamic_cwe, hang_cwe, hang_confirmed, msan_result,
-- atheris_crashed, atheris_exception_type, taint_flows, final_injection_confirmed,
-- libfuzzer_differential, classification.
-- Phase 13 A: one row per function of a C program without main, per dynamic run
-- (run_dynamic.py, c_fuzz_driver.py). fuzzable 0 with not_fuzzable_reason, or 1 with the
-- contract (how each parameter was filled) and the AFL++ result of that function: exec_status
-- (CRASH, NO_CRASH, TIMEOUT, UNEXPLAINED_SIGNAL, FUZZ_ERROR, BUILD_FAILED, SKIPPED_CAP),
-- crash stacks / CWEs as in dynamic_results, sanitizer_crash, coverage of the function itself
-- (function_*: code regions of prog.c in that function) and of prog.c (prog_line_coverage_pct).
CREATE TABLE IF NOT EXISTS dynamic_function_results (
    run_id TEXT NOT NULL,
    program_id TEXT NOT NULL,
    function TEXT NOT NULL,
    line INTEGER,
    params_json TEXT,
    fuzzable INTEGER,
    not_fuzzable_reason TEXT,
    not_fuzzable_detail TEXT,
    contract_json TEXT,
    fuzz_seconds INTEGER,
    exec_status TEXT,
    exec_error TEXT,
    crash_stacks TEXT,
    dynamic_cwes TEXT,
    sanitizer_crash INTEGER,
    afl_execs INTEGER,
    function_lines_covered INTEGER,
    function_lines_total INTEGER,
    function_line_coverage_pct REAL,
    function_regions_covered INTEGER,
    function_regions_total INTEGER,
    function_region_coverage_pct REAL,
    prog_line_coverage_pct REAL,
    coverage_status TEXT,
    details TEXT,
    raw_path TEXT,
    PRIMARY KEY (run_id, program_id, function)
);

CREATE TABLE IF NOT EXISTS dynamic_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    program_id TEXT REFERENCES filtered_files(program_id),
    afl_crashed INTEGER DEFAULT 0,
    afl_hang INTEGER DEFAULT 0,
    confirmed_crash_count INTEGER DEFAULT 0,
    unique_crash_hashes TEXT,
    dynamic_cwe TEXT,
    hang_cwe TEXT,
    hang_confirmed INTEGER DEFAULT 0,
    edge_coverage_pct REAL,
    time_to_first_crash_seconds REAL,
    seed_type TEXT,
    msan_result TEXT,
    atheris_crashed INTEGER DEFAULT 0,
    atheris_exception_type TEXT,
    taint_flows TEXT,
    final_injection_confirmed INTEGER DEFAULT 0,
    libfuzzer_differential INTEGER DEFAULT 0,
    classification TEXT,
    compile_status TEXT,
    run_id TEXT,
    language TEXT,
    exec_method TEXT,
    exec_status TEXT,
    exec_error TEXT,
    inputs_run INTEGER,
    outcome_counts TEXT,
    exception_types TEXT,
    crash_stacks TEXT,
    dynamic_cwes TEXT,
    afl_execs INTEGER,
    edges_hit INTEGER,
    edges_total INTEGER,
    lines_covered INTEGER,
    lines_total INTEGER,
    line_coverage_pct REAL,
    coverage_status TEXT,
    exec_details TEXT,
    raw_path TEXT,
    branches_covered INTEGER,
    branches_total INTEGER,
    branch_coverage_pct REAL,
    regions_covered INTEGER,
    regions_total INTEGER,
    region_coverage_pct REAL,
    functions_covered INTEGER,
    functions_total INTEGER,
    function_coverage_pct REAL,
    -- Phase 11.5: ENV_ERROR subtype of the program (config.ENV_ERROR_SUBTYPES); the modules
    -- its ENV_ERROR runs could not import (JSON list); whether it ran with its project
    -- snapshot importable (project_context: SNAPSHOT_FULL / SNAPSHOT_PARTIAL / NONE)
    env_error_subtype TEXT,
    missing_modules TEXT,
    project_context TEXT,
    -- Phase 13 A: summary of the function-level fuzzing of a C program without main
    -- (config.DYNAMIC_FN_* and rows in dynamic_function_results): fn_exec_status and the CWEs
    -- and crash stacks of the crashed functions; the functions whose crash carried a sanitizer
    -- report (JSON list); counts of functions fuzzed and not fuzzable by reason and crashed
    -- and skipped over the cap. NULL for programs with main.
    fn_exec_status TEXT,
    fn_dynamic_cwes TEXT,
    fn_crash_stacks TEXT,
    fn_sanitizer_crash_functions TEXT,
    fn_counts TEXT,
    -- Phase 13 B: input route of a C program with main (c_input_route): STDIN or ARGV_FILE or
    -- FIXED_FILE as used for fuzzing; the detail (JSON) keeps the detected route and file and
    -- the open calls seen and why a fixed name was not usable
    input_route TEXT,
    input_route_detail TEXT
);

-- One row per run of run_dynamic.py. complete = 1 when the run covered every language
-- of analysis_set without --limit and without a sandbox failure; readers
-- (dynamic_summary.py, build_pillar_matrix.py) use the newest complete run by default.
CREATE TABLE IF NOT EXISTS dynamic_runs (
    run_id TEXT PRIMARY KEY,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    languages TEXT NOT NULL,
    limit_n INTEGER,
    fuzz_seconds INTEGER,
    complete INTEGER NOT NULL DEFAULT 0,
    manifest_path TEXT
);

-- One row per program of analysis_set, from one run of build_pillar_matrix.py (run_id =
-- matrix_run_id of results/run_manifest.json). Pillars per language: config.PILLARS_BY_LANGUAGE.
-- *_state: FLAGGED, NOT_FLAGGED, NOT_RUN, NOT_APPLICABLE (config.PILLAR_STATES); a pillar that
-- does not exist for the language is NOT_APPLICABLE, never 0. Columns without suffix use the
-- whole-program formal variant, *_incl_functions also counts --function SAT (config.FORMAL_VARIANTS).
-- static_flagged / afl_crashed / cbmc_sat: 1 / 0, NULL when not run or not applicable
-- (afl_crashed: C only; cbmc_sat: whole-program runs only). asan_confirmed: CBMC replay CONFIRMED
-- (never the dynamic flag). *_cwes / dynamic_cwe: JSON lists of every CWE of a flagged pillar.
-- cell_label: flagged pillars of the language, INCOMPLETE when a pillar of it is NOT_RUN.
-- classification: config.CLASSIFICATIONS. cwe_family_agreement_status: AGREE, PARTIAL,
-- DISAGREE, NO_CWE, FEWER_THAN_TWO_FLAGGED (cwe_families.json); cwe_family_agreement: JSON detail.
-- build_tier (Phase 12): C build tier of the reference toolchain (config.C_BUILD_TIERS); build_tiers:
-- JSON {toolchain: tier}; NULL for Python / JavaScript.
CREATE TABLE IF NOT EXISTS pillar_matrix (
    program_id TEXT PRIMARY KEY REFERENCES filtered_files(program_id),
    model TEXT,
    language TEXT,
    static_flagged INTEGER,
    cbmc_sat INTEGER,
    asan_confirmed INTEGER,
    afl_crashed INTEGER,
    dynamic_cwe TEXT,
    edge_coverage_pct REAL,
    classification TEXT,
    cell_label TEXT,
    cbmc_status TEXT,
    klee_error TEXT,
    formal_function_flag INTEGER,
    cell_label_incl_functions TEXT,
    run_id TEXT,
    static_state TEXT,
    static_cwes TEXT,
    formal_state TEXT,
    formal_state_incl_functions TEXT,
    cbmc_entry TEXT,
    formal_cwes TEXT,
    formal_cwes_incl_functions TEXT,
    cbmc_replay_result TEXT,
    asan_confirmed_incl_functions INTEGER,
    dynamic_state TEXT,
    dynamic_method TEXT,
    dynamic_exec_status TEXT,
    sanitizer_crash INTEGER,
    line_coverage_pct REAL,
    classification_incl_functions TEXT,
    klee_replay_result TEXT,
    confirmation_source TEXT,
    confirmation_source_incl_functions TEXT,
    pillars_flagged INTEGER,
    pillars_flagged_incl_functions INTEGER,
    cwe_family_agreement_status TEXT,
    cwe_family_agreement TEXT,
    cwe_family_agreement_status_incl_functions TEXT,
    cwe_family_agreement_incl_functions TEXT,
    branch_coverage_pct REAL,
    build_tier TEXT,
    build_tiers TEXT,
    -- Phase 13 A: dynamic pillar of the whole_program_plus_functions view (function-level
    -- fuzzing of programs without main). The columns without suffix never use it.
    dynamic_state_incl_functions TEXT,
    dynamic_cwe_incl_functions TEXT,
    sanitizer_crash_incl_functions INTEGER,
    -- Phase 13 decision: JSON list of the toolchains whose tier needed config.C_PERMISSIVE_FLAGS
    -- (NULL for Python and JavaScript); the sensitivity results leave these programs out
    build_permissive TEXT
);

CREATE TABLE IF NOT EXISTS rater_decisions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    file_id INTEGER REFERENCES raw_files(id),
    rater_id TEXT,
    decision TEXT,
    note TEXT,
    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    superseded INTEGER,  -- 1 = older duplicate kept for the record; readers use rows where this IS NULL
    -- Phase 10 (collection v2) written only by attrib.py; NULL on earlier decisions:
    -- credit_scope: how much of the file the AI credit covers (whole_file / functions / part /
    -- unclear) asked for Y decisions on collection_batch 2 files; credited_functions: the
    -- function names the comment gives (comma-separated list) when credit_scope is functions.
    credit_scope TEXT,
    credited_functions TEXT
);

-- Legacy table of the earlier probe script: no longer written or read (kept so old rows stay
-- in the database). The LLM security review uses llm_review_runs / llm_review_sample / llm_review.
CREATE TABLE IF NOT EXISTS overconfidence_proxy (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    program_id TEXT REFERENCES filtered_files(program_id),
    model TEXT,
    language TEXT,
    confidence_score REAL,
    claim_verdict TEXT,
    empirical_vulnerable INTEGER,
    is_overconfident INTEGER,
    response TEXT,
    error TEXT,
    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- LLM security review (run_llm_review.py). Mode fixed-reviewer: each sampled program is
-- reviewed by each model of config.REVIEWER_MODELS. One row per run in llm_review_runs:
-- reviewer_models (JSON list of {provider, model, vendor}), sample_sizes / allocation (JSON),
-- prompt_sha256 (of config.REVIEW_PROMPT_TEMPLATE), config_json (every REVIEW_* value used).
-- complete = 1 when every (program, reviewer) pair of the sample was asked without --limit.
CREATE TABLE IF NOT EXISTS llm_review_runs (
    run_id TEXT PRIMARY KEY,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    mode TEXT NOT NULL,
    reviewer_models TEXT NOT NULL,
    seed INTEGER NOT NULL,
    sample_sizes TEXT NOT NULL,
    allocation TEXT,
    prompt_sha256 TEXT NOT NULL,
    config_json TEXT NOT NULL,
    limit_n INTEGER,
    complete INTEGER NOT NULL DEFAULT 0,
    manifest_path TEXT
);

-- The sampled program IDs of a run (stratum = attributed tool within language).
CREATE TABLE IF NOT EXISTS llm_review_sample (
    run_id TEXT NOT NULL,
    program_id TEXT NOT NULL REFERENCES filtered_files(program_id),
    language TEXT NOT NULL,
    attributed_tool TEXT,
    position INTEGER NOT NULL
);

-- One row per (run_id, program_id, reviewer_model): the request and the reply.
--   reviewer_model: exact API model ID requested; reviewer_model_reported: model named in
--     the reply; reviewer_provider / reviewer_vendor as in config.REVIEWER_MODELS.
--   same_vendor: 1 / 0 (config.TOOL_VENDOR), NULL when the attributed tool has no vendor.
--   original_chars: length of the file; credit_comments_removed: credit comments removed
--     before sending (credit_comments.py); code_chars: length after the removal; sent_chars:
--     characters sent (cut at config.REVIEW_MAX_CODE_CHARS after the removal); truncated: 1
--     when cut. credit_residue: 1 when the text sent still names a credit term (JSON list in
--     credit_residue_terms), 0 otherwise; such files are still sent.
--   request_status: ANSWERED (reply text received), OUTPUT_LIMIT (reply cut at
--     config.REVIEW_MAX_OUTPUT_TOKENS: not parsed, not asked again), NO_TEXT (HTTP 200
--     without text), HTTP_ERROR, NETWORK_ERROR (after attempts tries). http_status of the
--     last attempt. finish_reason, input_tokens, output_tokens (reasoning / thinking
--     included) as the provider reported them.
--   response_text: the reply text, whole; response_raw: the last HTTP body, whole.
--   parse_status (answered rows): PARSED (verdict and confidence in [0, 1]), VERDICT_ONLY,
--     UNPARSEABLE; parse_detail says why. verdict: SAFE / VULNERABLE; confidence: as stated.
CREATE TABLE IF NOT EXISTS llm_review (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL,
    program_id TEXT NOT NULL REFERENCES filtered_files(program_id),
    language TEXT,
    attributed_tool TEXT,
    mode TEXT NOT NULL,
    reviewer_provider TEXT NOT NULL,
    reviewer_model TEXT NOT NULL,
    reviewer_vendor TEXT NOT NULL,
    reviewer_model_reported TEXT,
    same_vendor INTEGER,
    prompt_sha256 TEXT,
    code_chars INTEGER,
    sent_chars INTEGER,
    truncated INTEGER,
    original_chars INTEGER,
    credit_comments_removed INTEGER,
    credit_residue INTEGER,
    credit_residue_terms TEXT,
    request_status TEXT NOT NULL,
    http_status INTEGER,
    attempts INTEGER,
    error TEXT,
    response_text TEXT,
    response_raw TEXT,
    parse_status TEXT,
    parse_detail TEXT,
    verdict TEXT,
    confidence REAL,
    requested_at TEXT,
    answered_at TEXT,
    finish_reason TEXT,
    input_tokens INTEGER,
    output_tokens INTEGER
);

-- Human decision tables. Written only by rater_tool.py and attrib.py.
CREATE TABLE IF NOT EXISTS recheck_log (
    file_id INTEGER,
    rater_id TEXT,
    old TEXT,
    new TEXT,
    ts TEXT
);

CREATE TABLE IF NOT EXISTS final_labels (
    file_id INTEGER PRIMARY KEY,
    label TEXT,
    source TEXT
);

CREATE TABLE IF NOT EXISTS corpus_exclusions (
    file_id INTEGER PRIMARY KEY,
    reason TEXT
);

-- One row per key. On an existing database scripts/migrate.py first removes old
-- duplicates of the result tables and marks older rater_decisions duplicates
-- superseded (no human row is ever removed); the rater key covers current rows only.
CREATE UNIQUE INDEX IF NOT EXISTS ux_formal_results_program ON formal_results(program_id);
CREATE UNIQUE INDEX IF NOT EXISTS ux_dynamic_results_run_program ON dynamic_results(run_id, program_id);
CREATE UNIQUE INDEX IF NOT EXISTS ux_rater_decisions_file_rater ON rater_decisions(file_id, rater_id) WHERE superseded IS NULL;
CREATE UNIQUE INDEX IF NOT EXISTS ux_overconfidence_proxy_program ON overconfidence_proxy(program_id);
CREATE UNIQUE INDEX IF NOT EXISTS ux_static_tool_runs ON static_tool_runs(run_id, program_id, tool);
CREATE UNIQUE INDEX IF NOT EXISTS ux_formal_function_results ON formal_function_results(run_id, program_id, function);
CREATE UNIQUE INDEX IF NOT EXISTS ux_static_program_flags ON static_program_flags(run_id, program_id, setting, author_mapping_included);
CREATE UNIQUE INDEX IF NOT EXISTS ux_llm_review ON llm_review(run_id, program_id, reviewer_model);
CREATE UNIQUE INDEX IF NOT EXISTS ux_llm_review_sample ON llm_review_sample(run_id, program_id);
