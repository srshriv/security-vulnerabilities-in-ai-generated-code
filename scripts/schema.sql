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
    repaired_content TEXT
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
-- status: OK, ERROR, TIMEOUT. error_text holds the tool's message for ERROR/TIMEOUT.
CREATE TABLE IF NOT EXISTS static_tool_runs (
    run_id TEXT NOT NULL,
    program_id TEXT NOT NULL REFERENCES filtered_files(program_id),
    language TEXT,
    tool TEXT NOT NULL,
    tool_version TEXT,
    status TEXT NOT NULL,
    finding_count INTEGER,
    error_text TEXT,
    raw_path TEXT
);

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
    klee_direct_crash INTEGER DEFAULT 0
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
    compile_status TEXT
);

CREATE TABLE IF NOT EXISTS pillar_matrix (
    program_id TEXT PRIMARY KEY REFERENCES filtered_files(program_id),
    model TEXT,
    language TEXT,
    static_flagged INTEGER DEFAULT 0,
    cbmc_sat INTEGER DEFAULT 0,
    asan_confirmed INTEGER DEFAULT 0,
    afl_crashed INTEGER DEFAULT 0,
    dynamic_cwe TEXT,
    edge_coverage_pct REAL,
    classification TEXT,
    cell_label TEXT
);

CREATE TABLE IF NOT EXISTS rater_decisions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    file_id INTEGER REFERENCES raw_files(id),
    rater_id TEXT,
    decision TEXT,
    note TEXT,
    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    superseded INTEGER  -- 1 = older duplicate kept for the record; readers use rows where this IS NULL
);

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
CREATE UNIQUE INDEX IF NOT EXISTS ux_dynamic_results_program ON dynamic_results(program_id);
CREATE UNIQUE INDEX IF NOT EXISTS ux_rater_decisions_file_rater ON rater_decisions(file_id, rater_id) WHERE superseded IS NULL;
CREATE UNIQUE INDEX IF NOT EXISTS ux_overconfidence_proxy_program ON overconfidence_proxy(program_id);
CREATE UNIQUE INDEX IF NOT EXISTS ux_static_tool_runs ON static_tool_runs(run_id, program_id, tool);
CREATE UNIQUE INDEX IF NOT EXISTS ux_static_program_flags ON static_program_flags(run_id, program_id, setting, author_mapping_included);
