-- Staging database of collection v2 (FIX_PLAN Phase 10). Kept outside the repository
-- (config.COLLECTION_STAGING_DB); never the corpus database. Only the collector
-- (collect_github.py), select_v2.py, snapshot_projects.py and collection_report.py use it;
-- import_v2.py reads it.

-- Every search query sent (item 2). size_lo / size_hi: NULL, NULL = no size qualifier;
-- size_lo set and size_hi NULL = size:>size_lo-1 (the part above COLLECTION_SEARCH_SIZE_MAX).
-- status: PENDING (not finished), SPLIT (reported more than the result limit; replaced by
-- its child queries), DONE (every page listed), CAPPED (reported more than the limit and
-- cannot be split further: only the first 1,000 results could be listed).
CREATE TABLE IF NOT EXISTS search_queries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    phrase TEXT NOT NULL,
    phrase_group TEXT NOT NULL,
    attributed_tool TEXT NOT NULL,
    language TEXT NOT NULL,
    size_lo INTEGER,
    size_hi INTEGER,
    query TEXT NOT NULL UNIQUE,
    parent_id INTEGER REFERENCES search_queries(id),
    status TEXT NOT NULL DEFAULT 'PENDING',
    reported_count INTEGER,
    incomplete_results INTEGER,
    pages_fetched INTEGER,
    items_retrieved INTEGER,
    started_at TEXT,
    finished_at TEXT
);

-- One row per search result of a DONE or CAPPED query.
CREATE TABLE IF NOT EXISTS search_hits (
    query_id INTEGER NOT NULL REFERENCES search_queries(id),
    repo_name TEXT NOT NULL,
    file_path TEXT NOT NULL,
    commit_sha TEXT NOT NULL,
    html_url TEXT NOT NULL,
    UNIQUE(query_id, repo_name, file_path, commit_sha)
);

-- Search results whose URL gives no commit SHA: recorded and counted, not fetched.
CREATE TABLE IF NOT EXISTS unparsed_hits (
    query_id INTEGER NOT NULL REFERENCES search_queries(id),
    html_url TEXT,
    UNIQUE(query_id, html_url)
);
