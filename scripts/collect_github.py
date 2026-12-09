"""
collect_github.py - the corpus collector, collection v2 (FIX_PLAN Phase 10).

Writes only to the staging database (config.COLLECTION_STAGING_DB, outside the
repository); never to the corpus database. Staged files reach the corpus only through
scripts/select_v2.py and scripts/import_v2.py.

Steps (each resumable: re-running continues where a stopped run left off):

  search  For every phrase of config.collection_phrases() and every language of
          config.COLLECTION_LANGUAGES, GitHub code search for the quoted phrase:
              "<phrase>" extension:<ext>
          A query that reports more than config.COLLECTION_SEARCH_RESULT_LIMIT results is
          split by file size (size:LO..HI) until every part reports at most the limit, so
          every result can be listed. Every query, its reported count, the number of results
          listed and whether it was split is stored (search_queries). A part that still
          reports more than the limit at a one-byte size range cannot be split further: it
          is stored as CAPPED (only 1,000 results listed) and the step exits with status 3
          after finishing everything else.

The first collection's phrase list (6 phrases, query "<phrase>" language:<lang>, written
straight into raw_files) is in git history (commit 03085d7, scripts/collect_github.py).

GitHub access goes through the authenticated gh CLI (gh auth login); see gh_api.py for
rate limits and retries.

Usage:
  python3 scripts/collect_github.py search [--languages C Python JavaScript] [--staging PATH]
  python3 scripts/collect_github.py status [--staging PATH]
"""
import argparse
import re
import sys
from datetime import datetime, timezone

import config
import staging
from gh_api import GhApi, GhError

BLOB_RE = re.compile(r'^https://github\.com/([^/]+/[^/]+)/blob/([0-9a-f]{40})/(.+)$')
LIMIT = config.COLLECTION_SEARCH_RESULT_LIMIT
PER_PAGE = config.COLLECTION_SEARCH_PER_PAGE
SIZE_MAX = config.COLLECTION_SEARCH_SIZE_MAX
EXIT_CAPPED = 3


def now():
    return datetime.now(timezone.utc).isoformat()


def build_query(phrase, language, size_lo=None, size_hi=None):
    q = f'"{phrase}" extension:{config.COLLECTION_LANGUAGES[language]}'
    if size_lo is not None and size_hi is not None:
        q += f" size:{size_lo}..{size_hi}"
    elif size_lo is not None:
        q += f" size:>{size_lo - 1}"
    return q


def plan_root_queries(conn, languages):
    """One root query per phrase and language (kept when already planned)."""
    for lang in languages:
        for phrase, group, tool in config.collection_phrases():
            conn.execute("INSERT OR IGNORE INTO search_queries (phrase, phrase_group, attributed_tool, language, "
                         "query) VALUES (?,?,?,?,?)", (phrase, group, tool, lang, build_query(phrase, lang)))
    conn.commit()


def split_ranges(size_lo, size_hi, is_root):
    """Child size ranges of a query that reported too many results, or [] if it cannot be split.

    The root (no size qualifier) splits into the two halves of 0..SIZE_MAX plus >SIZE_MAX.
    A bounded range LO..HI splits into its halves while HI > LO. The open part >SIZE_MAX
    cannot be split."""
    if is_root:
        mid = SIZE_MAX // 2
        return [(0, mid), (mid + 1, SIZE_MAX), (SIZE_MAX + 1, None)]
    if size_hi is None or size_hi <= size_lo:
        return []
    mid = (size_lo + size_hi) // 2
    return [(size_lo, mid), (mid + 1, size_hi)]


def search_page(api, query, page):
    r = api.get("search/code", {"q": query, "per_page": PER_PAGE, "page": page}, kind="search")
    if r.status != 200:
        sys.exit(f"ERROR: search failed (HTTP {r.status}) for {query!r} page {page}: "
                 f"{r.body[:300].decode('utf-8', 'replace')}")
    return r.json()


def store_items(conn, qid, items):
    n = 0
    for it in items:
        url = it.get("html_url", "")
        m = BLOB_RE.match(url)
        repo = (it.get("repository") or {}).get("full_name")
        path = it.get("path")
        if not m or not repo or not path:
            conn.execute("INSERT OR IGNORE INTO unparsed_hits (query_id, html_url) VALUES (?,?)", (qid, url))
            continue
        conn.execute("INSERT OR IGNORE INTO search_hits (query_id, repo_name, file_path, commit_sha, html_url) "
                     "VALUES (?,?,?,?,?)", (qid, repo, path, m.group(2), url))
        n += 1
    return n


def process_query(conn, api, row, log=print):
    qid, phrase, group, tool, lang, lo, hi, query, parent = row
    # A query left unfinished by a stopped run starts again from page 1 with no hits.
    conn.execute("DELETE FROM search_hits WHERE query_id=?", (qid,))
    conn.execute("DELETE FROM unparsed_hits WHERE query_id=?", (qid,))
    conn.execute("UPDATE search_queries SET started_at=? WHERE id=?", (now(), qid))
    first = search_page(api, query, 1)
    total = int(first["total_count"])
    incomplete = 1 if first.get("incomplete_results") else 0
    if total > LIMIT:
        children = split_ranges(lo, hi, lo is None and hi is None)
        if children:
            for clo, chi in children:
                conn.execute("INSERT OR IGNORE INTO search_queries (phrase, phrase_group, attributed_tool, language, "
                             "size_lo, size_hi, query, parent_id) VALUES (?,?,?,?,?,?,?,?)",
                             (phrase, group, tool, lang, clo, chi, build_query(phrase, lang, clo, chi), qid))
            conn.execute("UPDATE search_queries SET status='SPLIT', reported_count=?, incomplete_results=?, "
                         "pages_fetched=1, items_retrieved=0, finished_at=? WHERE id=?", (total, incomplete, now(), qid))
            conn.commit()
            log(f"{query}: {total} reported > {LIMIT}: split into {len(children)}")
            return "SPLIT"
    listed = store_items(conn, qid, first.get("items", []))
    pages = 1
    last_page = -(-min(total, LIMIT) // PER_PAGE)
    for page in range(2, last_page + 1):
        data = search_page(api, query, page)
        items = data.get("items", [])
        pages += 1
        incomplete |= 1 if data.get("incomplete_results") else 0
        if not items:
            break
        listed += store_items(conn, qid, items)
    status = "CAPPED" if total > LIMIT else "DONE"
    conn.execute("UPDATE search_queries SET status=?, reported_count=?, incomplete_results=?, pages_fetched=?, "
                 "items_retrieved=?, finished_at=? WHERE id=?", (status, total, incomplete, pages, listed, now(), qid))
    conn.commit()
    log(f"{query}: {total} reported, {listed} listed{' (CAPPED)' if status == 'CAPPED' else ''}")
    return status


def run_search(conn, api, languages, log=print):
    plan_root_queries(conn, languages)
    langs = tuple(languages)
    while True:
        row = conn.execute(
            "SELECT id, phrase, phrase_group, attributed_tool, language, size_lo, size_hi, query, parent_id "
            f"FROM search_queries WHERE status='PENDING' AND language IN ({','.join('?' * len(langs))}) "
            "ORDER BY id LIMIT 1", langs).fetchone()
        if row is None:
            break
        process_query(conn, api, row, log)
    capped = conn.execute("SELECT query, reported_count FROM search_queries WHERE status='CAPPED'").fetchall()
    return capped


def print_status(conn):
    for status, n in conn.execute("SELECT status, COUNT(*) FROM search_queries GROUP BY 1 ORDER BY 1"):
        print(f"queries {status}: {n}")
    print("search hits:", conn.execute("SELECT COUNT(*) FROM search_hits").fetchone()[0])
    print("unparsed hits:", conn.execute("SELECT COUNT(*) FROM unparsed_hits").fetchone()[0])


def main(argv=None, api=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("step", choices=("search", "status"))
    p.add_argument("--languages", nargs="+", default=list(config.COLLECTION_LANGUAGES),
                   choices=list(config.COLLECTION_LANGUAGES))
    p.add_argument("--staging", default=None, help="staging database (default: COLLECTION_STAGING_DB)")
    a = p.parse_args(argv)
    conn = staging.connect(a.staging, create=(a.step == "search"))
    if a.step == "status":
        print_status(conn)
        return 0
    api = api or GhApi()
    try:
        capped = run_search(conn, api, a.languages)
    except GhError as e:
        sys.exit(f"ERROR: {e}\nNothing is lost: run the same command again to resume.")
    finally:
        conn.rollback()     # a query interrupted mid-way leaves nothing behind; finished ones are committed
    print_status(conn)
    if capped:
        print(f"WARNING: {len(capped)} query part(s) still report more than {LIMIT} results at a one-byte size "
              f"range; only {LIMIT} results of each are listed:")
        for q, n in capped:
            print(f"  {q}  ({n} reported)")
        return EXIT_CAPPED
    return 0


if __name__ == "__main__":
    sys.exit(main())
