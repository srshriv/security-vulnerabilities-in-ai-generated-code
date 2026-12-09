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

  fetch   Download every file the search listed (repository, path, commit), as text only;
          nothing downloaded is ever executed. Then the content check
          (content_check.py) for every phrase whose search found the file: the phrase must
          appear in the file as written, and for the GENERIC group "AI" must be a
          standalone word. Stored per file (candidates): repository, path, commit SHA,
          language, licence and star count of the repository (repos), retrieval time,
          SHA-256 of the bytes and of the whitespace-normalised text. Stored per file and
          phrase (content_checks): phrase, group, attributed tool, result, matched line.
          Files with a NUL byte or invalid UTF-8 are NOT_TEXT (content not kept); HTTP 404
          is NOT_FOUND.

The first collection's phrase list (6 phrases, query "<phrase>" language:<lang>, written
straight into raw_files) is in git history (commit 03085d7, scripts/collect_github.py).

GitHub access goes through the authenticated gh CLI (gh auth login); see gh_api.py for
rate limits and retries.

Usage:
  python3 scripts/collect_github.py search [--languages C Python JavaScript] [--staging PATH]
  python3 scripts/collect_github.py fetch  [--staging PATH]
  python3 scripts/collect_github.py status [--staging PATH]
"""
import argparse
import hashlib
import re
import sys
import urllib.parse
from datetime import datetime, timezone

import config
import content_check
import staging
from filter_stage1 import content_digest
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


# ------------------------------------------------------------------ fetch and content check

RAW_ACCEPT = "application/vnd.github.raw"


def plan_candidates(conn):
    """One candidate per distinct (repository, path, commit) listed by a DONE or CAPPED query."""
    conn.execute(
        "INSERT OR IGNORE INTO candidates (repo_name, file_path, commit_sha, language) "
        "SELECT h.repo_name, h.file_path, h.commit_sha, q.language FROM search_hits h "
        "JOIN search_queries q ON q.id=h.query_id WHERE q.status IN ('DONE','CAPPED') "
        "ORDER BY h.repo_name, h.file_path, h.commit_sha")
    conn.commit()


def repo_meta(conn, api, repo):
    row = conn.execute("SELECT status, licence, star_count FROM repos WHERE repo_name=?", (repo,)).fetchone()
    if row:
        return row
    r = api.get(f"repos/{repo}")
    if r.status == 404:
        row = ("NOT_FOUND", None, None)
        conn.execute("INSERT INTO repos (repo_name, status, fetched_at) VALUES (?,?,?)", (repo, "NOT_FOUND", now()))
    elif r.status == 200:
        d = r.json()
        lic = (d.get("license") or {}).get("spdx_id") or "NONE"
        row = ("OK", lic, d.get("stargazers_count"))
        conn.execute("INSERT INTO repos (repo_name, status, licence, star_count, size_kb, default_branch, fetched_at) "
                     "VALUES (?,?,?,?,?,?,?)", (repo, "OK", lic, d.get("stargazers_count"), d.get("size"),
                                                d.get("default_branch"), now()))
    else:
        sys.exit(f"ERROR: repository metadata for {repo}: HTTP {r.status} {r.body[:200].decode('utf-8', 'replace')}")
    return row


def decode_text(body):
    """The file as text, or None when it is not text (NUL byte or invalid UTF-8)."""
    if b"\x00" in body:
        return None
    try:
        return body.decode("utf-8")
    except UnicodeDecodeError:
        return None


def phrases_for(conn, repo, path, sha):
    """(phrase, group, tool, first query id) of every phrase whose search listed this file."""
    return conn.execute(
        "SELECT q.phrase, q.phrase_group, q.attributed_tool, MIN(q.id) FROM search_hits h "
        "JOIN search_queries q ON q.id=h.query_id WHERE h.repo_name=? AND h.file_path=? AND h.commit_sha=? "
        "AND q.status IN ('DONE','CAPPED') GROUP BY q.phrase ORDER BY MIN(q.id)", (repo, path, sha)).fetchall()


def fetch_one(conn, api, cid, repo, path, sha):
    status, licence, stars = repo_meta(conn, api, repo)
    raw_url = f"https://raw.githubusercontent.com/{repo}/{sha}/{path}"
    if status == "NOT_FOUND":
        conn.execute("UPDATE candidates SET status='NOT_FOUND', raw_url=?, retrieved_at=? WHERE id=?",
                     (raw_url, now(), cid))
        conn.commit()
        return "NOT_FOUND"
    r = api.get(f"repos/{repo}/contents/{urllib.parse.quote(path)}", {"ref": sha}, accept=RAW_ACCEPT)
    if r.status == 404:
        result = "NOT_FOUND"
        conn.execute("UPDATE candidates SET status=?, licence=?, star_count=?, raw_url=?, retrieved_at=? WHERE id=?",
                     (result, licence, stars, raw_url, now(), cid))
        conn.commit()
        return result
    if r.status != 200:
        sys.exit(f"ERROR: download of {repo}/{path}@{sha}: HTTP {r.status} {r.body[:200].decode('utf-8', 'replace')}")
    text = decode_text(r.body)
    sha256 = hashlib.sha256(r.body).hexdigest()
    if text is None:
        conn.execute("UPDATE candidates SET status='NOT_TEXT', size_bytes=?, content_sha256=?, licence=?, "
                     "star_count=?, raw_url=?, retrieved_at=? WHERE id=?",
                     (len(r.body), sha256, licence, stars, raw_url, now(), cid))
        conn.commit()
        return "NOT_TEXT"
    conn.execute("UPDATE candidates SET status='FETCHED', file_content=?, size_bytes=?, content_sha256=?, "
                 "content_norm_sha256=?, licence=?, star_count=?, raw_url=?, retrieved_at=? WHERE id=?",
                 (text, len(r.body), sha256, content_digest(text), licence, stars, raw_url, now(), cid))
    conn.execute("DELETE FROM content_checks WHERE candidate_id=?", (cid,))
    for phrase, group, tool, qid in phrases_for(conn, repo, path, sha):
        passed, reason, line_no, line = content_check.check(text, phrase, group)
        conn.execute("INSERT INTO content_checks (candidate_id, phrase, phrase_group, attributed_tool, query_id, "
                     "passed, reason, line_number, matched_line) VALUES (?,?,?,?,?,?,?,?,?)",
                     (cid, phrase, group, tool, qid, int(passed), reason, line_no, line))
    conn.commit()
    return "FETCHED"


def run_fetch(conn, api, log=print):
    pending_queries = conn.execute("SELECT COUNT(*) FROM search_queries WHERE status='PENDING'").fetchone()[0]
    if pending_queries:
        sys.exit(f"ERROR: {pending_queries} search queries are not finished; run the search step first.")
    plan_candidates(conn)
    todo = conn.execute("SELECT id, repo_name, file_path, commit_sha FROM candidates WHERE status='PENDING' "
                        "ORDER BY id").fetchall()
    log(f"fetch: {len(todo)} files to download")
    for k, (cid, repo, path, sha) in enumerate(todo, 1):
        result = fetch_one(conn, api, cid, repo, path, sha)
        if k % 100 == 0 or result != "FETCHED":
            log(f"  [{k}/{len(todo)}] {repo}/{path}: {result}")


def print_status(conn):
    for status, n in conn.execute("SELECT status, COUNT(*) FROM search_queries GROUP BY 1 ORDER BY 1"):
        print(f"queries {status}: {n}")
    print("search hits:", conn.execute("SELECT COUNT(*) FROM search_hits").fetchone()[0])
    print("unparsed hits:", conn.execute("SELECT COUNT(*) FROM unparsed_hits").fetchone()[0])
    for status, n in conn.execute("SELECT status, COUNT(*) FROM candidates GROUP BY 1 ORDER BY 1"):
        print(f"files {status}: {n}")
    for passed, n in conn.execute("SELECT passed, COUNT(*) FROM content_checks GROUP BY 1 ORDER BY 1"):
        print(f"content checks {'passed' if passed else 'failed'}: {n}")


def main(argv=None, api=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("step", choices=("search", "fetch", "status"))
    p.add_argument("--languages", nargs="+", default=list(config.COLLECTION_LANGUAGES),
                   choices=list(config.COLLECTION_LANGUAGES))
    p.add_argument("--staging", default=None, help="staging database (default: COLLECTION_STAGING_DB)")
    a = p.parse_args(argv)
    conn = staging.connect(a.staging, create=(a.step == "search"))
    if a.step == "status":
        print_status(conn)
        return 0
    api = api or GhApi()
    if a.step == "fetch":
        try:
            run_fetch(conn, api)
        except GhError as e:
            sys.exit(f"ERROR: {e}\nNothing is lost: run the same command again to resume.")
        finally:
            conn.rollback()
        print_status(conn)
        return 0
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
