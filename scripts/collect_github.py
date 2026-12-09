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

  fetch   C: download every file the search listed (repository, path, commit). Python and
          JavaScript (Phase 10 decision D): first draw a seeded oversample from the complete
          listing of the language, config.COLLECTION_FETCH_OVERSAMPLE x the selection target
          (1,500, at least 150 per tool), stratified by the tool of the file's first phrase
          (TOOL before GENERIC, then phrase order); listing and sample sizes go to
          fetch_samples, the other listed files become NOT_SAMPLED and are never downloaded.
          --languages (C-first collection): only those languages are planned, sampled and
          downloaded, and only their search queries must be finished. Each language draws
          from its own generator, random.Random("<COLLECTION_FETCH_SAMPLE_SEED>:<Language>")
          (e.g. "20261210:Python"), so a language's sample does not depend on which other
          languages were fetched before or with it.
          Files are downloaded as text only; nothing downloaded is ever executed. Then the content check
          (content_check.py) for every phrase whose search found the file: the phrase must
          appear in the file as written, and for the GENERIC group "AI" must be a
          standalone word. Stored per file (candidates): repository, path, commit SHA,
          language, licence and star count of the repository (repos), retrieval time,
          SHA-256 of the bytes and of the whitespace-normalised text. Stored per file and
          phrase (content_checks): phrase, group, attributed tool, result, matched line, and
          the tool or model name as written (Phase 10 decision B; a "GPT" phrase gives
          attributed tool gpt4 when that name is a GPT-4 family name).
          Files with a NUL byte or invalid UTF-8 are NOT_TEXT (content not kept); HTTP 404
          is NOT_FOUND.

The first collection's phrase list (6 phrases, query "<phrase>" language:<lang>, written
straight into raw_files) is in git history (commit 03085d7, scripts/collect_github.py).

GitHub access goes through the authenticated gh CLI (gh auth login); see gh_api.py for
rate limits and retries.

  --smoke (Phase 10 decision F) against real GitHub, everything in a new temporary folder
          (staging database and snapshot directory; the real staging database is not
          touched): one TOOL phrase, C only, the first page of search results, 5 files
          downloaded and checked, 1 repository snapshotted (the smallest one fetched). It
          states whether reading the `gh api` output worked and whether following the tarball
          redirect worked (HTTP 200 after the redirect and a gzip archive). Exit 0 when both
          worked, 1 otherwise.

Usage:
  python3 scripts/collect_github.py search [--languages C Python JavaScript] [--staging PATH]
  python3 scripts/collect_github.py fetch  [--languages C] [--staging PATH]
  python3 scripts/collect_github.py status [--staging PATH]
  python3 scripts/collect_github.py --smoke
"""
import argparse
import hashlib
import os
import random
import re
import sys
import tempfile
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


def plan_candidates(conn, languages=None):
    """One candidate per distinct (repository, path, commit) listed by a DONE or CAPPED query
    (of the given languages; default every language)."""
    langs = tuple(languages or config.COLLECTION_LANGUAGES)
    conn.execute(
        "INSERT OR IGNORE INTO candidates (repo_name, file_path, commit_sha, language) "
        "SELECT h.repo_name, h.file_path, h.commit_sha, q.language FROM search_hits h "
        "JOIN search_queries q ON q.id=h.query_id WHERE q.status IN ('DONE','CAPPED') "
        f"AND q.language IN ({','.join('?' * len(langs))}) "
        "ORDER BY h.repo_name, h.file_path, h.commit_sha", langs)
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
        written = content_check.tool_written(line, phrase, group) if passed else None
        conn.execute("INSERT INTO content_checks (candidate_id, phrase, phrase_group, attributed_tool, query_id, "
                     "passed, reason, line_number, matched_line, tool_written) VALUES (?,?,?,?,?,?,?,?,?,?)",
                     (cid, phrase, group, content_check.label_tool(tool, written), qid, int(passed), reason,
                      line_no, line, written))
    conn.commit()
    return "FETCHED"


PHRASE_ORDER = {p: i for i, (p, _, _) in enumerate(config.collection_phrases())}
GROUP_ORDER = {"TOOL": 0, "GENERIC": 1}


def listing(conn, language):
    """[{"id", "tool"}] of the listed files of one language with the tool of their first phrase
    (TOOL before GENERIC, then the order of config.collection_phrases())."""
    best = {}
    for cid, phrase, group, tool in conn.execute(
            "SELECT DISTINCT c.id, q.phrase, q.phrase_group, q.attributed_tool FROM candidates c "
            "JOIN search_hits h ON h.repo_name=c.repo_name AND h.file_path=c.file_path AND h.commit_sha=c.commit_sha "
            "JOIN search_queries q ON q.id=h.query_id WHERE c.language=? AND q.language=? "
            "AND q.status IN ('DONE','CAPPED')", (language, language)):
        key = (GROUP_ORDER[group], PHRASE_ORDER[phrase])
        if cid not in best or key < best[cid][0]:
            best[cid] = (key, tool)
    return [{"id": cid, "tool": tool} for cid, (_, tool) in sorted(best.items())]


def language_seed(seed, language):
    """The seed string of one language's generator: "<seed>:<Language>" (C-first collection)."""
    return f"{seed}:{language}"


def draw_fetch_samples(conn, seed=None, log=print, languages=None):
    """Phase 10 decision D: the seeded oversample of Python and JavaScript, drawn once per
    language from the complete listing; the rest becomes NOT_SAMPLED. One generator per
    language, random.Random(language_seed(seed, language)). Returns {language: drawn}."""
    from select_v2 import sample_language
    seed = config.COLLECTION_FETCH_SAMPLE_SEED if seed is None else seed
    k = config.COLLECTION_FETCH_OVERSAMPLE
    out = {}
    for lang in sorted(config.COLLECTION_SAMPLE_SIZE):
        size = config.COLLECTION_SAMPLE_SIZE[lang]
        if size is None or (languages is not None and lang not in languages):
            continue
        rng = random.Random(language_seed(seed, lang))
        files = listing(conn, lang)
        drawn = conn.execute("SELECT COUNT(*) FROM fetch_samples WHERE language=?", (lang,)).fetchone()[0]
        if drawn:
            late = conn.execute("SELECT COUNT(*) FROM candidates WHERE language=? AND fetch_sampled IS NULL "
                                "AND status='PENDING'", (lang,)).fetchone()[0]
            if late:
                sys.exit(f"ERROR: {late} {lang} files were listed after the fetch sample was drawn; the sample "
                         f"must come from the complete listing. Start a new staging database.")
            continue
        if not files:
            continue
        target, minimum = k * size, k * config.COLLECTION_MIN_PER_TOOL
        chosen = sample_language(rng, files, target, minimum)
        by_tool = {}
        for f in files:
            n, m = by_tool.get(f["tool"], (0, 0))
            by_tool[f["tool"]] = (n + 1, m + int(f["id"] in chosen))
        when = now()
        for tool, (n, m) in sorted(by_tool.items()):
            conn.execute("INSERT INTO fetch_samples (language, stratum_tool, listing_size, sampled, "
                         "language_listing_size, target, min_per_tool, seed, seed_string, drawn_at) "
                         "VALUES (?,?,?,?,?,?,?,?,?,?)",
                         (lang, tool, n, m, len(files), target, minimum, seed, language_seed(seed, lang), when))
        conn.executemany("UPDATE candidates SET fetch_sampled=? WHERE id=?",
                         [(int(f["id"] in chosen), f["id"]) for f in files])
        conn.executemany("UPDATE candidates SET status='NOT_SAMPLED' WHERE id=? AND status='PENDING'",
                         [(f["id"],) for f in files if f["id"] not in chosen])
        conn.commit()
        out[lang] = len(chosen)
        log(f"fetch sample {lang}: {len(chosen)} of {len(files)} listed files (target {target}, "
            f">= {minimum} per tool, seed {language_seed(seed, lang)!r})")
    return out


def run_fetch(conn, api, log=print, languages=None):
    """Download the listed files of the given languages (default every language). Only the
    search queries of those languages must be finished."""
    langs = tuple(languages or config.COLLECTION_LANGUAGES)
    marks = ",".join("?" * len(langs))
    pending_queries = conn.execute(f"SELECT COUNT(*) FROM search_queries WHERE status='PENDING' "
                                   f"AND language IN ({marks})", langs).fetchone()[0]
    if pending_queries:
        sys.exit(f"ERROR: {pending_queries} search queries of {', '.join(langs)} are not finished; run the search "
                 f"step first (or fetch only languages whose search is finished, --languages).")
    plan_candidates(conn, langs)
    draw_fetch_samples(conn, log=log, languages=langs)
    todo = conn.execute("SELECT id, repo_name, file_path, commit_sha FROM candidates WHERE status='PENDING' "
                        f"AND language IN ({marks}) ORDER BY id", langs).fetchall()
    log(f"fetch ({', '.join(langs)}): {len(todo)} files to download")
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
    for lang, tool, n, m in conn.execute("SELECT language, stratum_tool, listing_size, sampled FROM fetch_samples "
                                         "ORDER BY 1, 2"):
        print(f"fetch sample {lang} {tool}: {m} of {n} listed")


# ------------------------------------------------------------------ smoke test (decision F)

SMOKE_FILES = 5
GZIP_MAGIC = bytes([0x1F, 0x8B])


def run_smoke(api, log=print, folder=None):
    """One TOOL phrase, C, first result page, 5 downloads, 1 snapshot, in a temporary folder.
    Returns (ok, report lines)."""
    from snapshot_projects import Snapshotter
    folder = folder or tempfile.mkdtemp(prefix="collect_smoke_")
    staging.require_outside_repo(folder, "smoke folder")
    conn = staging.connect(os.path.join(folder, "staging.db"), create=True)
    phrase, group, tool = next(p for p in config.collection_phrases() if p[1] == "TOOL")
    query = build_query(phrase, "C")
    lines = [f"smoke folder: {folder}", f"query: {query} (first page only)"]
    read_ok = tar_ok = False
    try:
        r = api.get("search/code", {"q": query, "per_page": PER_PAGE, "page": 1}, kind="search")
        try:
            data = r.json() if r.status == 200 else None
            items = data["items"] if data is not None else None
            total = int(data["total_count"]) if data is not None else None
            read_ok = isinstance(items, list)
        except (ValueError, KeyError, TypeError) as e:
            items, total = None, None
            lines.append(f"  search reply not readable: {e.__class__.__name__}: {e}")
        lines.append(f"READING gh api OUTPUT: {'OK' if read_ok else 'FAILED'} (HTTP {r.status}, "
                     f"total_count {total}, {len(items) if items is not None else 'no'} items on page 1, "
                     f"{len(r.headers)} headers parsed)")
        if not read_ok:
            return False, lines
        cur = conn.execute("INSERT INTO search_queries (phrase, phrase_group, attributed_tool, language, query, status, "
                           "reported_count, pages_fetched) VALUES (?,?,?,?,?,?,?,1)",
                           (phrase, group, tool, "C", query, "DONE", total))
        listed = store_items(conn, cur.lastrowid, items)
        conn.execute("UPDATE search_queries SET items_retrieved=? WHERE id=?", (listed, cur.lastrowid))
        conn.commit()
        plan_candidates(conn)
        todo = conn.execute("SELECT id, repo_name, file_path, commit_sha FROM candidates ORDER BY id LIMIT ?",
                            (SMOKE_FILES,)).fetchall()
        results = [fetch_one(conn, api, *row) for row in todo]
        passed = conn.execute("SELECT COUNT(*) FROM content_checks WHERE passed=1").fetchone()[0]
        lines.append(f"downloads: {len(todo)} tried: " + ", ".join(f"{x} {results.count(x)}" for x in sorted(set(results)))
                     + f"; content check passed: {passed}")
        repos = conn.execute(
            "SELECT r.repo_name, c.commit_sha, c.file_path FROM repos r JOIN candidates c ON c.repo_name=r.repo_name "
            "WHERE r.status='OK' AND c.status='FETCHED' AND r.size_kb IS NOT NULL AND r.size_kb * 1024 <= ? "
            "ORDER BY r.size_kb, r.repo_name LIMIT 1", (config.SNAPSHOT_FULL_MAX_BYTES,)).fetchone()
        if repos is None:
            lines.append("FOLLOWING THE TARBALL REDIRECT: NOT TESTED (no downloaded file from a repository "
                         "<= SNAPSHOT_FULL_MAX_BYTES)")
            return False, lines
        name, sha, path = repos
        snap = Snapshotter(conn, api, os.path.join(folder, "snapshots"), log)
        try:
            sid, reason = snap.snapshot(name, snap.repo(name), sha, {os.path.dirname(path)}, ("C",))
        except SystemExit as e:              # the snapshotter stops on an unexpected HTTP status
            sid, reason = None, str(e)
        if sid is not None:
            kind, rel, nbytes = conn.execute("SELECT snapshot_type, archive_path, archive_bytes FROM snapshots "
                                             "WHERE id=?", (sid,)).fetchone()
            with open(os.path.join(folder, "snapshots", rel), "rb") as f:
                magic = f.read(2)
            tar_ok = kind == "FULL" and magic == GZIP_MAGIC and nbytes > 0
            lines.append(f"FOLLOWING THE TARBALL REDIRECT: {'OK' if tar_ok else 'FAILED'} ({name}@{sha[:12]}: "
                         f"{kind}, {nbytes} bytes, gzip header {'yes' if magic == GZIP_MAGIC else 'no'})")
        else:
            lines.append(f"FOLLOWING THE TARBALL REDIRECT: FAILED ({name}@{sha[:12]}: {reason})")
        conn.commit()
    except GhError as e:
        lines.append(f"FAILED: {e}")
    finally:
        conn.close()
    return read_ok and tar_ok, lines


def main(argv=None, api=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("step", nargs="?", choices=("search", "fetch", "status"))
    p.add_argument("--smoke", action="store_true", help="short test against real GitHub in a temporary folder")
    p.add_argument("--languages", nargs="+", default=list(config.COLLECTION_LANGUAGES),
                   choices=list(config.COLLECTION_LANGUAGES))
    p.add_argument("--staging", default=None, help="staging database (default: COLLECTION_STAGING_DB)")
    a = p.parse_args(argv)
    if a.smoke:
        ok, lines = run_smoke(api or GhApi())
        for line in lines:
            print(line)
        print("SMOKE TEST: " + ("PASSED" if ok else "FAILED"))
        return 0 if ok else 1
    if a.step is None:
        p.error("give a step (search, fetch, status) or --smoke")
    conn = staging.connect(a.staging, create=(a.step == "search"))
    if a.step == "status":
        print_status(conn)
        return 0
    api = api or GhApi()
    if a.step == "fetch":
        try:
            run_fetch(conn, api, languages=a.languages)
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
