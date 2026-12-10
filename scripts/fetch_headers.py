#!/usr/bin/env python3
"""
fetch_headers.py - project headers for C files that do not compile alone (FIX_PLAN Phase 12).

Subcommands
  fetch           (Mac, network) For each C file of filtered_files that passed stage 1 and does
                  not compile alone (build_tier not ALONE / ALONE_GNU once compile_check.py has
                  run the build ladder; before that compile_status NULL or COMPILE_FAIL; --all:
                  every stage-1 C file), at raw_files.commit_sha: list the repository tree once,
                  then fetch only the header files the file needs, transitively, resolved by
                  c_includes.resolve (rules there). Limits per file (config.HEADER_FETCH_MAX_*):
                  depth 10, 200 headers, 5 MB; every include and every limit hit is recorded in
                  the staging database (header_* tables), and every header that could not be
                  found, split into NOT_IN_PROJECT and THIRD_PARTY_NOT_INSTALLED. A row without a
                  commit SHA uses the default branch only when the file there equals the stored
                  content (as snapshot_projects.py). A row whose commit_sha is the git blob
                  SHA of its stored content (first collection; Phase 12b) is resolved to a commit
                  whose file at that path has exactly this blob: the commit in raw_url, else the
                  default branch head, else the newest of at most config.HEADER_RESOLVE_HISTORY_MAX
                  default-branch commits that changed the path; else CONTEXT_UNAVAILABLE
                  BLOB_NOT_RESOLVED. raw_files is never written; header_programs records the
                  resolved commit, how (basis) and every step (resolution). Only header files (config.HEADER_FETCH_EXTENSIONS)
                  are fetched, never other source files. Resumable: files already recorded are
                  skipped; a header already in the store with its recorded hash is not fetched
                  again. A row recorded CONTEXT_UNAVAILABLE COMMIT_NOT_FOUND whose stored SHA is a
                  blob SHA (fetched before Phase 12b) is done again. Writes <store>/index.json.
  index           Rewrite <store>/index.json from the staging database.
  pack ARCHIVE    Pack index.json and every header it lists into one tar.gz (each file checked
                  against its recorded hash first); ARCHIVE.sha256 next to it.
  unpack ARCHIVE  (Linux) Unpack into --store (must be empty or absent): only index.json and
                  the regular files it lists are accepted, nothing else; then runs verify.
  verify          Check every file of --store against index.json (SHA-256 and size); lists
                  missing, changed and unlisted files. Exit 1 on any problem.
  system-headers  Record the system headers of the sandbox images (config.SYSTEM_HEADERS_FILE):
                  per toolchain (config.C_TOOLCHAINS) the compiler's #include <...> search
                  directories and every file below them, read inside the image. Toolchains whose
                  image is not present are left out (and named); fetch needs at least one.

Headers are untrusted. On the host they are only read as text (to find their #include lines)
and hashed; compilers and analysers read them inside the sandbox, from a read-only volume
(c_build.header_mount). The corpus database is opened read-only; records go to the staging
database (COLLECTION_STAGING_DB), headers to HEADER_STORE_DIR, both outside the repository.

Usage:
  python3 scripts/fetch_headers.py fetch [--db CORPUS_DB] [--staging PATH] [--store DIR] [--limit N] [--all]
  python3 scripts/fetch_headers.py pack ARCHIVE [--staging PATH] [--store DIR]
  python3 scripts/fetch_headers.py unpack ARCHIVE --store DIR
  python3 scripts/fetch_headers.py verify [--store DIR]
  python3 scripts/fetch_headers.py system-headers [--toolchains gcc11,clang16,...]
"""
import argparse
import hashlib
import io
import json
import os
import posixpath
import re
import shlex
import sys
import tarfile
import urllib.parse
from collections import deque
from datetime import datetime, timezone

import c_includes
import config
import staging

RAW_ACCEPT = "application/vnd.github.raw"
ALONE_TIERS = ("ALONE", "ALONE_GNU")


def now():
    return datetime.now(timezone.utc).isoformat()


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def repo_key(repo, sha):
    """Store directory of one repository and commit: <owner>__<repo>/<sha>."""
    if "/" not in repo or ".." in repo or repo.count("/") != 1 or not sha or "/" in sha:
        raise ValueError(f"unusable repository / commit: {repo!r} {sha!r}")
    return f"{repo.replace('/', '__')}/{sha}"


def git_blob_sha(text):
    """git's blob SHA-1 of a stored file text (UTF-8, as GitHub serves it)."""
    data = (text or "").encode("utf-8")
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


def recorded_sha_kind(sha, content):
    """BLOB when raw_files.commit_sha is the git blob SHA of the stored content, else COMMIT
    (None when there is no SHA)."""
    if not sha:
        return None
    return "BLOB" if content is not None and sha == git_blob_sha(content) else "COMMIT"


RAW_URL_RE = re.compile(r"^https://raw\.githubusercontent\.com/[^/]+/[^/]+/([0-9a-f]{40})/")


def url_commit(raw_url):
    m = RAW_URL_RE.match(raw_url or "")
    return m.group(1) if m else None


def safe_repo_path(path):
    norm = posixpath.normpath(path)
    if not path or norm.startswith("/") or norm == ".." or norm.startswith("../") or norm == "." or "\\" in path:
        raise ValueError(f"unsafe path in tree: {path!r}")
    return norm


# ----------------------------------------------------------------------------- system headers

def load_system_headers(path=None):
    """(set of relative header paths that every recorded toolchain provides, [toolchains],
    SHA-256 of the file). Exits when the file is missing or lists no toolchain."""
    path = path or config.SYSTEM_HEADERS_FILE
    if not os.path.isfile(path):
        sys.exit(f"ERROR: {path} missing. Run 'python3 scripts/fetch_headers.py system-headers' where the "
                 f"sandbox images are built; nothing was fetched.")
    with open(path, "rb") as f:
        raw = f.read()
    data = json.loads(raw)
    lists = {name: set(t["headers"]) for name, t in (data.get("toolchains") or {}).items() if t.get("headers")}
    if not lists:
        sys.exit(f"ERROR: {path} lists no toolchain; nothing was fetched.")
    common = set.intersection(*lists.values())
    return common, sorted(lists), sha256(raw)


SYSTEM_LIST_SCRIPT = r"""set -u
cc={cc}
echo | $cc -xc -E -v - 2>&1 | awk '/#include <...> search starts here:/ {{s=1; next}} /End of search list/ {{s=0}} s {{print $1}}' >dirs.txt
: >headers.txt
while read -r d; do
  [ -d "$d" ] && (cd "$d" && find -L . -type f 2>/dev/null | sed 's|^\./||') >>headers.txt
done <dirs.txt
$cc --version | head -n 1 >version.txt
exit 0
"""


def system_headers(toolchains=None):
    """Record the system headers of each toolchain's image (config.SYSTEM_HEADERS_FILE)."""
    import sandbox
    names = toolchains or list(config.C_TOOLCHAINS)
    old = {}
    if os.path.isfile(config.SYSTEM_HEADERS_FILE):
        with open(config.SYSTEM_HEADERS_FILE) as f:
            old = json.load(f).get("toolchains") or {}
    out, skipped = dict(old), []
    for name in names:
        image = config.c_toolchain_image(name)
        ok, why = sandbox.check(image)
        if not ok:
            skipped.append(f"{name} ({why})")
            continue
        cc = config.C_TOOLCHAINS[name][1]
        r = sandbox.run_script(image, SYSTEM_LIST_SCRIPT.format(cc=shlex.quote(cc)), {".keep": ""}, timeout=300,
                               outputs=("dirs.txt", "headers.txt", "version.txt"))
        if r.error or r.timed_out or r.returncode != 0:
            sys.exit(f"ERROR: system header listing failed in {image}: {sandbox.failure_text(r)}")
        dirs = r.files.get("dirs.txt", b"").decode().split()
        headers = sorted({h for h in r.files.get("headers.txt", b"").decode("utf-8", "replace").splitlines() if h})
        if not dirs or not headers:
            sys.exit(f"ERROR: {image}: {cc} reported no include directories or no headers.")
        info = sandbox.image_info(image) or {}
        out[name] = {"image": image, "image_id": info.get("id"), "compiler": cc,
                     "version": r.files.get("version.txt", b"").decode().strip(),
                     "arch": None, "search_dirs": dirs, "headers": headers, "recorded_at": now()}
        out[name]["arch"] = next((d.split("/")[-1] for d in dirs if d.endswith("-linux-gnu")), None)
        print(f"  {name}: {len(headers)} headers below {', '.join(dirs)} ({out[name]['version']})")
    with open(config.SYSTEM_HEADERS_FILE, "w") as f:
        json.dump({"note": "fetch_headers.py system-headers; an include <x> is SYSTEM when every toolchain "
                           "listed here provides x", "toolchains": out}, f, indent=0, sort_keys=True)
    for s in skipped:
        print(f"  not recorded (image unavailable): {s}")
    print(f"Written {config.SYSTEM_HEADERS_FILE}: toolchains {', '.join(sorted(out)) or 'none'}")
    return out, skipped


# ----------------------------------------------------------------------------- fetch

def selection_sql(conn, take_all):
    cols = {r[1] for r in conn.execute("PRAGMA table_info(filtered_files)")}
    raw_cols = {r[1] for r in conn.execute("PRAGMA table_info(raw_files)")}
    url = "r.raw_url" if "raw_url" in raw_cols else "NULL"
    base = (f"SELECT r.id, f.program_id, r.repo_name, r.file_path, r.file_content, r.commit_sha, {url} "
            "FROM filtered_files f JOIN raw_files r ON r.id = f.raw_file_id "
            "WHERE f.stage1 = 'PASSED' AND f.language = 'C' AND r.repo_name != 'SYNTHETIC'")
    if take_all:
        return base + " ORDER BY r.repo_name, r.id", "every stage-1 C file (--all)"
    alone = ", ".join(f"'{t}'" for t in ALONE_TIERS)
    if "build_tier" in cols:
        cond = (f" AND ((f.build_tier IS NOT NULL AND f.build_tier NOT IN ({alone})) OR "
                f"(f.build_tier IS NULL AND (f.compile_status IS NULL OR f.compile_status = 'COMPILE_FAIL')))")
        why = "stage-1 C files whose build tier is not ALONE / ALONE_GNU (no tier yet: compile_status NULL or COMPILE_FAIL)"
    else:
        cond = " AND (f.compile_status IS NULL OR f.compile_status = 'COMPILE_FAIL')"
        why = "stage-1 C files with compile_status NULL or COMPILE_FAIL"
    return base + cond + " ORDER BY r.repo_name, r.id", why


class Fetcher:
    def __init__(self, st, api, store, system, extensions=None, log=print):
        self.st, self.api, self.log = st, api, log
        self.store = staging.require_outside_repo(store, "header store")
        self.system = system
        self.ext = tuple(extensions or config.HEADER_FETCH_EXTENSIONS)
        self.meta, self.trees = {}, {}
        self.run_id = None

    # --- GitHub
    def repo_meta(self, name):
        if name not in self.meta:
            r = self.api.get(f"repos/{name}")
            if r.status == 404:
                self.meta[name] = None
            elif r.status == 200:
                self.meta[name] = r.json()
            else:
                sys.exit(f"ERROR: repository metadata for {name}: HTTP {r.status}")
        return self.meta[name]

    def file_at(self, name, path, sha):
        r = self.api.get(f"repos/{name}/contents/{urllib.parse.quote(path)}", {"ref": sha}, accept=RAW_ACCEPT)
        if r.status == 404:
            return None
        if r.status != 200:
            sys.exit(f"ERROR: download of {name}/{path}@{sha}: HTTP {r.status}")
        return r.body

    def tree(self, name, sha):
        """c_includes.Tree of a commit, or None when the commit is not found."""
        key = (name, sha)
        if key not in self.trees:
            r = self.api.get(f"repos/{name}/git/trees/{sha}", {"recursive": "1"})
            if r.status in (404, 422):
                self.trees[key] = None
            elif r.status != 200:
                sys.exit(f"ERROR: tree of {name}@{sha}: HTTP {r.status}")
            else:
                data = r.json()
                t = c_includes.Tree(data.get("tree") or [])
                t.truncated = int(bool(data.get("truncated")))
                meta = self.repo_meta(name) or {}
                lic = (meta.get("license") or {}).get("spdx_id") if isinstance(meta.get("license"), dict) else None
                self.st.execute("INSERT OR REPLACE INTO header_repos (repo_name, commit_sha, licence, tree_entries, "
                                "tree_truncated, created_at) VALUES (?,?,?,?,?,?)",
                                (name, sha, lic, len(t.blobs) + len(t.symlinks), t.truncated, now()))
                self.trees[key] = t
        return self.trees[key]

    def default_branch_commit(self, name, meta, path, content):
        """(sha, None) when the default branch's file equals the stored content, else (None, reason)."""
        branch = meta.get("default_branch")
        r = self.api.get(f"repos/{name}/commits/{urllib.parse.quote(branch)}") if branch else None
        if r is None or r.status != 200:
            return None, "NO_DEFAULT_BRANCH_COMMIT"
        sha = r.json()["sha"]
        body = self.file_at(name, path, sha)
        if body is None:
            return None, "FILE_NOT_ON_DEFAULT_BRANCH"
        if body.decode("utf-8", "replace").replace("\r\n", "\n") != (content or "").replace("\r\n", "\n"):
            return None, "CONTENT_CHANGED"
        return sha, None

    def blob_at(self, name, path, ref):
        """(git blob SHA of path at ref, None) or (None, FILE_NOT_FOUND / COMMIT_NOT_FOUND)."""
        r = self.api.get(f"repos/{name}/contents/{urllib.parse.quote(path)}", {"ref": ref})
        if r.status in (404, 422):
            msg = ""
            try:
                msg = (r.json() or {}).get("message") or ""
            except ValueError:
                pass
            return None, ("COMMIT_NOT_FOUND" if "commit" in msg.lower() or "ref" in msg.lower() else "FILE_NOT_FOUND")
        if r.status != 200:
            sys.exit(f"ERROR: contents of {name}/{path}@{ref}: HTTP {r.status}")
        data = r.json()
        if not isinstance(data, dict) or data.get("type") != "file":
            return None, "NOT_A_FILE"
        return data.get("sha"), None

    def resolve_blob(self, name, meta, path, blob, raw_url):
        """(commit, basis, steps): a commit whose file at `path` has git blob SHA `blob`, or
        (None, None, steps). steps: [{step, ref, result, calls}] in the order tried."""
        steps = []

        def check(step, ref, calls_before=0):
            got, why = self.blob_at(name, path, ref)
            result = "MATCH" if got == blob else (why or "BLOB_DIFFERS")
            steps.append({"step": step, "ref": ref, "result": result, "calls": calls_before + 1})
            return result == "MATCH"

        ref = url_commit(raw_url)
        if ref and ref != blob:
            if check("URL_COMMIT", ref):
                return ref, "URL_COMMIT_BLOB_MATCH", steps
        else:
            steps.append({"step": "URL_COMMIT", "ref": None, "result": "NO_COMMIT_IN_URL", "calls": 0})
        branch = meta.get("default_branch")
        r = self.api.get(f"repos/{name}/commits/{urllib.parse.quote(branch)}") if branch else None
        if r is None or r.status != 200:
            if r is not None and r.status not in (404, 409, 422):
                sys.exit(f"ERROR: head of {name}@{branch}: HTTP {r.status}")
            steps.append({"step": "DEFAULT_BRANCH", "ref": branch, "result": "NO_DEFAULT_BRANCH_COMMIT",
                          "calls": 1 if branch else 0})
            return None, None, steps
        head = r.json()["sha"]
        if check("DEFAULT_BRANCH", head, calls_before=1):
            return head, "DEFAULT_BRANCH_BLOB_MATCH", steps
        limit = config.HEADER_RESOLVE_HISTORY_MAX
        r = self.api.get(f"repos/{name}/commits", {"path": path, "sha": head, "per_page": str(limit)})
        if r.status in (404, 409, 422):
            steps.append({"step": "PATH_HISTORY", "ref": head, "result": "NO_HISTORY", "calls": 1})
            return None, None, steps
        if r.status != 200:
            sys.exit(f"ERROR: commits of {name} touching {path}: HTTP {r.status}")
        listed = [c["sha"] for c in (r.json() or [])][:limit]
        calls, checked = 1, 0
        for c in listed:
            if c == head:
                continue                       # checked above
            got, _ = self.blob_at(name, path, c)
            calls, checked = calls + 1, checked + 1
            if got == blob:
                steps.append({"step": "PATH_HISTORY", "ref": c, "result": "MATCH", "calls": calls,
                              "commits_listed": len(listed), "commits_checked": checked})
                return c, "PATH_HISTORY_BLOB_MATCH", steps
        steps.append({"step": "PATH_HISTORY", "ref": None, "calls": calls, "commits_listed": len(listed),
                      "commits_checked": checked,
                      "result": "LIMIT_REACHED" if len(listed) >= limit else "NO_MATCHING_COMMIT"})
        return None, None, steps

    # --- store
    def header(self, name, sha, path):
        """Bytes of a header: from the store when it is there with its recorded hash, else fetched
        and written (with its hash). None when GitHub does not have it."""
        rel = os.path.join(repo_key(name, sha), *safe_repo_path(path).split("/"))
        full = os.path.join(self.store, rel)
        row = self.st.execute("SELECT sha256 FROM header_files WHERE repo_name=? AND commit_sha=? AND path=?",
                              (name, sha, path)).fetchone()
        if row and os.path.isfile(full):
            with open(full, "rb") as f:
                data = f.read()
            if sha256(data) == row[0]:
                return data
        data = self.file_at(name, path, sha)
        if data is None:
            return None
        os.makedirs(os.path.dirname(full), exist_ok=True)
        tmp = full + ".part"
        with open(tmp, "wb") as f:
            f.write(data)
        os.replace(tmp, full)
        self.st.execute("INSERT OR REPLACE INTO header_files (repo_name, commit_sha, path, sha256, bytes, created_at) "
                        "VALUES (?,?,?,?,?,?)", (name, sha, path, sha256(data), len(data), now()))
        return data

    # --- one program
    def record(self, rid, pid, repo, path, sha, basis, status, reason=None, **facts):
        cols = ["raw_file_id", "program_id", "repo_name", "file_path", "commit_sha", "basis", "status", "reason",
                "fetch_run_id", "created_at"] + list(facts)
        vals = [rid, pid, repo, path, sha, basis, status, reason, self.run_id, now()] + list(facts.values())
        self.st.execute(f"INSERT OR REPLACE INTO header_programs ({', '.join(cols)}) "
                        f"VALUES ({', '.join('?' * len(cols))})", vals)

    def walk(self, name, sha, tree, credited, content):
        """Transitive resolution and fetch. Returns (records, fetched {path: (bytes, depth)}, limits)."""
        records, fetched, limits = [], {}, set()
        total = 0
        queue = deque([(credited, 0, content or "")])
        while queue:
            src, depth, text = queue.popleft()
            for line, form, spelling in c_includes.includes_of(text):
                res = c_includes.resolve(src, form, spelling, tree, self.system, self.ext)
                rec = dict(res, **{"from": src, "line": line, "form": form, "spelling": spelling, "depth": depth + 1})
                p = res["path"]
                if res["status"] == "FOUND" and p != credited and p not in fetched:
                    size = tree.blobs.get(p) or 0
                    if depth + 1 > config.HEADER_FETCH_MAX_DEPTH:
                        rec["status"] = "LIMIT_DEPTH"
                    elif len(fetched) + 1 > config.HEADER_FETCH_MAX_HEADERS:
                        rec["status"] = "LIMIT_COUNT"
                    elif total + size > config.HEADER_FETCH_MAX_BYTES:
                        rec["status"] = "LIMIT_BYTES"
                    else:
                        body = self.header(name, sha, p)
                        if body is None:
                            rec["status"] = "FETCH_FAILED"
                        elif total + len(body) > config.HEADER_FETCH_MAX_BYTES:
                            rec["status"] = "LIMIT_BYTES"
                        else:
                            total += len(body)
                            fetched[p] = (body, depth + 1)
                            queue.append((p, depth + 1, body.decode("utf-8", "replace")))
                    if rec["status"].startswith("LIMIT_"):
                        limits.add(rec["status"])
                records.append(rec)
        return records, fetched, sorted(limits)

    def run_program(self, row):
        rid, pid, repo, path, content, rec_sha, raw_url = row
        kind = recorded_sha_kind(rec_sha, content)
        rec = {"recorded_sha": rec_sha, "recorded_sha_kind": kind}

        def unavailable(sha, basis, reason, steps=None):
            self.record(rid, pid, repo, path, sha, basis, "CONTEXT_UNAVAILABLE", reason, **rec,
                        resolution=json.dumps(steps) if steps is not None else None)

        meta = self.repo_meta(repo)
        if meta is None:
            unavailable(rec_sha if kind != "BLOB" else None, None, "REPO_NOT_FOUND")
            return
        sha, basis, steps = rec_sha, "RECORDED_COMMIT", None
        if kind == "BLOB":
            sha, basis, steps = self.resolve_blob(repo, meta, path, rec_sha, raw_url)
            if sha is None:
                unavailable(None, None, "BLOB_NOT_RESOLVED", steps)
                return
        elif not sha:
            sha, reason = self.default_branch_commit(repo, meta, path, content)
            if sha is None:
                unavailable(None, None, reason)
                return
            basis = "DEFAULT_BRANCH_VERIFIED"
        rec["resolution"] = json.dumps(steps) if steps is not None else None
        tree = self.tree(repo, sha)
        if tree is None:
            unavailable(sha, basis, "COMMIT_NOT_FOUND", steps)
            return
        records, fetched, limits = self.walk(repo, sha, tree, path, content)
        dirs = c_includes.include_dirs(records, path)
        have = set(fetched)
        mismatches = []
        for r in records:
            if r["status"] not in ("FOUND", "SYSTEM") or r["form"] == "macro":
                continue
            pick = c_includes.compiler_pick(r["from"], r["form"], r["spelling"], dirs, have, path)
            want = r["path"] if r["status"] == "FOUND" else None
            if r["status"] == "FOUND" and r["path"] == path:
                continue
            if pick != want:
                mismatches.append({"from": r["from"], "line": r["line"], "spelling": r["spelling"],
                                   "resolved": want, "compiler_opens": pick})
        self.st.execute("DELETE FROM header_includes WHERE raw_file_id=?", (rid,))
        self.st.execute("DELETE FROM header_program_files WHERE raw_file_id=?", (rid,))
        for k, r in enumerate(records):
            self.st.execute("INSERT INTO header_includes (raw_file_id, seq, from_path, line, form, spelling, depth, "
                            "status, resolved_path, rule, ambiguous, candidates, search_dir) "
                            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                            (rid, k, r["from"], r["line"], r["form"], r["spelling"], r["depth"], r["status"],
                             r["path"], r["rule"], int(r["ambiguous"]), r["candidates"], r["search_dir"]))
        for k, (p, (body, depth)) in enumerate(fetched.items()):
            self.st.execute("INSERT INTO header_program_files (raw_file_id, seq, path, depth) VALUES (?,?,?,?)",
                            (rid, k, p, depth))

        def distinct(status):
            return len({r["spelling"] for r in records if r["status"] == status})
        self.record(rid, pid, repo, path, sha, basis, "DONE", None,
                    headers=len(fetched), header_bytes=sum(len(b) for b, _ in fetched.values()),
                    max_depth=max((d for _, d in fetched.values()), default=0),
                    limits_hit=json.dumps(limits), include_dirs=json.dumps(dirs),
                    search_mismatches=json.dumps(mismatches), not_in_project=distinct("NOT_IN_PROJECT"),
                    third_party_missing=distinct("THIRD_PARTY_NOT_INSTALLED"), not_a_header=distinct("NOT_A_HEADER"),
                    ambiguous=sum(1 for r in records if r["ambiguous"]), tree_truncated=tree.truncated, **rec)


def fetch(corpus, st, api, store, limit=None, take_all=False, system_file=None, log=print):
    system, toolchains, digest = load_system_headers(system_file)
    sql, why = selection_sql(corpus, take_all)
    done = {r[0] for r in st.execute("SELECT raw_file_id FROM header_programs")}
    legacy = {r[0]: r[1] for r in st.execute(
        "SELECT raw_file_id, commit_sha FROM header_programs WHERE status = 'CONTEXT_UNAVAILABLE' "
        "AND reason = 'COMMIT_NOT_FOUND' AND recorded_sha_kind IS NULL")}
    selected = corpus.execute(sql).fetchall()
    # fetched before Phase 12b with the blob SHA taken for a commit: done again
    redo = {r[0] for r in selected if r[0] in legacy and r[5] == legacy[r[0]]
            and recorded_sha_kind(r[5], r[4]) == "BLOB"}
    done -= redo
    rows = [r for r in selected if r[0] not in done]
    rows = rows[:limit] if limit else rows
    f = Fetcher(st, api, store, system, log=log)
    cur = st.execute("INSERT INTO header_fetch_runs (started_at, selection, system_toolchains, system_headers_sha256, "
                     "limits) VALUES (?,?,?,?,?)",
                     (now(), why, json.dumps(toolchains), digest,
                      json.dumps({"depth": config.HEADER_FETCH_MAX_DEPTH, "headers": config.HEADER_FETCH_MAX_HEADERS,
                                  "bytes": config.HEADER_FETCH_MAX_BYTES})))
    f.run_id = cur.lastrowid
    st.commit()
    log(f"headers: {len(rows)} C file(s) to do ({why}; {len(done)} done earlier; {len(redo)} of them "
        f"again: COMMIT_NOT_FOUND because the stored SHA is a blob SHA); system headers of "
        f"{', '.join(toolchains)}")
    for k, row in enumerate(rows, 1):
        f.run_program(row)
        st.commit()
        if k % 25 == 0:
            log(f"  [{k}/{len(rows)}] files")
    st.execute("UPDATE header_fetch_runs SET finished_at=? WHERE id=?", (now(), f.run_id))
    st.commit()
    return write_index(st, store)


# ----------------------------------------------------------------------------- index, pack, verify

def build_index(st):
    """index.json content from the staging database: files (store path -> sha256, bytes, licence)
    and programs (raw_file_id -> repo, commit, file, store key, headers, include dirs, missing ...)."""
    lic = {(r, s): l for r, s, l in st.execute("SELECT repo_name, commit_sha, licence FROM header_repos")}
    hashes = {(r, s, p): (h, b) for r, s, p, h, b in
              st.execute("SELECT repo_name, commit_sha, path, sha256, bytes FROM header_files")}
    files, programs = {}, {}
    for (rid, pid, repo, path, sha, basis, n, nbytes, limits, dirs, mism, nip, tpm, nah, amb, trunc,
         rsha, rkind, resolution) in st.execute(
            "SELECT raw_file_id, program_id, repo_name, file_path, commit_sha, basis, headers, header_bytes, "
            "limits_hit, include_dirs, search_mismatches, not_in_project, third_party_missing, not_a_header, "
            "ambiguous, tree_truncated, recorded_sha, recorded_sha_kind, resolution FROM header_programs "
            "WHERE status = 'DONE' ORDER BY raw_file_id").fetchall():
        key = repo_key(repo, sha)
        headers = [p for (p,) in st.execute("SELECT path FROM header_program_files WHERE raw_file_id=? ORDER BY seq",
                                            (rid,))]
        for p in headers:
            h, b = hashes[(repo, sha, p)]
            files[f"{key}/{p}"] = {"sha256": h, "bytes": b, "licence": lic.get((repo, sha))}
        missing = {}
        for status in ("NOT_IN_PROJECT", "THIRD_PARTY_NOT_INSTALLED", "NOT_A_HEADER", "SYMLINK", "MACRO_INCLUDE",
                       "FETCH_FAILED", "LIMIT_DEPTH", "LIMIT_COUNT", "LIMIT_BYTES"):
            names = sorted({s for (s,) in st.execute(
                "SELECT spelling FROM header_includes WHERE raw_file_id=? AND status=?", (rid, status))})
            if names:
                missing[status] = names
        programs[str(rid)] = {"program_id": pid, "repo": repo, "commit": sha, "basis": basis, "file_path": path,
                              "store_key": key, "headers": headers, "header_bytes": nbytes,
                              "include_dirs": json.loads(dirs or "[]"), "limits_hit": json.loads(limits or "[]"),
                              "search_mismatches": json.loads(mism or "[]"), "missing": missing,
                              "ambiguous_includes": amb, "tree_truncated": trunc,
                              "licence": lic.get((repo, sha)), "recorded_sha": rsha, "recorded_sha_kind": rkind,
                              "resolution": json.loads(resolution) if resolution else None}
    return {"format": config.HEADER_INDEX_FORMAT, "written_at": now(), "files": files, "programs": programs}


def write_index(st, store):
    store = staging.require_outside_repo(store, "header store")
    idx = build_index(st)
    os.makedirs(store, exist_ok=True)
    path = os.path.join(store, config.HEADER_INDEX_NAME)
    with open(path + ".part", "w") as f:
        json.dump(idx, f, indent=1, sort_keys=True)
    os.replace(path + ".part", path)
    return idx


def load_index(store):
    path = os.path.join(store, config.HEADER_INDEX_NAME)
    if not os.path.isfile(path):
        sys.exit(f"ERROR: {path} missing: not a header store (run fetch_headers.py fetch, or unpack an archive).")
    with open(path) as f:
        idx = json.load(f)
    if idx.get("format") != config.HEADER_INDEX_FORMAT:
        sys.exit(f"ERROR: {path}: index format {idx.get('format')!r}, expected {config.HEADER_INDEX_FORMAT}.")
    for name in idx["files"]:
        safe_repo_path(name)
    return idx


def verify(store):
    """{"files", "ok", "missing", "changed", "unlisted"} of a store against its index.json."""
    idx = load_index(store)
    missing, changed = [], []
    for name, meta in sorted(idx["files"].items()):
        full = os.path.join(store, *name.split("/"))
        if not os.path.isfile(full) or os.path.islink(full):
            missing.append(name)
            continue
        with open(full, "rb") as f:
            data = f.read()
        if sha256(data) != meta["sha256"] or len(data) != meta["bytes"]:
            changed.append(name)
    listed = set(idx["files"]) | {config.HEADER_INDEX_NAME}
    unlisted = []
    for d, _, names in os.walk(store):
        for n in names:
            rel = os.path.relpath(os.path.join(d, n), store).replace(os.sep, "/")
            if rel not in listed:
                unlisted.append(rel)
    return {"files": len(idx["files"]), "programs": len(idx["programs"]), "missing": missing, "changed": changed,
            "unlisted": sorted(unlisted), "ok": not (missing or changed or unlisted)}


def pack(store, archive):
    idx = load_index(store)
    v = verify(store)
    if v["missing"] or v["changed"]:
        sys.exit(f"ERROR: the store does not match index.json (missing {len(v['missing'])}, changed "
                 f"{len(v['changed'])}: {', '.join((v['missing'] + v['changed'])[:10])}); nothing packed.")
    archive = os.path.abspath(archive)
    staging.require_outside_repo(archive, "header archive")
    os.makedirs(os.path.dirname(archive), exist_ok=True)
    with tarfile.open(archive + ".part", "w:gz", format=tarfile.PAX_FORMAT) as tar:
        for name in [config.HEADER_INDEX_NAME] + sorted(idx["files"]):
            full = os.path.join(store, *name.split("/"))
            with open(full, "rb") as f:
                data = f.read()
            info = tarfile.TarInfo(name)
            info.size, info.mode, info.mtime = len(data), 0o644, 0
            tar.addfile(info, io.BytesIO(data))
    os.replace(archive + ".part", archive)
    with open(archive, "rb") as f:
        digest = sha256(f.read())
    with open(archive + ".sha256", "w") as f:
        f.write(f"{digest}  {os.path.basename(archive)}\n")
    return {"archive": archive, "sha256": digest, "files": len(idx["files"]), "programs": len(idx["programs"])}


def unpack(archive, store):
    """Unpack a pack() archive into an empty store: index.json first, then exactly the regular
    files it lists (no links, devices, directories outside, or unlisted names). Then verify."""
    store = os.path.abspath(store)
    if os.path.exists(store) and os.listdir(store):
        sys.exit(f"ERROR: {store} is not empty; unpack into a new directory.")
    with tarfile.open(archive, "r:gz") as tar:
        members = tar.getmembers()
        idx_m = [m for m in members if m.name == config.HEADER_INDEX_NAME]
        if len(idx_m) != 1 or not idx_m[0].isfile():
            sys.exit(f"ERROR: {archive} holds no single {config.HEADER_INDEX_NAME}; nothing unpacked.")
        idx = json.loads(tar.extractfile(idx_m[0]).read())
        listed = set(idx.get("files") or {})
        bad = [m.name for m in members if m.name != config.HEADER_INDEX_NAME
               and (not m.isfile() or m.name not in listed)]
        names = [m.name for m in members]
        if bad or len(names) != len(set(names)):
            sys.exit(f"ERROR: {archive} holds unexpected members ({', '.join(bad[:10]) or 'duplicates'}); "
                     f"nothing unpacked.")
        for name in listed:
            safe_repo_path(name)
        os.makedirs(store, exist_ok=True)
        for m in members:
            dest = os.path.join(store, *m.name.split("/"))
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            with open(dest, "wb") as f:
                f.write(tar.extractfile(m).read())
            os.chmod(dest, 0o444)
    return verify(store)


def summary(st):
    out = []
    for status, reason, n in st.execute("SELECT status, IFNULL(reason, ''), COUNT(*) FROM header_programs "
                                        "GROUP BY 1, 2 ORDER BY 1, 2"):
        out.append(f"  files {status}{' ' + reason if reason else ''}: {n}")
    for status, n in st.execute("SELECT status, COUNT(*) FROM header_includes GROUP BY 1 ORDER BY 1"):
        out.append(f"  includes {status}: {n}")
    for basis, n in st.execute("SELECT IFNULL(basis, ''), COUNT(*) FROM header_programs WHERE status = 'DONE' "
                               "GROUP BY 1 ORDER BY 1"):
        out.append(f"  files DONE by commit basis {basis or '-'}: {n}")
    n_lim = st.execute("SELECT COUNT(*) FROM header_programs WHERE limits_hit NOT IN ('[]', '') "
                       "AND limits_hit IS NOT NULL").fetchone()[0]
    out.append(f"  files that hit a limit: {n_lim}")
    n, b = st.execute("SELECT COUNT(*), IFNULL(SUM(bytes), 0) FROM header_files").fetchone()
    out.append(f"  header files stored: {n} ({b} bytes)")
    return out


def main(argv=None, api=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    f = sub.add_parser("fetch")
    f.add_argument("--db", default=config.CORPUS_DB, help="corpus database, read only (default: CORPUS_DB)")
    f.add_argument("--staging", default=None)
    f.add_argument("--store", default=config.HEADER_STORE_DIR)
    f.add_argument("--limit", type=int, default=None, help="at most this many C files in this run")
    f.add_argument("--all", action="store_true", help="every stage-1 C file, also those that compile alone")
    i = sub.add_parser("index")
    i.add_argument("--staging", default=None)
    i.add_argument("--store", default=config.HEADER_STORE_DIR)
    k = sub.add_parser("pack")
    k.add_argument("archive")
    k.add_argument("--staging", default=None, help="rewrite index.json from this staging database first")
    k.add_argument("--store", default=config.HEADER_STORE_DIR)
    u = sub.add_parser("unpack")
    u.add_argument("archive")
    u.add_argument("--store", required=True)
    v = sub.add_parser("verify")
    v.add_argument("--store", default=config.HEADER_STORE_DIR)
    s = sub.add_parser("system-headers")
    s.add_argument("--toolchains", default=",".join(config.C_TOOLCHAINS))
    a = p.parse_args(argv)

    if a.cmd == "fetch":
        from gh_api import GhApi, GhError
        st = staging.connect(a.staging)
        corpus = config.connect(a.db, read_only=True)
        try:
            idx = fetch(corpus, st, api or GhApi(), a.store, a.limit, a.all)
        except GhError as e:
            sys.exit(f"ERROR: {e}\nFinished files are kept: run the same command again to resume.")
        finally:
            corpus.close()
        for line in summary(st):
            print(line)
        print(f"index.json: {len(idx['programs'])} program(s), {len(idx['files'])} header file(s) in {a.store}")
        return 0
    if a.cmd == "index":
        idx = write_index(staging.connect_read_only(a.staging), a.store)
        print(f"index.json: {len(idx['programs'])} program(s), {len(idx['files'])} header file(s)")
        return 0
    if a.cmd == "pack":
        if a.staging:
            write_index(staging.connect_read_only(a.staging), a.store)
        r = pack(a.store, a.archive)
        print(f"Packed {r['files']} header file(s) of {r['programs']} program(s) into {r['archive']}\n"
              f"  SHA-256 {r['sha256']} (also in {r['archive']}.sha256)")
        return 0
    if a.cmd in ("unpack", "verify"):
        r = unpack(a.archive, a.store) if a.cmd == "unpack" else verify(a.store)
        print(f"{a.store}: {r['files']} file(s) listed for {r['programs']} program(s); missing {len(r['missing'])}, "
              f"changed {len(r['changed'])}, unlisted {len(r['unlisted'])}")
        for kind in ("missing", "changed", "unlisted"):
            for name in r[kind][:20]:
                print(f"  {kind}: {name}")
        print("OK: every file matches its recorded SHA-256." if r["ok"] else "ERROR: the store does not match index.json.")
        return 0 if r["ok"] else 1
    if a.cmd == "system-headers":
        system_headers([t for t in a.toolchains.split(",") if t])
        return 0


if __name__ == "__main__":
    sys.exit(main())
