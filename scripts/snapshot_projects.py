#!/usr/bin/env python3
"""
snapshot_projects.py - project snapshots for the C files of the corpus, both collections
(FIX_PLAN Phase 10, item 6).

For every C and Python row of raw_files (GitHub rows; synthetic rows have no project; Python:
Phase 10 decision G, for Phase 11.5c):
  * Commit: raw_files.commit_sha. A row without one (first collection) uses the default
    branch's current commit only if the file there still equals the stored content
    (newlines normalised); otherwise it is CONTEXT_UNAVAILABLE.
  * Repository size (GitHub API "size", the repository as it is now) at most
    config.SNAPSHOT_FULL_MAX_BYTES (100 MB): the whole repository at that commit (the
    GitHub tarball, stored as downloaded): snapshot_type FULL.
  * Larger: snapshot_type PARTIAL, a tar.gz downloaded file by file at that commit. For C
    files: the header files and build files of the whole tree and the source files directly
    in the directory of each credited file; for Python files: every .py / .pyi file and the
    Python project files of the tree (config.SNAPSHOT_*). Symbolic links and submodules are
    left out. Archive names carry the first 12 hex digits of their SHA-256, so a later
    snapshot of the same commit (e.g. for Python files) never overwrites an earlier archive.
Files of one repository and commit share one snapshot. Records go to the staging database
(snapshots, snapshot_files): snapshot type, basis, size in bytes, SHA-256, file count.

Archives are written under config.SNAPSHOT_DIR (outside the repository) and are never
extracted, opened or run here: snapshot code is untrusted and is only ever opened inside
the sandbox (sandbox.py). The corpus database is opened read-only.

Resumable: files that already have a snapshot record are skipped.

Usage:
  python3 scripts/snapshot_projects.py [--db CORPUS_DB] [--staging PATH] [--snapshot-dir DIR] [--limit N]
"""
import argparse
import hashlib
import io
import os
import posixpath
import sys
import tarfile
import urllib.parse
from collections import defaultdict
from datetime import datetime, timezone

import config
import staging
from gh_api import GhApi, GhError

RAW_ACCEPT = "application/vnd.github.raw"


def now():
    return datetime.now(timezone.utc).isoformat()


def same_text(a, b):
    return a.replace("\r\n", "\n") == b.replace("\r\n", "\n")


def is_build_file(path):
    name = posixpath.basename(path)
    return name in config.SNAPSHOT_BUILD_FILE_NAMES or name.endswith(config.SNAPSHOT_BUILD_FILE_EXTENSIONS)


def language_of(path):
    return "Python" if path.endswith(".py") else "C"


def partial_members(tree, credited_dirs, languages=("C",)):
    """Paths of a PARTIAL snapshot. C: headers and build files anywhere, sources in credited
    dirs. Python: every .py / .pyi file and Python project file anywhere."""
    out = []
    for entry in tree:
        if entry.get("type") != "blob" or entry.get("mode") == "120000":
            continue
        p = entry["path"]
        if "C" in languages and (p.endswith(config.SNAPSHOT_HEADER_EXTENSIONS) or is_build_file(p)
                                 or (posixpath.dirname(p) in credited_dirs
                                     and p.endswith(config.SNAPSHOT_SOURCE_EXTENSIONS))):
            out.append(p)
        elif "Python" in languages and (p.endswith(config.SNAPSHOT_PY_EXTENSIONS)
                                        or posixpath.basename(p) in config.SNAPSHOT_PY_PROJECT_FILES):
            out.append(p)
    return sorted(set(out))


def safe_member_name(path):
    norm = posixpath.normpath(path)
    if norm.startswith("/") or norm == ".." or norm.startswith("../"):
        raise ValueError(f"unsafe path in tree: {path!r}")
    return norm


class Snapshotter:
    def __init__(self, st, api, snapshot_dir, log=print):
        self.st, self.api, self.log = st, api, log
        self.dir = staging.require_outside_repo(snapshot_dir, "snapshot directory")
        self.repo_cache = {}

    def repo(self, name):
        if name not in self.repo_cache:
            r = self.api.get(f"repos/{name}")
            if r.status == 404:
                self.repo_cache[name] = None
            elif r.status == 200:
                self.repo_cache[name] = r.json()
            else:
                sys.exit(f"ERROR: repository metadata for {name}: HTTP {r.status}")
        return self.repo_cache[name]

    def file_at(self, name, path, sha):
        r = self.api.get(f"repos/{name}/contents/{urllib.parse.quote(path)}", {"ref": sha}, accept=RAW_ACCEPT)
        if r.status == 404:
            return None
        if r.status != 200:
            sys.exit(f"ERROR: download of {name}/{path}@{sha}: HTTP {r.status}")
        return r.body

    def record_file(self, rid, repo, path, recorded, sha, basis, stype, reason=None, snapshot_id=None):
        self.st.execute("INSERT OR REPLACE INTO snapshot_files (raw_file_id, repo_name, file_path, recorded_commit_sha, "
                        "commit_sha, basis, snapshot_type, reason, snapshot_id, created_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
                        (rid, repo, path, recorded, sha, basis, stype, reason, snapshot_id, now()))

    def resolve_default_branch(self, name, meta, files):
        """For rows without a commit SHA: [(row, sha or None, reason)]."""
        branch = meta.get("default_branch")
        r = self.api.get(f"repos/{name}/commits/{urllib.parse.quote(branch)}") if branch else None
        if r is None or r.status != 200:
            return [(f, None, "NO_DEFAULT_BRANCH_COMMIT") for f in files]
        sha = r.json()["sha"]
        out = []
        for f in files:
            body = self.file_at(name, f[2], sha)
            if body is None:
                out.append((f, None, "FILE_NOT_ON_DEFAULT_BRANCH"))
            elif not same_text(body.decode("utf-8", "replace"), f[3] or ""):
                out.append((f, None, "CONTENT_CHANGED"))
            else:
                out.append((f, sha, None))
        return out

    def write_archive(self, name, sha, kind, data):
        digest = hashlib.sha256(data).hexdigest()[:12]
        rel = os.path.join(name.replace("/", "__"), f"{sha}.{kind.lower()}.{digest}.tar.gz")
        path = os.path.join(self.dir, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        tmp = path + ".part"
        with open(tmp, "wb") as f:
            f.write(data)
        os.replace(tmp, path)
        return rel

    def snapshot(self, name, meta, sha, credited_dirs, languages=("C",)):
        """Write one archive; returns (snapshot_id, None) or (None, reason)."""
        size_kb = meta.get("size")
        if size_kb is not None and size_kb * 1024 <= config.SNAPSHOT_FULL_MAX_BYTES:
            r = self.api.get(f"repos/{name}/tarball/{sha}")
            if r.status == 404:
                return None, "COMMIT_NOT_FOUND"
            if r.status != 200:
                sys.exit(f"ERROR: tarball of {name}@{sha}: HTTP {r.status}")
            data, kind, n_files, truncated = r.body, "FULL", None, None
        else:
            r = self.api.get(f"repos/{name}/git/trees/{sha}", {"recursive": "1"})
            if r.status == 404:
                return None, "COMMIT_NOT_FOUND"
            if r.status != 200:
                sys.exit(f"ERROR: tree of {name}@{sha}: HTTP {r.status}")
            tree = r.json()
            truncated = int(bool(tree.get("truncated")))
            members = partial_members(tree.get("tree", []), credited_dirs, languages)
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf, mode="w:gz") as tar:
                for p in members:
                    body = self.file_at(name, p, sha)
                    if body is None:
                        continue
                    info = tarfile.TarInfo(safe_member_name(p))
                    info.size, info.mode = len(body), 0o644
                    tar.addfile(info, io.BytesIO(body))
                n_files = len(tar.getmembers())
            data, kind = buf.getvalue(), "PARTIAL"
        rel = self.write_archive(name, sha, kind, data)
        cur = self.st.execute(
            "INSERT INTO snapshots (repo_name, commit_sha, snapshot_type, repo_size_kb, archive_path, archive_bytes, "
            "archive_sha256, files_included, tree_truncated, created_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (name, sha, kind, size_kb, rel, len(data), hashlib.sha256(data).hexdigest(), n_files, truncated, now()))
        return cur.lastrowid, None

    def run_repo(self, name, rows):
        """rows: [(raw_file_id, repo, path, content, commit_sha)] of one repository."""
        meta = self.repo(name)
        if meta is None:
            for rid, repo, path, content, sha in rows:
                self.record_file(rid, repo, path, sha, None, None, "CONTEXT_UNAVAILABLE", "REPO_NOT_FOUND")
            self.st.commit()
            return
        by_commit = defaultdict(list)
        recorded = [r for r in rows if r[4]]
        missing = [r for r in rows if not r[4]]
        for r in recorded:
            by_commit[r[4]].append((r, "RECORDED_COMMIT"))
        if missing:
            for r, sha, reason in self.resolve_default_branch(name, meta, [(x[0], x[1], x[2], x[3]) for x in missing]):
                if sha is None:
                    self.record_file(r[0], name, r[2], None, None, None, "CONTEXT_UNAVAILABLE", reason)
                else:
                    by_commit[sha].append(((r[0], name, r[2], r[3], None), "DEFAULT_BRANCH_VERIFIED"))
        for sha in sorted(by_commit):
            group = by_commit[sha]
            # files of this repository and commit already snapshotted in an earlier run count too
            paths = [f[2] for f, _ in group] + [p for (p,) in self.st.execute(
                "SELECT file_path FROM snapshot_files WHERE repo_name=? AND commit_sha=?", (name, sha))]
            dirs = {posixpath.dirname(p) for p in paths if language_of(p) == "C"}
            langs = tuple(sorted({language_of(p) for p in paths}))
            sid, reason = self.snapshot(name, meta, sha, dirs, langs)
            for (rid, _, path, _, rec), basis in group:
                if sid is None:
                    self.record_file(rid, name, path, rec, sha, basis, "CONTEXT_UNAVAILABLE", reason)
                else:
                    stype = self.st.execute("SELECT snapshot_type FROM snapshots WHERE id=?", (sid,)).fetchone()[0]
                    self.record_file(rid, name, path, rec, sha, basis, stype, None, sid)
            self.st.commit()


def project_rows(corpus):
    marks = ",".join("?" * len(config.SNAPSHOT_LANGUAGES))
    return corpus.execute("SELECT id, repo_name, file_path, file_content, commit_sha FROM raw_files "
                          f"WHERE language IN ({marks}) AND repo_name != 'SYNTHETIC' ORDER BY repo_name, id",
                          config.SNAPSHOT_LANGUAGES).fetchall()


c_rows = project_rows          # name used before Phase 10 decision G


def run(corpus, st, api, snapshot_dir, limit=None, log=print):
    snap = Snapshotter(st, api, snapshot_dir, log)
    done = {r[0] for r in st.execute("SELECT raw_file_id FROM snapshot_files")}
    todo = defaultdict(list)
    for row in project_rows(corpus):
        if row[0] not in done:
            todo[row[1]].append(row)
    repos = sorted(todo)[:limit] if limit else sorted(todo)
    log(f"snapshots: {sum(len(todo[r]) for r in repos)} C / Python files in {len(repos)} repositories to do")
    for k, name in enumerate(repos, 1):
        snap.run_repo(name, todo[name])
        if k % 50 == 0:
            log(f"  [{k}/{len(repos)}] repositories")


def summary(st):
    out = []
    for stype, reason, n in st.execute("SELECT snapshot_type, IFNULL(reason, ''), COUNT(*) FROM snapshot_files "
                                       "GROUP BY 1, 2 ORDER BY 1, 2"):
        out.append(f"  files {stype}{' ' + reason if reason else ''}: {n}")
    for stype, n, b in st.execute("SELECT snapshot_type, COUNT(*), SUM(archive_bytes) FROM snapshots GROUP BY 1"):
        out.append(f"  archives {stype}: {n} ({b} bytes)")
    return out


def main(argv=None, api=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--db", default=config.CORPUS_DB, help="corpus database, read only (default: CORPUS_DB)")
    p.add_argument("--staging", default=None, help="staging database (default: COLLECTION_STAGING_DB)")
    p.add_argument("--snapshot-dir", default=config.SNAPSHOT_DIR)
    p.add_argument("--limit", type=int, default=None, help="at most this many repositories in this run")
    a = p.parse_args(argv)
    staging.require_outside_repo(a.snapshot_dir, "snapshot directory")
    st = staging.connect(a.staging)
    corpus = config.connect(a.db, read_only=True)
    api = api or GhApi()
    try:
        run(corpus, st, api, a.snapshot_dir, a.limit)
    except GhError as e:
        sys.exit(f"ERROR: {e}\nFinished repositories are kept: run the same command again to resume.")
    finally:
        st.rollback()
        corpus.close()
    for line in summary(st):
        print(line)
    return 0


if __name__ == "__main__":
    sys.exit(main())
