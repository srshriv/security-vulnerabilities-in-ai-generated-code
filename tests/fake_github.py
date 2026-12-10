"""
fake_github.py - a mocked GitHub for the collection v2 tests (FIX_PLAN Phase 10).

FakeGitHub.run(args, timeout) stands in for running `gh api -i -X GET PATH -f k=v ...`
and answers from an in-memory index, in the shape `gh api -i` prints (status line,
headers, blank line, body). No network is used.

Endpoints:
  search/code                            q = '"<phrase>" extension:<ext>[ size:A..B| size:>N]'
  repos/O/R                              repository metadata
  repos/O/R/contents/PATH  -f ref=SHA    raw file content (Accept: application/vnd.github.raw);
                                         without that Accept the JSON entry {"type", "path", "sha"}
  repos/O/R/commits/REF                  {"sha": ...}
  repos/O/R/commits -f path=P [per_page] commits of the default branch that changed P, newest first
  repos/O/R/git/trees/SHA -f recursive=1 tree listing (entries carry their git blob "sha")

A FakeRepo with `commits` ({sha: [(path, bytes)]}, the whole tree at each commit) and `history`
(the default branch, newest first; history[0] is the head) serves a different tree per commit,
and a commit not listed is not found. Without `commits` the same tree is served at every commit.
  repos/O/R/tarball/SHA                  archive bytes

Failures can be scripted with fail_next: a list of "network", "5xx", "ratelimit",
"secondary" consumed one per call.
"""
import hashlib
import json
import re
import urllib.parse
from dataclasses import dataclass, field

Q_RE = re.compile(r'^"(?P<phrase>[^"]+)" extension:(?P<ext>\w+)(?: size:(?:(?P<lo>\d+)\.\.(?P<hi>\d+)|>(?P<gt>\d+)))?$')


@dataclass
class FakeFile:
    repo: str
    path: str
    sha: str
    content: bytes
    phrases: tuple          # phrases the fake search index matches this file for
    size: int = None

    def __post_init__(self):
        if self.size is None:
            self.size = len(self.content)


@dataclass
class FakeRepo:
    name: str
    license: str = "MIT"      # spdx id, or None for no licence
    size_kb: int = 10
    default_branch: str = "main"
    stars: int = 0
    head_sha: str = None
    tree: list = field(default_factory=list)       # [(path, bytes)] at every commit
    tarball: bytes = b"TARBALL"
    tree_truncated: bool = False
    symlinks: list = field(default_factory=list)
    missing_commits: list = field(default_factory=list)
    submodules: list = field(default_factory=list)
    tarball_redirect: bool = False      # reply as gh does after following GitHub's 302 to codeload
    commits: dict = field(default_factory=dict)    # {sha: [(path, bytes)]}: a tree per commit
    history: list = field(default_factory=list)    # default branch, newest first


def git_blob_sha(data):
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


def reply(status, body, headers=None):
    head = f"HTTP/2.0 {status} X\r\n" + "".join(f"{k}: {v}\r\n" for k, v in (headers or {}).items())
    if not isinstance(body, bytes):
        body = json.dumps(body).encode()
    return head.encode() + b"\r\n" + body


class FakeGitHub:
    def __init__(self, files=(), repos=(), clock=None):
        self.files = list(files)
        self.repos = {r.name: r for r in repos}
        self.fail_next = []
        self.calls = []
        self.clock = clock

    def add(self, f):
        self.files.append(f)

    def repo(self, name):
        if name not in self.repos:
            self.repos[name] = FakeRepo(name)
        return self.repos[name]

    # --- the gh runner -------------------------------------------------------------
    def run(self, args, timeout):
        assert args[:5] == ["gh", "api", "-i", "-X", "GET"], args
        path = args[5]
        params, accept = {}, None
        i = 6
        while i < len(args):
            if args[i] == "-f":
                k, v = args[i + 1].split("=", 1)
                params[k] = v
            elif args[i] == "-H":
                accept = args[i + 1].split(":", 1)[1].strip()
            i += 2
        self.calls.append((path, params))
        if self.fail_next:
            kind = self.fail_next.pop(0)
            if kind == "network":
                return 1, b"", b"error connecting to api.github.com"
            if kind == "5xx":
                return 1, reply(502, {"message": "Bad Gateway"}), b""
            if kind == "ratelimit":
                return 1, reply(403, {"message": "API rate limit exceeded"},
                                {"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "0"}), b""
            if kind == "secondary":
                return 1, reply(403, {"message": "You have exceeded a secondary rate limit"},
                                {"Retry-After": "1"}), b""
        out = self.route(path, params, accept)
        return (0 if out.startswith(b"HTTP/2.0 2") else 1), out, b""

    def route(self, path, params, accept):
        if path == "search/code":
            return self.search(params)
        m = re.match(r"^repos/([^/]+/[^/]+)(?:/(.*))?$", path)
        if not m:
            return reply(404, {"message": "Not Found"})
        name, rest = m.group(1), m.group(2)
        if name not in self.repos and not any(f.repo == name for f in self.files):
            return reply(404, {"message": "Not Found"})
        repo = self.repo(name)
        if rest is None:
            return reply(200, {"full_name": name, "stargazers_count": repo.stars, "size": repo.size_kb,
                               "default_branch": repo.default_branch,
                               "license": {"spdx_id": repo.license} if repo.license else None})
        if rest.startswith("contents/"):
            fpath = urllib.parse.unquote(rest[len("contents/"):])
            ref = params.get("ref")
            for f in self.files:
                if f.repo == name and f.path == fpath and f.sha == ref:
                    return reply(200, f.content)
            tree = self.tree_at(repo, ref)
            if tree is None:
                return reply(404, {"message": f"No commit found for the ref {ref}"})
            for p, data in tree:
                if p == fpath:
                    if accept is None:
                        return reply(200, {"type": "file", "path": p, "sha": git_blob_sha(data), "size": len(data)})
                    return reply(200, data)
            return reply(404, {"message": "Not Found"})
        if rest == "commits":
            want, per = params.get("path"), int(params.get("per_page", 30))
            out = []
            for i, c in enumerate(repo.history):
                here = dict(repo.commits[c]).get(want)
                before = dict(repo.commits[repo.history[i + 1]]).get(want) if i + 1 < len(repo.history) else None
                if here != before:
                    out.append({"sha": c})
            return reply(200, out[:per])
        if rest.startswith("commits/"):
            if repo.head_sha is None:
                return reply(404, {"message": "No commit found"})
            return reply(200, {"sha": repo.head_sha})
        if rest.startswith("git/trees/"):
            tree = self.tree_at(repo, rest.split("/")[-1])
            if tree is None:
                return reply(422, {"message": "No commit found for SHA"})
            return reply(200, {"sha": rest.split("/")[-1], "truncated": repo.tree_truncated,
                               "tree": [{"path": p, "type": "blob", "mode": "100644", "size": len(d),
                                         "sha": git_blob_sha(d)} for p, d in tree]
                               + [{"path": p, "type": "blob", "mode": "120000", "size": 4} for p in repo.symlinks]
                               + [{"path": p, "type": "commit", "mode": "160000"} for p in repo.submodules]})
        if rest.startswith("tarball/"):
            if rest.split("/", 1)[1] in repo.missing_commits:
                return reply(404, {"message": "Not Found"})
            if repo.tarball_redirect:
                return reply(302, b"", {"Location": f"https://codeload.github.com/{name}/legacy.tar.gz/x"}) \
                    + reply(200, repo.tarball, {"Content-Type": "application/x-gzip"})
            return reply(200, repo.tarball)
        return reply(404, {"message": "Not Found"})

    @staticmethod
    def tree_at(repo, ref):
        """[(path, bytes)] at a commit, or None when the repository has per-commit trees and
        `ref` is not one of them."""
        if not repo.commits:
            return repo.tree
        return repo.commits.get(ref)

    def search(self, params):
        m = Q_RE.match(params["q"])
        assert m, params["q"]
        phrase, ext = m.group("phrase"), m.group("ext")
        hits = [f for f in self.files if phrase in f.phrases and f.path.endswith("." + ext)]
        if m.group("lo") is not None:
            lo, hi = int(m.group("lo")), int(m.group("hi"))
            hits = [f for f in hits if lo <= f.size <= hi]
        elif m.group("gt") is not None:
            hits = [f for f in hits if f.size > int(m.group("gt"))]
        hits.sort(key=lambda f: (f.repo, f.path))
        per, page = int(params.get("per_page", 30)), int(params.get("page", 1))
        if per * page > 1000 and per * (page - 1) >= 1000:
            return reply(422, {"message": "Cannot access beyond the first 1000 results"})
        chunk = hits[per * (page - 1): per * page]
        items = [{"path": f.path, "repository": {"full_name": f.repo},
                  "html_url": f"https://github.com/{f.repo}/blob/{f.sha}/{f.path}"} for f in chunk]
        return reply(200, {"total_count": len(hits), "incomplete_results": False, "items": items})
