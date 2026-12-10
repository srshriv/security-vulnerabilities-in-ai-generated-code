"""Phase 12b: commits for first-collection C files whose raw_files.commit_sha is the file's git
blob SHA (fetch_headers.py), with a mocked GitHub (tests/fake_github.py, a tree per commit).

Order tried: the commit in raw_url, the default branch head, then the newest default-branch
commits that changed the path (at most config.HEADER_RESOLVE_HISTORY_MAX); a match needs the
file's blob at that commit to equal the stored SHA. raw_files is never written; the resolved
commit, its basis and every step go to header_programs and index.json. A second fetch redoes
only the rows recorded COMMIT_NOT_FOUND because of a blob SHA.
"""
import hashlib
import json
import shutil
import sqlite3
import subprocess

import pytest

import config
import fetch_headers
import staging
from fake_github import FakeGitHub, FakeRepo, git_blob_sha
from test_collection_v2_search import make_api
from test_p12_build_ladder import system_file  # noqa: F401  (fixture)

V1 = '#include "cfg.h"\nint main(void) { return CFG; }\n'
V2 = '#include "cfg.h"\nint main(void) { return CFG + 1; }\n'
V3 = '#include "cfg.h"\nint main(void) { return CFG + 2; }\n'
C1, C2, C3, HEAD = "1" * 40, "2" * 40, "3" * 40, "f" * 40


def tree(main, cfg, also=V1):
    return [("src/main.c", main.encode()), ("src/b.c", also.encode()), ("src/cfg.h", f"#define CFG {cfg}\n".encode())]


def repo(commits, history, name="o/p"):
    return FakeRepo(name, commits=commits, history=history, head_sha=history[0])


def add_rows(db, rows):
    """rows: [(raw id, repo, path, commit_sha, content, raw_url)] as stage-1 C files that do not compile."""
    c = sqlite3.connect(str(db))
    for rid, rname, path, sha, content, url in rows:
        c.execute("INSERT INTO raw_files (id, repo_name, file_path, commit_sha, language, file_content, raw_url) "
                  "VALUES (?,?,?,?,?,?,?)", (rid, rname, path, sha, "C", content, url))
        c.execute("INSERT INTO filtered_files (raw_file_id, program_id, file_path, language, model, source, stage1, "
                  "compile_status) VALUES (?,?,?,?,?,?,?,?)",
                  (rid, f"prog_{rid:06d}", path, "C", "copilot", "GITHUB", "PASSED", "COMPILE_FAIL"))
    c.commit()
    c.close()


def url(name, ref, path="src/main.c"):
    return f"https://raw.githubusercontent.com/{name}/{ref}/{path}"


def blob(text):
    return git_blob_sha(text.encode())


def fetch(db, tmp_path, fake, system_file, **kw):  # noqa: F811
    st = staging.connect(str(tmp_path / "staging.db"), create=True)
    api, _ = make_api(fake)
    corpus = config.connect(str(db), read_only=True)
    idx = fetch_headers.fetch(corpus, st, api, str(tmp_path / "store"), system_file=system_file,
                              log=lambda *a: None, **kw)
    corpus.close()
    return st, idx


def program(st, rid):
    cur = st.execute("SELECT * FROM header_programs WHERE raw_file_id = ?", (rid,))
    row = cur.fetchone()
    return dict(zip([d[0] for d in cur.description], row)) if row else None


def file_sha256(path):
    return hashlib.sha256(open(path, "rb").read()).hexdigest()


# ------------------------------------------------------------------ the blob SHA itself

def test_git_blob_sha_matches_git_hash_object(tmp_path):
    if not shutil.which("git"):
        pytest.skip("git not installed")
    for text in (V1, "", "café\r\nline\n"):
        p = tmp_path / "f"
        p.write_bytes(text.encode("utf-8"))
        out = subprocess.run(["git", "hash-object", str(p)], capture_output=True, text=True, check=True).stdout.strip()
        assert fetch_headers.git_blob_sha(text) == out


def test_recorded_sha_kind_and_url_commit():
    assert fetch_headers.recorded_sha_kind(blob(V1), V1) == "BLOB"
    assert fetch_headers.recorded_sha_kind(C1, V1) == "COMMIT"
    assert fetch_headers.recorded_sha_kind(blob(V1), V2) == "COMMIT"     # another file's blob: taken as given
    assert fetch_headers.recorded_sha_kind(None, V1) is None
    assert fetch_headers.url_commit(url("o/p", C1)) == C1
    assert fetch_headers.url_commit("https://raw.githubusercontent.com/o/p/main/src/main.c") is None
    assert fetch_headers.url_commit(None) is None


# ------------------------------------------------------------------ resolution order

def test_url_commit_with_the_same_blob_is_used(db, tmp_path, system_file):  # noqa: F811
    fake = FakeGitHub(repos=[repo({HEAD: tree(V2, 9), C1: tree(V1, 1)}, [HEAD, C1])])
    add_rows(db, [(601, "o/p", "src/main.c", blob(V1), V1, url("o/p", C1))])
    before = file_sha256(db)
    st, idx = fetch(db, tmp_path, fake, system_file)
    p = program(st, 601)
    assert (p["status"], p["commit_sha"], p["basis"]) == ("DONE", C1, "URL_COMMIT_BLOB_MATCH")
    assert (p["recorded_sha"], p["recorded_sha_kind"]) == (blob(V1), "BLOB")
    steps = json.loads(p["resolution"])
    assert steps == [{"step": "URL_COMMIT", "ref": C1, "result": "MATCH", "calls": 1}]
    plan = idx["programs"]["601"]
    assert plan["commit"] == C1 and plan["store_key"] == f"o__p/{C1}" and plan["basis"] == "URL_COMMIT_BLOB_MATCH"
    assert plan["recorded_sha"] == blob(V1) and plan["resolution"] == steps
    # headers come from the resolved commit's tree, not the head's
    assert (tmp_path / "store" / "o__p" / C1 / "src" / "cfg.h").read_bytes() == b"#define CFG 1\n"
    assert file_sha256(db) == before                                       # corpus never written
    c = sqlite3.connect(str(db))
    assert c.execute("SELECT commit_sha FROM raw_files WHERE id = 601").fetchone()[0] == blob(V1)


def test_default_branch_head_when_the_url_commit_is_gone(db, tmp_path, system_file):  # noqa: F811
    fake = FakeGitHub(repos=[repo({HEAD: tree(V1, 5), C1: tree(V2, 1, also=V2)}, [HEAD, C1])])
    add_rows(db, [(602, "o/p", "src/main.c", blob(V1), V1, url("o/p", "9" * 40)),     # commit not in the repo
                  (603, "o/p", "src/b.c", blob(V1), V1, url("o/p", C1, "src/b.c"))])  # commit has another blob
    st, idx = fetch(db, tmp_path, fake, system_file)
    for rid, first in ((602, "COMMIT_NOT_FOUND"), (603, "BLOB_DIFFERS")):
        p = program(st, rid)
        assert (p["status"], p["commit_sha"], p["basis"]) == ("DONE", HEAD, "DEFAULT_BRANCH_BLOB_MATCH")
        steps = json.loads(p["resolution"])
        assert [(s["step"], s["result"]) for s in steps] == [("URL_COMMIT", first), ("DEFAULT_BRANCH", "MATCH")]
    assert idx["programs"]["602"]["store_key"] == f"o__p/{HEAD}"


def test_newest_commit_of_the_path_history_with_the_same_blob(db, tmp_path, system_file):  # noqa: F811
    # main.c: C1 V1, C2 V1 (C2 changed only cfg.h), C3 V2, HEAD V3
    commits = {HEAD: tree(V3, 4), C3: tree(V2, 3), C2: tree(V1, 2), C1: tree(V1, 1)}
    fake = FakeGitHub(repos=[repo(commits, [HEAD, C3, C2, C1])])
    add_rows(db, [(604, "o/p", "src/main.c", blob(V1), V1, None)])
    st, idx = fetch(db, tmp_path, fake, system_file)
    p = program(st, 604)
    # the commits that changed main.c are HEAD, C3 and C1; C1 is the newest of them with blob V1
    assert (p["status"], p["commit_sha"], p["basis"]) == ("DONE", C1, "PATH_HISTORY_BLOB_MATCH")
    steps = json.loads(p["resolution"])
    assert [(s["step"], s["result"]) for s in steps] == [
        ("URL_COMMIT", "NO_COMMIT_IN_URL"), ("DEFAULT_BRANCH", "BLOB_DIFFERS"), ("PATH_HISTORY", "MATCH")]
    assert steps[2]["commits_listed"] == 3 and steps[2]["commits_checked"] == 2 and steps[2]["calls"] == 3
    assert (tmp_path / "store" / "o__p" / C1 / "src" / "cfg.h").read_bytes() == b"#define CFG 1\n"


def test_history_is_bounded_and_unresolved_rows_say_why(db, tmp_path, system_file, monkeypatch):  # noqa: F811
    history = [HEAD] + [f"{i:040x}" for i in range(1, 8)]
    commits = {c: tree(f"int v{i};\n", i) for i, c in enumerate(history)}             # main.c differs every commit
    fake = FakeGitHub(repos=[repo(commits, history)])
    add_rows(db, [(605, "o/p", "src/main.c", blob(V1), V1, url("o/p", C2))])
    monkeypatch.setattr(config, "HEADER_RESOLVE_HISTORY_MAX", 3)
    st, idx = fetch(db, tmp_path, fake, system_file)
    p = program(st, 605)
    assert (p["status"], p["reason"], p["commit_sha"], p["basis"]) == ("CONTEXT_UNAVAILABLE", "BLOB_NOT_RESOLVED",
                                                                        None, None)
    assert p["recorded_sha"] == blob(V1) and p["recorded_sha_kind"] == "BLOB"
    steps = json.loads(p["resolution"])
    assert [(s["step"], s["result"]) for s in steps] == [
        ("URL_COMMIT", "COMMIT_NOT_FOUND"), ("DEFAULT_BRANCH", "BLOB_DIFFERS"), ("PATH_HISTORY", "LIMIT_REACHED")]
    assert steps[2]["commits_listed"] == 3 and steps[2]["commits_checked"] == 2
    # bounded: one URL check, head + its check, one history list, two history checks; no tree listed
    calls = [c for c in fake.calls if c[0].startswith("repos/o/p")]
    assert len(calls) == 1 + 1 + 2 + 1 + 2                                    # + repository metadata
    assert not any("/git/trees/" in path for path, _ in fake.calls)
    assert "605" not in idx["programs"]


def test_file_gone_everywhere(db, tmp_path, system_file):  # noqa: F811
    fake = FakeGitHub(repos=[repo({HEAD: [("other.c", b"x")]}, [HEAD])])
    add_rows(db, [(606, "o/p", "src/main.c", blob(V1), V1, None)])
    st, _ = fetch(db, tmp_path, fake, system_file)
    steps = json.loads(program(st, 606)["resolution"])
    assert [(s["step"], s["result"]) for s in steps] == [
        ("URL_COMMIT", "NO_COMMIT_IN_URL"), ("DEFAULT_BRANCH", "FILE_NOT_FOUND"), ("PATH_HISTORY", "NO_MATCHING_COMMIT")]


def test_rows_with_a_real_commit_are_unchanged(db, tmp_path, system_file):  # noqa: F811
    fake = FakeGitHub(repos=[repo({HEAD: tree(V2, 9), C1: tree(V1, 1)}, [HEAD, C1])])
    add_rows(db, [(607, "o/p", "src/main.c", C1, V1, url("o/p", C1))])
    st, idx = fetch(db, tmp_path, fake, system_file)
    p = program(st, 607)
    assert (p["commit_sha"], p["basis"], p["recorded_sha_kind"], p["resolution"]) == (C1, "RECORDED_COMMIT",
                                                                                     "COMMIT", None)
    assert not any("/contents/src/main.c" in path for path, _ in fake.calls)        # no resolution calls


# ------------------------------------------------------------------ fetching again

LEGACY_COLS = ("raw_file_id", "program_id", "repo_name", "file_path", "commit_sha", "basis", "status", "reason",
               "created_at")


def test_fetch_again_redoes_only_blob_rows_recorded_commit_not_found(db, tmp_path, system_file):  # noqa: F811
    """A staging database as the Phase 12 fetch left it (no recorded_sha_kind column values)."""
    fake = FakeGitHub(repos=[repo({HEAD: tree(V2, 9), C1: tree(V1, 1)}, [HEAD, C1])])
    add_rows(db, [
        (701, "o/p", "src/main.c", C1, V1, url("o/p", C1)),                       # DONE earlier: kept
        (702, "o/p", "src/main.c", blob(V1), V1, url("o/p", C1)),                 # blob SHA, COMMIT_NOT_FOUND: redo
        (703, "o/gone", "src/main.c", blob(V1), V1, url("o/gone", C1)),           # REPO_NOT_FOUND: kept
        (704, "o/p", "src/main.c", C3, V1, url("o/p", C3)),                       # real SHA, COMMIT_NOT_FOUND: kept
    ])
    st = staging.connect(str(tmp_path / "staging.db"), create=True)
    legacy = [(701, "prog_000701", "o/p", "src/main.c", C1, "RECORDED_COMMIT", "DONE", None, "t0"),
              (702, "prog_000702", "o/p", "src/main.c", blob(V1), "RECORDED_COMMIT", "CONTEXT_UNAVAILABLE",
               "COMMIT_NOT_FOUND", "t0"),
              (703, "prog_000703", "o/gone", "src/main.c", blob(V1), None, "CONTEXT_UNAVAILABLE", "REPO_NOT_FOUND",
               "t0"),
              (704, "prog_000704", "o/p", "src/main.c", C3, "RECORDED_COMMIT", "CONTEXT_UNAVAILABLE",
               "COMMIT_NOT_FOUND", "t0")]
    st.executemany(f"INSERT INTO header_programs ({', '.join(LEGACY_COLS)}) VALUES ({', '.join('?' * 9)})", legacy)
    # the fixture database's own failing C file (raw id 3) is recorded too, so only these rows count
    st.execute("INSERT INTO header_programs (raw_file_id, repo_name, file_path, status, reason, created_at) "
               "VALUES (3, 'fixture/repo3', 'x.c', 'CONTEXT_UNAVAILABLE', 'REPO_NOT_FOUND', 't0')")
    st.commit()
    kept = {rid: program(st, rid) for rid in (3, 701, 703, 704)}
    st.close()
    st, idx = fetch(db, tmp_path, fake, system_file)
    assert {rid: program(st, rid) for rid in (3, 701, 703, 704)} == kept
    p = program(st, 702)
    assert (p["status"], p["commit_sha"], p["basis"], p["recorded_sha"]) == ("DONE", C1, "URL_COMMIT_BLOB_MATCH",
                                                                              blob(V1))
    assert {path for path, _ in fake.calls} <= {"repos/o/p", f"repos/o/p/contents/src/main.c",
                                                f"repos/o/p/git/trees/{C1}", "repos/o/p/contents/src/cfg.h"}
    assert "702" in idx["programs"]
    st.close()
    fake.calls.clear()
    st, _ = fetch(db, tmp_path, fake, system_file)
    assert fake.calls == []                                                    # nothing left to do
    # a row recorded BLOB_NOT_RESOLVED by this version is not redone either
    st.execute("UPDATE header_programs SET status = 'CONTEXT_UNAVAILABLE', reason = 'BLOB_NOT_RESOLVED' "
               "WHERE raw_file_id = 702")
    st.commit()
    st.close()
    st, _ = fetch(db, tmp_path, fake, system_file)
    assert fake.calls == []


def test_summary_counts_files_per_basis(db, tmp_path, system_file):  # noqa: F811
    fake = FakeGitHub(repos=[repo({HEAD: tree(V1, 9), C1: tree(V1, 1)}, [HEAD, C1])])
    add_rows(db, [(801, "o/p", "src/main.c", blob(V1), V1, url("o/p", C1)),
                  (802, "o/p", "src/b.c", blob(V1), V1, None)])
    st, _ = fetch(db, tmp_path, fake, system_file)
    lines = fetch_headers.summary(st)
    assert "  files DONE by commit basis URL_COMMIT_BLOB_MATCH: 1" in lines
    assert "  files DONE by commit basis DEFAULT_BRANCH_BLOB_MATCH: 1" in lines
