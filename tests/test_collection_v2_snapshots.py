"""Phase 10 item 6: project snapshots of C files (mocked GitHub, tests/fake_github.py)."""
import hashlib
import io
import os
import sqlite3
import tarfile

import pytest

import config
import snapshot_projects
import staging
from fake_github import FakeGitHub, FakeRepo
from test_collection_v2_search import make_api

SHA = "d" * 40
BIG_KB = config.SNAPSHOT_FULL_MAX_BYTES // 1024 + 1
TREE = [("src/credited.c", b"// Written by Claude\nint f(void);\n"), ("src/util.c", b"int u;\n"),
        ("src/notes.txt", b"text"), ("src/deep/other.c", b"int o;\n"), ("include/api.h", b"int f(void);\n"),
        ("lib/x.c", b"int x;\n"), ("Makefile", b"all:\n"), ("cmake/deps.cmake", b"#\n"), ("docs/a.md", b"#")]


def corpus_with(db, rows):
    """Replace the corpus C rows by rows = [(repo, path, sha or None, content, language)]."""
    c = sqlite3.connect(str(db))
    c.execute("DELETE FROM raw_files")
    for i, (repo, path, sha, content, lang) in enumerate(rows, 1):
        c.execute("INSERT INTO raw_files (id, repo_name, file_path, commit_sha, language, file_content) "
                  "VALUES (?,?,?,?,?,?)", (100 + i, repo, path, sha, lang, content))
    c.commit()
    c.close()


def go(db, tmp_path, fake):
    st = staging.connect(str(tmp_path / "staging.db"), create=True)
    api, _ = make_api(fake)
    corpus = config.connect(str(db), read_only=True)
    snapshot_projects.run(corpus, st, api, str(tmp_path / "snaps"), log=lambda *a: None)
    corpus.close()
    return st


def files(st):
    return {r[0]: r[1:] for r in st.execute(
        "SELECT file_path, snapshot_type, basis, reason, commit_sha, snapshot_id FROM snapshot_files")}


def test_small_repository_is_stored_whole_at_the_recorded_commit(db, tmp_path):
    corpus_with(db, [("o/small", "src/credited.c", SHA, "x", "C"), ("o/small", "lib/x.c", SHA, "y", "C"),
                     ("o/small", "p.py", SHA, "z", "Python")])
    fake = FakeGitHub(repos=[FakeRepo("o/small", size_kb=500, tree=TREE, tarball=b"GZIP-BYTES")])
    st = go(db, tmp_path, fake)
    f = files(st)
    assert set(f) == {"src/credited.c", "lib/x.c", "p.py"}                 # C and Python (decision G)
    assert {v[:4] for v in f.values()} == {("FULL", "RECORDED_COMMIT", None, SHA)}
    assert len({v[4] for v in f.values()}) == 1                              # one archive per repository + commit
    path, size, digest, kind = st.execute("SELECT archive_path, archive_bytes, archive_sha256, snapshot_type "
                                          "FROM snapshots").fetchone()
    full = tmp_path / "snaps" / path
    assert full.read_bytes() == b"GZIP-BYTES" and size == 10 and kind == "FULL"
    assert digest == hashlib.sha256(b"GZIP-BYTES").hexdigest()
    assert any(c[0] == f"repos/o/small/tarball/{SHA}" for c in fake.calls)


def test_large_repository_gets_headers_build_files_and_credited_directory(db, tmp_path):
    corpus_with(db, [("o/big", "src/credited.c", SHA, "x", "C")])
    fake = FakeGitHub(repos=[FakeRepo("o/big", size_kb=BIG_KB, tree=TREE, symlinks=["src/link.c"],
                                      submodules=["vendor/sub"])])
    st = go(db, tmp_path, fake)
    path, kind, n, size = st.execute("SELECT archive_path, snapshot_type, files_included, archive_bytes "
                                     "FROM snapshots").fetchone()
    assert kind == "PARTIAL" and files(st)["src/credited.c"][0] == "PARTIAL"
    data = (tmp_path / "snaps" / path).read_bytes()
    assert len(data) == size
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:            # names only; nothing extracted
        names = sorted(tar.getnames())
    assert names == ["Makefile", "cmake/deps.cmake", "include/api.h", "src/credited.c", "src/util.c"]
    assert n == 5
    assert not any(c[0].endswith("tarball/" + SHA) for c in fake.calls)


def test_no_commit_sha_uses_default_branch_only_if_content_matches(db, tmp_path):
    corpus_with(db, [("o/same", "src/credited.c", None, "// Written by Claude\r\nint f(void);\r\n", "C"),
                     ("o/changed", "src/credited.c", None, "// an older version\n", "C"),
                     ("o/moved", "src/gone.c", None, "x", "C")])
    head = "e" * 40
    fake = FakeGitHub(repos=[FakeRepo(n, size_kb=100, tree=TREE, head_sha=head) for n in ("o/same", "o/changed", "o/moved")])
    st = go(db, tmp_path, fake)
    f = files(st)
    assert f["src/credited.c"] is not None
    rows = {r[0]: r[1:] for r in st.execute("SELECT repo_name, snapshot_type, basis, reason, commit_sha "
                                            "FROM snapshot_files")}
    assert rows["o/same"] == ("FULL", "DEFAULT_BRANCH_VERIFIED", None, head)
    assert rows["o/changed"] == ("CONTEXT_UNAVAILABLE", None, "CONTENT_CHANGED", None)
    assert rows["o/moved"] == ("CONTEXT_UNAVAILABLE", None, "FILE_NOT_ON_DEFAULT_BRANCH", None)
    assert st.execute("SELECT COUNT(*) FROM snapshots").fetchone()[0] == 1


def test_missing_repository_or_commit_is_context_unavailable(db, tmp_path):
    corpus_with(db, [("o/deleted", "a.c", SHA, "x", "C"), ("o/rewritten", "a.c", SHA, "x", "C")])
    fake = FakeGitHub(repos=[FakeRepo("o/rewritten", size_kb=10, missing_commits=[SHA])])
    st = go(db, tmp_path, fake)
    rows = {r[0]: r[1:] for r in st.execute("SELECT repo_name, snapshot_type, reason FROM snapshot_files")}
    assert rows == {"o/deleted": ("CONTEXT_UNAVAILABLE", "REPO_NOT_FOUND"),
                    "o/rewritten": ("CONTEXT_UNAVAILABLE", "COMMIT_NOT_FOUND")}


def test_resume_skips_done_files_and_corpus_is_read_only(db, tmp_path):
    corpus_with(db, [("o/small", "src/credited.c", SHA, "x", "C")])
    fake = FakeGitHub(repos=[FakeRepo("o/small", size_kb=5, tree=TREE)])
    before = hashlib.sha256(open(db, "rb").read()).hexdigest()
    go(db, tmp_path, fake)
    n = len(fake.calls)
    go(db, tmp_path, fake)
    assert len(fake.calls) == n
    assert hashlib.sha256(open(db, "rb").read()).hexdigest() == before


def test_snapshot_directory_must_be_outside_repo(db, tmp_path):
    with pytest.raises(SystemExit, match="inside the repository"):
        snapshot_projects.main(["--db", str(db), "--staging", str(tmp_path / "s.db"),
                                "--snapshot-dir", os.path.join(config.REPO_ROOT, "results", "snaps")],
                               api=make_api(FakeGitHub())[0])


def test_unsafe_tree_paths_are_refused():
    assert snapshot_projects.safe_member_name("a/./b.h") == "a/b.h"
    for bad in ("/etc/passwd", "../x.h", "a/../../x.h"):
        with pytest.raises(ValueError):
            snapshot_projects.safe_member_name(bad)


def test_snapshot_code_is_never_extracted():
    src = open(snapshot_projects.__file__).read()
    assert "extractall" not in src and ".extract(" not in src and "subprocess" not in src
