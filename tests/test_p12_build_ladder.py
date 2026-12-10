"""Phase 12: project headers of C files and the build ladder.

A. Header fetch (fetch_headers.py, c_includes.py) with a mocked GitHub (tests/fake_github.py):
   resolution rules, limits, only header files fetched, store + hashes + licence, resumable,
   index.json, pack / unpack / verify.
B. Build ladder (c_build.py, compile_check.py): attempt order, interpretation, source choice,
   NONE reasons; every tier in the real dynamic sandbox with a fixture project (headers mounted
   read-only); the pillar rules (which use may take which tier) and the flags each tool gets.
C. JavaScript: CommonJS with a top-level return parses (module, then commonjs, then script).

Real-tool tests skip with a reason when the dynamic sandbox, node or ESLint is missing.
"""
import io
import json
import os
import re
import shutil
import sqlite3
import subprocess
import tarfile

import pytest

import build_analysis_set
import c_build
import c_includes
import compile_check
import config
import fetch_headers
import formal_common as fc
import klee_runner
import replay_cbmc
import replay_klee
import run_cbmc_batch
import run_dynamic
import run_static
import sandbox
import staging
from fake_github import FakeGitHub, FakeRepo
from test_collection_v2_search import make_api

DYN_OK, DYN_REASON = sandbox.check(config.DYNAMIC_SANDBOX_IMAGE)
needs_dynamic = pytest.mark.skipif(not DYN_OK, reason=f"dynamic sandbox unavailable: {DYN_REASON}")
EXT = (".h", ".hh", ".hpp", ".hxx")
SHA = "c" * 40

# ------------------------------------------------------------------ fixture project
MAIN_C = """#include <stdio.h>
#include "util.h"            /* REL_DIR */
#include "common/defs.h"     // REL_PARENT
#include "deep.h"
#include "config.h"
#include <zlib.h>
#include "gen.inc"
#include "dup.h"
// #include "commented_out.h"
int main(void) { return UTIL_ONE + DEFS_TWO + DEEP_THREE; }
"""
OK_C = """#include <stdio.h>
#include "util.h"
#include "common/defs.h"
#include "deep.h"
int main(void) { printf("%d\\n", UTIL_ONE + DEFS_TWO + DEEP_THREE + inner()); return 0; }
"""
LIB_C = """#include "util.h"
int wrapper(int x) { return project_function(x) + UTIL_ONE; }
"""
TREE = [
    ("src/main.c", MAIN_C.encode()), ("src/ok.c", OK_C.encode()), ("src/lib.c", LIB_C.encode()),
    ("src/util.h", b'#ifndef UTIL_H\n#define UTIL_H\n#include "inner.h"\n#include <string.h>\n#define UTIL_ONE 1\n'
                   b'int project_function(int);\n#endif\n'),
    ("src/inner.h", b"#ifndef INNER_H\n#define INNER_H\nstatic inline int inner(void) { return 2; }\n#endif\n"),
    ("common/defs.h", b'#ifndef DEFS_H\n#define DEFS_H\n#include "../src/inner.h"\n#define DEFS_TWO 2\n#endif\n'),
    ("lib/x/deep.h", b"#define DEEP_THREE 3\n"),
    ("src/gen.inc", b"int generated;\n"),
    ("a/dup.h", b"#define DUP 1\n"), ("src/sub/dup.h", b"#define DUP 2\n"),
    ("other.c", b"int other;\n"), ("docs/readme.md", b"# x\n"),
]
SYSTEM = {"toolchains": {"gcc11": {"headers": ["stdio.h", "string.h", "stdlib.h"]},
                         "clang16": {"headers": ["stdio.h", "string.h", "stdlib.h", "only_clang.h"]}}}


def tree_of(entries, symlinks=()):
    return c_includes.Tree([{"path": p, "type": "blob", "mode": "100644", "size": len(b)} for p, b in entries]
                           + [{"path": p, "type": "blob", "mode": "120000", "size": 4} for p in symlinks])


def resolve(frm, form, spelling, tree, system=frozenset({"stdio.h", "string.h"})):
    return c_includes.resolve(frm, form, spelling, tree, system, EXT)


# ================================================================ A. resolution rules

def test_includes_are_found_in_order_and_comments_are_ignored():
    got = c_includes.includes_of(MAIN_C + '#  include   <sys/types.h>\n#include CONFIG_HEADER\n'
                                 '/* #include "x.h"\n #include "y.h" */\nchar *s = "#include \\"z.h\\"";\n'
                                 '#include \\\n  "continued.h"\n')
    spell = [(f, s) for _, f, s in got]
    assert spell[:8] == [("angle", "stdio.h"), ("quote", "util.h"), ("quote", "common/defs.h"), ("quote", "deep.h"),
                         ("quote", "config.h"), ("angle", "zlib.h"), ("quote", "gen.inc"), ("quote", "dup.h")]
    assert ("angle", "sys/types.h") in spell and ("macro", "CONFIG_HEADER") in spell
    assert ("quote", "continued.h") in spell
    assert not {"commented_out.h", "x.h", "y.h", "z.h"} & {s for _, s in spell}
    assert got[1][0] == 2                                                # line numbers kept


def test_quoted_include_relative_to_the_including_directory_first():
    t = tree_of(TREE)
    r = resolve("src/main.c", "quote", "util.h", t)
    assert (r["status"], r["path"], r["rule"], r["search_dir"]) == ("FOUND", "src/util.h", "REL_DIR", "src")


def test_quoted_include_then_each_parent_directory():
    t = tree_of(TREE)
    r = resolve("src/main.c", "quote", "common/defs.h", t)
    assert (r["status"], r["path"], r["rule"], r["search_dir"]) == ("FOUND", "common/defs.h", "REL_PARENT", "")
    r = resolve("common/defs.h", "quote", "../src/inner.h", t)          # '..' inside the repository
    assert (r["path"], r["rule"]) == ("src/inner.h", "REL_DIR")


def test_quoted_include_then_a_unique_path_ending_in_the_name():
    r = resolve("src/main.c", "quote", "deep.h", tree_of(TREE))
    assert (r["status"], r["path"], r["rule"], r["ambiguous"], r["search_dir"]) == \
        ("FOUND", "lib/x/deep.h", "TREE_SUFFIX", False, "lib/x")
    r = resolve("src/main.c", "quote", "x/deep.h", tree_of(TREE))       # a/b.h matches /a/b.h endings only
    assert (r["path"], r["search_dir"]) == ("lib/x/deep.h", "lib")
    assert resolve("src/main.c", "quote", "eep.h", tree_of(TREE))["status"] == "NOT_IN_PROJECT"


def test_several_matches_take_the_longest_shared_path_and_are_marked_ambiguous():
    r = resolve("src/main.c", "quote", "dup.h", tree_of(TREE))
    assert (r["path"], r["rule"], r["ambiguous"], r["candidates"]) == ("src/sub/dup.h", "TREE_SUFFIX", True, 2)
    r = resolve("a/b/c.c", "quote", "dup.h", tree_of(TREE))           # a parent directory wins before any search
    assert (r["path"], r["rule"], r["ambiguous"]) == ("a/dup.h", "REL_PARENT", False)
    r = resolve("a/b/c/d.c", "quote", "sub/dup.h", tree_of(TREE))
    assert (r["path"], r["rule"], r["ambiguous"]) == ("src/sub/dup.h", "TREE_SUFFIX", False)
    r = resolve("z/c.c", "quote", "dup.h", tree_of(TREE))             # tie: smallest path
    assert r["path"] == "a/dup.h"


def test_angle_include_system_header_is_skipped_otherwise_like_quoted():
    t = tree_of(TREE + [("include/stdio.h", b"x"), ("include/proj/api.h", b"x")])
    assert resolve("src/main.c", "angle", "stdio.h", t)["status"] == "SYSTEM"      # never fetched
    r = resolve("src/main.c", "angle", "proj/api.h", t)
    assert (r["status"], r["path"], r["rule"]) == ("FOUND", "include/proj/api.h", "TREE_SUFFIX")
    assert resolve("src/main.c", "angle", "zlib.h", t)["status"] == "THIRD_PARTY_NOT_INSTALLED"


def test_quoted_include_not_in_the_project():
    t = tree_of(TREE)
    assert resolve("src/main.c", "quote", "config.h", t)["status"] == "NOT_IN_PROJECT"
    assert resolve("src/main.c", "quote", "string.h", t)["status"] == "SYSTEM"      # compiler falls back too
    t2 = tree_of(TREE + [("src/string.h", b"x")])
    assert resolve("src/main.c", "quote", "string.h", t2)["path"] == "src/string.h"  # the project comes first


def test_non_headers_symlinks_macros_and_paths_above_the_root():
    t = tree_of(TREE, symlinks=["src/link.h"])
    assert resolve("src/main.c", "quote", "gen.inc", t)["status"] == "NOT_A_HEADER"
    assert resolve("src/main.c", "quote", "link.h", t)["status"] == "SYMLINK"
    assert resolve("src/main.c", "macro", "CONFIG", t)["status"] == "MACRO_INCLUDE"
    assert resolve("src/main.c", "quote", "../../etc/passwd.h", t)["status"] == "NOT_IN_PROJECT"


def test_include_dirs_and_compiler_pick_detect_a_different_file():
    recs = [{"from": "src/main.c", "form": "quote", "status": "FOUND", "search_dir": "src", "path": "src/util.h",
             "spelling": "util.h"},
            {"from": "src/util.h", "form": "quote", "status": "FOUND", "search_dir": "src", "path": "src/inner.h",
             "spelling": "inner.h"},
            {"from": "src/main.c", "form": "quote", "status": "FOUND", "search_dir": "lib", "path": "lib/x.h",
             "spelling": "x.h"},
            {"from": "src/main.c", "form": "quote", "status": "FOUND", "search_dir": "b", "path": "b/y.h",
             "spelling": "y.h"}]
    dirs = c_includes.include_dirs(recs, "src/main.c")
    assert dirs == ["src", "lib", "b"]                 # a header's own directory is not added for itself
    fetched = {"src/util.h", "src/inner.h", "lib/x.h", "b/y.h", "lib/y.h"}
    assert c_includes.compiler_pick("src/main.c", "quote", "x.h", dirs, fetched, "src/main.c") == "lib/x.h"
    # lib comes before b: the compiler opens lib/y.h, not the resolved b/y.h
    assert c_includes.compiler_pick("src/main.c", "quote", "y.h", dirs, fetched, "src/main.c") == "lib/y.h"


# ================================================================ A. fetch with a mocked GitHub

def add_c_rows(db, rows):
    """rows: [(raw id, repo, path, commit or None, content, compile_status)] as stage-1 C files."""
    c = sqlite3.connect(str(db))
    for rid, repo, path, sha, content, cs in rows:
        c.execute("INSERT INTO raw_files (id, repo_name, file_path, commit_sha, language, file_content) "
                  "VALUES (?,?,?,?,?,?)", (rid, repo, path, sha, "C", content))
        c.execute("INSERT INTO filtered_files (raw_file_id, program_id, file_path, language, model, source, stage1, "
                  "compile_status) VALUES (?,?,?,?,?,?,?,?)",
                  (rid, f"prog_{rid:06d}", path, "C", "copilot", "GITHUB", "PASSED", cs))
    c.commit()
    c.close()


@pytest.fixture
def system_file(tmp_path):
    p = tmp_path / "system_headers.json"
    p.write_text(json.dumps(SYSTEM))
    return str(p)


def do_fetch(db, tmp_path, fake, system_file, **kw):
    st = staging.connect(str(tmp_path / "staging.db"), create=True)
    api, _ = make_api(fake)
    corpus = config.connect(str(db), read_only=True)
    idx = fetch_headers.fetch(corpus, st, api, str(tmp_path / "store"), system_file=system_file,
                              log=lambda *a: None, **kw)
    corpus.close()
    return st, idx


def project(**kw):
    return FakeGitHub(repos=[FakeRepo("o/proj", license="Apache-2.0", tree=TREE, **kw)])


def test_fetch_resolves_transitively_and_fetches_only_headers(db, tmp_path, system_file):
    add_c_rows(db, [(301, "o/proj", "src/main.c", SHA, MAIN_C, "COMPILE_FAIL")])
    fake = project()
    st, idx = do_fetch(db, tmp_path, fake, system_file)
    contents = [p for p, _ in fake.calls if "/contents/" in p]
    assert all(p.endswith(".h") for p in contents), contents          # never a .c / .inc / other file
    assert sum(1 for p, _ in fake.calls if "/git/trees/" in p) == 1     # the tree is listed once
    inc = {(r[0], r[1]): r[2:] for r in st.execute(
        "SELECT from_path, spelling, status, resolved_path, rule, ambiguous, depth FROM header_includes")}
    assert inc[("src/main.c", "stdio.h")][0] == "SYSTEM"
    assert inc[("src/main.c", "util.h")] == ("FOUND", "src/util.h", "REL_DIR", 0, 1)
    assert inc[("src/main.c", "common/defs.h")][:3] == ("FOUND", "common/defs.h", "REL_PARENT")
    assert inc[("src/main.c", "deep.h")][:3] == ("FOUND", "lib/x/deep.h", "TREE_SUFFIX")
    assert inc[("src/main.c", "config.h")][0] == "NOT_IN_PROJECT"
    assert inc[("src/main.c", "zlib.h")][0] == "THIRD_PARTY_NOT_INSTALLED"
    assert inc[("src/main.c", "gen.inc")][0] == "NOT_A_HEADER"
    assert inc[("src/main.c", "dup.h")][:4] == ("FOUND", "src/sub/dup.h", "TREE_SUFFIX", 1)
    assert inc[("src/util.h", "inner.h")] == ("FOUND", "src/inner.h", "REL_DIR", 0, 2)     # transitive
    assert inc[("common/defs.h", "../src/inner.h")][:2] == ("FOUND", "src/inner.h")
    plan = idx["programs"]["301"]
    assert plan["headers"] == ["src/util.h", "common/defs.h", "lib/x/deep.h", "src/sub/dup.h", "src/inner.h"]
    assert plan["include_dirs"] == ["src", "", "lib/x", "src/sub"]
    assert plan["missing"]["NOT_IN_PROJECT"] == ["config.h"]
    assert plan["missing"]["THIRD_PARTY_NOT_INSTALLED"] == ["zlib.h"]
    assert plan["licence"] == "Apache-2.0" and plan["limits_hit"] == []
    row = st.execute("SELECT status, headers, not_in_project, third_party_missing, not_a_header, ambiguous, "
                     "max_depth FROM header_programs WHERE raw_file_id = 301").fetchone()
    assert row == ("DONE", 5, 1, 1, 1, 1, 2)
    # store: repository paths under <owner>__<repo>/<sha>/, each with its hash and the licence
    for p in plan["headers"]:
        name = f"o__proj/{SHA}/{p}"
        body = (tmp_path / "store" / name).read_bytes()
        assert body == dict(TREE)[p]
        assert idx["files"][name]["sha256"] == fetch_headers.sha256(body)
        assert idx["files"][name]["licence"] == "Apache-2.0"
    assert not (tmp_path / "store" / f"o__proj/{SHA}/other.c").exists()
    assert json.loads((tmp_path / "store" / "index.json").read_text())["programs"]["301"] == plan


def test_system_headers_need_every_recorded_toolchain(system_file):
    common, toolchains, _ = fetch_headers.load_system_headers(system_file)
    assert toolchains == ["clang16", "gcc11"] and "only_clang.h" not in common and "stdio.h" in common


def test_fetch_is_resumable_and_reuses_stored_headers(db, tmp_path, system_file):
    add_c_rows(db, [(301, "o/proj", "src/main.c", SHA, MAIN_C, "COMPILE_FAIL"),
                    (302, "o/proj", "src/ok.c", SHA, OK_C, "COMPILE_FAIL")])
    fake = project()
    # the fixture database's own failing C file (repository fixture/repo3, not in the fake) sorts first
    st, _ = do_fetch(db, tmp_path, fake, system_file, limit=2)
    assert {r[0] for r in st.execute("SELECT raw_file_id FROM header_programs")} == {3, 301}
    st.close()
    fake.calls.clear()
    st, idx = do_fetch(db, tmp_path, fake, system_file)
    assert set(idx["programs"]) == {"301", "302"}
    fetched = [p for p, _ in fake.calls if "/contents/" in p]
    assert fetched == []                                   # 302's headers were all stored for 301
    fake.calls.clear()
    st.close()
    st, _ = do_fetch(db, tmp_path, fake, system_file)
    assert fake.calls == []                                # nothing left to do


def test_selection_skips_files_that_compile_alone_unless_all(db, tmp_path, system_file):
    add_c_rows(db, [(301, "o/proj", "src/main.c", SHA, MAIN_C, "COMPILE_FAIL"),
                    (302, "o/proj", "src/ok.c", SHA, OK_C, "COMPILED"),
                    (303, "SYNTHETIC", "x.c", None, OK_C, "COMPILE_FAIL")])
    c = sqlite3.connect(str(db))
    c.execute("UPDATE filtered_files SET build_tier = 'ALONE_GNU' WHERE raw_file_id = 302")
    c.commit()
    c.close()
    st, idx = do_fetch(db, tmp_path, project(), system_file)
    assert set(idx["programs"]) == {"301"}
    st.close()
    st, idx = do_fetch(db, tmp_path, project(), system_file, take_all=True)
    assert set(idx["programs"]) == {"301", "302"}          # SYNTHETIC rows have no project


def test_limits_are_recorded(db, tmp_path, system_file, monkeypatch):
    chain = [("h0.h", b'#include "h1.h"\n')] + [(f"h{i}.h", f'#include "h{i + 1}.h"\n'.encode()) for i in range(1, 6)]
    chain.append(("h6.h", b"int x;\n"))
    repo = FakeRepo("o/chain", tree=chain + [("big.h", b"x" * 500), ("m.c", b"")])
    add_c_rows(db, [(401, "o/chain", "m.c", SHA, '#include "h0.h"\n', None),
                    (402, "o/chain", "n.c", SHA, '#include "big.h"\n#include "h6.h"\n', None)])
    monkeypatch.setattr(config, "HEADER_FETCH_MAX_DEPTH", 3)
    st, idx = do_fetch(db, tmp_path, FakeGitHub(repos=[repo]), system_file)
    assert idx["programs"]["401"]["headers"] == ["h0.h", "h1.h", "h2.h"]
    assert idx["programs"]["401"]["limits_hit"] == ["LIMIT_DEPTH"]
    assert idx["programs"]["401"]["missing"]["LIMIT_DEPTH"] == ["h3.h"]
    st.close()
    for rid in (401, 402):
        sqlite3.connect(str(tmp_path / "staging.db")).execute("DELETE FROM header_programs").connection.commit()
    monkeypatch.setattr(config, "HEADER_FETCH_MAX_DEPTH", 10)
    monkeypatch.setattr(config, "HEADER_FETCH_MAX_HEADERS", 2)
    st, idx = do_fetch(db, tmp_path, FakeGitHub(repos=[repo]), system_file)
    assert len(idx["programs"]["401"]["headers"]) == 2 and idx["programs"]["401"]["limits_hit"] == ["LIMIT_COUNT"]
    st.execute("DELETE FROM header_programs")
    st.commit()
    st.close()
    monkeypatch.setattr(config, "HEADER_FETCH_MAX_HEADERS", 200)
    monkeypatch.setattr(config, "HEADER_FETCH_MAX_BYTES", 100)
    st, idx = do_fetch(db, tmp_path, FakeGitHub(repos=[repo]), system_file)
    assert idx["programs"]["402"]["headers"] == ["h6.h"] and idx["programs"]["402"]["limits_hit"] == ["LIMIT_BYTES"]
    assert st.execute("SELECT COUNT(*) FROM header_programs WHERE limits_hit != '[]'").fetchone()[0] == 2


def test_rows_without_commit_and_missing_repositories(db, tmp_path, system_file):
    add_c_rows(db, [(501, "o/proj", "src/ok.c", None, OK_C, None),
                    (502, "o/proj", "src/main.c", None, "changed", None),
                    (503, "o/gone", "a.c", SHA, "x", None)])
    fake = project(head_sha="e" * 40)
    st, idx = do_fetch(db, tmp_path, fake, system_file)
    got = {r[0]: r[1:] for r in st.execute("SELECT raw_file_id, status, reason, basis, commit_sha FROM header_programs")}
    assert got[501] == ("DONE", None, "DEFAULT_BRANCH_VERIFIED", "e" * 40)
    assert got[502][:2] == ("CONTEXT_UNAVAILABLE", "CONTENT_CHANGED")
    assert got[503][:2] == ("CONTEXT_UNAVAILABLE", "REPO_NOT_FOUND")
    assert set(idx["programs"]) == {"501"}


def test_store_must_be_outside_the_repository(db, tmp_path, system_file):
    add_c_rows(db, [(301, "o/proj", "src/main.c", SHA, MAIN_C, None)])
    st = staging.connect(str(tmp_path / "staging.db"), create=True)
    api, _ = make_api(project())
    with pytest.raises(SystemExit, match="inside the repository"):
        fetch_headers.fetch(config.connect(str(db), read_only=True), st, api,
                            os.path.join(config.REPO_ROOT, "hdr"), system_file=system_file, log=lambda *a: None)


# ================================================================ A. pack, unpack, verify

@pytest.fixture
def store(db, tmp_path, system_file):
    add_c_rows(db, [(302, "o/proj", "src/ok.c", SHA, OK_C, None), (303, "o/proj", "src/lib.c", SHA, LIB_C, None)])
    st, idx = do_fetch(db, tmp_path, project(), system_file)
    st.close()
    return tmp_path / "store"


def test_pack_unpack_verify_round_trip(store, tmp_path):
    r = fetch_headers.pack(str(store), str(tmp_path / "out" / "headers.tar.gz"))
    assert r["programs"] == 2 and r["files"] == 4
    assert (tmp_path / "out" / "headers.tar.gz.sha256").read_text().startswith(r["sha256"])
    v = fetch_headers.unpack(str(tmp_path / "out" / "headers.tar.gz"), str(tmp_path / "linux_store"))
    assert v["ok"] and v["files"] == 4
    assert fetch_headers.verify(str(tmp_path / "linux_store"))["ok"]
    with pytest.raises(SystemExit, match="not empty"):
        fetch_headers.unpack(str(tmp_path / "out" / "headers.tar.gz"), str(tmp_path / "linux_store"))


def test_verify_finds_changed_missing_and_unlisted_files(store):
    (store / f"o__proj/{SHA}/src/util.h").write_bytes(b"changed")
    (store / f"o__proj/{SHA}/lib/x/deep.h").unlink()
    (store / "extra.h").write_text("x")
    v = fetch_headers.verify(str(store))
    assert not v["ok"]
    assert v["changed"] == [f"o__proj/{SHA}/src/util.h"] and v["missing"] == [f"o__proj/{SHA}/lib/x/deep.h"]
    assert v["unlisted"] == ["extra.h"]
    assert fetch_headers.main(["verify", "--store", str(store)]) == 1
    with pytest.raises(SystemExit, match="does not match"):
        fetch_headers.pack(str(store), str(store.parent / "x.tar.gz"))


def test_unpack_refuses_links_and_unlisted_members(store, tmp_path):
    idx = (store / "index.json").read_bytes()
    for evil in ("link", "unlisted", "dotdot"):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as t:
            info = tarfile.TarInfo("index.json")
            info.size = len(idx)
            t.addfile(info, io.BytesIO(idx))
            if evil == "link":
                info = tarfile.TarInfo(f"o__proj/{SHA}/src/util.h")
                info.type, info.linkname = tarfile.SYMTYPE, "/etc/passwd"
                t.addfile(info)
            else:
                info = tarfile.TarInfo("../evil.h" if evil == "dotdot" else "other.c")
                info.size = 1
                t.addfile(info, io.BytesIO(b"x"))
        path = tmp_path / f"{evil}.tar.gz"
        path.write_bytes(buf.getvalue())
        with pytest.raises(SystemExit, match="unexpected members"):
            fetch_headers.unpack(str(path), str(tmp_path / f"s_{evil}"))
        assert not (tmp_path / f"s_{evil}").exists()


# ================================================================ B. ladder logic

def test_attempt_order_follows_the_tiers():
    tiers = [a[0] for a in c_build.attempts(True, ("orig",))]
    assert tiers == ["ALONE", "ALONE_GNU", "WITH_HEADERS", "WITH_HEADERS", "WITH_HEADERS_COMPILE_ONLY",
                     "WITH_HEADERS_COMPILE_ONLY"]
    steps = c_build.attempts(False, ("orig",))
    assert [a[0] for a in steps] == ["ALONE", "ALONE_GNU", "WITH_HEADERS_COMPILE_ONLY", "WITH_HEADERS_COMPILE_ONLY"]
    assert [(a[2], a[3], a[4]) for a in c_build.attempts(True, ("orig",))] == [
        (False, False, "link"), (True, False, "link"), (False, True, "link"), (True, True, "link"),
        (False, True, "compile"), (True, True, "compile")]


def test_ladder_script_passes_flags_and_stops_at_the_first_success():
    s = c_build.ladder_script("clang", [("p0001o", {"orig": "src/p0001o.c"}, ["-I", "/hdr/7/src dir"], ("orig",))])
    line = [ln for ln in s.splitlines() if ln.startswith("attempt p0001o_0")][0]
    assert " || attempt p0001o_1 src/p0001o.c link -D_GNU_SOURCE || " in line
    assert "attempt p0001o_2 src/p0001o.c link -I '/hdr/7/src dir'" in line
    assert "attempt p0001o_5 src/p0001o.c compile -D_GNU_SOURCE -I '/hdr/7/src dir' || true" in line
    assert "-Wl,--no-undefined" in s and "undefined reference to .main'" in s and "-lm" in s


def test_interpret_takes_the_first_success_and_records_attempts():
    files = {"res/k_0.rc": b"1\n", "res/k_0.log": b"error: x", "res/k_1.rc": b"0\n"}
    row = c_build.interpret("k", files, False, ("orig",))
    assert (row["tier"], row["gnu_source"], row["with_headers"], row["links"]) == ("ALONE_GNU", 1, 0, 1)
    assert [a["rc"] for a in json.loads(row["attempts"])] == [1, 0]
    files = {f"res/k_{i}.rc": b"1\n" for i in range(4)}
    files["res/k_3.log"] = b"x.c:1:10: fatal error: config.h: No such file or directory\n    1 | #include \"config.h\""
    row = c_build.interpret("k", files, False, ("orig",))
    assert row["tier"] == "NONE" and "config.h" in row["error_text"]
    assert c_build.interpret("k", {"res/k_0.rc": b"1\n"}, False, ("orig",)) is None     # chain cut: no result


def test_none_reasons_split_project_third_party_and_other():
    plan = {"missing": {"NOT_IN_PROJECT": ["config.h"], "THIRD_PARTY_NOT_INSTALLED": ["zlib.h"]}}
    gcc = "fatal error: {}: No such file or directory"
    clang = "fatal error: '{}' file not found"
    assert c_build.none_reason(gcc.format("config.h"), plan, "") == ("MISSING_PROJECT_HEADER", "config.h")
    assert c_build.none_reason(clang.format("zlib.h"), plan, "") == ("MISSING_THIRD_PARTY_HEADER", "zlib.h")
    assert c_build.none_reason(gcc.format("x.h") + '\n  1 | #include "x.h"', None, "") == \
        ("MISSING_PROJECT_HEADER", "x.h")                                       # no fetch record: by spelling
    assert c_build.none_reason(clang.format("ssl.h"), None, "#include <ssl.h>\n")[0] == "MISSING_THIRD_PARTY_HEADER"
    assert c_build.none_reason("error: expected ';'", plan, "") == ("OTHER_ERROR", None)


def test_source_choice_uses_the_repaired_source_only_when_it_is_never_worse():
    def rows(o, r):
        return {"orig": {"tier": o}, "repaired": {"tier": r}}
    assert compile_check.choose_source({"gcc11": rows("ALONE", "ALONE"), "clang16": rows("NONE", "ALONE")}) == "repaired"
    assert compile_check.choose_source({"gcc11": rows("ALONE", "ALONE"), "clang16": rows("ALONE", "ALONE")}) == "orig"
    assert compile_check.choose_source({"gcc11": rows("ALONE", "NONE"), "clang16": rows("NONE", "ALONE")}) == "orig"
    assert compile_check.choose_source({"gcc11": {"orig": {"tier": "ALONE"}}}) is None


# ================================================================ B. ladder in the real sandbox

MEMMEM_C = """#include <string.h>
#include <stdio.h>
int main(void) { char h[] = "abc"; printf("%p\\n", (void *)memmem(h, 3, "b", 1)); return 0; }
"""
IMPLICIT_C = "int main(void) { printf(\"x\"); return 0; }\n"


@needs_dynamic
def test_every_tier_in_the_real_sandbox_with_mounted_headers(store):
    """gcc11 and clang16 (the dynamic image; clang13 needs the formal image, not built here)."""
    idx = fetch_headers.load_index(str(store))
    plans = {"ok": dict(idx["programs"]["302"], raw_file_id=302), "lib": dict(idx["programs"]["303"], raw_file_id=303),
             "main_missing": dict(idx["programs"]["302"], raw_file_id=302,
                                  missing={"NOT_IN_PROJECT": ["config.h"]})}
    progs = [("alone", "#include <stdio.h>\nint main(void){puts(\"x\");return 0;}\n"), ("gnu", MEMMEM_C),
             ("ok", OK_C), ("lib", LIB_C), ("main_missing", MAIN_C), ("implicit", IMPLICIT_C),
             ("tp", "#include <zlib_not_here.h>\nint main(void){return 0;}\n")]
    builds = [c_build.Build(k, p["raw_file_id"], p["include_dirs"]) for k, p in plans.items()]
    for tc in ("gcc11", "clang16"):
        compile_check.COMPILER_VERSIONS[tc] = "test"
    with c_build.header_mount(builds, store=str(store)) as vols:
        assert vols and vols[0][1] == config.C_HEADER_MOUNT
        got = compile_check.c_ladder(progs, plans, ("gcc11", "clang16"), vols)
    t = {pid: {tc: r["tier"] for tc, r in by.items()} for pid, by in got.items()}
    assert t["alone"] == {"gcc11": "ALONE", "clang16": "ALONE"}
    # memmem: GCC 11 accepts the implicit declaration. Phase 13 decision: Clang 16's last attempt at
    # ALONE adds config.C_PERMISSIVE_FLAGS, which accepts it too (before: ALONE_GNU), recorded as permissive
    assert t["gnu"] == {"gcc11": "ALONE", "clang16": "ALONE"}
    assert got["gnu"]["clang16"]["permissive"] == 1 and got["gnu"]["gcc11"]["permissive"] == 0
    assert got["alone"]["clang16"]["permissive"] == 0
    assert t["ok"] == {"gcc11": "WITH_HEADERS", "clang16": "WITH_HEADERS"}
    assert t["lib"] == {"gcc11": "WITH_HEADERS_COMPILE_ONLY", "clang16": "WITH_HEADERS_COMPILE_ONLY"}
    assert got["lib"]["gcc11"]["with_headers"] == 1
    assert t["main_missing"]["gcc11"] == "NONE"
    assert got["main_missing"]["gcc11"]["reason"] == "MISSING_PROJECT_HEADER"
    assert got["main_missing"]["gcc11"]["missing_header"] == "config.h"
    assert t["implicit"] == {"gcc11": "ALONE", "clang16": "ALONE"} and got["implicit"]["clang16"]["repaired"] == 1
    assert got["tp"]["clang16"]["reason"] == "MISSING_THIRD_PARTY_HEADER"


@needs_dynamic
def test_headers_are_read_only_in_the_sandbox(store):
    idx = fetch_headers.load_index(str(store))
    b = c_build.Build("ok", 302, idx["programs"]["302"]["include_dirs"])
    with c_build.header_mount([b], store=str(store)):
        r = sandbox.run(config.DYNAMIC_SANDBOX_IMAGE, ["sh", "-c", "cat /hdr/302/src/util.h >/dev/null && "
                        "! touch /hdr/302/src/new.h 2>/dev/null && ! touch /hdr/302/src/util.h 2>/dev/null && "
                        "ls /hdr/302/common /hdr/302/lib/x && test ! -e /hdr/302/other.c"],
                        {".keep": ""}, timeout=60, volumes=b.volumes)
    assert r.returncode == 0, r.stdout + r.stderr


def test_header_mount_refuses_a_changed_store(store):
    idx = fetch_headers.load_index(str(store))
    b = c_build.Build("ok", 302, idx["programs"]["302"]["include_dirs"])
    (store / f"o__proj/{SHA}/src/util.h").write_bytes(b"#define UTIL_ONE 99\n")
    with pytest.raises(SystemExit, match="does not match its SHA-256"):
        c_build.header_archive([b], str(store))
    with pytest.raises(SystemExit, match="include directories differ"):
        c_build.header_archive([c_build.Build("ok", 302, ["elsewhere"])], str(store))


# ================================================================ B. pillar rules and tool flags

def build_with(tiers, dirs=None, gnu=0, headers=0):
    b = c_build.Build("p", 9, dirs)
    for tc, tier in tiers.items():
        b.tiers[tc] = {"tier": tier, "gnu_source": gnu, "with_headers": headers}
    return b


@pytest.mark.parametrize("tier,uses", [
    ("ALONE", {"fuzz", "coverage", "klee", "cbmc", "function_list", "replay", "static"}),
    ("ALONE_GNU", {"fuzz", "coverage", "klee", "cbmc", "function_list", "replay", "static"}),
    ("WITH_HEADERS", {"fuzz", "coverage", "klee", "cbmc", "function_list", "replay", "static"}),
    ("WITH_HEADERS_COMPILE_ONLY", {"cbmc", "function_list", "static"}),
    ("NONE", {"static"}),
    (None, {"static"}),
])
def test_pillar_rules_per_tier(tier, uses):
    b = build_with({tc: tier for tc in config.C_TOOLCHAINS} if tier else {})
    assert {u for u in config.C_TIER_USES if b.allows(u)} == uses


def test_each_use_reads_its_own_toolchain_and_flags():
    b = build_with({"gcc11": "ALONE", "clang13": "WITH_HEADERS_COMPILE_ONLY", "clang16": "ALONE_GNU"}, dirs=["src", ""])
    b.tiers["clang16"]["gnu_source"] = 1
    b.tiers["clang13"]["with_headers"] = 1
    assert b.allows("cbmc") and not b.allows("klee") and b.allows("fuzz")
    assert b.flags("fuzz") == ["-D_GNU_SOURCE"] and b.flags("cbmc") == []
    assert b.flags("function_list") == ["-I", "/hdr/9/src", "-I", "/hdr/9"]
    assert b.flags("static") == ["-I", "/hdr/9/src", "-I", "/hdr/9"]          # static: headers whenever present
    assert run_cbmc_batch.cbmc_command(flags=["-D_GNU_SOURCE", "-I", "/hdr/9"])[-4:] == \
        ["-D", "_GNU_SOURCE", "-I", "/hdr/9"]


def set_tier(db, pid, tier, gnu=0, headers=0, dirs=None, toolchains=None):
    c = sqlite3.connect(str(db))
    for tc in toolchains or config.C_TOOLCHAINS:
        c.execute("INSERT OR REPLACE INTO c_build_tiers (program_id, toolchain, tier, gnu_source, with_headers, "
                  "repaired, links) VALUES (?,?,?,?,?,0,?)", (pid, tc, tier, gnu, headers, int(tier in config.C_LINK_TIERS)))
    c.execute("UPDATE filtered_files SET build_tier = ?, build_include_dirs = ? WHERE program_id = ?",
              (tier, json.dumps(dirs) if dirs else None, pid))
    c.commit()
    c.close()


def test_c_programs_per_use_and_analysis_set_columns(db):
    set_tier(db, "prog_000001", "WITH_HEADERS_COMPILE_ONLY")
    build_analysis_set.build(str(db))
    conn = config.connect(str(db), read_only=True)
    cb, refused, _ = fc.c_programs(conn, "cbmc")
    fz, frefused, _ = fc.c_programs(conn, "fuzz")
    assert "prog_000001" in dict(cb) and "prog_000001" in dict(frefused)
    assert "WITH_HEADERS_COMPILE_ONLY (clang16) does not allow fuzz" in dict(frefused)["prog_000001"]
    assert "prog_000003" in dict(refused)                                   # NONE: not even CBMC
    row = conn.execute("SELECT build_tier, build_tier_gcc11, build_tier_clang13, build_tier_clang16 FROM analysis_set "
                       "WHERE program_id = 'prog_000001'").fetchone()
    assert row == ("WITH_HEADERS_COMPILE_ONLY",) * 4
    assert conn.execute("SELECT build_tier FROM analysis_set WHERE language = 'Python'").fetchone()[0] is None


def test_klee_and_replays_refuse_tiers_that_do_not_link():
    b = build_with({tc: "WITH_HEADERS_COMPILE_ONLY" for tc in config.C_TOOLCHAINS})
    r = klee_runner.analyse_program("R", "p", "int f(void);", "main", [], build=b)
    assert r["status"] == "NOT_RUN" and "does not link" in r["error_text"]
    r = replay_cbmc.analyse_program("R", ("p", "", "main", {}, [], []), build=b)
    assert r["status"] == "HARNESS_ERROR" and r["reason"].startswith("NOT_LINKABLE")
    r = replay_klee.analyse_program("R", "p", "", "main", build=b)
    assert r["status"] == "NOT_REPLAYED" and r["reason"].startswith("NOT_LINKABLE")


def test_tools_pass_the_tier_flags_and_the_header_volume(monkeypatch, tmp_path):
    b = build_with({tc: "WITH_HEADERS" for tc in config.C_TOOLCHAINS}, dirs=["src"], gnu=1, headers=1)
    b.volumes = [("sbproj-x", config.C_HEADER_MOUNT)]
    seen = []

    def fake_run(image, argv, files, timeout, **kw):
        seen.append((argv, files.get("run.sh", ""), kw.get("volumes")))
        return sandbox.Result(0, "", "", False, 0.1, {})
    monkeypatch.setattr(sandbox, "run", fake_run)
    run_cbmc_batch.run_cbmc_once("int main(void){return 0;}", str(tmp_path / "x.xml"), build=b)
    run_cbmc_batch.list_functions("int f(void){return 0;}", build=b)
    klee_runner.run_klee("int main(void){return 0;}", str(tmp_path / "klee"), True, build=b)
    cbmc, ast, klee = seen[:3]
    assert cbmc[0][-4:] == ["-D", "_GNU_SOURCE", "-I", "/hdr/9/src"] and cbmc[2] == b.volumes
    assert "-D_GNU_SOURCE" in ast[0] and "/hdr/9/src" in ast[0] and ast[2] == b.volumes
    assert "clang -emit-llvm -c -g -O0 -Xclang -disable-O0-optnone -w -D_GNU_SOURCE -I /hdr/9/src prog.c" in klee[1]
    assert klee[2] == b.volumes
    assert "-D_GNU_SOURCE -I /hdr/9/src prog.c -o prog -lm" in replay_cbmc.run_script(0, b.flags("replay"))
    assert "-D_GNU_SOURCE -I /hdr/9/src prog.c -o prog -lm" in replay_klee.run_script([], b.flags("replay"))
    drv = run_dynamic.c_driver(5, b.flags("fuzz"))
    assert drv.count("-D_GNU_SOURCE -I /hdr/9/src") == 3                    # AFL++ object, link, coverage build


def test_dynamic_plan_marks_compile_only_programs_not_runnable(db):
    set_tier(db, "prog_000001", "WITH_HEADERS_COMPILE_ONLY")
    build_analysis_set.build(str(db))
    plan = {p[0]: p for p in run_dynamic.plan_programs(str(db), ("C",), None)}
    assert plan["prog_000001"][4] == "NOT_RUNNABLE" and "does not allow fuzz" in plan["prog_000001"][5]
    assert plan["prog_000002"][4] == "c"


def test_cppcheck_gets_include_flags_and_keeps_only_findings_in_the_credited_file(monkeypatch, tmp_path):
    b = build_with({tc: "WITH_HEADERS" for tc in config.C_TOOLCHAINS}, dirs=["src"], headers=1)
    b.program_id = "pX"
    calls = []

    @__import__("contextlib").contextmanager
    def fake_mount(builds, image=None, use=None, store=None):
        calls.append(("mount", [x.program_id for x in builds], use))
        yield [("sbproj-y", config.C_HEADER_MOUNT)]
    monkeypatch.setattr(c_build, "header_mount", fake_mount)
    xml = ('<?xml version="1.0"?><results version="2"><errors>'
           '<error id="bufferAccessOutOfBounds" severity="error" msg="m" cwe="788"><location file="src/pX.c" line="3"/></error>'
           '<error id="nullPointer" severity="error" msg="h" cwe="476"><location file="/hdr/9/src/util.h" line="1"/></error>'
           '</errors></results>').encode()

    def fake_script(image, script, files, timeout, outputs=(), env=None, executables=(), volumes=(), limits=None):
        calls.append(("run", sorted(files), files.get("flags/pX.sh"), volumes, "\"$@\" \"$f\"" in script))
        out = {}
        if "flawfinder" in script:
            out = {"out/Cppcheck/pX.xml": xml, "out/Cppcheck/pX.rc": b"0", "out/Flawfinder/pX.csv": b"File,Line\n",
                   "out/Flawfinder/pX.rc": b"0"}
        return sandbox.Result(0, "", "", False, 0.1, out)
    monkeypatch.setattr(sandbox, "run_script", fake_script)
    rules = tmp_path / "r.yml"
    rules.write_text("rules: []\n")
    tools_c = {"Semgrep": {"rule_files": {c: str(rules) for c in config.SEMGREP_CONFIGS}}}
    raw = tmp_path / "raw"
    records, _ = run_static.run_c_sandbox([("pX", "int main(void){return 0;}")], tools_c, str(raw), builds={"pX": b})
    assert calls[0] == ("mount", ["pX"], "static")
    run_call = calls[1]
    assert "flags/pX.sh" in run_call[1] and run_call[2] == "set -- -I /hdr/9/src\n" and run_call[4]
    assert run_call[3] == [("sbproj-y", config.C_HEADER_MOUNT)]
    found = records[("pX", "Cppcheck")]["findings"]
    assert [f["rule_id"] for f in found] == ["bufferAccessOutOfBounds"]       # the header's finding is left out
    # Semgrep and CodeQL never get the headers
    assert all(c[2] is None for c in calls[2:] if c[0] == "run")


# ================================================================ B. compile_check writes the tiers

def test_compile_check_stores_tiers_per_toolchain_and_the_reference_tier(db, tmp_path, monkeypatch, store):
    monkeypatch.setattr(config, "RESULTS_DIR", str(tmp_path / "results"))
    conn = sqlite3.connect(str(db))
    rid = conn.execute("SELECT raw_file_id FROM filtered_files WHERE program_id = 'prog_000001'").fetchone()[0]
    conn.close()
    idx = json.loads((store / "index.json").read_text())
    idx["programs"][str(rid)] = dict(idx["programs"]["302"])                  # prog_000001 uses 302's headers
    (store / "index.json").write_text(json.dumps(idx))

    def fake_ladder(c_rows, plans, toolchains, volumes=()):
        assert "prog_000001" in plans and plans["prog_000001"]["include_dirs"] == idx["programs"]["302"]["include_dirs"]
        out = {}
        for pid, _ in c_rows:
            tier = "WITH_HEADERS" if pid == "prog_000001" else "NONE"
            out[pid] = {tc: {"tier": tier, "gnu_source": 0, "with_headers": int(tier == "WITH_HEADERS"), "repaired": 0,
                             "links": int(tier != "NONE"), "reason": None if tier != "NONE" else "OTHER_ERROR",
                             "missing_header": None, "error_text": None, "attempts": "[]", "compiler_version": "v"}
                        for tc in toolchains}
        return out
    monkeypatch.setattr(compile_check, "c_ladder", fake_ladder)
    monkeypatch.setattr(compile_check, "preflight", lambda image=None, interpreters=True: None)
    monkeypatch.setattr(compile_check, "preflight_c", lambda toolchains: None)
    monkeypatch.setattr(compile_check, "check_batch", lambda items, image=None: (
        {k: 0 for k, _, _ in items}, {}))
    compile_check.JS_SOURCE_TYPE.update({pid: "module" for pid in ("prog_000006", "prog_000010")})

    @__import__("contextlib").contextmanager
    def no_docker(builds, image=None, use=None, store=None):
        yield [("sbproj-z", config.C_HEADER_MOUNT)]
    monkeypatch.setattr(c_build, "header_mount", no_docker)
    monkeypatch.setattr(sandbox, "report_budget", lambda name: {"ok": True})
    rc = compile_check.run_compile_checks(str(db), recompute=True, header_store=str(store))
    assert rc == 0
    conn = sqlite3.connect(str(db))
    assert conn.execute("SELECT COUNT(*) FROM c_build_tiers WHERE program_id = 'prog_000001'").fetchone()[0] == 3
    tier, reason, dirs, n, cs = conn.execute("SELECT build_tier, build_reason, build_include_dirs, build_headers, "
                                             "compile_status FROM filtered_files WHERE program_id = 'prog_000001'"
                                             ).fetchone()
    assert (tier, reason, json.loads(dirs), n, cs) == ("WITH_HEADERS", None, idx["programs"]["302"]["include_dirs"],
                                                       len(idx["programs"]["302"]["headers"]), "COMPILED")
    assert conn.execute("SELECT build_tier, compile_status FROM filtered_files WHERE program_id = 'prog_000003'"
                        ).fetchone() == ("NONE", "COMPILE_FAIL")
    conn.close()
    [stamp] = os.listdir(tmp_path / "results" / "compile_check")
    rec = json.load(open(tmp_path / "results" / "compile_check" / stamp / "recompute.json"))
    assert rec["per_file"]["prog_000001"]["build_tiers"] == {tc: "WITH_HEADERS" for tc in config.C_TOOLCHAINS}


def test_compile_check_refuses_a_missing_store_unless_no_headers(full_db, tmp_path, monkeypatch):
    monkeypatch.setattr(compile_check, "preflight", lambda image=None, interpreters=True: None)
    monkeypatch.setattr(compile_check, "preflight_c", lambda toolchains: None)
    with pytest.raises(SystemExit, match="has no index.json"):
        compile_check.run_compile_checks(str(full_db), recompute=True, header_store=str(tmp_path / "nowhere"))


def test_migrate_adds_the_build_columns_and_table(tmp_path):
    import migrate
    path = tmp_path / "old.db"
    c = sqlite3.connect(path)
    c.executescript(open(os.path.join(config.SCRIPTS_DIR, "schema.sql")).read())
    c.execute("DROP TABLE c_build_tiers")
    for col in ("build_tier", "build_reason", "build_include_dirs", "build_headers"):
        c.execute(f"ALTER TABLE filtered_files DROP COLUMN {col}")
    for col in ("build_tiers", "build_tier"):
        c.execute(f"ALTER TABLE pillar_matrix DROP COLUMN {col}")
    c.commit()
    c.close()
    report = migrate.migrate(str(path))
    assert "created table c_build_tiers" in report
    for col in ("filtered_files.build_tier TEXT", "filtered_files.build_include_dirs TEXT",
                "filtered_files.build_headers INTEGER", "pillar_matrix.build_tier TEXT", "pillar_matrix.build_tiers TEXT"):
        assert f"added column {col}" in report


# ================================================================ B. matrix and metrics per tier

def test_metrics_count_tiers_and_repeat_c_results_for_alone_tiers():
    import compute_headline_metrics as chm
    base = {"language": "C", "model": "copilot", "static_state": "FLAGGED", "dynamic_state": "NOT_FLAGGED",
            "dynamic_state_incl_functions": "NOT_FLAGGED",      # matrix column since Phase 13 A
            "formal_state": "NOT_FLAGGED", "formal_state_incl_functions": "NOT_FLAGGED", "dynamic_exec_status": "NO_CRASH",
            "cbmc_status": "UNSAT_BOUNDED", "cbmc_entry": "main", "line_coverage_pct": 90.0, "branch_coverage_pct": 50.0,
            "edge_coverage_pct": 10.0, "static_flagged": 1}
    for sfx in ("", "_incl_functions"):
        base.update({f"cell_label{sfx}": "STATIC_ONLY", f"classification{sfx}": "STATIC_ONLY",
                     f"pillars_flagged{sfx}": 1, f"cwe_family_agreement_status{sfx}": "FEWER_THAN_TWO_FLAGGED"})
    rows = []
    for i, tier in enumerate(["ALONE", "ALONE_GNU", "WITH_HEADERS", "WITH_HEADERS_COMPILE_ONLY"]):
        rows.append(dict(base, program_id=f"p{i}", build_tier=tier,
                         build_tiers=json.dumps({tc: tier for tc in config.C_TOOLCHAINS})))
    out = chm.compute(rows)["C"]
    assert out["build_tiers"]["reference"] == {"ALONE": 1, "ALONE_GNU": 1, "WITH_HEADERS": 1,
                                               "WITH_HEADERS_COMPILE_ONLY": 1}
    sb = out["sensitivity_build_tiers"]
    assert sb["tiers"] == ["ALONE", "ALONE_GNU"] and sb["programs"] == 2 and sb["programs_left_out"] == 2
    assert sb["block"]["programs"] == 2


def test_docs_say_projects_are_never_built():
    readme = " ".join(open(os.path.join(config.REPO_ROOT, "README.md")).read().split())
    assert "only the one credited file is compiled" in readme.lower()
    assert "fetch_headers.py fetch" in readme and "fetch_headers.py unpack" in readme
    plan = open(os.path.join(config.REPO_ROOT, "FIX_PLAN.md")).read()
    assert "## Phase 12" in plan


# ================================================================ C. JavaScript CommonJS

JS_FIX = os.path.join(config.REPO_ROOT, "tests", "fixtures", "javascript")
ESLINT = os.path.join(config.REPO_ROOT, "node_modules", ".bin", "eslint")
NODE = shutil.which("node")
needs_eslint = pytest.mark.skipif(not (os.path.isfile(ESLINT) and NODE), reason="ESLint (npm ci) or node missing")
JS_P12 = {"commonjs_return.js": "commonjs", "typescript_annotations.js": None, "es_module.js": "module",
          "script_with.js": "commonjs"}


def test_modes_are_module_then_commonjs_then_script():
    src = open(config.JS_PARSE_FILE).read()
    assert 'JS_SOURCE_TYPES = ["module", "commonjs", "script"]' in src
    assert config.JS_SOURCE_TYPES == ("module", "commonjs", "script")


@needs_eslint
@pytest.mark.parametrize("name", sorted(JS_P12))
def test_eslint_and_syntax_check_agree_on_commonjs(tmp_path, name):
    text = open(os.path.join(JS_FIX, name)).read()
    src = tmp_path / "src" / "p1.js"
    src.parent.mkdir()
    src.write_text(text)
    (tmp_path / "raw" / "ESLint").mkdir(parents=True)
    rec = run_static.run_eslint(ESLINT, "p1", str(src), str(tmp_path / "raw"), 120)
    assert rec["js_source_type"] == JS_P12[name]
    r = subprocess.run([NODE, config.JS_SYNTAX_CHECK_FILE, str(src)], capture_output=True, text=True, timeout=60)
    assert json.loads(r.stdout)["source_type"] == JS_P12[name]
    if JS_P12[name] is None:
        # the ERROR keeps every mode's parser message (stored as static_tool_runs.error_text)
        assert rec["status"] == "ERROR"
        for mode in config.JS_SOURCE_TYPES:
            assert re.search(rf"{mode}: line \d+: Parsing error", rec["error"]), rec["error"]
        assert run_static.ensure_error_text("ESLint", dict(rec))["error"] == rec["error"]


@needs_dynamic
def test_compile_check_in_the_sandbox_parses_commonjs():
    compile_check.JS_SOURCE_TYPE.clear()
    got = compile_check.statuses([(n, "JavaScript", open(os.path.join(JS_FIX, n)).read()) for n in sorted(JS_P12)])
    for name, mode in JS_P12.items():
        assert got[name] == (("SYNTAX_OK", None, mode) if mode else (config.SYNTAX_FAIL, None, None)), name
