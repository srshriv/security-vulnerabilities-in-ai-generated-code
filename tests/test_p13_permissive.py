"""Phase 13 decision: clang 16's permissive options as the very last resort, after every tier.

-Wno-error=implicit-function-declaration, -Wno-error=int-conversion and
-Wno-error=incompatible-function-pointer-types (config.C_PERMISSIVE_FLAGS), clang16 only. The
need is recorded per program and toolchain (c_build_tiers.permissive), counted in the tier
summaries, carried into every tool's flags, and the sensitivity results leave those programs out.
"""
import json
import sqlite3

import pytest

import c_build
import compile_check
import compute_headline_metrics as chm
import build_pillar_matrix as bpm
import config
import sandbox

DYN_OK, DYN_REASON = sandbox.check(config.DYNAMIC_SANDBOX_IMAGE)
needs_dynamic = pytest.mark.skipif(not DYN_OK, reason=f"dynamic sandbox unavailable: {DYN_REASON}")
PERM = list(config.C_PERMISSIVE_FLAGS)


def test_the_options_and_toolchain_are_the_decided_ones():
    assert config.C_PERMISSIVE_FLAGS == ("-Wno-error=implicit-function-declaration", "-Wno-error=int-conversion",
                                         "-Wno-error=incompatible-function-pointer-types")
    assert config.C_PERMISSIVE_TOOLCHAINS == ("clang16",)


def test_permissive_attempts_come_after_every_ordinary_tier():
    steps = c_build.attempts(True, ("orig", "repaired"), permissive=True)
    plain = c_build.attempts(True, ("orig", "repaired"))
    n = len(plain)
    assert [a[:5] for a in steps[:n]] == [a[:5] for a in plain] and not any(a[5] for a in steps[:n])
    assert [a[:5] for a in steps[n:]] == [a[:5] for a in plain] and all(a[5] for a in steps[n:])
    assert [a[0] for a in steps[n:]][:2] == ["ALONE", "ALONE"] and steps[n - 1][0] == "WITH_HEADERS_COMPILE_ONLY"
    assert not any(a[5] for a in c_build.attempts(True, ("orig",)))           # other toolchains: unchanged


def test_ladder_script_adds_the_options_only_to_permissive_attempts():
    s = c_build.ladder_script("clang", [("p1", {"orig": "src/p1.c"}, None, ("orig",))], permissive=True)
    line = [ln for ln in s.splitlines() if ln.startswith("attempt p1_0")][0]
    parts = line.split(" || ")
    assert parts[:4] == ["attempt p1_0 src/p1.c link", "attempt p1_1 src/p1.c link -D_GNU_SOURCE",
                         "attempt p1_2 src/p1.c compile", "attempt p1_3 src/p1.c compile -D_GNU_SOURCE"]
    assert parts[4] == "attempt p1_4 src/p1.c link " + " ".join(PERM)
    assert parts[5] == "attempt p1_5 src/p1.c link -D_GNU_SOURCE " + " ".join(PERM)
    assert all("Wno-error" not in p for p in parts[:4])
    assert "Wno-error" not in c_build.ladder_script("gcc", [("p1", {"orig": "src/p1.c"}, None, ("orig",))])


def files_for(rcs):
    return {f"res/k_{i}.rc": f"{rc}\n".encode() for i, rc in enumerate(rcs)}


def test_interpret_records_the_permissive_attempt():
    # without headers: ALONE, ALONE_GNU, COMPILE_ONLY x2, then the same four with the options
    row = c_build.interpret("k", files_for([1, 1, 1, 1, 0]), False, ("orig",), permissive=True)
    assert row["tier"] == "ALONE" and row["permissive"] == 1 and row["gnu_source"] == 0
    assert json.loads(row["attempts"])[4]["permissive"] is True
    row = c_build.interpret("k", files_for([0]), False, ("orig",), permissive=True)
    assert row["tier"] == "ALONE" and row["permissive"] == 0
    row = c_build.interpret("k", files_for([1, 0]), False, ("orig",), permissive=True)
    assert row["tier"] == "ALONE_GNU" and row["permissive"] == 0
    # a clean compile-only build wins over a permissive ALONE build
    row = c_build.interpret("k", files_for([1, 1, 0]), False, ("orig",), permissive=True)
    assert row["tier"] == "WITH_HEADERS_COMPILE_ONLY" and row["permissive"] == 0
    row = c_build.interpret("k", files_for([1] * 8), False, ("orig",), permissive=True)
    assert row["tier"] == "NONE" and row["permissive"] == 0


def test_only_clang16_gets_the_permissive_ladder(monkeypatch):
    scripts = {}

    def run_script(image, script, files, timeout, outputs=(), **kw):
        scripts[script.split("CC=")[1].split("\n")[0]] = script
        return sandbox.Result(0, "", "", False, 1.0, {})
    monkeypatch.setattr(sandbox, "run_script", run_script)
    for tc in ("gcc11", "clang16"):
        compile_check._ladder_batch(tc, [("p1", "int main(void){return 0;}\n")], {}, ())
    assert "Wno-error" not in scripts["gcc"] and " ".join(PERM) in scripts["clang"]


def test_source_choice_prefers_no_permissive_options_at_the_same_tier():
    def r(tier, perm=0):
        return {"tier": tier, "permissive": perm}
    assert compile_check.choose_source({"gcc11": {"orig": r("ALONE"), "repaired": r("ALONE")},
                                        "clang16": {"orig": r("ALONE", 1), "repaired": r("ALONE")}}) == "repaired"
    # a clean build at any tier wins over a permissive one at an earlier tier
    assert compile_check.choose_source({"clang16": {"orig": r("ALONE", 1), "repaired": r("ALONE_GNU")}}) == "repaired"
    assert compile_check.choose_source({"clang16": {"orig": r("ALONE_GNU"), "repaired": r("ALONE", 1)}}) == "orig"
    assert compile_check.choose_source({"clang16": {"orig": r("ALONE"), "repaired": r("ALONE", 1)}}) == "orig"


def test_tools_compiling_with_the_tier_get_the_options():
    b = c_build.Build("p", 1, None, tiers={"clang16": {"tier": "ALONE", "permissive": 1, "gnu_source": 0},
                                           "gcc11": {"tier": "ALONE", "permissive": 0}})
    assert b.flags("fuzz") == PERM and b.flags("coverage") == PERM        # clang16 tiers
    assert b.flags("replay") == [] and b.flags("cbmc") == []               # gcc11 tiers
    assert b.permissive("clang16") and not b.permissive("gcc11")
    assert c_build.permissive_count([b, c_build.alone("q")], "clang16") == 1


def test_write_tiers_stores_the_flag(tmp_path):
    db = tmp_path / "t.db"
    conn = sqlite3.connect(db)
    conn.executescript(open(f"{config.SCRIPTS_DIR}/schema.sql").read())
    conn.execute("INSERT INTO filtered_files (program_id, language) VALUES ('p1', 'C')")
    row = {"tier": "ALONE", "gnu_source": 0, "with_headers": 0, "repaired": 0, "links": 1, "reason": None,
           "missing_header": None, "error_text": None, "attempts": "[]", "compiler_version": "x"}
    compile_check.write_tiers(conn, {"p1": {"gcc11": dict(row, permissive=0), "clang16": dict(row, permissive=1)}},
                              {}, ("gcc11", "clang16"))
    got = dict(conn.execute("SELECT toolchain, permissive FROM c_build_tiers WHERE program_id='p1'"))
    assert got == {"gcc11": 0, "clang16": 1}
    builds = c_build.load(conn)
    assert builds["p1"].permissive("clang16") and builds["p1"].flags("fuzz") == PERM


def mrow(pid, tier, perm):
    return {"program_id": pid, "language": "C", "build_tier": tier,
            "build_tiers": json.dumps({tc: tier for tc in config.C_TOOLCHAINS}),
            "build_permissive": json.dumps(["clang16"] if perm else [])}


def test_tier_summaries_count_and_sensitivity_leaves_out(monkeypatch):
    monkeypatch.setattr(chm, "language_block", lambda rows, lang: sorted(r["program_id"] for r in rows))
    rows = [mrow("a", "ALONE", 0), mrow("b", "ALONE", 1), mrow("c", "ALONE_GNU", 1), mrow("d", "WITH_HEADERS", 0)]
    assert bpm.c_tier_counts(rows)["permissive"] == {"clang16": 2}
    assert chm.c_build_tiers(rows)["permissive"] == {"clang16": 2}
    assert chm.needs_permissive(rows[1]) and not chm.needs_permissive(rows[0])
    sb = chm.sensitivity_block(rows)
    assert sb["programs"] == 1 and sb["programs_left_out"] == 3 and sb["programs_left_out_permissive"] == 2
    assert sb["block"] == ["a"]
    assert "build_permissive" in bpm.MATRIX_COLUMNS


@needs_dynamic
def test_real_clang16_needs_the_options_where_gcc11_only_warns():
    progs = [("implicit_fn", "int main(void) { return abs(-1) - 1 + undeclared_fn(); }\nint undeclared_fn(void){return 0;}\n"),
             ("int_conv", "int main(void) { int *p = 5; (void)p; return 0; }\n"),
             ("fptr", "void f(int x) { (void)x; }\nvoid g(void (*h)(char *)) { (void)h; }\n"
                      "int main(void) { g(f); return 0; }\n"),
             ("clean", "int main(void) { return 0; }\n")]
    for tc in ("gcc11", "clang16"):
        compile_check.COMPILER_VERSIONS[tc] = "test"
    got = compile_check.c_ladder(progs, {}, ("gcc11", "clang16"), ())
    for pid in ("int_conv", "fptr"):
        assert got[pid]["gcc11"]["tier"] == "ALONE" and got[pid]["gcc11"]["permissive"] == 0, pid
        assert got[pid]["clang16"]["tier"] == "ALONE" and got[pid]["clang16"]["permissive"] == 1, pid
    assert got["implicit_fn"]["clang16"]["tier"] == "ALONE"
    assert got["clean"]["clang16"]["permissive"] == 0
