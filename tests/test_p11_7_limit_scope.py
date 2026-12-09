"""Phase 11.7: --limit N means the first N programs of the analysis set PER LANGUAGE, the same
programs in every step.

Trial run: CBMC took the first N runnable programs, other steps the first N by id over all
languages: few complete matrix rows, static covered only C.
"""
import sqlite3

import pytest

import build_analysis_set
import config
import formal_common as fc
import klee_runner
import klee_seed_prep
import replay_cbmc
import replay_klee
import run_cbmc_batch
import run_dynamic
import run_scope
import run_static


@pytest.fixture
def set_db(full_db):
    build_analysis_set.build(str(full_db))
    return full_db


def scope_of(db, n):
    conn = config.connect(str(db), read_only=True)
    out = run_scope.limited_ids(conn, n)
    conn.close()
    return out


def test_scope_is_first_n_per_language(set_db):
    conn = config.connect(str(set_db), read_only=True)
    every = {}
    for lang, pid in conn.execute(f"SELECT language, program_id FROM {config.ANALYSIS_SET} ORDER BY program_id"):
        every.setdefault(lang, []).append(pid)
    conn.close()
    assert len(every) >= 2, "fixture must hold more than one language"
    got = scope_of(set_db, 2)
    assert got == {lang: ids[:2] for lang, ids in every.items()}
    assert scope_of(set_db, None) is None
    with pytest.raises(ValueError):
        scope_of(set_db, 0)


def test_static_and_dynamic_take_the_same_programs(set_db):
    want = scope_of(set_db, 2)
    static = run_static.load_programs(str(set_db), 2)
    assert {(lang, pid) for pid, lang, _ in static} == {(l, p) for l, ids in want.items() for p in ids}
    langs = [l for l in ("C", "Python") if l in want]
    plan = run_dynamic.plan_programs(str(set_db), langs, 2)
    assert sorted(p[0] for p in plan) == sorted(p for l in langs for p in want[l])


def test_cbmc_keeps_non_runnable_programs_of_the_scope(set_db):
    want = scope_of(set_db, 3).get("C", [])
    runnable, others = run_cbmc_batch.load_programs(str(set_db), 3)
    assert sorted([p for p, _ in runnable] + [p for p, _ in others]) == sorted(want)
    conn = config.connect(str(set_db), read_only=True)
    first_runnable = [p for p, _ in fc.runnable_sources(conn)][:3]
    conn.close()
    # the old rule (first N runnable) would differ whenever a non-runnable program comes early
    assert set(p for p, _ in runnable) <= set(first_runnable) | set(want)


def test_formal_follow_up_steps_use_the_scope(set_db, tmp_path, monkeypatch):
    """KLEE, both replays and seed preparation read formal_results: with --limit they keep the
    scope's programs, not the first N rows of formal_results."""
    conn = config.connect(str(set_db), read_only=True)
    runnable = [p for p, _ in fc.runnable_sources(conn)]
    conn.close()
    if len(runnable) < 2:
        pytest.skip("fixture has fewer than two runnable C programs")
    c = sqlite3.connect(set_db)
    cols = {r[1] for r in c.execute("PRAGMA table_info(formal_results)")}
    if not {"run_id", "cbmc_entry"} <= cols:
        pytest.skip("formal_results lacks Phase 9 columns in the fixture schema")
    for pid in runnable:
        c.execute("INSERT INTO formal_results (program_id, run_id, cbmc_status, cbmc_entry, klee_entry) "
                  "VALUES (?, 'R1', 'SAT', 'main', 'main')", (pid,))
    c.commit()
    c.close()
    want = set(scope_of(set_db, 1)["C"])
    assert {p[0] for p in klee_runner.load(str(set_db), 1)[1]} <= want
    assert {p[0] for p in replay_klee.load(str(set_db), 1)[1]} <= want
    assert {p[0] for p in replay_cbmc.load(str(set_db), 1)[1]} <= want


def test_pipeline_passes_the_same_limit_to_every_step():
    import run_pipeline
    for stage in ("static", "formal", "dynamic", "probe"):
        for script, args in run_pipeline.steps_for(stage, "R", 5):
            if script in ("run_static.py", "run_cbmc_batch.py", "klee_runner.py", "replay_cbmc.py", "replay_klee.py",
                          "klee_seed_prep.py", "run_dynamic.py", "run_llm_review.py"):
                assert args[args.index("--limit") + 1] == "5", script
    for name in ("run_static", "run_cbmc_batch", "klee_runner", "replay_cbmc", "replay_klee", "klee_seed_prep",
                 "run_dynamic", "run_llm_review"):
        text = open(f"{config.SCRIPTS_DIR}/{name}.py").read()
        assert "run_scope." in text, name
        assert "rows[:limit]" not in text and "rows[:a.limit]" not in text and "todo[:limit]" not in text, name
