"""Phase 13 D: --sample N --seed S, N random programs per language, the same in every step."""
import json
import random

import pytest

import build_analysis_set
import config
import run_dynamic
import run_pipeline
import run_scope
import run_static

STEP_SCRIPTS = ("run_static", "run_cbmc_batch", "klee_runner", "replay_cbmc", "replay_klee", "klee_seed_prep",
                "run_dynamic", "run_llm_review")


@pytest.fixture
def set_db(full_db):
    build_analysis_set.build(str(full_db))
    return full_db


def every(db):
    conn = config.connect(str(db), read_only=True)
    out = {}
    for lang, pid in conn.execute(f"SELECT language, program_id FROM {config.ANALYSIS_SET} ORDER BY program_id"):
        out.setdefault(lang, []).append(pid)
    conn.close()
    return out


def sample_of(db, n, seed):
    conn = config.connect(str(db), read_only=True)
    try:
        return run_scope.scope_ids(conn, run_scope.Sample(n, seed))
    finally:
        conn.close()


def test_sample_is_random_per_language_and_reproducible(set_db):
    all_ids = every(set_db)
    got = sample_of(set_db, 2, 7)
    assert set(got) == set(all_ids)
    for lang, ids in got.items():
        assert ids == sorted(ids) and len(ids) == min(2, len(all_ids[lang])) and set(ids) <= set(all_ids[lang])
        # the documented rule, so the same programs can be drawn on any machine
        assert ids == sorted(random.Random(f"7:{lang}").sample(sorted(all_ids[lang]), min(2, len(all_ids[lang]))))
    assert sample_of(set_db, 2, 7) == got
    big = max(all_ids, key=lambda l: len(all_ids[l]))
    assert len(all_ids[big]) > 2, "fixture needs a language with more than two programs"
    seeds = {tuple(sample_of(set_db, 2, s)[big]) for s in range(20)}
    assert len(seeds) > 1                                        # the seed changes the sample
    assert any(list(s) != all_ids[big][:2] for s in seeds)       # not simply the first N
    assert sample_of(set_db, 10_000, 1) == {l: sorted(v) for l, v in all_ids.items()}


def test_sample_is_a_limit_for_every_completeness_check():
    s = run_scope.Sample(5, 3)
    assert s == 5 and s is not None and isinstance(s, int) and s.seed == 3
    assert json.dumps({"limit": s}) == '{"limit": 5}'
    assert run_scope.describe(s) == {"kind": "sample", "n": 5, "seed": 3}
    assert run_scope.describe(5) == {"kind": "first", "n": 5} and run_scope.describe(None) == {"kind": "all"}
    assert run_scope.args_of(s) == ["--sample", "5", "--seed", "3"] and run_scope.args_of(5) == ["--limit", "5"]
    full, reasons, _ = run_pipeline.full_run_record(run_pipeline.STAGES, s, "OK", "R")
    assert not full and "limited run (--sample 5 --seed 3)" in reasons


@pytest.mark.parametrize("argv,msg", [(["--sample", "3"], "--sample needs --seed"),
                                      (["--seed", "3"], "--seed is only used with --sample"),
                                      (["--sample", "3", "--seed", "1", "--limit", "2"], "not both"),
                                      (["--sample", "0", "--seed", "1"], "at least 1")])
def test_bad_sample_arguments_are_refused(argv, msg, capsys):
    with pytest.raises(SystemExit):
        run_pipeline.main(["--db", "/nonexistent.db"] + argv)
    assert msg in capsys.readouterr().err


def test_continue_run_refuses_a_sample(capsys):
    with pytest.raises(SystemExit):
        run_pipeline.main(["--continue-run", "R", "--stage", "dynamic", "--sample", "2", "--seed", "1"])
    assert "--continue-run takes --stage" in capsys.readouterr().err


def test_pipeline_passes_the_same_sample_to_every_step():
    s = run_scope.Sample(4, 11)
    seen = set()
    for stage in ("static", "formal", "dynamic", "probe"):
        for script, args in run_pipeline.steps_for(stage, "R", s):
            if script[:-3] in STEP_SCRIPTS:
                seen.add(script[:-3])
                assert args[args.index("--sample") + 1] == "4" and args[args.index("--seed") + 1] == "11", script
                assert "--limit" not in args
    assert seen == set(STEP_SCRIPTS)
    for name in STEP_SCRIPTS:
        text = open(f"{config.SCRIPTS_DIR}/{name}.py").read()
        assert "run_scope.add_arguments(ap)" in text and "a.limit = run_scope.from_args(a, ap)" in text, name


def test_static_and_dynamic_take_the_same_sampled_programs(set_db):
    s = run_scope.Sample(2, 5)
    want = sample_of(set_db, 2, 5)
    static = run_static.load_programs(str(set_db), s)
    assert {(lang, pid) for pid, lang, _ in static} == {(l, p) for l, ids in want.items() for p in ids}
    langs = [l for l in ("C", "Python") if l in want]
    plan = run_dynamic.plan_programs(str(set_db), langs, s)
    assert sorted(p[0] for p in plan) == sorted(p for l in langs for p in want[l])


def test_scope_composition_and_gaps(set_db):
    conn = config.connect(str(set_db), read_only=True)
    full = run_scope.composition(conn)
    ids = run_scope.scope_ids(conn, run_scope.Sample(1, 2))
    comp = run_scope.composition(conn, ids)
    conn.close()
    assert {l: r["programs"] for l, r in full.items()} == {l: len(v) for l, v in every(set_db).items()}
    assert all(r["programs"] == 1 for r in comp.values())
    assert run_scope.coverage_gaps(full, full) == []
    full2 = json.loads(json.dumps(full))
    lang = next(iter(full2))
    full2[lang]["batches"]["batch_9"] = 3
    assert f"{lang}: no program of batch_9 (3 in the analysis set)" in run_scope.coverage_gaps(comp, full2)
    if "C" in full2 and full2["C"]["tiers"]:
        tc = next(iter(full2["C"]["tiers"]))
        full2["C"]["tiers"][tc]["ALONE_GNU"] = 1
        assert f"C: no program at tier ALONE_GNU for {tc} (1 in the analysis set)" in \
            run_scope.coverage_gaps(comp, full2)


def test_jobs_become_the_workers_of_the_parallel_steps():
    parallel = {"run_cbmc_batch.py", "klee_runner.py", "replay_cbmc.py", "replay_klee.py", "run_dynamic.py"}
    seen = set()
    for stage in ("static", "formal", "dynamic", "matrix", "probe"):
        for script, args in run_pipeline.steps_for(stage, "R", None, jobs=4):
            if script in parallel:
                seen.add(script)
                assert args[args.index("--workers") + 1] == "4", script
            else:
                assert "--workers" not in args, script                  # static keeps its own
    assert seen == parallel
    assert all(args[args.index("--workers") + 1] == "1"
               for stage in ("formal", "dynamic") for script, args in run_pipeline.steps_for(stage, "R", None)
               if script in parallel)                                   # default 1


@pytest.mark.parametrize("jobs", ["0", str(config.PIPELINE_MAX_JOBS + 1)])
def test_jobs_out_of_range_are_refused(jobs, capsys):
    with pytest.raises(SystemExit):
        run_pipeline.main(["--db", "/nonexistent.db", "--jobs", jobs])
    assert "--jobs must be between 1" in capsys.readouterr().err
