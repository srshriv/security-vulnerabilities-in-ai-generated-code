#!/usr/bin/env python3
"""
run_scope.py - which programs a --limit N run covers (FIX_PLAN Phase 11.7).

--limit N means the first N programs of the analysis set PER LANGUAGE, ordered by
program_id, and the same programs in every step (static, CBMC, KLEE, replays, seed
preparation, dynamic, LLM review). A step that cannot run a program of the scope records it
as it records any program it cannot run (for example CBMC: NOT_RUN for C programs whose
build tier does not compile); it never takes another program instead.

Trial run 20261209T131643Z: CBMC took the first N runnable programs and the other steps the
first N by id over all languages, so a limited run had few complete matrix rows and static
covered only C.

--sample N --seed S (Phase 13 D) takes N programs per language at random instead of the first
N, so a trial covers both collection batches and every build tier: per language, the
analysis set's program_ids in order, then random.Random(f"{S}:{language}").sample(ids, N)
(all of them when there are fewer). The same N, S and analysis set give the same programs on
any machine and in every step. A sample is a limited run like --limit: run_scope.from_args
returns a Sample, an int equal to N that carries the seed, so every check that a run is
limited (limit is not None, limit_n columns, "full_run": false) treats it the same way.
"""
import random

import config
import formal_common as fc


class Sample(int):
    """--sample N --seed S: an int equal to N (a limit for every completeness check) with .seed."""

    def __new__(cls, n, seed):
        obj = super().__new__(cls, n)
        obj.seed = int(seed)
        return obj

    def __reduce__(self):
        return (Sample, (int(self), self.seed))


def add_arguments(ap):
    """--sample N --seed S on a step's parser (next to its --limit)."""
    ap.add_argument("--sample", type=int, default=None,
                    help="N random programs per language of the analysis set (with --seed; run_scope.py)")
    ap.add_argument("--seed", type=int, default=None, help="seed of --sample")


def from_args(a, ap=None):
    """The scope of parsed arguments: None, the --limit int, or a Sample. Refuses --sample with
    --limit, --sample without --seed, --seed without --sample and N below 1."""
    sample, seed = getattr(a, "sample", None), getattr(a, "seed", None)
    err = (ap.error if ap is not None else _raise)
    if sample is None:
        if seed is not None:
            err("--seed is only used with --sample")
        return a.limit
    if a.limit is not None:
        err("give either --limit or --sample, not both")
    if seed is None:
        err("--sample needs --seed")
    if sample < 1:
        err("--sample must be at least 1")
    return Sample(sample, seed)


def _raise(msg):
    raise ValueError(msg)


def args_of(limit):
    """Command-line arguments that give a step this scope."""
    if limit is None:
        return []
    if isinstance(limit, Sample):
        return ["--sample", str(int(limit)), "--seed", str(limit.seed)]
    return ["--limit", str(limit)]


def describe(limit):
    """JSON record of a scope for manifests."""
    if limit is None:
        return {"kind": "all"}
    if isinstance(limit, Sample):
        return {"kind": "sample", "n": int(limit), "seed": limit.seed}
    return {"kind": "first", "n": int(limit)}


def text(limit):
    if isinstance(limit, Sample):
        return f"--sample {int(limit)} --seed {limit.seed}"
    return f"--limit {limit}"


def sampled_ids(conn, n, seed):
    """{language: [program_id, ...]} of a --sample N --seed S run, each list in program_id order."""
    fc.require_view(conn, config.ANALYSIS_SET)
    by_lang = {}
    for lang, pid in conn.execute(f"SELECT language, program_id FROM {config.ANALYSIS_SET} "
                                  f"ORDER BY language, program_id"):
        by_lang.setdefault(lang, []).append(pid)
    return {lang: sorted(random.Random(f"{seed}:{lang}").sample(ids, min(n, len(ids))))
            for lang, ids in by_lang.items()}


def composition(conn, ids=None):
    """{language: {"programs", "batches": {batch_N: n}, "tiers": {toolchain: {tier: n}}}} of a
    scope (ids: {language: [program_id]}; None: the whole analysis set): the collection batch
    (raw_files.collection_batch; NULL is batch 1) and, for C, the build tier per toolchain, so a
    trial can show that it covers both batches and every tier."""
    fc.require_view(conn, config.ANALYSIS_SET)
    have = {r[1] for r in conn.execute("PRAGMA table_info(raw_files)")}
    batch = "COALESCE(r.collection_batch, 1)" if "collection_batch" in have else "1"
    cols = {r[1] for r in conn.execute(f"PRAGMA table_info({config.ANALYSIS_SET})")}
    tiers = [tc for tc in config.C_TOOLCHAINS if f"build_tier_{tc}" in cols]
    keep = None if ids is None else {p for v in ids.values() for p in v}
    out = {}
    for row in conn.execute(f"SELECT a.language, a.program_id, {batch}" + "".join(f", a.build_tier_{tc}" for tc in tiers)
                            + f" FROM {config.ANALYSIS_SET} a JOIN raw_files r ON r.id = a.raw_file_id"):
        lang, pid, b = row[:3]
        if keep is not None and pid not in keep:
            continue
        rec = out.setdefault(lang, {"programs": 0, "batches": {}, "tiers": {tc: {} for tc in tiers} if lang == "C" else {}})
        rec["programs"] += 1
        rec["batches"][f"batch_{b}"] = rec["batches"].get(f"batch_{b}", 0) + 1
        if lang == "C":
            for tc, tier in zip(tiers, row[3:]):
                t = tier or "NO_RESULT"
                rec["tiers"][tc][t] = rec["tiers"][tc].get(t, 0) + 1
    return out


def coverage_gaps(scope_comp, full_comp):
    """[text] for each batch of a language, and each C build tier of a toolchain, that the analysis
    set has and the scope lacks (a trial sample should cover them all; printed as a warning)."""
    gaps = []
    for lang, full in sorted(full_comp.items()):
        got = scope_comp.get(lang, {"batches": {}, "tiers": {}})
        gaps += [f"{lang}: no program of {b} ({n} in the analysis set)"
                 for b, n in sorted(full["batches"].items()) if b not in got["batches"]]
        for tc, tiers in sorted(full["tiers"].items()):
            gaps += [f"{lang}: no program at tier {t} for {tc} ({n} in the analysis set)"
                     for t, n in sorted(tiers.items()) if t not in got["tiers"].get(tc, {})]
    return gaps


def limited_ids(conn, limit):
    """{language: [program_id, ...]} of a --limit run, or None without a limit."""
    if limit is None:
        return None
    if limit < 1:
        raise ValueError("--limit must be at least 1")
    fc.require_view(conn, config.ANALYSIS_SET)
    out = {}
    for lang, pid in conn.execute(f"SELECT language, program_id FROM {config.ANALYSIS_SET} "
                                  f"ORDER BY language, program_id"):
        ids = out.setdefault(lang, [])
        if len(ids) < limit:
            ids.append(pid)
    return out


def scope_ids(conn, limit):
    """{language: [program_id, ...]} of a scope (--limit or Sample), or None without one."""
    if isinstance(limit, Sample):
        return sampled_ids(conn, int(limit), limit.seed)
    return limited_ids(conn, limit)


def scope_set(conn, limit, language=None):
    """Set of program_ids of a --limit or --sample run (of one language when given), or None
    without a limit."""
    ids = scope_ids(conn, limit)
    if ids is None:
        return None
    if language is not None:
        return set(ids.get(language, []))
    return {p for v in ids.values() for p in v}


def keep(rows, scope, key=0):
    """rows whose element `key` is in scope (all rows when scope is None)."""
    return list(rows) if scope is None else [r for r in rows if r[key] in scope]
