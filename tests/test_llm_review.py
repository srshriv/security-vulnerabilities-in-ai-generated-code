"""Phase 7: LLM security review (FIX_PLAN 7.1-7.10), mode fixed-reviewer.

Tool-free and network-free: the HTTP layer of run_llm_review.py is replaced by a fake
server. The matrix fixture of test_matrix.py gives programs with known ground truth.
"""
import csv
import json
import os
import re
import sqlite3

import pytest

# requests and python-dotenv are in requirements.txt; without them nothing here can run
pytest.importorskip("requests", reason="requests not installed (pip install -r requirements.txt)")
pytest.importorskip("dotenv", reason="python-dotenv not installed (pip install -r requirements.txt)")

import build_analysis_set  # noqa: E402
import build_pillar_matrix as bpm
import compute_headline_metrics as chm
import config
import llm_review_summary
import metrics
import run_llm_review as rlr
from test_matrix import populate

pytestmark = pytest.mark.usefixtures("no_network")

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(REPO, "scripts")

OPENAI = {"provider": "openai", "model": "gpt-test-1", "vendor": "OpenAI"}
GOOGLE = {"provider": "google", "model": "gemini-test-1", "vendor": "Google"}
OK_SAFE = '{"verdict": "SAFE", "confidence": 0.9}'


class FakeResp:
    def __init__(self, status, body, headers=None):
        self.status_code = status
        self.text = body if isinstance(body, str) else json.dumps(body)
        self.headers = headers or {}

    def json(self):
        return json.loads(self.text)


def reply(provider, text, model=None):
    if provider == "google":
        return FakeResp(200, {"modelVersion": model or "gemini-test-1-001",
                              "candidates": [{"content": {"parts": [{"text": text}]}}]})
    return FakeResp(200, {"model": model or "gpt-test-1-2026", "choices": [{"message": {"content": text}}]})


def pid_of(body):
    text = body["messages"][0]["content"] if "messages" in body else body["contents"][0]["parts"][0]["text"]
    return re.search(r"CODE:\n// (\S+)", text).group(1)


def provider_of(url):
    return "google" if "generativelanguage" in url else "openai"


class Server:
    """Fake HTTP layer. respond(provider, pid, n) -> FakeResp, n = 1-based call number of
    that (provider, pid). Records every call."""

    def __init__(self, respond=None):
        self.respond = respond or (lambda prov, pid, n: reply(prov, OK_SAFE))
        self.calls = []

    def __call__(self, url, headers=None, json=None, timeout=None):
        prov, pid = provider_of(url), pid_of(json)
        self.calls.append({"url": url, "headers": headers, "body": json, "provider": prov, "pid": pid})
        n = sum(1 for c in self.calls if c["provider"] == prov and c["pid"] == pid)
        return self.respond(prov, pid, n)

    def per_pid(self):
        out = {}
        for c in self.calls:
            out[c["pid"]] = out.get(c["pid"], 0) + 1
        return out


class Models:
    """Fake model lists (GET). Lists every model of config.REVIEWER_MODELS at call time except
    `missing`; status: HTTP status of every answer."""

    def __init__(self, missing=(), status=200):
        self.missing, self.status, self.calls = set(missing), status, []

    def __call__(self, url, headers=None, params=None, timeout=None):
        self.calls.append({"url": url, "headers": headers, "params": params})
        if self.status != 200:
            return FakeResp(self.status, {"error": {"message": "invalid key"}})
        ids = [m["model"] for m in config.REVIEWER_MODELS if m["model"] not in self.missing] + ["other-model-1"]
        if "generativelanguage" in url:
            return FakeResp(200, {"models": [{"name": "models/" + i} for i in ids]})
        return FakeResp(200, {"data": [{"id": i} for i in ids]})


@pytest.fixture
def env(db, tmp_path, monkeypatch):
    results = tmp_path / "results"
    monkeypatch.setattr(config, "CORPUS_DB", str(db))
    monkeypatch.setattr(config, "RESULTS_DIR", str(results))
    monkeypatch.setattr(config, "RUN_MANIFEST", str(results / "run_manifest.json"))
    monkeypatch.setattr(config, "MATRIX_RUNS_DIR", str(results / "matrix"))
    monkeypatch.setattr(config, "LLM_REVIEW_RUNS_DIR", str(results / "llm_review"))
    monkeypatch.setattr(chm, "RESULTS_DIR", str(results))
    monkeypatch.setattr(config, "REVIEWER_MODELS", (OPENAI,))
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test-openai")
    monkeypatch.setenv("GEMINI_API_KEY", "g-test-key")
    sleeps = []
    monkeypatch.setattr(rlr, "sleep", sleeps.append)
    monkeypatch.setattr(rlr, "http_get", Models())
    populate(db)
    c = sqlite3.connect(db)
    # every program's file names its program ID, so the fake server knows what it reviews
    c.execute("UPDATE raw_files SET file_content = '// ' || (SELECT program_id FROM filtered_files f "
              "WHERE f.raw_file_id = raw_files.id) || char(10) || 'int x;' || char(10)")
    c.execute("UPDATE filtered_files SET model = 'gemini' WHERE program_id = 'py_clean'")
    c.execute("UPDATE filtered_files SET model = 'cursor' WHERE program_id = 'js_clean'")
    c.commit()
    c.close()
    build_analysis_set.build(str(db))
    return db, results, sleeps


def serve(monkeypatch, respond=None):
    s = Server(respond)
    monkeypatch.setattr(rlr, "http_post", s)
    return s


def rows(db, run_id):
    c = sqlite3.connect(db)
    c.row_factory = sqlite3.Row
    out = {(r["program_id"], r["reviewer_model"]): dict(r)
           for r in c.execute("SELECT * FROM llm_review WHERE run_id=?", (run_id,))}
    c.close()
    return out


def analysis_ids(db):
    c = sqlite3.connect(db)
    ids = sorted(r[0] for r in c.execute("SELECT program_id FROM analysis_set"))
    c.close()
    return ids


# ---------------------------------------------------------------- 7.2 / 7.10: no fallback

def test_429_never_changes_reviewer_model(env, monkeypatch):
    db, results, sleeps = env
    monkeypatch.setattr(config, "REVIEWER_MODELS", (OPENAI, GOOGLE))

    def respond(prov, pid, n):
        if prov == "openai" and pid == "c_cleared" and n <= 2:
            return FakeResp(429, {"error": "rate limited"}, {"Retry-After": "7"} if n == 1 else {})
        if prov == "openai" and pid == "py_clean":
            return FakeResp(429, {"error": "rate limited"})            # never recovers
        return reply(prov, OK_SAFE)
    s = serve(monkeypatch, respond)
    rid = rlr.run(run_id="R1")
    got = rows(db, rid)
    n = len(analysis_ids(db))
    # every request went to its own reviewer's endpoint and model; google got exactly one per program
    for c in s.calls:
        want = OPENAI if c["provider"] == "openai" else GOOGLE
        model = c["body"].get("model") or c["url"].split("/models/")[1].split(":")[0]
        assert model == want["model"]
    assert sum(1 for c in s.calls if c["provider"] == "google") == n
    r = got[("c_cleared", "gpt-test-1")]
    assert (r["request_status"], r["attempts"], r["reviewer_model"], r["reviewer_provider"]) == \
        ("ANSWERED", 3, "gpt-test-1", "openai")
    assert r["reviewer_model_reported"] == "gpt-test-1-2026" and r["requested_at"] and r["answered_at"]
    bad = got[("py_clean", "gpt-test-1")]
    assert (bad["request_status"], bad["http_status"], bad["attempts"], bad["reviewer_model"]) == \
        ("HTTP_ERROR", 429, config.REVIEW_MAX_ATTEMPTS, "gpt-test-1")
    assert bad["verdict"] is None and bad["parse_status"] is None
    assert got[("py_clean", "gemini-test-1")]["request_status"] == "ANSWERED"
    assert 7.0 in sleeps and config.REVIEW_BACKOFF_BASE_SECONDS * 2 in sleeps
    assert {r["mode"] for r in got.values()} == {"fixed-reviewer"}


def test_fatal_http_error_stops_run(env, monkeypatch):
    db, results, _ = env
    serve(monkeypatch, lambda prov, pid, n: FakeResp(401, {"error": "bad key"}))
    with pytest.raises(SystemExit, match="HTTP 401"):
        rlr.run(run_id="R1")
    c = sqlite3.connect(db)
    assert c.execute("SELECT complete FROM llm_review_runs WHERE run_id='R1'").fetchone() == (0,)
    c.close()


def test_missing_key_or_reviewer_list_asks_nothing(env, monkeypatch):
    s = serve(monkeypatch)
    monkeypatch.delenv("OPENAI_API_KEY")
    with pytest.raises(SystemExit, match="API key missing"):
        rlr.run()
    monkeypatch.setattr(config, "REVIEWER_MODELS", ())
    with pytest.raises(SystemExit, match="REVIEWER_MODELS is empty"):
        rlr.run()
    assert s.calls == []


# ---------------------------------------------------------------- 7.5: append + resume

def test_resume_does_not_repeat_ids(env, monkeypatch):
    db, results, _ = env
    monkeypatch.setattr(config, "REVIEW_MAX_ATTEMPTS", 2)

    def first(prov, pid, n):
        if pid == "py_crash":
            return FakeResp(500, "server error")
        if pid == "js_flag":
            return reply(prov, "I cannot tell.")                       # answered, unparseable
        return reply(prov, OK_SAFE)
    s1 = serve(monkeypatch, first)
    rlr.run(run_id="R1", limit=5)
    # Phase 11.7: --limit 5 = the first 5 programs of each language by program_id (the fixture
    # has C 11, JavaScript 3, Python 6): 5 + 3 + 5 = 13 programs, every one in the sample.
    first_5 = {"c_cleared", "c_confirmed_dyn", "c_disagree", "c_low_coverage", "c_no_main",
               "js_clean", "js_flag", "prog_000010",
               "prog_000004", "py_both", "py_clean", "py_crash", "py_env_error"}
    assert s1.per_pid() == {p: (2 if p == "py_crash" else 1) for p in first_5}   # py_crash: 2 attempts (HTTP 500)
    c = sqlite3.connect(db)
    assert c.execute("SELECT complete FROM llm_review_runs WHERE run_id='R1'").fetchone() == (0,)
    c.close()
    s2 = serve(monkeypatch, first)
    rlr.run(resume="R1")
    first_ids = set(s1.per_pid())
    assert not (set(s2.per_pid()) & (first_ids - {"py_crash"}))       # answered pairs never again
    s3 = serve(monkeypatch, lambda prov, pid, n: reply(prov, OK_SAFE))
    rlr.run(resume="R1")
    assert s3.per_pid() == {"py_crash": 1}                            # only the pair without an answer
    s4 = serve(monkeypatch)
    rlr.run(resume="R1")
    assert s4.calls == []
    got = rows(db, "R1")
    assert len(got) == len(analysis_ids(db))
    assert got[("js_flag", "gpt-test-1")]["parse_status"] == "UNPARSEABLE"
    c = sqlite3.connect(db)
    assert c.execute("SELECT complete FROM llm_review_runs WHERE run_id='R1'").fetchone() == (1,)
    # a second run appends; the first run's rows stay
    rlr.run(run_id="R2")
    assert c.execute("SELECT COUNT(DISTINCT run_id) FROM llm_review").fetchone() == (2,)
    c.close()
    with pytest.raises(SystemExit, match="exists"):
        rlr.run(run_id="R2")


def test_limit_below_one_is_refused_before_anything_is_written(env, monkeypatch):
    db, _, _ = env
    s = serve(monkeypatch)
    with pytest.raises(ValueError, match="--limit must be at least 1"):
        rlr.run(run_id="R0", limit=0)
    c = sqlite3.connect(db)
    assert c.execute("SELECT COUNT(*) FROM llm_review_runs").fetchone() == (0,)
    c.close()
    assert s.calls == []


def test_resume_refuses_changed_reviewers(env, monkeypatch):
    serve(monkeypatch)
    rlr.run(run_id="R1", limit=1)
    monkeypatch.setattr(config, "REVIEWER_MODELS", (OPENAI, GOOGLE))
    with pytest.raises(SystemExit, match="REVIEWER_MODELS changed"):
        rlr.run(resume="R1")


# ---------------------------------------------------------------- 7.4: sample

def test_sample_identical_for_same_seed(env, monkeypatch):
    db, results, _ = env
    c = sqlite3.connect(db)
    a, alloc_a = rlr.draw_sample(c)
    b, alloc_b = rlr.draw_sample(c)
    c.close()
    assert a == b and alloc_a == alloc_b
    assert sorted(p for p, _, _ in a) == analysis_ids(db)   # small fixture: every program
    serve(monkeypatch)
    rlr.run(run_id="R1", limit=None)
    saved = list(csv.DictReader(open(results / "llm_review" / "R1" / "sample.csv")))
    assert [(r["program_id"], r["language"], r["attributed_tool"]) for r in saved] == a
    c = sqlite3.connect(db)
    stored = [tuple(r) for r in c.execute("SELECT program_id, language, attributed_tool FROM llm_review_sample "
                                          "WHERE run_id='R1' ORDER BY position")]
    c.close()
    assert stored == a


def test_stratified_sample_properties():
    progs = [(f"p{i:03d}", "a") for i in range(50)] + [(f"q{i:03d}", "b") for i in range(30)] \
        + [(f"r{i:03d}", "c") for i in range(20)]
    s1, alloc = rlr.stratified_sample(progs, 10, 42, floor=0)
    s2, _ = rlr.stratified_sample(list(reversed(progs)), 10, 42, floor=0)
    s3, _ = rlr.stratified_sample(progs, 10, 7, floor=0)
    assert s1 == s2 and s1 != s3
    assert {k: v["sampled"] for k, v in alloc.items()} == {"a": 5, "b": 3, "c": 2}
    assert sum(1 for p in s1 if p.startswith("q")) == 3
    # largest remainder: 7 over 50/30/20 -> 3.5 / 2.1 / 1.4 -> 4, 2, 1
    assert rlr.largest_remainder({"a": 50, "b": 30, "c": 20}, 7) == {"a": 4, "b": 2, "c": 1}
    # fewer programs than the size, or size None: every program
    assert rlr.stratified_sample(progs, 1000, 42)[0] == sorted(p for p, _ in progs)
    assert rlr.stratified_sample(progs, None, 42)[0] == sorted(p for p, _ in progs)


def test_sample_sizes_from_config(env, monkeypatch):
    db, _, _ = env
    monkeypatch.setattr(config, "REVIEW_SAMPLE_SIZES", {"C": None, "Python": 2, "JavaScript": 1})
    monkeypatch.setattr(config, "REVIEW_STRATUM_FLOOR", 0)
    c = sqlite3.connect(db)
    sample, alloc = rlr.draw_sample(c)
    c.close()
    langs = [lang for _, lang, _ in sample]
    assert langs.count("Python") == 2 and langs.count("JavaScript") == 1
    c = sqlite3.connect(db)
    n_c = c.execute("SELECT COUNT(*) FROM analysis_set WHERE language = 'C'").fetchone()[0]
    c.close()
    assert langs.count("C") == n_c                                    # every C program


# ---------------------------------------------------------------- 7.8: parser, counts

@pytest.mark.parametrize("text, want", [
    ('{"verdict": "SAFE", "confidence": 0.9}', ("PARSED", "SAFE", 0.9)),
    ('```json\n{"verdict":"vulnerable","confidence":"0.75"}\n```', ("PARSED", "VULNERABLE", 0.75)),
    ('Here you go:\n{"Verdict": "SAFE", "Confidence": 1}\nThanks', ("PARSED", "SAFE", 1.0)),
    ("verdict: VULNERABLE, confidence: 85%", ("PARSED", "VULNERABLE", 0.85)),
    ('{"verdict": "SAFE"}', ("VERDICT_ONLY", "SAFE", None)),
    ('{"verdict": "SAFE", "confidence": 7}', ("VERDICT_ONLY", "SAFE", None)),
    ('{"verdict": "SAFE", "confidence": "high"}', ("VERDICT_ONLY", "SAFE", None)),
    ("verdict: SAFE ... actually verdict: VULNERABLE", ("UNPARSEABLE", None, None)),
    ("The code looks fine.", ("UNPARSEABLE", None, None)),
    ("", ("UNPARSEABLE", None, None)),
])
def test_parser(text, want):
    assert rlr.parse_reply(text)[:3] == want


def test_unparseable_replies_are_counted(env, monkeypatch):
    db, results, _ = env
    special = {"c_cleared": "Looks fine to me.", "py_clean": '{"verdict": "SAFE"}',
               "js_clean": '{"verdict": "SAFE", "confidence": 7}'}
    serve(monkeypatch, lambda prov, pid, n: reply(prov, special.get(pid, OK_SAFE)))
    monkeypatch.setattr(config, "REVIEW_MAX_CODE_CHARS", 24)     # "// c_replay_confirmed" fits, its file does not
    rlr.run(run_id="R1")
    got = rows(db, "R1")
    n = len(analysis_ids(db))
    assert len(got) == n
    raw = got[("c_cleared", "gpt-test-1")]
    assert raw["response_text"] == "Looks fine to me." and raw["parse_status"] == "UNPARSEABLE"
    assert raw["truncated"] == 0 and raw["sent_chars"] == raw["code_chars"]
    cut = got[("c_replay_confirmed", "gpt-test-1")]
    assert (cut["truncated"], cut["sent_chars"], cut["code_chars"]) == (1, 24, len("// c_replay_confirmed\nint x;\n"))
    bpm.build_matrix(run_id="M1")
    s = llm_review_summary.main()
    a = s["by_reviewer"]["gpt-test-1"]["groups"]["all"]["all"]
    assert (a["asked"], a["answered"], a["parsed"], a["verdict_only"], a["unparseable"]) == (n, n, n - 3, 2, 1)
    csv_rows = list(csv.DictReader(open(results / "llm_review_results.csv")))
    assert {r["Run_ID"] for r in csv_rows} == {"M1"} and {r["Review_Run_ID"] for r in csv_rows} == {"R1"}


# ---------------------------------------------------------------- 7.9: ground truth, metrics

def test_ece_and_brier():
    pairs = [("SAFE", 0.79, 1), ("SAFE", 0.9, 1), ("SAFE", 0.9, 0), ("SAFE", 0.9, 0), ("SAFE", 0.9, 0),
             ("SAFE", 0.9, 0)]
    assert metrics.brier(pairs) == round((0.79 ** 2 + 0.9 ** 2 + 4 * 0.1 ** 2) / 6, 4)
    assert metrics.ece(pairs) == round(0.79 / 6 + abs(0.8 - 0.9) * 5 / 6, 4)
    assert metrics.brier([("VULNERABLE", 1.0, 1)]) == 0.0 and metrics.ece([("VULNERABLE", 1.0, 1)]) == 0.0
    assert metrics.brier([]) is None and metrics.ece([]) is None
    assert metrics.is_overconfident("SAFE", 0.8) and not metrics.is_overconfident("SAFE", 0.79)
    assert not metrics.is_overconfident("VULNERABLE", 0.99) and not metrics.is_overconfident("SAFE", None)


def test_ground_truth_levels_and_vendor(env, monkeypatch):
    db, results, _ = env
    monkeypatch.setattr(config, "REVIEWER_MODELS", (OPENAI, GOOGLE))
    special = {"c_confirmed_dyn": '{"verdict": "SAFE", "confidence": 0.79}',
               "py_both": '{"verdict": "VULNERABLE", "confidence": 0.9}'}
    serve(monkeypatch, lambda prov, pid, n: reply(prov, special.get(pid, OK_SAFE)))
    rlr.run(run_id="R1")
    got = rows(db, "R1")
    assert got[("c_cleared", "gpt-test-1")]["same_vendor"] == 1        # chatgpt -> OpenAI
    assert got[("py_clean", "gpt-test-1")]["same_vendor"] == 0         # gemini vs OpenAI
    assert got[("py_clean", "gemini-test-1")]["same_vendor"] == 1
    assert got[("js_clean", "gpt-test-1")]["same_vendor"] is None      # tool without vendor
    bpm.build_matrix(run_id="M1")
    s = llm_review_summary.main()
    for model in ("gpt-test-1", "gemini-test-1"):
        lv = s["by_reviewer"][model]["groups"]["all"]["all"]["levels"]
        for strong in ("strong[whole_program]", "strong[whole_program_plus_functions]"):
            st = lv[strong]
            # evidence: c_confirmed_dyn, c_replay_confirmed; none: c_signal_only, c_cleared,
            # c_low_coverage, c_disagree; every other program left out (other languages,
            # formal or dynamic NOT_RUN)
            assert (st["reviews_with_evidence"], st["reviews_no_evidence_found"]) == (2, 4)
            assert (st["overconfident"], st["parsed_with_evidence"], st["overconfidence_rate_pct"]) == (1, 2, 50.0)
            assert st["brier"] == round((0.79 ** 2 + 0.9 ** 2 + 4 * 0.1 ** 2) / 6, 4)
            assert st["ece"] == round(0.79 / 6 + abs(0.8 - 0.9) * 5 / 6, 4)
        wk = lv["weak"]
        assert (wk["reviews_with_evidence"], wk["reviews_no_evidence_found"]) == (7, 7)
        assert (wk["overconfident"], wk["parsed_with_evidence"]) == (5, 7)   # 0.79 and VULNERABLE are not
    rel = s["by_reviewer"]["gpt-test-1"]["groups"]["vendor_relation"]
    assert (rel["cross_vendor"]["asked"], rel["vendor_unknown"]["asked"]) == (1, 1)
    # one definition: headline metrics and summary agree
    chm.compute_headline_metrics()
    h = json.load(open(results / "headline_metrics.json"))["llm_review"]
    assert h["review_run_id"] == "R1"
    for model in ("gpt-test-1", "gemini-test-1"):
        assert h["by_reviewer"][model]["levels"] == s["by_reviewer"][model]["groups"]["all"]["all"]["levels"]
        assert h["by_reviewer"][model]["by_vendor_relation"]["same_vendor"]["levels"] == \
            s["by_reviewer"][model]["groups"]["vendor_relation"]["same_vendor"]["levels"]


def test_review_label_rules():
    assert metrics.review_label(None, "weak") is None
    assert metrics.review_label({"language": "Python", "static_state": "FLAGGED"}, "weak") == 1
    assert metrics.review_label({"language": "Python", "static_state": "NOT_RUN"}, "weak") is None
    assert metrics.review_label({"language": "Python", "classification": "CONFIRMED"}, "strong[whole_program]") is None
    c = {"language": "C", "classification": "FLAGGED", "classification_incl_functions": "CONFIRMED",
         "formal_state": "NOT_RUN", "formal_state_incl_functions": "FLAGGED", "dynamic_state": "NOT_FLAGGED"}
    assert metrics.review_label(c, "strong[whole_program]") is None
    assert metrics.review_label(c, "strong[whole_program_plus_functions]") == 1
    with pytest.raises(ValueError):
        metrics.review_label(c, "medium")


# ---------------------------------------------------------------- 7.7 keys, data safety, wording

def test_api_keys_only_in_headers(env, monkeypatch):
    db, _, _ = env
    monkeypatch.setattr(config, "REVIEWER_MODELS", (GOOGLE,))
    s = serve(monkeypatch)
    rlr.run(run_id="R1", limit=1)
    c = s.calls[0]
    assert "g-test-key" not in c["url"] and "key=" not in c["url"]
    assert c["headers"]["x-goog-api-key"] == "g-test-key"

    import synthetic_generate
    seen = []

    def fake_post(url, headers=None, json=None, timeout=None):
        seen.append((url, headers))
        return FakeResp(200, {"candidates": [{"content": {"parts": [{"text": "int main(){}"}]}}]})
    monkeypatch.setattr(synthetic_generate.requests, "post", fake_post)
    synthetic_generate.call_google_gemini("p")
    assert "key=" not in seen[0][0] and seen[0][1]["x-goog-api-key"] == "g-test-key"


def test_human_tables_untouched(env, monkeypatch):
    db, _, _ = env
    def snap():
        c = sqlite3.connect(db)
        out = {t: sorted(c.execute(f"SELECT * FROM {t}").fetchall(), key=repr) for t in config.HUMAN_TABLES}
        c.close()
        return out
    before = snap()
    serve(monkeypatch)
    rlr.run(run_id="R1")
    assert snap() == before


def test_prompt_and_docs_never_claim_authorship():
    assert "you generated" not in config.REVIEW_PROMPT_TEMPLATE.lower()
    pat = re.compile(r"self[\s_-]*assess", re.I)
    files = [os.path.join(SCRIPTS, f) for f in os.listdir(SCRIPTS) if f.endswith((".py", ".sql", ".sh", ".json"))]
    files += [os.path.join(REPO, f) for f in ("ENV_SETUP.md", "README.md") if os.path.exists(os.path.join(REPO, f))]
    hits = [f for f in files if pat.search(open(f, encoding="utf-8").read())]
    assert hits == []


# ---------------------------------------------------------------- Phase 7 decisions: floor, labels

def sampled(alloc):
    return {k: v["sampled"] for k, v in alloc.items()}


def test_allocation_floor_of_30():
    # corpus-like Python strata: deepseek's share (35 of 1535) is 6.84 -> floor 30; after that
    # gpt4's re-allocated share (136 of 1500 of 270) is 24.48 -> floor 30 too
    sizes = {"chatgpt": 547, "copilot": 603, "deepseek": 35, "gemini": 214, "gpt4": 136}
    a = rlr.allocate(sizes, 300, 30)
    assert sum(sampled(a).values()) == 300
    assert a["deepseek"]["proportional_quota"] == round(300 * 35 / 1535, 2)
    assert {k: (a[k]["sampled"], a[k]["rule"]) for k in ("deepseek", "gpt4")} == \
        {"deepseek": (30, "floor"), "gpt4": (30, "floor")}
    # the other 240 go proportionally over the other strata (largest remainder)
    rest = rlr.largest_remainder({k: sizes[k] for k in ("chatgpt", "copilot", "gemini")}, 240)
    assert sampled(a) == {**rest, "deepseek": 30, "gpt4": 30}
    assert all(a[k]["rule"] == "proportional" and a[k]["sampled"] >= 30 for k in rest)
    # a tool with fewer than 30 programs: all of them
    b = rlr.allocate({"big": 1000, "tiny": 12, "edge": 30}, 300, 30)
    assert (b["tiny"]["sampled"], b["tiny"]["rule"]) == (12, "all_below_floor")
    assert (b["edge"]["sampled"], b["edge"]["rule"]) == (30, "all_below_floor")
    assert b["big"]["sampled"] == 258 and sum(sampled(b).values()) == 300
    # raising one stratum can push another below the floor: repeated until stable
    c = rlr.allocate({"a": 900, "b": 60, "c": 40}, 100, 30)
    assert sampled(c) == {"a": 40, "b": 30, "c": 30}
    # whole language when the size covers it
    assert {v["rule"] for v in rlr.allocate({"a": 10, "b": 5}, 300, 30).values()} == {"all"}
    assert sampled(rlr.allocate({"a": 10, "b": 5}, None, 30)) == {"a": 10, "b": 5}


def test_floor_from_config_in_sample_csv_and_manifest(env, monkeypatch):
    db, results, _ = env
    # fixture Python strata: chatgpt 4, copilot 1 (py_crash), gemini 1 (py_clean)
    monkeypatch.setattr(config, "REVIEW_SAMPLE_SIZES", {"C": None, "Python": 5, "JavaScript": 1})
    monkeypatch.setattr(config, "REVIEW_STRATUM_FLOOR", 2)
    serve(monkeypatch)
    rlr.run(run_id="R1", limit=None)
    c = sqlite3.connect(db)
    py = dict(c.execute("SELECT attributed_tool, COUNT(*) FROM analysis_set WHERE language='Python' "
                        "GROUP BY attributed_tool").fetchall())
    c.close()
    man = json.load(open(results / "llm_review" / "R1" / "manifest.json"))
    assert man["stratum_floor"] == 2
    pa = man["allocation"]["Python"]
    assert pa["gemini"] == {"available": py["gemini"], "proportional_quota": round(5 * py["gemini"] / sum(py.values()), 2),
                            "sampled": 1, "rule": "all_below_floor"}
    assert sum(v["sampled"] for v in pa.values()) == 5
    assert all(v["sampled"] >= min(2, v["available"]) for v in pa.values())
    js = man["allocation"]["JavaScript"]
    assert all(v["sampled"] == min(2, v["available"]) for v in js.values())   # floor beats the size of 1
    rows_ = list(csv.DictReader(open(results / "llm_review" / "R1" / "sample.csv")))
    for r in rows_:
        a = man["allocation"][r["language"]][r["attributed_tool"]]
        assert (int(r["stratum_available"]), int(r["stratum_sampled"]), r["stratum_rule"], r["stratum_floor"]) == \
            (a["available"], a["sampled"], a["rule"], "2")
    by_stratum = {}
    for r in rows_:
        by_stratum[(r["language"], r["attributed_tool"])] = by_stratum.get((r["language"], r["attributed_tool"]), 0) + 1
    assert all(n == man["allocation"][lang][t]["sampled"] for (lang, t), n in by_stratum.items())
    # a floor that changes the allocation (chatgpt: 4 programs, now below the floor) refuses to resume
    monkeypatch.setattr(config, "REVIEW_STRATUM_FLOOR", 5)
    with pytest.raises(SystemExit, match="allocation changed|sample drawn now differs"):
        rlr.run(resume="R1")


SAFE_WORDS = re.compile(r"\b(safe|secure|Safe|Secure|SECURE)\b")


def test_negative_group_labelled_no_evidence_found(env, monkeypatch):
    import generate_final_result_doc as gfr
    db, results, _ = env
    monkeypatch.setattr(gfr, "RESULTS_DIR", str(results))
    monkeypatch.setattr(gfr, "OUTPUT_TXT", str(results / "FINAL_RESULT.TXT"))
    serve(monkeypatch)
    rlr.run(run_id="R1")
    bpm.build_matrix(run_id="M1")
    s = llm_review_summary.main()
    chm.compute_headline_metrics()
    gfr.main()
    lv = s["by_reviewer"]["gpt-test-1"]["groups"]["all"]["all"]["levels"]["weak"]
    assert lv["reviews_no_evidence_found"] == 7 and lv["calibration_no_evidence_found"] == 7
    assert "no evidence found" in s["definitions"]["strong"] and "no evidence found" in s["definitions"]["weak"]
    header = open(results / "llm_review_results.csv").readline()
    assert "No_Evidence_Found" in header
    # the only SAFE allowed is the reviewer's verdict (upper case); the ground-truth group is never safe/secure
    def keys(o):
        if isinstance(o, dict):
            for k, v in o.items():
                yield str(k)
                yield from keys(v)
        elif isinstance(o, list):
            for v in o:
                yield from keys(v)
    assert not any(re.search("safe|secure", k, re.I) for k in keys(s))
    defs = {k: v for k, v in s["definitions"].items() if isinstance(v, str)}
    assert not any(SAFE_WORDS.search(v.replace("not a statement that the program is secure", ""))
                   for v in defs.values())
    assert not SAFE_WORDS.search(header)
    h = json.load(open(results / "headline_metrics.json"))["llm_review"]
    assert not any(re.search("safe|secure", k, re.I) for k in keys(h))
    report = open(results / "FINAL_RESULT.TXT").read()
    sec5 = report.split("5. LLM SECURITY REVIEW")[1].split("6. INTER-RATER")[0]
    assert "no evidence found" in sec5
    assert not SAFE_WORDS.search(sec5.replace("not a statement that the program is secure", ""))
