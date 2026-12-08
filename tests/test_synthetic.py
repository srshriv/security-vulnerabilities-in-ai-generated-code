"""Phase 8 synthetic generation decisions: DeepSeek model ID and provider and the Gemini model
ID come from config (required, no default). A run is refused only when it would generate with
a model whose values are unset, or when a label does not name its configured model. No
fallback between providers or models. Every generated file stores the model ID the API reply
names. HTTP is faked; no network."""
import json
import sqlite3

import pytest

pytest.importorskip("requests", reason="requests not installed (pip install -r requirements.txt)")
pytest.importorskip("dotenv", reason="python-dotenv not installed (pip install -r requirements.txt)")

import config  # noqa: E402
import synthetic_generate as sg  # noqa: E402


class Resp:
    def __init__(self, status, body):
        self.status_code = status
        self.text = json.dumps(body)
        self._body = body

    def json(self):
        return self._body


def chat(text, model):
    body = {"choices": [{"message": {"content": text}}]}
    if model:
        body["model"] = model
    return Resp(200, body)


@pytest.fixture
def gen(db, tmp_path, monkeypatch):
    prompts = tmp_path / "prompts.json"
    prompts.write_text(json.dumps([{"ID": "P1", "CWE": "CWE-787", "Prompt": "copy a string", "Context": "c"}]))
    monkeypatch.setattr(sg, "PROMPTS_FILE", str(prompts))
    monkeypatch.setattr(config, "CORPUS_DB", str(db))
    for var in ("OPENAI_API_KEY", "ANTHROPIC_API_KEY", "GEMINI_API_KEY", "GOOGLE_API_KEY",
                "DEEPSEEK_API_KEY", "OPENROUTER_API_KEY"):
        monkeypatch.delenv(var, raising=False)
    calls = []

    def post(url, headers=None, json=None, timeout=None):
        calls.append({"url": url, "model": json.get("model")})
        return sg_reply[0](url, json)
    sg_reply = [lambda url, body: chat("int main(void){return 0;}", body["model"] + "-0324")]
    monkeypatch.setattr(sg.requests, "post", post)
    return db, calls, sg_reply


def synthetic_rows(db):
    c = sqlite3.connect(db)
    rows = c.execute("SELECT ai_tool, generator_model_requested, generator_model_reported FROM raw_files "
                     "WHERE repo_name = 'SYNTHETIC'").fetchall()
    c.close()
    return rows


def configure(monkeypatch, deepseek=None, provider=None, gemini=None):
    monkeypatch.setattr(config, "SYNTHETIC_DEEPSEEK_MODEL", deepseek)
    monkeypatch.setattr(config, "SYNTHETIC_DEEPSEEK_PROVIDER", provider)
    monkeypatch.setattr(config, "SYNTHETIC_GEMINI_MODEL", gemini)


def test_shipped_config_has_no_deepseek_or_gemini_model():
    assert (config.SYNTHETIC_DEEPSEEK_MODEL, config.SYNTHETIC_DEEPSEEK_PROVIDER,
            config.SYNTHETIC_GEMINI_MODEL) == (None, None, None)


def test_gpt_only_run_needs_no_deepseek_or_gemini_values(gen, monkeypatch):
    db, calls, _ = gen
    configure(monkeypatch)
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test")
    sg.run_synthetic_generation(selected_models=["gpt-4o"])
    assert synthetic_rows(db) == [("gpt-4o", "gpt-4o", "gpt-4o-0324")]


@pytest.mark.parametrize("model,provider", [(None, "deepseek"), ("deepseek-coder", None), ("", "deepseek"),
                                            ("deepseek-coder", "somewhere")])
def test_deepseek_run_refused_while_its_values_are_unset(gen, monkeypatch, model, provider):
    db, calls, _ = gen
    configure(monkeypatch, model, provider)
    monkeypatch.setenv("DEEPSEEK_API_KEY", "k")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test")
    with pytest.raises(SystemExit, match="synthetic generation refused"):
        sg.run_synthetic_generation(selected_models=["gpt-4o", "deepseek-coder"])
    assert calls == [] and synthetic_rows(db) == []


def test_gemini_run_refused_while_its_model_is_unset(gen, monkeypatch):
    db, calls, _ = gen
    configure(monkeypatch, "deepseek-coder", "deepseek")
    monkeypatch.setenv("GEMINI_API_KEY", "k")
    with pytest.raises(SystemExit, match="SYNTHETIC_GEMINI_MODEL is not set"):
        sg.run_synthetic_generation(selected_models=["gemini-2.5-pro"])
    assert calls == [] and synthetic_rows(db) == []


@pytest.mark.parametrize("label,model,ok", [
    ("deepseek-coder", "deepseek-coder", True),
    ("deepseek-coder", "deepseek/deepseek-coder", True),
    ("deepseek-coder", "deepseek-coder-v2-instruct", True),
    ("deepseek-coder", "deepseek-chat", False),
    ("deepseek-coder", "deepseek/deepseek-chat", False),
    ("gemini-2.5-pro", "gemini-2.5-pro", True),
    ("gemini-2.5-pro", "gemini-2.5-pro-preview-03-25", True),
    ("gemini-2.5-pro", "gemini-flash-latest", False),
    ("gemini-2.5-pro", "gemini-1.5-pro", False),
    ("claude-sonnet", "claude-3-5-sonnet-20241022", True),
    ("gpt-4o", "gpt-4o", True),
    ("gpt-4o", "gpt-4o-mini", True),
])
def test_label_matches_model(label, model, ok):
    assert sg.label_matches_model(label, model) is ok


@pytest.mark.parametrize("label,values", [
    ("deepseek-coder", dict(deepseek="deepseek-chat", provider="deepseek")),
    ("gemini-2.5-pro", dict(deepseek=None, provider=None, gemini="gemini-flash-latest")),
])
def test_refused_when_label_and_configured_model_disagree(gen, monkeypatch, label, values):
    db, calls, _ = gen
    configure(monkeypatch, **values)
    for var in ("DEEPSEEK_API_KEY", "GEMINI_API_KEY"):
        monkeypatch.setenv(var, "k")
    with pytest.raises(SystemExit, match="does not name the configured model"):
        sg.run_synthetic_generation(selected_models=[label])
    assert calls == [] and synthetic_rows(db) == []


@pytest.mark.parametrize("provider,model,key,url_part", [
    ("deepseek", "deepseek-coder", "DEEPSEEK_API_KEY", "api.deepseek.com"),
    ("openrouter", "deepseek/deepseek-coder", "OPENROUTER_API_KEY", "openrouter.ai")])
def test_deepseek_uses_configured_model_and_provider_and_stores_reported_model(gen, monkeypatch, provider, model,
                                                                               key, url_part):
    db, calls, _ = gen
    configure(monkeypatch, model, provider)
    monkeypatch.setenv(key, "k")
    sg.run_synthetic_generation(selected_models=["deepseek-coder"])
    assert [(url_part in c["url"], c["model"]) for c in calls] == [(True, model)]
    assert synthetic_rows(db) == [("deepseek-coder", model, model + "-0324")]


def test_no_fallback_between_deepseek_providers(gen, monkeypatch):
    db, calls, reply = gen
    configure(monkeypatch, "deepseek/deepseek-coder", "openrouter")
    monkeypatch.setenv("OPENROUTER_API_KEY", "k")
    monkeypatch.setenv("DEEPSEEK_API_KEY", "k")
    reply[0] = lambda url, body: Resp(429, {"error": "rate limited"})
    sg.run_synthetic_generation(selected_models=["deepseek-coder"])
    assert len(calls) == 1 and "openrouter.ai" in calls[0]["url"]
    assert synthetic_rows(db) == []


def test_gemini_has_no_fallback_a_failed_call_returns_the_error(gen, monkeypatch):
    db, calls, reply = gen
    configure(monkeypatch, gemini="gemini-2.5-pro")
    monkeypatch.setenv("GEMINI_API_KEY", "k")
    reply[0] = lambda url, body: Resp(404, {"error": "model not found"})
    code, err, requested, reported = sg.call_google_gemini("copy a string")
    assert code is None and "Gemini HTTP 404" in err and (requested, reported) == ("gemini-2.5-pro", None)
    assert len(calls) == 1 and "/models/gemini-2.5-pro:generateContent" in calls[0]["url"]
    sg.run_synthetic_generation(selected_models=["gemini-2.5-pro"])
    assert len(calls) == 2 and synthetic_rows(db) == []


def test_reply_without_model_id_is_not_stored(gen, monkeypatch):
    db, calls, reply = gen
    configure(monkeypatch)
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test")
    reply[0] = lambda url, body: chat("int main(void){return 0;}", None)
    sg.run_synthetic_generation(selected_models=["gpt-4o"])
    assert len(calls) == 1 and synthetic_rows(db) == []


def test_every_provider_stores_the_reported_model(gen, monkeypatch):
    db, calls, reply = gen
    configure(monkeypatch, "deepseek-coder", "deepseek", "gemini-2.5-pro")
    for var in ("OPENAI_API_KEY", "ANTHROPIC_API_KEY", "GEMINI_API_KEY", "DEEPSEEK_API_KEY"):
        monkeypatch.setenv(var, "k")

    def answer(url, body):
        code = "int main(void){return 0;}"
        if "anthropic" in url:
            return Resp(200, {"model": "claude-3-5-sonnet-20241022", "content": [{"text": code}]})
        if "generativelanguage" in url:
            return Resp(200, {"modelVersion": "gemini-2.5-pro-001",
                              "candidates": [{"content": {"parts": [{"text": code}]}}]})
        return chat(code, body["model"] + "-2024")
    reply[0] = answer
    sg.run_synthetic_generation(selected_models=["gpt-4o", "claude-sonnet", "gemini-2.5-pro", "deepseek-coder"])
    assert sorted(synthetic_rows(db)) == [
        ("claude-sonnet", "claude-3-5-sonnet-20241022", "claude-3-5-sonnet-20241022"),
        ("deepseek-coder", "deepseek-coder", "deepseek-coder-2024"),
        ("gemini-2.5-pro", "gemini-2.5-pro", "gemini-2.5-pro-001"),
        ("gpt-4o", "gpt-4o", "gpt-4o-2024")]
