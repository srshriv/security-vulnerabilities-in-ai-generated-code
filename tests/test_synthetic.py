"""Phase 8 decision 2: synthetic_generate.py takes the DeepSeek model ID and provider from
config (required, no default), refuses to run while they are unset, and stores the model ID
the API reply names with every generated file. HTTP is faked; no network."""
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


def test_shipped_config_has_no_deepseek_model():
    assert config.SYNTHETIC_DEEPSEEK_MODEL is None and config.SYNTHETIC_DEEPSEEK_PROVIDER is None


@pytest.mark.parametrize("model,provider", [(None, "deepseek"), ("deepseek-chat", None), ("", "deepseek"),
                                            ("deepseek-chat", "somewhere")])
def test_refuses_to_run_while_unset(gen, monkeypatch, model, provider):
    db, calls, _ = gen
    monkeypatch.setattr(config, "SYNTHETIC_DEEPSEEK_MODEL", model)
    monkeypatch.setattr(config, "SYNTHETIC_DEEPSEEK_PROVIDER", provider)
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test")
    with pytest.raises(SystemExit, match="synthetic generation refused"):
        sg.run_synthetic_generation(selected_models=["gpt-4o"])
    assert calls == [] and synthetic_rows(db) == []


@pytest.mark.parametrize("provider,key,url_part", [("deepseek", "DEEPSEEK_API_KEY", "api.deepseek.com"),
                                                   ("openrouter", "OPENROUTER_API_KEY", "openrouter.ai")])
def test_deepseek_uses_configured_model_and_provider_and_stores_reported_model(gen, monkeypatch, provider, key,
                                                                               url_part):
    db, calls, _ = gen
    monkeypatch.setattr(config, "SYNTHETIC_DEEPSEEK_MODEL", "model-under-test")
    monkeypatch.setattr(config, "SYNTHETIC_DEEPSEEK_PROVIDER", provider)
    monkeypatch.setenv(key, "k")
    sg.run_synthetic_generation(selected_models=["deepseek-coder"])
    assert [(url_part in c["url"], c["model"]) for c in calls] == [(True, "model-under-test")]
    assert synthetic_rows(db) == [("deepseek-coder", "model-under-test", "model-under-test-0324")]


def test_no_fallback_between_deepseek_providers(gen, monkeypatch):
    db, calls, reply = gen
    monkeypatch.setattr(config, "SYNTHETIC_DEEPSEEK_MODEL", "deepseek/deepseek-chat")
    monkeypatch.setattr(config, "SYNTHETIC_DEEPSEEK_PROVIDER", "openrouter")
    monkeypatch.setenv("OPENROUTER_API_KEY", "k")
    monkeypatch.setenv("DEEPSEEK_API_KEY", "k")
    reply[0] = lambda url, body: Resp(429, {"error": "rate limited"})
    sg.run_synthetic_generation(selected_models=["deepseek-coder"])
    assert len(calls) == 1 and "openrouter.ai" in calls[0]["url"]
    assert synthetic_rows(db) == []


def test_reply_without_model_id_is_not_stored(gen, monkeypatch):
    db, calls, reply = gen
    monkeypatch.setattr(config, "SYNTHETIC_DEEPSEEK_MODEL", "deepseek-chat")
    monkeypatch.setattr(config, "SYNTHETIC_DEEPSEEK_PROVIDER", "deepseek")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test")
    reply[0] = lambda url, body: chat("int main(void){return 0;}", None)
    sg.run_synthetic_generation(selected_models=["gpt-4o"])
    assert len(calls) == 1 and synthetic_rows(db) == []


def test_every_provider_stores_the_reported_model(gen, monkeypatch):
    db, calls, reply = gen
    monkeypatch.setattr(config, "SYNTHETIC_DEEPSEEK_MODEL", "deepseek-chat")
    monkeypatch.setattr(config, "SYNTHETIC_DEEPSEEK_PROVIDER", "deepseek")
    for var in ("OPENAI_API_KEY", "ANTHROPIC_API_KEY", "GEMINI_API_KEY"):
        monkeypatch.setenv(var, "k")

    def answer(url, body):
        code = "int main(void){return 0;}"
        if "anthropic" in url:
            return Resp(200, {"model": "claude-3-5-sonnet-20241022", "content": [{"text": code}]})
        if "generativelanguage" in url:
            return Resp(200, {"modelVersion": "gemini-flash-latest-001",
                              "candidates": [{"content": {"parts": [{"text": code}]}}]})
        return chat(code, body["model"] + "-2024")
    reply[0] = answer
    sg.run_synthetic_generation(selected_models=["gpt-4o", "claude-sonnet", "gemini-2.5-pro"])
    assert sorted(synthetic_rows(db)) == [
        ("claude-sonnet", "claude-3-5-sonnet-20241022", "claude-3-5-sonnet-20241022"),
        ("gemini-2.5-pro", "gemini-flash-latest", "gemini-flash-latest-001"),
        ("gpt-4o", "gpt-4o", "gpt-4o-2024")]
