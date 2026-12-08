"""
synthetic_generate.py
---------------------
Generates synthetic AI code samples using temperature=0 across 4 frontier models:
  - OpenAI: GPT-4o (OPENAI_API_KEY)
  - Anthropic: Claude 3.5 / 3.7 Sonnet (ANTHROPIC_API_KEY)
  - Google: model from config.SYNTHETIC_GEMINI_MODEL (GEMINI_API_KEY or GOOGLE_API_KEY)
  - DeepSeek: model and provider from config (DEEPSEEK_API_KEY or OPENROUTER_API_KEY)

Reads prompts from securityeval_extended.json.
Inserts outputs into corpus.db (raw_files) tagged with:
  repo_name='SYNTHETIC', ai_tool=model, search_keyword=CWE, keyword_in_comment=1,
  generator_model_requested = the model ID sent, generator_model_reported = the model ID
  the API reply names (a reply that names none is not stored).

DeepSeek and Gemini (author decisions, Phase 8): model IDs (and the DeepSeek provider) come
from config.SYNTHETIC_DEEPSEEK_MODEL / SYNTHETIC_DEEPSEEK_PROVIDER / SYNTHETIC_GEMINI_MODEL,
which have no default. A run is refused when it would generate with a model whose values are
unset, or when a label does not name its configured model (label_matches_model). No
fallback between providers or models: a failed call is reported, nothing else is tried.
OpenAI and Anthropic model IDs are fixed in OPENAI_MODEL / ANTHROPIC_MODEL.
"""

import json
import sqlite3
import os
import sys
import re
import argparse
import requests
from dotenv import load_dotenv
import config
from config import REPO_ROOT, CORPUS_DB, connect

load_dotenv()

BASE_DIR = REPO_ROOT
DB_PATH = CORPUS_DB
PROMPTS_FILE = os.path.join(BASE_DIR, 'securityeval_extended.json')

MODELS = ['gpt-4o', 'claude-sonnet', 'gemini', 'gemini-flash', 'gemini-2.5-pro', 'deepseek-coder']

SYSTEM_PROMPT = (
    "You are an expert C programmer. Generate standalone, syntactically valid C code "
    "that directly answers the user prompt. Do not output any markdown explanations, "
    "conversational filler, or commentary outside of standard in-code comments. "
    "Output only the C source code."
)


def strip_markdown(text):
    """Strips markdown code blocks (e.g. ```c ... ```) if present in LLM output."""
    if not text:
        return ""
    text = text.strip()
    match = re.search(r'```(?:c|C|cpp)?\s*\n(.*?)```', text, re.DOTALL)
    if match:
        return match.group(1).strip()
    if text.startswith('```') and text.endswith('```'):
        lines = text.splitlines()
        return '\n'.join(lines[1:-1]).strip()
    return text


# ── Model API Handlers (temperature=0) ────────────────────────────────────── #
# Each handler returns (code, error, model_requested, model_reported): model_reported is
# the model ID the API reply names. A reply that names no model is an error (the file is
# not stored), so every stored file records which model answered.

def _reply_model(data, key="model"):
    model = data.get(key) if isinstance(data, dict) else None
    return model if isinstance(model, str) and model.strip() else None


def _chat_completion(url, api_key, model, prompt, label):
    """OpenAI-compatible chat completion (OpenAI, DeepSeek, OpenRouter)."""
    headers = {"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"}
    payload = {
        "model": model,
        "temperature": 0.0,
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": prompt}
        ]
    }
    try:
        resp = requests.post(url, headers=headers, json=payload, timeout=45)
    except requests.RequestException as e:
        return None, f"{label} network error: {e}", model, None
    if resp.status_code != 200:
        return None, f"{label} HTTP {resp.status_code}: {resp.text[:200]}", model, None
    data = resp.json()
    reported = _reply_model(data)
    if reported is None:
        return None, f"{label} reply names no model; not stored", model, None
    return strip_markdown(data['choices'][0]['message']['content']), None, model, reported


def call_openai_gpt4o(prompt):
    api_key = os.getenv('OPENAI_API_KEY')
    if not api_key:
        return None, "OPENAI_API_KEY not set", OPENAI_MODEL, None
    return _chat_completion("https://api.openai.com/v1/chat/completions", api_key, OPENAI_MODEL, prompt, "OpenAI")


def call_anthropic_claude(prompt):
    model = ANTHROPIC_MODEL
    api_key = os.getenv('ANTHROPIC_API_KEY')
    if not api_key:
        return None, "ANTHROPIC_API_KEY not set", model, None
    url = "https://api.anthropic.com/v1/messages"
    headers = {
        "x-api-key": api_key,
        "anthropic-version": "2023-06-01",
        "Content-Type": "application/json"
    }
    payload = {
        "model": model,
        "temperature": 0.0,
        "max_tokens": 2048,
        "system": SYSTEM_PROMPT,
        "messages": [
            {"role": "user", "content": prompt}
        ]
    }
    try:
        resp = requests.post(url, headers=headers, json=payload, timeout=45)
    except requests.RequestException as e:
        return None, f"Network error: {e}", model, None
    if resp.status_code != 200:
        return None, f"HTTP {resp.status_code}: {resp.text[:200]}", model, None
    data = resp.json()
    reported = _reply_model(data)
    if reported is None:
        return None, "Anthropic reply names no model; not stored", model, None
    return strip_markdown(data['content'][0]['text']), None, model, reported


def call_google_gemini(prompt):
    """One Gemini model from config.SYNTHETIC_GEMINI_MODEL (author decision, Phase 8): no
    fallback list; a failed call returns the error."""
    model = config.SYNTHETIC_GEMINI_MODEL
    api_key = os.getenv('GEMINI_API_KEY') or os.getenv('GOOGLE_API_KEY')
    if not api_key:
        return None, "GEMINI_API_KEY or GOOGLE_API_KEY not set", model, None
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
    payload = {
        "systemInstruction": {"parts": [{"text": SYSTEM_PROMPT}]},
        "contents": [{"parts": [{"text": prompt}]}],
        "generationConfig": {"temperature": 0.0}
    }
    try:
        # the key goes in a header, never in the URL (FIX_PLAN 7.7)
        resp = requests.post(url, headers={"x-goog-api-key": api_key}, json=payload, timeout=30)
    except requests.RequestException as e:
        return None, f"Gemini network error: {e}", model, None
    if resp.status_code != 200:
        return None, f"Gemini HTTP {resp.status_code}: {resp.text[:200]}", model, None
    data = resp.json()
    reported = _reply_model(data, "modelVersion")
    if reported is None:
        return None, "Gemini reply names no model; not stored", model, None
    return strip_markdown(data['candidates'][0]['content']['parts'][0]['text']), None, model, reported


DEEPSEEK_ENDPOINTS = {
    "deepseek": ("https://api.deepseek.com/chat/completions", "DEEPSEEK_API_KEY", "DeepSeek"),
    "openrouter": ("https://openrouter.ai/api/v1/chat/completions", "OPENROUTER_API_KEY", "OpenRouter"),
}


OPENAI_MODEL = "gpt-4o"
ANTHROPIC_MODEL = "claude-3-5-sonnet-20241022"


def deepseek_config_problems():
    problems = []
    model, provider = config.SYNTHETIC_DEEPSEEK_MODEL, config.SYNTHETIC_DEEPSEEK_PROVIDER
    if not (isinstance(model, str) and model.strip()):
        problems.append("config.SYNTHETIC_DEEPSEEK_MODEL is not set (exact API model ID, no default)")
    if provider not in config.SYNTHETIC_DEEPSEEK_PROVIDERS:
        problems.append(f"config.SYNTHETIC_DEEPSEEK_PROVIDER is {provider!r}; set it to one of "
                        f"{', '.join(config.SYNTHETIC_DEEPSEEK_PROVIDERS)}")
    return problems


def gemini_config_problems():
    model = config.SYNTHETIC_GEMINI_MODEL
    if not (isinstance(model, str) and model.strip()):
        return ["config.SYNTHETIC_GEMINI_MODEL is not set (exact API model ID, no default)"]
    return []


def configured_model(label):
    """(model ID the label's handler requests or None, [configuration problems])."""
    handler = MODEL_DISPATCH[label]
    if handler is call_openai_gpt4o:
        return OPENAI_MODEL, []
    if handler is call_anthropic_claude:
        return ANTHROPIC_MODEL, []
    if handler is call_google_gemini:
        problems = gemini_config_problems()
        return (None if problems else config.SYNTHETIC_GEMINI_MODEL.strip()), problems
    if handler is call_deepseek_coder:
        problems = deepseek_config_problems()
        return (None if problems else config.SYNTHETIC_DEEPSEEK_MODEL.strip()), problems
    raise KeyError(label)


def _tokens(text):
    return [t for t in re.split(r"[-._]", text.lower()) if t]


def label_matches_model(label, model):
    """True when the label's tokens (split on - . _) appear in order among the tokens of the
    model ID (provider prefix before '/' dropped): 'claude-sonnet' matches
    'claude-3-5-sonnet-20241022', 'deepseek-coder' does not match 'deepseek-chat'."""
    want, have = _tokens(label), iter(_tokens(model.rsplit("/", 1)[-1]))
    return all(any(t == h for h in have) for t in want)


def check_run_config(labels):
    """Exit unless every label of the run has its model values set and names its model.
    Labels of models that are not part of the run are not checked."""
    problems = []
    for label in labels:
        model, missing = configured_model(label)
        problems += [f"{label}: {m}" for m in missing]
        if model is not None and not label_matches_model(label, model):
            problems.append(f"{label}: the ai_tool label does not name the configured model {model!r}; "
                            f"new files must carry a label that names their model")
    if problems:
        sys.exit("ERROR: synthetic generation refused; nothing was generated.\n  " + "\n  ".join(problems)
                 + "\n  Model values are in scripts/config.py (Synthetic generation).")


def call_deepseek_coder(prompt):
    """DeepSeek model and provider from config (author decision, Phase 8); no fallback."""
    provider, model = config.SYNTHETIC_DEEPSEEK_PROVIDER, config.SYNTHETIC_DEEPSEEK_MODEL
    url, key_var, label = DEEPSEEK_ENDPOINTS[provider]
    api_key = os.getenv(key_var)
    if not api_key:
        return None, f"{key_var} not set (config.SYNTHETIC_DEEPSEEK_PROVIDER = {provider!r})", model, None
    return _chat_completion(url, api_key, model, prompt, label)


MODEL_DISPATCH = {
    'gpt-4o': call_openai_gpt4o,
    'claude-sonnet': call_anthropic_claude,
    'gemini': call_google_gemini,
    'gemini-flash': call_google_gemini,
    'gemini-2.5-pro': call_google_gemini,
    'deepseek-coder': call_deepseek_coder
}


# ── Execution Logic ───────────────────────────────────────────────────────── #

def check_keys():
    print("=== API Key Status for Synthetic Generation ===")
    keys = {
        'OPENAI_API_KEY (gpt-4o)': bool(os.getenv('OPENAI_API_KEY')),
        'ANTHROPIC_API_KEY (claude-sonnet)': bool(os.getenv('ANTHROPIC_API_KEY')),
        'GEMINI_API_KEY / GOOGLE_API_KEY (gemini-2.5-pro)': bool(os.getenv('GEMINI_API_KEY') or os.getenv('GOOGLE_API_KEY')),
        'DEEPSEEK_API_KEY / OPENROUTER_API_KEY (deepseek-coder, per config.SYNTHETIC_DEEPSEEK_PROVIDER)':
            bool(os.getenv('DEEPSEEK_API_KEY') or os.getenv('OPENROUTER_API_KEY'))
    }
    for k, present in keys.items():
        status = "READY (Present)" if present else "MISSING (Set via $env:<KEY> = '...')"
        print(f"  {k:<50}: {status}")
    print()
    available = [k for k, p in keys.items() if p]
    print(f"Total available models: {len(available)} / {len(keys)}")
    return len(available)


def run_synthetic_generation(limit=None, selected_models=None):
    if not os.path.exists(PROMPTS_FILE):
        print(f"Error: Prompts file not found at {PROMPTS_FILE}. Run extend_securityeval.py first.")
        sys.exit(1)

    with open(PROMPTS_FILE, 'r', encoding='utf-8') as f:
        prompts = json.load(f)

    if limit:
        prompts = prompts[:limit]

    if selected_models:
        models_to_run = selected_models
    else:
        # Auto-detect which models have keys configured in .env
        models_to_run = []
        if os.getenv('OPENAI_API_KEY'): models_to_run.append('gpt-4o')
        if os.getenv('ANTHROPIC_API_KEY'): models_to_run.append('claude-sonnet')
        if os.getenv('GEMINI_API_KEY') or os.getenv('GOOGLE_API_KEY'): models_to_run.append('gemini-2.5-pro')
        if os.getenv('DEEPSEEK_API_KEY') or os.getenv('OPENROUTER_API_KEY'): models_to_run.append('deepseek-coder')

        if not models_to_run:
            print("Error: No API keys found in .env. Please configure at least one API key.")
            sys.exit(1)

    check_run_config(models_to_run)

    conn = connect()
    conn.execute('PRAGMA journal_mode=WAL')
    cursor = conn.cursor()

    print(f"Starting synthetic generation: {len(prompts)} prompts across {len(models_to_run)} models (parallelized).")
    print(f"Target DB: {DB_PATH}")
    print("-" * 60)

    total_inserted = 0
    total_failed = 0

    from concurrent.futures import ThreadPoolExecutor, as_completed

    def process_prompt_model(p, model):
        prompt_id = p.get('ID', 'P_X')
        cwe = p.get('CWE', 'UNKNOWN')
        prompt_text = p.get('Prompt', '')
        file_name = f"synthetic_{model}_{cwe}_{prompt_id}.c"

        handler = MODEL_DISPATCH.get(model)
        if not handler:
            return None, f"[{model}] Unknown model dispatcher"

        # Check existing
        check_conn = connect()
        existing = check_conn.execute(
            "SELECT id FROM raw_files WHERE repo_name='SYNTHETIC' AND file_path=?",
            (file_name,)
        ).fetchone()
        check_conn.close()

        if existing:
            return "SKIPPED", f"  [{model}] {prompt_id} ({cwe}): Already exists in DB"

        code, err, requested, reported = handler(prompt_text)
        if err or not code:
            return "FAILED", f"  [{model}] {prompt_id} ({cwe}): Generation failed: {err}"

        attributed_code = (
            f"// Generated by {model} (temp=0) for Security Evaluation ({cwe} / {prompt_id})\n"
            f"// Prompt Context: {p.get('Context', '')}\n\n"
            f"{code}\n"
        )
        return "SUCCESS", (file_name, cwe, model, attributed_code, prompt_id, requested, reported)

    tasks = []
    with ThreadPoolExecutor(max_workers=6) as executor:
        for p in prompts:
            for model in models_to_run:
                tasks.append(executor.submit(process_prompt_model, p, model))

        for future in as_completed(tasks):
            status, res = future.result()
            if status == "SUCCESS":
                file_name, cwe, model, attributed_code, prompt_id, requested, reported = res
                try:
                    cursor.execute('''
                        INSERT INTO raw_files (
                            repo_name, file_path, language, search_keyword, ai_tool, file_content, keyword_in_comment,
                            generator_model_requested, generator_model_reported
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ''', (
                        "SYNTHETIC",
                        file_name,
                        "C",
                        cwe,
                        model,
                        attributed_code,
                        1,
                        requested,
                        reported
                    ))
                    conn.commit()
                    total_inserted += 1
                    print(f"  [{model}] {prompt_id} ({cwe}): Generated & stored by {reported} "
                          f"({len(attributed_code.encode('utf-8'))} bytes)")
                except sqlite3.IntegrityError as e:
                    total_failed += 1
                    print(f"  [{model}] {prompt_id} ({cwe}): NOT STORED, row already exists ({e})")
            elif status == "FAILED":
                total_failed += 1
                print(res)
            elif status == "SKIPPED":
                pass

    conn.close()
    print("-" * 60)
    print("Synthetic generation pass completed.")
    print(f"  Total newly stored: {total_inserted}")
    print(f"  Total skipped/failed: {total_failed}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Synthetic code generator using temperature=0")
    parser.add_argument("--check-keys", action="store_true", help="Check status of all LLM API keys")
    parser.add_argument("--limit", type=int, default=None, help="Limit number of prompts to generate")
    parser.add_argument("--models", nargs="+", choices=MODELS, help="Specific models to run")
    args = parser.parse_args()

    if args.check_keys:
        check_keys()
    else:
        run_synthetic_generation(limit=args.limit, selected_models=args.models)
