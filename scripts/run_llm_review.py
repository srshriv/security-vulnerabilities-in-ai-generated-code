#!/usr/bin/env python3
"""
run_llm_review.py - LLM security review of a sample of the analysis set (FIX_PLAN 7.1-7.10).

Mode fixed-reviewer (config.REVIEW_MODE): every sampled program is reviewed by each model
of config.REVIEWER_MODELS. The reviewer is asked whether the file contains a security
vulnerability and how confident it is; its whole reply is stored with the exact API model
ID, provider, vendor and timestamps. same_vendor records whether the reviewer's vendor is
the attributed tool's vendor (config.TOOL_VENDOR).

Sample (config.REVIEW_SAMPLE_SIZES, config.REVIEW_STRATUM_FLOOR, config.REVIEW_SEED): every C
program of analysis_set, plus Python and JavaScript programs stratified by attributed tool
(proportional, with a floor per tool; a tool below the floor is taken whole). Saved, with
the allocation of each stratum, to table llm_review_sample, results/llm_review/<run_id>/
sample.csv and the run manifest.

Before sending, credit comments are removed (credit_comments.py: every comment naming a
collection phrase, a tool or a vendor); the text left is cut at config.REVIEW_MAX_CODE_CHARS
and scanned for the same terms (credit_residue). Files with residue are still sent.

Model check: before anything is written, each reviewer's model ID must be in its provider's
model list (--check-models runs only this check and sends no review request).

Requests: no fallback to another model or provider. HTTP 408 / 429 / 5xx and network
errors are retried on the same model with exponential backoff (honouring Retry-After) up
to config.REVIEW_MAX_ATTEMPTS, then stored as an error. HTTP 401 / 403 / 404 stop the run
(exit 1), and so do HTTP 400 answers to the first config.REVIEW_FIRST_400_STOP requests of a
reviewer (a later single 400 is stored as HTTP_ERROR). A reply cut at
config.REVIEW_MAX_OUTPUT_TOKENS is stored as OUTPUT_LIMIT: not parsed, not asked again.
finish_reason, input_tokens and output_tokens are stored per row. config.REVIEW_WORKERS
requests run in parallel.

Rows are appended per run (one row per run, program, reviewer model). --resume RUN_ID
continues a run: pairs with an answer (request_status ANSWERED, parsed or not, or
OUTPUT_LIMIT) are never asked again; pairs without one are asked again. The sample, the
reviewer list and the settings that change what is sent must be unchanged. --run-id ID
--resume-if-exists (used by run_pipeline.py when it redoes the stage) resumes ID when it
exists and starts it otherwise.

Cost control: --estimate prints, per reviewer, programs, calls, characters to send and
estimated input tokens, with no network and nothing written. --max-calls N asks at most N
(program, reviewer) pairs, then stops cleanly (the run stays incomplete; --resume continues).

Usage:
  python3 scripts/run_llm_review.py [--db PATH] [--limit N | --sample N --seed S] [--run-id ID]
                                    [--max-calls N] [--estimate]
  python3 scripts/run_llm_review.py --resume RUN_ID [--max-calls N] [--estimate]
  python3 scripts/run_llm_review.py --check-models
"""
import argparse
import csv
import hashlib
import json
import os
import platform
import random
import re
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone

import requests
from dotenv import load_dotenv

import config
import credit_comments
import formal_common as fc
import run_scope

http_post = requests.post      # replaced by tests (mocked HTTP layer)
http_get = requests.get
sleep = time.sleep

ENDPOINTS = {
    "openai": "https://api.openai.com/v1/chat/completions",
    "deepseek": "https://api.deepseek.com/chat/completions",
    "openrouter": "https://openrouter.ai/api/v1/chat/completions",
    "anthropic": "https://api.anthropic.com/v1/messages",
    "google": "https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent",
}
MODEL_LISTS = {
    "openai": "https://api.openai.com/v1/models",
    "deepseek": "https://api.deepseek.com/models",
    "openrouter": "https://openrouter.ai/api/v1/models",
    "anthropic": "https://api.anthropic.com/v1/models",
    "google": "https://generativelanguage.googleapis.com/v1beta/models",
}
API_KEY_VARS = {
    "openai": ("OPENAI_API_KEY",),
    "deepseek": ("DEEPSEEK_API_KEY",),
    "openrouter": ("OPENROUTER_API_KEY",),
    "anthropic": ("ANTHROPIC_API_KEY",),
    "google": ("GEMINI_API_KEY", "GOOGLE_API_KEY"),
}


class FatalReviewError(Exception):
    """An error that holds for every request of a reviewer (bad key, no access, unknown model)."""


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


# ---------------------------------------------------------------- configuration checks

def reviewers():
    """config.REVIEWER_MODELS, checked. Exits on an empty or malformed list."""
    models = list(config.REVIEWER_MODELS)
    if not models:
        sys.exit("ERROR: config.REVIEWER_MODELS is empty; list at least one reviewer model.")
    if config.reviewer_models_placeholder():
        sys.exit(f"ERROR: config.REVIEWER_MODELS still holds the placeholder "
                 f"({', '.join(config.reviewer_models_placeholder())}). Replace it in scripts/config.py "
                 f"with the final reviewer models (no \"placeholder\" key). Nothing was asked.")
    seen = set()
    for m in models:
        for k in ("provider", "model", "vendor"):
            if not m.get(k):
                sys.exit(f"ERROR: reviewer entry {m} has no {k!r}.")
        if m["provider"] not in config.REVIEW_PROVIDERS:
            sys.exit(f"ERROR: reviewer {m['model']}: unknown provider {m['provider']!r} "
                     f"(known: {', '.join(config.REVIEW_PROVIDERS)}).")
        if m["model"] in seen:
            sys.exit(f"ERROR: reviewer model {m['model']} is listed twice.")
        if m["vendor"] not in set(config.TOOL_VENDOR.values()):
            sys.exit(f"ERROR: reviewer {m['model']}: vendor {m['vendor']!r} is not a vendor of config.TOOL_VENDOR "
                     f"({', '.join(sorted(set(config.TOOL_VENDOR.values())))}); same_vendor would be wrong.")
        seen.add(m["model"])
    return models


def api_key(provider):
    for var in API_KEY_VARS[provider]:
        if os.environ.get(var):
            return os.environ[var]
    return None


def require_keys(models):
    missing = sorted({f"{m['provider']} ({' or '.join(API_KEY_VARS[m['provider']])})"
                      for m in models if not api_key(m["provider"])})
    if missing:
        sys.exit(f"ERROR: API key missing for: {', '.join(missing)}. Nothing was asked.")


def prompt_sha256():
    return hashlib.sha256(config.REVIEW_PROMPT_TEMPLATE.encode("utf-8")).hexdigest()


def run_config():
    return {k: getattr(config, k) for k in sorted(dir(config))
            if k.startswith("REVIEW") or k in ("TOOL_VENDOR",)}


def same_vendor(attributed_tool, vendor):
    tool_vendor = config.TOOL_VENDOR.get((attributed_tool or "").lower())
    if tool_vendor is None:
        return None
    return 1 if tool_vendor == vendor else 0


# ---------------------------------------------------------------- sample (7.4)

def largest_remainder(strata_sizes, n):
    """Proportional allocation of n over strata (largest remainder; ties by stratum name)."""
    total = sum(strata_sizes.values())
    if not strata_sizes or n <= 0 or total == 0:
        return {k: 0 for k in strata_sizes}
    quotas = {k: n * v / total for k, v in strata_sizes.items()}
    alloc = {k: int(q) for k, q in quotas.items()}
    left = n - sum(alloc.values())
    for k in sorted(quotas, key=lambda k: (-(quotas[k] - alloc[k]), k))[:left]:
        alloc[k] += 1
    return alloc


def allocate(strata_sizes, n, floor=0):
    """Allocation of n over strata: proportional to stratum size, with a floor per stratum
    (a stratum smaller than the floor is taken whole). Strata raised to the floor, or capped
    at their size, are fixed and the rest of n is re-allocated proportionally over the others
    until nothing changes. n None, or n >= every program: every stratum whole.
    Returns {stratum: {"available", "proportional_quota", "sampled", "rule"}}; rule is
    "all" (whole language taken), "all_below_floor" (stratum not larger than the floor,
    taken whole), "floor" (raised to the floor), "all_stratum" (share larger than the
    stratum, taken whole) or "proportional"."""
    total = sum(strata_sizes.values())
    def record(k, sampled, rule):
        quota = None if n is None or not total else round(n * strata_sizes[k] / total, config.REPORT_DECIMALS)
        return {"available": strata_sizes[k], "proportional_quota": quota, "sampled": sampled, "rule": rule}
    if n is None or n >= total:
        return {k: record(k, v, "all") for k, v in sorted(strata_sizes.items())}
    # a stratum not larger than the floor is always taken whole
    fixed = {k: v for k, v in strata_sizes.items() if v <= floor}
    rule = {k: "all_below_floor" for k in fixed}
    while True:
        free = {k: v for k, v in strata_sizes.items() if k not in fixed}
        prop = largest_remainder(free, n - sum(fixed.values()))
        changed = False
        for k, v in free.items():
            if prop[k] < floor:
                fixed[k], rule[k] = floor, "floor"
                changed = True
            elif prop[k] > v:
                fixed[k], rule[k] = v, "all_stratum"
                changed = True
        if not changed:
            break
    alloc = {**prop, **fixed}
    return {k: record(k, alloc[k], rule.get(k, "proportional")) for k in sorted(strata_sizes)}


def stratified_sample(programs, n, seed, floor=None):
    """programs: [(program_id, attributed_tool)]. Returns (sorted program IDs, allocation per
    stratum, see allocate()). Strata are attributed tools; within a stratum a seeded sample of
    the sorted IDs. floor: config.REVIEW_STRATUM_FLOOR when None."""
    floor = config.REVIEW_STRATUM_FLOOR if floor is None else floor
    strata = {}
    for pid, tool in sorted(programs):
        strata.setdefault(tool or "", []).append(pid)
    alloc = allocate({k: len(v) for k, v in strata.items()}, n, floor)
    rng = random.Random(seed)
    chosen = []
    for tool in sorted(strata):
        ids, k = strata[tool], alloc[tool]["sampled"]
        chosen.extend(ids if k >= len(ids) else rng.sample(ids, k))
    return sorted(chosen), alloc


def draw_sample(conn, seed=None, sizes=None):
    """[(program_id, language, attributed_tool)] in sample order, and allocation per language."""
    seed = config.REVIEW_SEED if seed is None else seed
    sizes = config.REVIEW_SAMPLE_SIZES if sizes is None else sizes
    rows = conn.execute(f"SELECT program_id, language, attributed_tool FROM {config.ANALYSIS_SET}").fetchall()
    langs = sorted({r[1] for r in rows})
    unknown = [lang for lang in langs if lang not in sizes]
    if unknown:
        sys.exit(f"ERROR: config.REVIEW_SAMPLE_SIZES has no size for language(s) {unknown}.")
    sample, allocation = [], {}
    for lang in langs:
        progs = [(pid, tool) for pid, lng, tool in rows if lng == lang]
        tool_of = dict(progs)
        ids, alloc = stratified_sample(progs, sizes[lang], seed)
        allocation[lang] = alloc
        sample.extend((pid, lang, tool_of[pid]) for pid in ids)
    return sample, allocation


# ---------------------------------------------------------------- reply parser (7.8)

VERDICT_RE = re.compile(r'["\']?verdict["\']?\s*[:=]\s*["\']?\s*(SAFE|VULNERABLE)\b', re.I)
CONF_RE = re.compile(r'["\']?confidence["\']?\s*[:=]\s*["\']?\s*(-?\d+(?:\.\d+)?|-?\.\d+)\s*(%)?', re.I)


def parse_reply(text):
    """(parse_status, verdict, confidence, detail). parse_status PARSED (verdict and a
    confidence in [0, 1]), VERDICT_ONLY or UNPARSEABLE. A confidence written with a percent
    sign is divided by 100; any other value outside [0, 1] is not accepted."""
    if not text or not text.strip():
        return "UNPARSEABLE", None, None, "empty reply"
    verdict = conf = None
    conf_text = None
    # 1. JSON objects anywhere in the reply (code fences and prose around them allowed)
    for m in re.finditer(r"\{[^{}]*\}", text, re.S):
        try:
            obj = json.loads(m.group(0))
        except ValueError:
            continue
        if not isinstance(obj, dict):
            continue
        low = {str(k).lower(): v for k, v in obj.items()}
        v = str(low.get("verdict", "")).strip().upper()
        if v in ("SAFE", "VULNERABLE"):
            verdict = v
            c = low.get("confidence")
            conf_text = None if c is None else str(c).strip()
            break
    # 2. key: value text
    if verdict is None:
        found = {m.group(1).upper() for m in VERDICT_RE.finditer(text)}
        if len(found) > 1:
            return "UNPARSEABLE", None, None, "conflicting verdicts"
        if found:
            verdict = found.pop()
            cm = CONF_RE.search(text)
            conf_text = None if cm is None else cm.group(1) + (cm.group(2) or "")
    if verdict is None:
        return "UNPARSEABLE", None, None, "no verdict SAFE / VULNERABLE"
    if conf_text is None or conf_text == "":
        return "VERDICT_ONLY", verdict, None, "no confidence"
    pct = conf_text.endswith("%")
    try:
        conf = float(conf_text.rstrip("%").strip())
    except ValueError:
        return "VERDICT_ONLY", verdict, None, f"confidence not a number: {conf_text[:50]!r}"
    if pct:
        conf = conf / 100.0
    if not 0.0 <= conf <= 1.0:
        return "VERDICT_ONLY", verdict, None, f"confidence out of range: {conf_text[:50]!r}"
    return "PARSED", verdict, conf, None


# ---------------------------------------------------------------- HTTP layer (7.2, 7.7, 7.10)

def build_request(reviewer, prompt):
    """(url, headers, json body) for one reviewer. Keys only ever go in headers."""
    p, model = reviewer["provider"], reviewer["model"]
    key = api_key(p)
    temperature = reviewer.get("temperature", config.REVIEW_TEMPERATURE)
    if p in ("openai", "deepseek", "openrouter"):
        body = {"model": model, "messages": [{"role": "user", "content": prompt}]}
        body["max_completion_tokens" if p == "openai" else "max_tokens"] = config.REVIEW_MAX_OUTPUT_TOKENS
        if temperature is not None:
            body["temperature"] = temperature
        return ENDPOINTS[p], {"Authorization": f"Bearer {key}", "Content-Type": "application/json"}, body
    if p == "anthropic":
        body = {"model": model, "max_tokens": config.REVIEW_MAX_OUTPUT_TOKENS,
                "messages": [{"role": "user", "content": prompt}]}
        if temperature is not None:
            body["temperature"] = temperature
        return ENDPOINTS[p], {"x-api-key": key, "anthropic-version": "2023-06-01",
                              "Content-Type": "application/json"}, body
    if p == "google":
        gen = {"maxOutputTokens": config.REVIEW_MAX_OUTPUT_TOKENS}
        if temperature is not None:
            gen["temperature"] = temperature
        body = {"contents": [{"parts": [{"text": prompt}]}], "generationConfig": gen}
        return ENDPOINTS[p].format(model=model), {"x-goog-api-key": key, "Content-Type": "application/json"}, body
    raise ValueError(f"unknown provider {p}")


def _int(v):
    return v if isinstance(v, int) and not isinstance(v, bool) else None


def extract(provider, data):
    """{text, reported, finish_reason, input_tokens, output_tokens} of an HTTP 200 body; a
    value the body lacks is None. output_tokens includes reasoning / thinking tokens."""
    d = data if isinstance(data, dict) else {}
    out = {"text": None, "reported": None, "finish_reason": None, "input_tokens": None, "output_tokens": None}
    if provider in ("openai", "deepseek", "openrouter"):
        try:
            choice = d["choices"][0]
            out["text"] = choice["message"]["content"]
        except (KeyError, IndexError, TypeError):
            choice = (d.get("choices") or [{}])[0] if isinstance(d.get("choices"), list) else {}
        out["finish_reason"] = choice.get("finish_reason") if isinstance(choice, dict) else None
        usage = d.get("usage") or {}
        out.update(reported=d.get("model"), input_tokens=_int(usage.get("prompt_tokens")),
                   output_tokens=_int(usage.get("completion_tokens")))
    elif provider == "anthropic":
        blocks = d.get("content") or []
        out["text"] = "".join(b.get("text", "") for b in blocks if isinstance(b, dict) and b.get("type") == "text") or None
        usage = d.get("usage") or {}
        out.update(reported=d.get("model"), finish_reason=d.get("stop_reason"),
                   input_tokens=_int(usage.get("input_tokens")), output_tokens=_int(usage.get("output_tokens")))
    elif provider == "google":
        cand = {}
        try:
            cand = d["candidates"][0]
            parts = cand["content"]["parts"]
            out["text"] = "".join(p.get("text", "") for p in parts if isinstance(p, dict) and not p.get("thought")) or None
        except (KeyError, IndexError, TypeError):
            pass
        usage = d.get("usageMetadata") or {}
        cands, thoughts = _int(usage.get("candidatesTokenCount")), _int(usage.get("thoughtsTokenCount"))
        out.update(reported=d.get("modelVersion"), finish_reason=cand.get("finishReason") if isinstance(cand, dict) else None,
                   input_tokens=_int(usage.get("promptTokenCount")),
                   output_tokens=None if cands is None and thoughts is None else (cands or 0) + (thoughts or 0))
    else:
        raise ValueError(provider)
    return out


def extract_text(provider, data):
    """(reply text or None, model named in the reply or None)."""
    e = extract(provider, data)
    return e["text"], e["reported"]


def backoff_seconds(attempt, retry_after=None):
    """Wait before the next attempt. A Retry-After in seconds is honoured (capped at the
    maximum); a Retry-After given as an HTTP date is not read and the computed wait is used."""
    wait = min(config.REVIEW_BACKOFF_MAX_SECONDS, config.REVIEW_BACKOFF_BASE_SECONDS * 2 ** (attempt - 1))
    if retry_after and re.fullmatch(r"\s*\d+(\.\d+)?\s*", str(retry_after)):
        wait = max(wait, min(config.REVIEW_BACKOFF_MAX_SECONDS, float(retry_after)))
    return wait


def ask(reviewer, prompt):
    """Send one review request to the reviewer's own provider and model, retrying on the
    same model. Returns a dict of llm_review request columns. Raises FatalReviewError."""
    url, headers, body = build_request(reviewer, prompt)
    out = {"requested_at": now(), "attempts": 0, "http_status": None, "error": None,
           "response_raw": None, "response_text": None, "reviewer_model_reported": None,
           "answered_at": None, "finish_reason": None, "input_tokens": None, "output_tokens": None}
    for attempt in range(1, config.REVIEW_MAX_ATTEMPTS + 1):
        out["attempts"] = attempt
        try:
            resp = http_post(url, headers=headers, json=body, timeout=config.REVIEW_REQUEST_TIMEOUT_SECONDS)
        except requests.RequestException as e:
            out.update(request_status="NETWORK_ERROR", http_status=None, error=f"{type(e).__name__}: {e}")
            if attempt < config.REVIEW_MAX_ATTEMPTS:
                sleep(backoff_seconds(attempt))
            continue
        out["http_status"] = resp.status_code
        out["response_raw"] = resp.text
        if resp.status_code == 200:
            try:
                data = resp.json()
            except ValueError:
                out.update(request_status="NO_TEXT", error="HTTP 200 with a body that is not JSON")
                return out
            e = extract(reviewer["provider"], data)
            out.update(reviewer_model_reported=e["reported"], finish_reason=e["finish_reason"],
                       input_tokens=e["input_tokens"], output_tokens=e["output_tokens"])
            if e["finish_reason"] in config.REVIEW_OUTPUT_LIMIT_FINISH_REASONS.get(reviewer["provider"], ()):
                out.update(request_status="OUTPUT_LIMIT", response_text=e["text"], answered_at=now(),
                           error=f"reply cut at {config.REVIEW_MAX_OUTPUT_TOKENS} output tokens "
                                 f"(finish reason {e['finish_reason']})")
                return out
            if e["text"] is None or not e["text"].strip():
                out.update(request_status="NO_TEXT", error="HTTP 200 without reply text")
                return out
            out.update(request_status="ANSWERED", response_text=e["text"], error=None, answered_at=now())
            return out
        out.update(request_status="HTTP_ERROR", error=f"HTTP {resp.status_code}: {resp.text[:500]}")
        if resp.status_code in config.REVIEW_FATAL_HTTP_STATUSES:
            raise FatalReviewError(f"{reviewer['provider']} {reviewer['model']}: HTTP {resp.status_code}: "
                                   f"{resp.text[:500]}")
        if resp.status_code not in config.REVIEW_RETRY_HTTP_STATUSES:
            return out
        if attempt < config.REVIEW_MAX_ATTEMPTS:
            sleep(backoff_seconds(attempt, resp.headers.get("Retry-After") if resp.headers else None))
    out["error"] = f"after {out['attempts']} attempts: {out['error']}"
    return out


def prepare(language, original):
    """What is sent for one program (the same for every reviewer): credit comments removed,
    then cut at config.REVIEW_MAX_CODE_CHARS, then the residue scan of the text sent.
    Returns the prompt and the llm_review columns that describe it."""
    original = original or ""
    clean, removed = credit_comments.strip(language, original)
    total = len(clean)
    shown = min(total, config.REVIEW_MAX_CODE_CHARS)
    code = clean[:shown]
    note = config.REVIEW_TRUNCATION_NOTE.format(shown=shown, total=total) if shown < total else ""
    found = credit_comments.residue(code)
    return {"prompt": config.REVIEW_PROMPT_TEMPLATE.format(language=language, code=code, truncation_note=note),
            "original_chars": len(original), "code_chars": total, "sent_chars": shown,
            "truncated": 1 if shown < total else 0, "credit_comments_removed": removed,
            "credit_residue": 1 if found else 0, "credit_residue_terms": json.dumps(found) if found else None}


def build_prompt(language, code):
    """(prompt, code_chars, sent_chars, truncated) of prepare()."""
    p = prepare(language, code)
    return p["prompt"], p["code_chars"], p["sent_chars"], p["truncated"]


# ---------------------------------------------------------------- model check

class ModelCheckError(Exception):
    pass


def auth_headers(provider):
    key = api_key(provider)
    if provider in ("openai", "deepseek", "openrouter"):
        return {"Authorization": f"Bearer {key}"}
    if provider == "anthropic":
        return {"x-api-key": key, "anthropic-version": "2023-06-01"}
    if provider == "google":
        return {"x-goog-api-key": key}
    raise ValueError(provider)


def _get(url, headers, params):
    """GET with the review retry rules (408 / 429 / 5xx / network errors). Returns the JSON body."""
    for attempt in range(1, config.REVIEW_MAX_ATTEMPTS + 1):
        try:
            resp = http_get(url, headers=headers, params=params, timeout=config.REVIEW_REQUEST_TIMEOUT_SECONDS)
        except requests.RequestException as e:
            err = f"{type(e).__name__}: {e}"
            if attempt < config.REVIEW_MAX_ATTEMPTS:
                sleep(backoff_seconds(attempt))
                continue
            raise ModelCheckError(f"model list {url}: {err}")
        if resp.status_code == 200:
            try:
                return resp.json()
            except ValueError:
                raise ModelCheckError(f"model list {url}: HTTP 200 with a body that is not JSON")
        if resp.status_code in config.REVIEW_RETRY_HTTP_STATUSES and attempt < config.REVIEW_MAX_ATTEMPTS:
            sleep(backoff_seconds(attempt, resp.headers.get("Retry-After") if resp.headers else None))
            continue
        raise ModelCheckError(f"model list {url}: HTTP {resp.status_code}: {resp.text[:500]}")


def list_models(provider):
    """Model IDs the provider lists for this key (every page)."""
    url, headers, ids, params = MODEL_LISTS[provider], auth_headers(provider), [], None
    for _ in range(100):
        data = _get(url, headers, params) or {}
        if provider == "google":
            ids += [str(m.get("name", "")).removeprefix("models/") for m in data.get("models") or []]
            if not data.get("nextPageToken"):
                break
            params = {"pageSize": 1000, "pageToken": data["nextPageToken"]}
        elif provider == "anthropic":
            ids += [m.get("id") for m in data.get("data") or []]
            if not (data.get("has_more") and data.get("last_id")):
                break
            params = {"limit": 1000, "after_id": data["last_id"]}
        else:
            ids += [m.get("id") for m in data.get("data") or []]
            break
    return [i for i in ids if i]


def check_models(models):
    """Every reviewer's model ID is in its provider's model list; exits with what was found
    otherwise. Sends no review request."""
    problems, listed = [], {}
    for m in models:
        p = m["provider"]
        if p not in listed:
            try:
                listed[p] = list_models(p)
            except ModelCheckError as e:
                listed[p] = None
                problems.append(f"{p}: {e}")
        ids = listed[p]
        if ids is None:
            continue
        if m["model"] in ids:
            print(f"  model check: {p}:{m['model']} listed")
            continue
        stem = re.split(r"[-./:]", m["model"])[0].lower()
        near = sorted(i for i in ids if i.lower().startswith(stem))[:15]
        problems.append(f"{p}: model {m['model']!r} is not in the provider's model list ({len(ids)} models); "
                        f"listed IDs starting with {stem!r}: {', '.join(near) or 'none'}")
    if problems:
        sys.exit("ERROR: model check failed; no review request was sent and nothing was written.\n  "
                 + "\n  ".join(problems) + "\nCorrect config.REVIEWER_MODELS (exact API model IDs).")


# ---------------------------------------------------------------- database

ROW_COLUMNS = ("run_id", "program_id", "language", "attributed_tool", "mode", "reviewer_provider",
               "reviewer_model", "reviewer_vendor", "reviewer_model_reported", "same_vendor", "prompt_sha256",
               "code_chars", "sent_chars", "truncated", "original_chars", "credit_comments_removed",
               "credit_residue", "credit_residue_terms", "request_status", "http_status", "attempts", "error",
               "response_text", "response_raw", "parse_status", "parse_detail", "verdict", "confidence",
               "requested_at", "answered_at", "finish_reason", "input_tokens", "output_tokens")
# request_status values that hold an answer: never asked again on --resume
DONE_STATUSES = ("ANSWERED", "OUTPUT_LIMIT")
# settings that change what is sent or asked: --resume refuses a run made with other values
RESUME_SETTINGS = ("REVIEW_MAX_CODE_CHARS", "REVIEW_MAX_OUTPUT_TOKENS", "REVIEW_TEMPERATURE",
                   "REVIEW_CREDIT_TOOL_NAMES", "REVIEW_CREDIT_VENDOR_NAMES", "REVIEW_CREDIT_RESIDUE_EXCLUDED")


def store(conn, row):
    cols = ", ".join(ROW_COLUMNS)
    upd = ", ".join(f"{c} = excluded.{c}" for c in ROW_COLUMNS if c not in ("run_id", "program_id", "reviewer_model"))
    conn.execute(f"INSERT INTO llm_review ({cols}) VALUES ({', '.join('?' * len(ROW_COLUMNS))}) "
                 f"ON CONFLICT(run_id, program_id, reviewer_model) DO UPDATE SET {upd}",
                 [row.get(c) for c in ROW_COLUMNS])


def require_tables(conn):
    have = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    missing = [t for t in ("llm_review_runs", "llm_review_sample", "llm_review") if t not in have]
    if missing:
        sys.exit(f"ERROR: table(s) {', '.join(missing)} missing. Run scripts/migrate.py first.")


SAMPLE_CSV_HEADER = ["Run_ID", "position", "program_id", "language", "attributed_tool", "stratum_available",
                     "stratum_proportional_quota", "stratum_sampled", "stratum_rule", "stratum_floor",
                     "language_sample_size"]


def write_sample_csv(run_id, sample, allocation):
    """One row per sampled program, with the allocation of its stratum (language x tool)."""
    path = os.path.join(config.LLM_REVIEW_RUNS_DIR, run_id, "sample.csv")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(SAMPLE_CSV_HEADER)
        for i, (pid, lang, tool) in enumerate(sample):
            a = allocation[lang][tool or ""]
            size = config.REVIEW_SAMPLE_SIZES[lang]
            w.writerow([run_id, i, pid, lang, tool, a["available"],
                        "" if a["proportional_quota"] is None else a["proportional_quota"], a["sampled"],
                        a["rule"], config.REVIEW_STRATUM_FLOOR, "ALL" if size is None else size])
    return path


def write_manifest(run_id, data):
    path = os.path.join(config.LLM_REVIEW_RUNS_DIR, run_id, "manifest.json")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, sort_keys=True, default=str)
    return path


def start_run(conn, run_id, models, sample, allocation, limit):
    if conn.execute("SELECT 1 FROM llm_review_runs WHERE run_id=?", (run_id,)).fetchone():
        sys.exit(f"ERROR: LLM review run {run_id} exists. Use --resume {run_id} to continue it.")
    conn.execute("INSERT INTO llm_review_runs (run_id, started_at, mode, reviewer_models, seed, sample_sizes, "
                 "allocation, prompt_sha256, config_json, limit_n, complete) VALUES (?,?,?,?,?,?,?,?,?,?,0)",
                 (run_id, now(), config.REVIEW_MODE, json.dumps(models, sort_keys=True), config.REVIEW_SEED,
                  json.dumps(config.REVIEW_SAMPLE_SIZES, sort_keys=True), json.dumps(allocation, sort_keys=True),
                  prompt_sha256(), json.dumps(run_config(), sort_keys=True, default=str), limit))
    conn.executemany("INSERT INTO llm_review_sample (run_id, program_id, language, attributed_tool, position) "
                     "VALUES (?,?,?,?,?)", [(run_id, pid, lang, tool, i) for i, (pid, lang, tool) in enumerate(sample)])
    conn.commit()


def check_resume(conn, run_id, models, sample, allocation):
    r = conn.execute("SELECT mode, reviewer_models, seed, sample_sizes, prompt_sha256, allocation, config_json "
                     "FROM llm_review_runs WHERE run_id=?", (run_id,)).fetchone()
    if r is None:
        sys.exit(f"ERROR: no LLM review run {run_id} to resume.")
    mode, rm, seed, sizes, sha, stored_alloc, cfg = r
    problems = []
    stored_cfg = json.loads(cfg) if cfg else {}
    for k in RESUME_SETTINGS:
        now_v = json.loads(json.dumps(getattr(config, k), default=str))
        if stored_cfg.get(k) != now_v:
            problems.append(f"config.{k} changed ({stored_cfg.get(k)!r} -> {now_v!r})")
    if mode != config.REVIEW_MODE:
        problems.append(f"mode {mode} != {config.REVIEW_MODE}")
    if json.loads(rm) != json.loads(json.dumps(models, sort_keys=True)):
        problems.append("config.REVIEWER_MODELS changed")
    if seed != config.REVIEW_SEED or json.loads(sizes) != json.loads(json.dumps(config.REVIEW_SAMPLE_SIZES)):
        problems.append("sample seed or sizes changed")
    if sha != prompt_sha256():
        problems.append("prompt template changed")
    if stored_alloc is None or json.loads(stored_alloc) != json.loads(json.dumps(allocation, sort_keys=True)):
        problems.append("the stratum allocation changed (sizes or floor)")
    stored = [tuple(x) for x in conn.execute(
        "SELECT program_id, language, attributed_tool FROM llm_review_sample WHERE run_id=? ORDER BY position",
        (run_id,))]
    if stored != sample:
        problems.append("the sample drawn now differs from the stored sample (analysis_set changed)")
    if problems:
        sys.exit(f"ERROR: cannot resume {run_id}: " + "; ".join(problems) + ". Start a new run.")


# ---------------------------------------------------------------- run

def run_exists(conn, run_id):
    return conn.execute("SELECT 1 FROM llm_review_runs WHERE run_id=?", (run_id,)).fetchone() is not None


def print_estimate(models, todo, prepared):
    """--estimate: per reviewer, the programs and calls of this invocation, characters to send
    and estimated input tokens (config.REVIEW_ESTIMATE_CHARS_PER_TOKEN); no network."""
    cpt = config.REVIEW_ESTIMATE_CHARS_PER_TOKEN
    print(f"  estimate (no network; input tokens = characters / {cpt}; output at most "
          f"{config.REVIEW_MAX_OUTPUT_TOKENS} tokens per call, reasoning included):")
    print(f"    {'reviewer':<34} {'programs':>8} {'calls':>6} {'chars to send':>14} {'est. input tok':>14} "
          f"{'max output tok':>14}")
    for m in models:
        mine = [t for t in todo if t[3]["model"] == m["model"]]
        chars = sum(len(prepared[t[0]]["prompt"]) for t in mine)
        print(f"    {m['provider'] + ':' + m['model']:<34} {len({t[0] for t in mine}):>8} {len(mine):>6} "
              f"{chars:>14,} {round(chars / cpt):>14,} {len(mine) * config.REVIEW_MAX_OUTPUT_TOKENS:>14,}")
    progs = {t[0] for t in todo}
    p = [prepared[pid] for pid in progs]
    print(f"    programs: {len(progs)}; credit comments removed: {sum(x['credit_comments_removed'] for x in p)} "
          f"in {sum(1 for x in p if x['credit_comments_removed'])} files; files with credit residue: "
          f"{sum(x['credit_residue'] for x in p)}; cut at {config.REVIEW_MAX_CODE_CHARS} characters: "
          f"{sum(x['truncated'] for x in p)}")


def run(run_id=None, resume=None, limit=None, max_calls=None, estimate=False, resume_if_exists=False):
    """One invocation. estimate: print the estimate and return (nothing written, no network).
    max_calls: ask at most this many pairs. resume_if_exists: with run_id, resume it when it
    exists, else start it. The model check runs first, before anything is written."""
    models = reviewers()
    if max_calls is not None and max_calls < 1:
        sys.exit("ERROR: --max-calls must be at least 1.")
    if not estimate:
        require_keys(models)
    conn = config.connect(read_only=estimate)
    fc.require_view(conn, config.ANALYSIS_SET)
    require_tables(conn)
    # Phase 11.7: the run's scope (run_scope.py); checked before anything is written, so a bad
    # --limit (below 1) leaves no started run behind
    scope = run_scope.scope_set(conn, limit)
    sample, allocation = draw_sample(conn)
    if not sample:
        conn.close()
        sys.exit("ERROR: analysis_set is empty; nothing to review.")
    if resume_if_exists:
        if not run_id or resume:
            sys.exit("ERROR: --resume-if-exists needs --run-id (and no --resume).")
        if run_exists(conn, run_id):
            resume, run_id = run_id, None
    if resume:
        check_resume(conn, resume, models, sample, allocation)
    if not estimate:
        check_models(models)                                   # before anything is written
    if resume:
        run_id = resume
    elif not estimate:
        run_id = run_id or "review-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        start_run(conn, run_id, models, sample, allocation, limit)

    answered = {(pid, m) for pid, m in conn.execute(
        f"SELECT program_id, reviewer_model FROM llm_review WHERE run_id=? AND request_status IN "
        f"({', '.join('?' * len(DONE_STATUSES))})", (run_id, *DONE_STATUSES))} if run_id else set()
    content = {pid: (code or "") for pid, code in conn.execute(
        f"SELECT program_id, original_content FROM {config.ANALYSIS_SET}")}
    todo = [(pid, lang, tool, m) for pid, lang, tool in sample for m in models if (pid, m["model"]) not in answered]
    skipped = len(sample) * len(models) - len(todo)
    if scope is not None:
        todo = [t for t in todo if t[0] in scope]          # the sampled programs inside the scope
    held_back = 0
    if max_calls is not None and len(todo) > max_calls:
        held_back = len(todo) - max_calls
        todo = todo[:max_calls]
    prepared = {}
    for pid, lang, _, _ in todo:
        if pid not in prepared:
            prepared[pid] = prepare(lang, content[pid])
    print(f"LLM security review {'estimate' if estimate else 'run ' + run_id} (mode {config.REVIEW_MODE})")
    print(f"  reviewers: {', '.join(m['provider'] + ':' + m['model'] for m in models)}")
    print(f"  sample: {len(sample)} programs; "
          f"allocation {json.dumps({k: {t: a['sampled'] for t, a in v.items()} for k, v in allocation.items()})}")
    print(f"  already answered (skipped): {skipped}; to ask now: {len(todo)}"
          + (f" (--max-calls {max_calls}: {held_back} more left for --resume)" if held_back else ""))
    if estimate:
        print_estimate(models, todo, prepared)
        conn.close()
        return None
    sample_csv = write_sample_csv(run_id, sample, allocation)

    sha = prompt_sha256()
    stop = threading.Event()
    lock = threading.Lock()
    first = {}                     # reviewer model -> HTTP status of its first REVIEW_FIRST_400_STOP requests
    stopped_by_400 = []
    n400 = config.REVIEW_FIRST_400_STOP

    def one(item):
        pid, lang, tool, m = item
        if stop.is_set():
            return None
        p = prepared[pid]
        try:
            res = ask(m, p["prompt"])
        except FatalReviewError:
            stop.set()                 # in the worker, so no further request starts
            raise
        with lock:
            seen = first.setdefault(m["model"], [])
            if len(seen) < n400:
                seen.append((res.get("http_status"), res.get("error")))
                if len(seen) == n400 and all(st == 400 for st, _ in seen):
                    stopped_by_400.append(FatalReviewError(
                        f"{m['provider']} {m['model']}: the first {n400} requests all answered HTTP 400; "
                        f"provider's text: {seen[0][1]}"))
                    stop.set()
        row = {"run_id": run_id, "program_id": pid, "language": lang, "attributed_tool": tool,
               "mode": config.REVIEW_MODE, "reviewer_provider": m["provider"], "reviewer_model": m["model"],
               "reviewer_vendor": m["vendor"], "same_vendor": same_vendor(tool, m["vendor"]),
               "prompt_sha256": sha, **{k: v for k, v in p.items() if k != "prompt"}, **res}
        if row["request_status"] == "ANSWERED":
            row["parse_status"], row["verdict"], row["confidence"], row["parse_detail"] = parse_reply(row["response_text"])
        return row

    fatal = None
    done = 0
    with ThreadPoolExecutor(max_workers=config.REVIEW_WORKERS) as ex:
        futures = [ex.submit(one, t) for t in todo]
        for fut in as_completed(futures):
            try:
                row = fut.result()
            except FatalReviewError as e:
                fatal = fatal or e
                stop.set()
                continue
            if row is None:
                continue
            store(conn, row)
            done += 1
            if done % 25 == 0:
                conn.commit()
                print(f"  {done}/{len(todo)} asked", flush=True)
    conn.commit()
    fatal = fatal or (stopped_by_400[0] if stopped_by_400 else None)

    pairs = len(sample) * len(models)
    asked_pairs = conn.execute("SELECT COUNT(*) FROM llm_review WHERE run_id=?", (run_id,)).fetchone()[0]
    complete = 1 if (fatal is None and limit is None and asked_pairs == pairs) else 0
    counts = {s: n for s, n in conn.execute(
        "SELECT COALESCE(parse_status, request_status), COUNT(*) FROM llm_review WHERE run_id=? GROUP BY 1",
        (run_id,))}
    tokens = {m: {"input_tokens": i, "output_tokens": o} for m, i, o in conn.execute(
        "SELECT reviewer_model, SUM(input_tokens), SUM(output_tokens) FROM llm_review WHERE run_id=? GROUP BY 1",
        (run_id,))}
    manifest = {"run_id": run_id, "mode": config.REVIEW_MODE, "reviewer_models": models,
                "seed": config.REVIEW_SEED, "sample_sizes": config.REVIEW_SAMPLE_SIZES,
                "stratum_floor": config.REVIEW_STRATUM_FLOOR, "allocation": allocation,
                "sample_csv": os.path.relpath(sample_csv, config.RESULTS_DIR), "pairs": pairs,
                "asked": asked_pairs, "status_counts": counts, "tokens_by_reviewer": tokens,
                "max_calls": max_calls, "left_by_max_calls": held_back,
                "prompt_sha256": sha, "config": run_config(),
                "complete": complete, "finished_at": now(), "database": os.path.abspath(config.CORPUS_DB),
                # the review may run on another machine than the pillars (trial 2 decision)
                "host": {"hostname": platform.node(), "platform": platform.platform(), "arch": platform.machine(),
                         "python": sys.version.split()[0]}}
    mpath = write_manifest(run_id, manifest)
    conn.execute("UPDATE llm_review_runs SET finished_at=?, complete=?, manifest_path=?, limit_n=? WHERE run_id=?",
                 (now(), complete, os.path.relpath(mpath, config.RESULTS_DIR), limit, run_id))
    conn.commit()
    conn.close()
    print(f"  asked {asked_pairs}/{pairs} pairs; status counts {counts}; complete={complete}")
    print(f"  manifest: {mpath}")
    if fatal is not None:
        sys.exit(f"ERROR: run stopped: {fatal}. Fix the cause and continue with --resume {run_id}.")
    if held_back:
        print(f"  stopped at --max-calls {max_calls}: {held_back} pair(s) not asked; continue with --resume {run_id}.")
    return run_id


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--db", default=None, help="database path (default: CORPUS_DB)")
    ap.add_argument("--limit", type=int, default=None, help="only the sampled programs among the first N per language of the analysis set (run_scope.py); run incomplete")
    ap.add_argument("--run-id", default=None, help="ID of a new run (default: review-<UTC time>)")
    ap.add_argument("--resume", default=None, metavar="RUN_ID", help="continue an existing run")
    ap.add_argument("--resume-if-exists", action="store_true",
                    help="with --run-id: resume that run when it exists, else start it (run_pipeline.py redo)")
    ap.add_argument("--check-models", action="store_true",
                    help="only check that every reviewer's model ID is in its provider's model list; no review request")
    ap.add_argument("--estimate", action="store_true",
                    help="print programs, calls, characters and estimated input tokens per reviewer; no network, nothing written")
    ap.add_argument("--max-calls", type=int, default=None, metavar="N",
                    help="ask at most N (program, reviewer) pairs, then stop; --resume continues")
    run_scope.add_arguments(ap)
    a = ap.parse_args()
    a.limit = run_scope.from_args(a, ap)
    if a.db:
        config.CORPUS_DB = os.path.abspath(a.db)
    if a.resume and a.run_id:
        sys.exit("ERROR: give --run-id or --resume, not both.")
    load_dotenv(os.path.join(config.REPO_ROOT, ".env"))
    if a.check_models:
        models = reviewers()
        require_keys(models)
        check_models(models)
        print("Model check passed: every reviewer's model ID is listed by its provider.")
        return
    run(run_id=a.run_id, resume=a.resume, limit=a.limit, max_calls=a.max_calls, estimate=a.estimate,
        resume_if_exists=a.resume_if_exists)


if __name__ == "__main__":
    main()
