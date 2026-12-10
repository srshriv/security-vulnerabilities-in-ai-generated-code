#!/usr/bin/env python3
"""
credit_comments.py - remove AI credit comments from a file before the LLM review sends it
(probe stage final settings; config.REVIEW_CREDIT_*).

Terms (ignoring case): every collection phrase (config.collection_phrases(), matched as in
stage 1: content_check.strict_pattern) and every tool or vendor name as a whole word
(REVIEW_CREDIT_TOOL_NAMES, REVIEW_CREDIT_VENDOR_NAMES, the tool names of the collection, the
keys and vendors of TOOL_VENDOR and the vendors of REVIEWER_MODELS). As in stage 1, a tool
name may be followed directly by a digit ("GPT4", "Claude3"); "ClaudeBot" or "Geminix" do
not match. The words of a name or phrase are on one line, separated by spaces or tabs.

Comments as in stage 1 (verify_comment_location.py): Python # comments (tokenize; when the
file does not tokenize, '#' to end of line on every line), C and JavaScript // to end of
line and /* ... */ (an unterminated /* is not a comment). Like stage 1 the C / JavaScript
scanner does not know string literals: a '//' inside a string ("http://...") starts a
comment for it too, except a '//' right after ':' (a URL such as http://, which stage 1 read
as a comment; removing from there would cut code). A run of full-line comments (nothing but
spaces before them) on consecutive lines is one comment; a comment after code on its line and
a block comment are one comment each. A matching comment is removed whole (a run: every line of it);
a line left empty by the removal is dropped, trailing spaces before a removed comment too.

residue(text): the terms still in the text (anywhere: strings, docstrings, identifiers),
leaving out config.REVIEW_CREDIT_RESIDUE_EXCLUDED (names that are also ordinary words in code).
"""
import bisect
import io
import re
import tokenize

import config
import content_check

_SENTINEL = "\x00"


def _name_pattern(name):
    words = r"[ \t]+".join(re.escape(w) for w in name.split())
    return re.compile(rf"(?<![A-Za-z0-9_]){words}(?![A-Za-z_])", re.IGNORECASE)


def names():
    """Tool and vendor names, first spelling kept, duplicates (ignoring case) removed."""
    out, seen = [], set()
    cands = (list(config.REVIEW_CREDIT_TOOL_NAMES) + list(config.COLLECTION_TOOL_NAMES)
             + list(config.REVIEW_CREDIT_VENDOR_NAMES) + sorted(set(config.TOOL_VENDOR.values()))
             + [m.get("vendor") for m in config.REVIEWER_MODELS if m.get("vendor")]
             + list(config.TOOL_VENDOR))
    for n in cands:
        if n and n.lower() not in seen:
            seen.add(n.lower())
            out.append(n)
    return out


def terms(for_residue=False):
    """[(label, compiled pattern)]: collection phrases, then names. for_residue leaves out
    config.REVIEW_CREDIT_RESIDUE_EXCLUDED (names, and phrases built on them)."""
    excluded = {n.lower() for n in config.REVIEW_CREDIT_RESIDUE_EXCLUDED} if for_residue else set()
    out = []
    for phrase, group, _ in config.collection_phrases():
        if not (set(w.lower() for w in phrase.split()) & excluded):
            out.append((phrase, content_check.strict_pattern(phrase, group)))
    out += [(n, _name_pattern(n)) for n in names() if n.lower() not in excluded]
    return out


def matches(text, term_list=None):
    """Labels of the terms found in text, in term order."""
    term_list = terms() if term_list is None else term_list
    return [label for label, pat in term_list if pat.search(text)]


# ---------------------------------------------------------------- comment spans

def _line_starts(text):
    starts = [0]
    for m in re.finditer(r"\n", text):
        starts.append(m.end())
    return starts


def _hash_line_comments(text):
    """Fallback (file does not tokenize): '#' to end of line, as stage 1."""
    out, pos = [], 0
    for i, line in enumerate(text.split("\n")):
        if "#" in line:
            out.append(("line", pos + line.index("#"), pos + len(line), i))
        pos += len(line) + 1
    return out


def _python_comments(text):
    starts = _line_starts(text)
    try:
        out = []
        for tok in tokenize.generate_tokens(io.StringIO(text).readline):
            if tok.type == tokenize.COMMENT:
                (sr, sc), (er, ec) = tok.start, tok.end
                out.append(("line", starts[sr - 1] + sc, starts[er - 1] + ec, sr - 1))
        return out
    except Exception:          # tokenize.TokenError, IndentationError, ... (stage 1 does the same)
        return _hash_line_comments(text)


def _c_comments(text):
    """Left-to-right scan: /* ... */ (terminated) and // to end of line."""
    out, i, n = [], 0, len(text)
    line_of = _line_starts(text)
    while i < n - 1:
        two = text[i:i + 2]
        if two == "/*":
            j = text.find("*/", i + 2)
            if j != -1:
                out.append(("block", i, j + 2, bisect.bisect_right(line_of, i) - 1))
                i = j + 2
                continue
            i += 1
            continue
        if two == "//" and not (i > 0 and text[i - 1] == ":"):
            j = text.find("\n", i)
            j = n if j == -1 else j
            out.append(("line", i, j, bisect.bisect_right(line_of, i) - 1))
            i = j
            continue
        i += 1
    return out


def comments(language, text):
    """[[(start, end), ...]]: one entry per comment (a run of consecutive line comments is one
    comment with several spans)."""
    raw = _python_comments(text) if language == "Python" else _c_comments(text)
    groups, prev_line = [], None
    for kind, s, e, line in sorted(raw, key=lambda c: c[1]):
        full = kind == "line" and not text[text.rfind("\n", 0, s) + 1:s].strip()
        if full and prev_line is not None and line == prev_line + 1:
            groups[-1].append((s, e))
        else:
            groups.append([(s, e)])
        prev_line = line if full else None
    return groups


def strip(language, text):
    """(text without credit comments, number of comments removed)."""
    if not text:
        return text or "", 0
    term_list = terms()
    hit = [spans for spans in comments(language, text)
           if any(matches(text[s:e], term_list) for s, e in spans)]
    if not hit:
        return text, 0
    remove = [span for spans in hit for span in spans]
    sentinel = _SENTINEL if _SENTINEL not in text else "﷐"
    parts, pos = [], 0
    for s, e in sorted(remove):
        parts.append(text[pos:s])
        parts.append(sentinel)
        pos = e
    parts.append(text[pos:])
    joined = "".join(parts)
    lines = []
    for line in joined.split("\n"):
        if sentinel in line:
            line = line.replace(sentinel, "").rstrip()
            if not line.strip():
                continue
        lines.append(line)
    out = "\n".join(lines)
    if joined.endswith("\n") and not out.endswith("\n") and out:
        out += "\n"
    return out, len(hit)


def residue(text):
    """Terms still in the text (for credit_residue), leaving out the excluded names."""
    return matches(text or "", terms(for_residue=True))
