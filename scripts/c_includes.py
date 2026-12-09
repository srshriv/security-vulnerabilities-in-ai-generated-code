"""
c_includes.py - find the #include lines of a C file and resolve them in a repository tree
(Phase 12). Pure functions: no network, no file system. fetch_headers.py uses them.

Scanning (includes_of): comments and line continuations are removed first (string and
character literals are respected), then every `#include "x"` and `#include <x>` line is taken
in textual order. Conditional compilation is NOT evaluated: an include inside `#ifdef _WIN32`
is recorded like any other (a missing header there may not stop the compile). A computed
include (`#include MACRO`) is recorded with form "macro" and is never resolved.

Resolution (resolve), deterministic, per include, in this order (user's rules):
  "a/b.h"  1. relative to the including file's directory           rule REL_DIR
           2. relative to each parent directory, up to the root    rule REL_PARENT
           3. the unique path in the tree equal to a/b.h or ending in /a/b.h   rule TREE_SUFFIX;
              several: the one sharing the longest leading path (whole directory names) with
              the including file, ties broken by the smallest path; ambiguous = True
           4. not in the tree: a system header of the sandbox images -> SYSTEM, else NOT_IN_PROJECT
  <a/b.h>  a system header of the sandbox images -> SYSTEM (not fetched); otherwise steps 1-3;
           not in the tree -> THIRD_PARTY_NOT_INSTALLED
A candidate that leaves the repository root ("../" above it) is skipped. A found path that is
a symbolic link is SYMLINK, one without a header extension NOT_A_HEADER (never fetched).

include_dirs: the directories to pass as -I so the compiler finds what resolve() found
(order of first need); compiler_pick: which fetched file the compiler would really take with
those directories (gcc / clang search order for "" and <>), so differences can be recorded.
"""
import posixpath
import re

_INCLUDE = re.compile(r'^[ \t]*#[ \t]*include[ \t]*(?:"([^"\n]+)"|<([^>\n]+)>|(\S.*?))[ \t]*$', re.M)

FOUND_RULES = ("REL_DIR", "REL_PARENT", "TREE_SUFFIX")


def strip_comments(text):
    """C source with comments replaced by a space (newlines inside block comments kept, so line
    numbers stay right) and backslash-newline continuations joined (padded at the end of the
    logical line, so later line numbers stay right too)."""
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    out, i, n = [], 0, len(text)
    pending_newlines = 0
    while i < n:
        c = text[i]
        if c == "\\" and i + 1 < n and text[i + 1] == "\n":
            pending_newlines += 1
            i += 2
            continue
        if c == "\n" and pending_newlines:
            out.append("\n" * (pending_newlines + 1))
            pending_newlines = 0
            i += 1
            continue
        if c == "/" and i + 1 < n and text[i + 1] == "*":
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
            out.append(" " + "\n" * text.count("\n", i, j))
            i = j
            continue
        if c == "/" and i + 1 < n and text[i + 1] == "/":
            j = text.find("\n", i)
            i = n if j < 0 else j
            out.append(" ")
            continue
        if c in "\"'":
            j = i + 1
            while j < n and text[j] != c and text[j] != "\n":
                j += 2 if text[j] == "\\" else 1
            out.append(text[i:j + 1])
            i = j + 1
            continue
        out.append(c)
        i += 1
    if pending_newlines:
        out.append("\n" * pending_newlines)
    return "".join(out)


def includes_of(text):
    """[(line, form, spelling)] in textual order; form 'quote', 'angle' or 'macro'."""
    clean = strip_comments(text or "")
    out = []
    for m in _INCLUDE.finditer(clean):
        line = clean.count("\n", 0, m.start()) + 1
        if m.group(1) is not None:
            out.append((line, "quote", m.group(1).strip()))
        elif m.group(2) is not None:
            out.append((line, "angle", m.group(2).strip()))
        else:
            out.append((line, "macro", m.group(3).strip()))
    return out


def is_header(path, extensions):
    return path.lower().endswith(tuple(e.lower() for e in extensions))


def _inside(path):
    """Normalised repository path, or None when it leaves the root."""
    norm = posixpath.normpath(path)
    if norm.startswith("../") or norm == ".." or norm.startswith("/") or norm == ".":
        return None
    return norm


def _common_prefix_len(a, b):
    pa, pb = a.split("/")[:-1], b.split("/")[:-1]
    k = 0
    while k < len(pa) and k < len(pb) and pa[k] == pb[k]:
        k += 1
    return k


def parents(directory):
    """The directory itself, then each parent up to the root ('')."""
    out, d = [directory], directory
    while d:
        d = posixpath.dirname(d)
        out.append(d)
    return out


class Tree:
    """A repository tree at one commit: blobs (path -> size), symbolic links, and a suffix index."""

    def __init__(self, entries):
        self.blobs, self.symlinks = {}, set()
        for e in entries:
            if e.get("type") != "blob":
                continue
            if e.get("mode") == "120000":
                self.symlinks.add(e["path"])
            else:
                self.blobs[e["path"]] = e.get("size")
        self._by_name = {}
        for p in list(self.blobs) + list(self.symlinks):
            self._by_name.setdefault(posixpath.basename(p), []).append(p)

    def has(self, path):
        return path in self.blobs or path in self.symlinks

    def ending_in(self, spelling):
        norm = posixpath.normpath(spelling)
        if norm.startswith("..") or norm.startswith("/"):
            return []
        return sorted(p for p in self._by_name.get(posixpath.basename(norm), ())
                      if p == norm or p.endswith("/" + norm))


def resolve(including_path, form, spelling, tree, system_headers, extensions):
    """Resolution of one include. Returns a dict: status, path (repository path or None), rule,
    ambiguous (bool), candidates (number of tree matches for TREE_SUFFIX), search_dir (the
    directory the path was found from: path = normpath(search_dir/spelling))."""
    res = {"status": None, "path": None, "rule": None, "ambiguous": False, "candidates": 0, "search_dir": None}
    if form == "macro":
        return dict(res, status="MACRO_INCLUDE")
    spelling_norm = posixpath.normpath(spelling)
    if form == "angle" and spelling_norm in system_headers:
        return dict(res, status="SYSTEM")
    found = None
    for k, d in enumerate(parents(posixpath.dirname(including_path))):
        cand = _inside(posixpath.join(d, spelling)) if d else _inside(spelling)
        if cand and tree.has(cand):
            found = (cand, "REL_DIR" if k == 0 else "REL_PARENT", d)
            break
    if found is None:
        matches = tree.ending_in(spelling)
        if matches:
            best = sorted(matches, key=lambda p: (-_common_prefix_len(p, including_path), p))[0]
            sdir = best[:-len(spelling_norm)].rstrip("/") if best != spelling_norm else ""
            found = (best, "TREE_SUFFIX", sdir)
            res.update(ambiguous=len(matches) > 1, candidates=len(matches))
    if found is None:
        if form == "quote":
            return dict(res, status="SYSTEM" if spelling_norm in system_headers else "NOT_IN_PROJECT")
        return dict(res, status="THIRD_PARTY_NOT_INSTALLED")
    path, rule, sdir = found
    res.update(path=path, rule=rule, search_dir=sdir)
    if path in tree.symlinks:
        return dict(res, status="SYMLINK")
    if not is_header(path, extensions):
        return dict(res, status="NOT_A_HEADER")
    return dict(res, status="FOUND")


def include_dirs(records, credited_path):
    """-I directories (repository paths, '' = root) in order of first need, from resolved
    records [{from, form, status, search_dir, ...}] in discovery order. A header's own directory
    is searched first for "..." by the compiler, so it is not added for a header's quoted
    include found there; the credited file is compiled as prog.c elsewhere, so its directory is
    added whenever it is needed."""
    out = []
    for r in records:
        if r["status"] != "FOUND" or r["search_dir"] is None:
            continue
        d = r["search_dir"]
        if r["from"] != credited_path and r["form"] == "quote" and d == posixpath.dirname(r["from"]):
            continue
        if d not in out:
            out.append(d)
    return out


def compiler_pick(from_path, form, spelling, dirs, fetched, credited_path):
    """The fetched repository path gcc / clang would open for this include with -I dirs (in
    order), or None (it would go on to the system directories). "...": the including file's
    own directory first (not for the credited file, compiled as prog.c), then the -I dirs;
    <...>: the -I dirs only. Only fetched files exist in the sandbox."""
    search = []
    if form == "quote" and from_path != credited_path:
        search.append(posixpath.dirname(from_path))
    search += list(dirs)
    for d in search:
        cand = _inside(posixpath.join(d, spelling)) if d else _inside(spelling)
        if cand and cand in fetched:
            return cand
    return None
