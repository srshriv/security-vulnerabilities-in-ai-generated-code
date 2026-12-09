#!/usr/bin/env python3
"""
list_python_imports.py - the most imported third-party packages across the Python programs of
the analysis set (FIX_PLAN Phase 11.5b). Source is only PARSED (ast.parse); nothing is
imported or executed, so this runs on the host.

For every Python program of config.ANALYSIS_SET (file_content), every `import a.b` and
`from a.b import c` (absolute, level 0) gives the top-level name `a`. A name is
  stdlib      in sys.stdlib_module_names of the Python running this script (its version is
              recorded; the dynamic image runs config.DYNAMIC_PYTHON_VERSION) or __future__
  local       a module or directory of that name among the corpus paths of the program's
              own repository (run_dynamic.local_module_names, the same evidence as the
              ENV_ERROR subtype MISSING_LOCAL); relative imports are counted separately
  third_party everything else
Counts are PROGRAMS (a program importing a name twice counts once), with how many of them
import it only inside a try block (an optional import) and only inside a function or class
(not at module level). Programs that do not parse under this Python are counted and listed.

This lists names only. It does not map import names to PyPI distributions and does not
choose packages to install.

Outputs: results/python_imports/<UTC time>/imports.json and third_party.csv; the top
--top names are printed.

Usage:
  python3 scripts/list_python_imports.py [--db PATH] [--top N]
"""
import argparse
import ast
import csv
import json
import os
import sys
from datetime import datetime, timezone

import config
import formal_common as fc
from run_dynamic import local_module_names


def imports_of(source):
    """[(top_name, in_try, in_def)] of the absolute imports of a source text, and the number
    of relative imports. Raises SyntaxError / ValueError when it does not parse."""
    tree = ast.parse(source)
    out, relative = [], 0

    def walk(node, in_try, in_def):
        nonlocal relative
        for child in ast.iter_child_nodes(node):
            t = in_try or isinstance(child, (ast.Try, getattr(ast, "TryStar", ast.Try)))
            d = in_def or isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda))
            if isinstance(child, ast.Import):
                out.extend((a.name.split(".")[0], in_try, in_def) for a in child.names)
            elif isinstance(child, ast.ImportFrom):
                if child.level:
                    relative += 1
                elif child.module:
                    out.append((child.module.split(".")[0], in_try, in_def))
            walk(child, t, d)
    walk(tree, False, False)
    return out, relative


def classify(name, local_names):
    if name == "__future__" or name in sys.stdlib_module_names:
        return "stdlib"
    if name in local_names:
        return "local"
    return "third_party"


def collect(db_path):
    conn = config.connect(db_path, read_only=True)
    fc.require_view(conn, config.ANALYSIS_SET)
    rows = conn.execute(f"SELECT program_id, repo_name, file_content FROM {config.ANALYSIS_SET} "
                        f"WHERE language = 'Python' ORDER BY program_id").fetchall()
    repos = sorted({r[1] for r in rows if r[1] not in (None, "SYNTHETIC")})
    paths = {}
    for i in range(0, len(repos), 500):
        chunk = repos[i:i + 500]
        for repo, path in conn.execute(f"SELECT repo_name, file_path FROM raw_files WHERE repo_name IN "
                                       f"({','.join('?' * len(chunk))})", chunk):
            paths.setdefault(repo, []).append(path)
    conn.close()
    names, unparsable, relative_programs = {}, [], 0
    for pid, repo, src in rows:
        try:
            found, relative = imports_of(src or "")
        except (SyntaxError, ValueError) as e:
            unparsable.append({"program_id": pid, "error": f"{e.__class__.__name__}: {e}"[:300]})
            continue
        relative_programs += int(relative > 0)
        local = local_module_names(repo, paths.get(repo, []))
        per = {}
        for name, in_try, in_def in found:
            t, d = per.get(name, (True, True))
            per[name] = (t and in_try, d and in_def)          # True only if EVERY import of it is so
        for name, (only_try, only_def) in per.items():
            e = names.setdefault(name, {"kind": classify(name, local), "programs": 0, "only_in_try": 0,
                                        "only_inside_def": 0, "local_in_programs": 0})
            e["programs"] += 1
            e["only_in_try"] += int(only_try)
            e["only_inside_def"] += int(only_def)
            if name in local:
                e["local_in_programs"] += 1
    # a name is local only when every program importing it has local evidence; otherwise
    # third_party, with local_in_programs showing how many programs had such evidence
    for e in names.values():
        if e["kind"] == "local" and e["local_in_programs"] < e["programs"]:
            e["kind"] = "third_party"
    return {"programs": len(rows), "programs_parsed": len(rows) - len(unparsable),
            "programs_with_relative_imports": relative_programs, "unparsable": unparsable, "names": names}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--db", default=config.CORPUS_DB)
    ap.add_argument("--top", type=int, default=40)
    a = ap.parse_args(argv)
    if not os.path.exists(a.db):
        sys.exit(f"ERROR: database {a.db} not found.")
    res = collect(a.db)
    third = sorted(((n, e) for n, e in res["names"].items() if e["kind"] == "third_party"),
                   key=lambda kv: (-kv[1]["programs"], kv[0]))
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out_dir = os.path.join(config.RESULTS_DIR, "python_imports", stamp)
    os.makedirs(out_dir, exist_ok=True)
    meta = {"database": os.path.abspath(a.db), "parser_python": sys.version.split()[0],
            "dynamic_image_python": config.DYNAMIC_PYTHON_VERSION}
    with open(os.path.join(out_dir, "imports.json"), "w") as f:
        json.dump(dict(meta, **res), f, indent=2, sort_keys=True)
    with open(os.path.join(out_dir, "third_party.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["import_name", "programs", "only_in_try", "only_inside_def", "local_in_programs"])
        for n, e in third:
            w.writerow([n, e["programs"], e["only_in_try"], e["only_inside_def"], e["local_in_programs"]])
    print(f"Python programs: {res['programs']} (parsed {res['programs_parsed']} with Python {meta['parser_python']}; "
          f"{len(res['unparsable'])} do not parse)")
    print(f"Distinct third-party import names: {len(third)}; local: "
          f"{sum(1 for e in res['names'].values() if e['kind'] == 'local')}; programs with relative imports: "
          f"{res['programs_with_relative_imports']}")
    print(f"{'import name':<28} {'programs':>8} {'only try':>9} {'only def':>9}")
    for n, e in third[:a.top]:
        print(f"{n:<28} {e['programs']:>8} {e['only_in_try']:>9} {e['only_inside_def']:>9}")
    print(f"Written: {out_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
