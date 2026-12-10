#!/usr/bin/env python3
"""
build_failure_report.py - read-only report on C files no tier builds (FIX_PLAN Phase 13 C).

  python scripts/build_failure_report.py [--db corpus.db] [--headers-db headers_staging.db]
                                         [--toolchain gcc11] [--top-headers 30] [--top-errors 15]

Prints, for the toolchain's NONE rows of c_build_tiers:
  - counts per reason (MISSING_PROJECT_HEADER, MISSING_THIRD_PARTY_HEADER, OTHER_ERROR);
  - the most frequent missing third-party headers, with file counts: the first fatal one
    (c_build_tiers.missing_header) and, with --headers-db, every header a file includes at any
    depth that is THIRD_PARTY_NOT_INSTALLED (header_includes);
  - the most frequent OTHER_ERROR messages (identifiers and numbers replaced by X and N; each
    message counted once per file) and a class per file: the classes a compiler option could
    change are IMPLICIT_FUNCTION_DECLARATION, INT_CONVERSION and INCOMPATIBLE_FUNCTION_POINTER
    (clang 16 makes these errors; gcc 11 warns).
Both databases are opened read-only; nothing is written.
"""
import argparse
import re
import sqlite3
import sys
from collections import Counter

import config

OPTION_CLASSES = {
    "IMPLICIT_FUNCTION_DECLARATION": "-Wno-error=implicit-function-declaration (or -std=gnu89)",
    "INT_CONVERSION": "-Wno-error=int-conversion",
    "INCOMPATIBLE_FUNCTION_POINTER": "-Wno-error=incompatible-function-pointer-types",
}
CLASSES = [
    ("IMPLICIT_FUNCTION_DECLARATION", r"implicit (function )?declaration of function|implicit function declarations"),
    ("INT_CONVERSION", r"-Wint-conversion"),
    ("INCOMPATIBLE_FUNCTION_POINTER", r"-Wincompatible-function-pointer-types"),
    ("SCRIPT_SHEBANG", r"invalid preprocessing directive #?!|#!"),
    ("FOREIGN_ASSEMBLY", r"Assembler messages|unknown mnemonic|unrecognized instruction|too few operands for instruction"),
    ("VECTOR_OR_INTRINSIC", r"vector type|__m\d+|immintrin"),
    ("NOT_C", r"before 'lambda'|expected identifier or '\(' before '--' token"),
    ("UNDECLARED_NAME", r"undeclared|unknown type name|has no member|incomplete type|undefined type"),
    ("REDEFINITION", r"redefinition of|conflicting types"),
]


def classify(text):
    for name, rx in CLASSES:
        if re.search(rx, text or ""):
            return name
    return "OTHER"


def messages(text):
    out = set()
    for line in (text or "").splitlines():
        m = re.search(r"\b(?:fatal )?error: (.*)|Error: (.*)", line)
        if m:
            s = re.sub(r"'[^']*'|`[^`]*'", "'X'", m.group(1) or m.group(2))
            out.add(re.sub(r"\d+", "N", s).strip()[:120])
    return out


def report(conn, hconn=None, toolchain=config.C_REFERENCE_TOOLCHAIN, top_headers=30, top_errors=15):
    rows = conn.execute("SELECT program_id, reason, missing_header, error_text FROM c_build_tiers "
                        "WHERE toolchain = ? AND tier = 'NONE'", (toolchain,)).fetchall()
    out = {"toolchain": toolchain, "none": len(rows), "reasons": dict(Counter(r[1] for r in rows))}
    out["first_missing_third_party"] = Counter(r[2] for r in rows
                                               if r[1] == "MISSING_THIRD_PARTY_HEADER").most_common(top_headers)
    if hconn is not None:
        out["any_depth_third_party"] = hconn.execute(
            "SELECT spelling, COUNT(DISTINCT raw_file_id) n FROM header_includes "
            "WHERE status = 'THIRD_PARTY_NOT_INSTALLED' GROUP BY spelling ORDER BY n DESC, spelling LIMIT ?",
            (top_headers,)).fetchall()
    other = [r for r in rows if r[1] == "OTHER_ERROR"]
    msgs = Counter(m for r in other for m in messages(r[3]))
    out["other_error_messages"] = msgs.most_common(top_errors)
    out["other_error_classes"] = dict(Counter(classify(r[3]) for r in other).most_common())
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--db", default=config.CORPUS_DB)
    ap.add_argument("--headers-db", help="headers_staging.db of fetch_headers.py (read-only)")
    ap.add_argument("--toolchain", default=config.C_REFERENCE_TOOLCHAIN, choices=sorted(config.C_TOOLCHAINS))
    ap.add_argument("--top-headers", type=int, default=30)
    ap.add_argument("--top-errors", type=int, default=15)
    a = ap.parse_args(argv)
    conn = config.connect(a.db, read_only=True)
    hconn = sqlite3.connect(f"file:{a.headers_db}?mode=ro", uri=True) if a.headers_db else None
    r = report(conn, hconn, a.toolchain, a.top_headers, a.top_errors)
    print(f"{r['toolchain']}: {r['none']} file(s) at tier NONE; reasons {r['reasons']}")
    print(f"\nMissing third-party header, first fatal one ({len(r['first_missing_third_party'])} shown):")
    for h, n in r["first_missing_third_party"]:
        print(f"  {n:5d}  {h}")
    if "any_depth_third_party" in r:
        print("\nThird-party headers not installed, included at any depth (headers DB):")
        for h, n in r["any_depth_third_party"]:
            print(f"  {n:5d}  {h}")
    print("\nOTHER_ERROR messages (files):")
    for m, n in r["other_error_messages"]:
        print(f"  {n:5d}  {m}")
    print("\nOTHER_ERROR classes (files):")
    for c, n in r["other_error_classes"].items():
        print(f"  {n:5d}  {c}" + (f"   <- a compiler option: {OPTION_CLASSES[c]}" if c in OPTION_CLASSES else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
