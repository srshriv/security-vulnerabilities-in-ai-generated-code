"""
cwe_heatmap.py - qualifying static findings per 100 programs, by attributed tool x language
and CWE, for each static-flag variant (static_flag.variants()).

Rows: attributed tool [language]. Denominator of a row: its programs of analysis_set on
which every required static tool ran with status OK (static_flag.static_ran); only their
findings are counted. Columns: the most frequent CWEs (config.HEATMAP_TOP_CWES).
Cell = qualifying findings / programs * 100. The row denominators are printed in the labels.

Writes results/cwe_heatmap_<variant>.png with the static run ID in its PNG metadata.
"""
import sys

import config
import model_verification
import run_manifest
import static_flag
from build_pillar_matrix import static_run
from config import connect, results_path


def table(findings, programs, complete, setting, include_author_mapping):
    """({(tool, lang): programs}, {(tool, lang): {cwe: findings}}) over static-complete programs.
    programs: {program_id: (attributed_tool, language)}."""
    den, num = {}, {}
    for pid, key in programs.items():
        if complete.get(pid):
            den[key] = den.get(key, 0) + 1
    for f in static_flag.qualifying(findings, setting, include_author_mapping):
        if not complete.get(f["program_id"]) or f["program_id"] not in programs:
            continue
        key = programs[f["program_id"]]
        row = num.setdefault(key, {})
        row[f["cwe"]] = row.get(f["cwe"], 0) + 1
    return den, num


def per_100(den, num, cwes):
    """{(tool, lang): [findings per 100 programs for each cwe]}; rows with no programs left out."""
    return {k: [num.get(k, {}).get(c, 0) / den[k] * 100 for c in cwes] for k in sorted(den, key=str) if den[k]}


def generate_heatmap(variant, setting, include_author_mapping, conn, s_run):
    unverified = model_verification.unverified_ids(conn)
    programs = {p: (str(t), l) for p, t, l in
                conn.execute(f"SELECT program_id, attributed_tool, language FROM {config.ANALYSIS_SET}")
                if p not in unverified}
    print(model_verification.note(len(unverified), f"heatmap ({variant})"))
    den, num = table(static_flag.load_findings(conn), programs, static_flag.static_ran(conn),
                     setting, include_author_mapping)
    totals = {}
    for row in num.values():
        for c, n in row.items():
            totals[c] = totals.get(c, 0) + n
    if not totals:
        print(f"No qualifying findings under variant {variant}; no heatmap.")
        return
    cwes = sorted(totals, key=lambda c: (-totals[c], c))[:config.HEATMAP_TOP_CWES]
    data = per_100(den, num, cwes)

    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    import seaborn as sns

    labels = [f"{t} [{l}] (n={den[(t, l)]})" for t, l in data]
    plt.figure(figsize=(11, 6), dpi=300)
    sns.heatmap(list(data.values()), annot=True, fmt=".1f", cmap="YlOrRd", xticklabels=cwes, yticklabels=labels,
                cbar_kws={"label": "Qualifying findings per 100 programs"}, linewidths=0.5)
    plt.title(f"Qualifying static findings per 100 programs by attributed tool and CWE ({variant})",
              fontsize=12, fontweight="bold", pad=15)
    plt.xlabel("CWE")
    plt.ylabel("Attributed tool [language] (programs with every static tool OK)")
    plt.xticks(rotation=45, ha="right")
    plt.tight_layout()
    path = results_path(f"cwe_heatmap_{variant}.png")
    plt.savefig(path, dpi=300, metadata=run_manifest.png_metadata(s_run))
    plt.close()
    print(f"Heatmap saved to {path}")


def main():
    conn = connect(read_only=True)
    s_run = static_run(conn)
    if s_run is None:
        sys.exit("ERROR: no static run in static_tool_runs. Run scripts/run_static.py first.")
    for name, setting, inc in static_flag.variants():
        generate_heatmap(name, setting, inc, conn, s_run)
    conn.close()


if __name__ == "__main__":
    main()
