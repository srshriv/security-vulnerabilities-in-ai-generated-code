"""
coverage_violin.py - distribution of dynamic coverage per language, from pillar_matrix.

  C       line coverage of prog.c: clang source-based coverage (llvm-cov) replaying the
          final AFL++ queue on a build without sanitizers or AFL++ instrumentation (%)
  Python  line coverage of scripted execution over all inputs (coverage.py, %)
JavaScript has no dynamic pillar (NOT_APPLICABLE) and is not drawn. The two tools differ
and are drawn in separate panels.

Writes results/coverage_violin.png with the matrix run ID in its PNG metadata.
"""
import sys

import run_manifest
from config import connect, results_path

MEASURES = (("C", "line_coverage_pct", "C: line coverage, llvm-cov (%)"),
            ("Python", "line_coverage_pct", "Python: line coverage (%)"))


def generate_coverage_violin():
    manifest = run_manifest.load()
    conn = connect(read_only=True)
    run_manifest.require_matrix_run(conn, manifest)
    data = []
    for lang, col, label in MEASURES:
        vals = [r[0] for r in conn.execute(
            f"SELECT {col} FROM pillar_matrix WHERE language = ? AND {col} IS NOT NULL", (lang,))]
        if vals:
            data.append((label, vals))
        else:
            print(f"{label}: no measured values.")
    conn.close()
    if not data:
        sys.exit("ERROR: no coverage values in pillar_matrix; nothing to draw.")

    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    fig, axes = plt.subplots(1, len(data), figsize=(4.5 * len(data), 5), dpi=300, squeeze=False)
    for ax, (label, vals) in zip(axes[0], data):
        parts = ax.violinplot(vals, showmeans=True, showmedians=True, showextrema=True)
        for pc in parts["bodies"]:
            pc.set_facecolor("#888888")
            pc.set_edgecolor("black")
        ax.set_xticks([1])
        ax.set_xticklabels([f"n={len(vals)}"])
        ax.set_ylabel(label)
        ax.set_ylim(0, 100)
    fig.suptitle("Dynamic coverage by language")
    fig.tight_layout()
    out_path = results_path("coverage_violin.png")
    fig.savefig(out_path, dpi=300, metadata=run_manifest.png_metadata(manifest["matrix_run_id"]))
    plt.close(fig)
    print(f"Coverage violin plot saved to: {out_path}")


if __name__ == "__main__":
    generate_coverage_violin()
