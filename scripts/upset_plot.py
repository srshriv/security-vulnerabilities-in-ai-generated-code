"""
upset_plot.py - UpSet plots of pillar agreement, per language and formal variant.

For each language with two or more pillars (config.PILLARS_BY_LANGUAGE): C (static, formal,
dynamic) once per formal variant, Python (static, dynamic: scripted execution). JavaScript has
one pillar, so no intersection plot is drawn (printed instead).

Only programs for which every pillar of the language ran are drawn (cell_label not
INCOMPLETE); the number left out is printed in the title. Top: programs per exact
intersection of flagged pillars (including "none flagged"); left: programs flagged per
pillar; dots: which pillars form the intersection.

Writes results/pillar_upset_<language>[_<variant>].png, each with the matrix run ID in its
PNG metadata.
"""
import os

import config
import run_manifest
from build_pillar_matrix import VARIANT_SUFFIX
from config import connect, results_path


def intersections(rows, language, variant):
    """(pillars, [(frozenset of flagged pillars, programs)], {pillar: flagged programs}, incomplete)
    for complete rows of one language; intersections sorted by size (descending)."""
    pillars = config.PILLARS_BY_LANGUAGE[language]
    sfx = VARIANT_SUFFIX[variant]
    lrows = [r for r in rows if r["language"] == language]
    complete = [r for r in lrows if r[f"cell_label{sfx}"] != "INCOMPLETE"]

    def state(r, p):
        return r[f"formal_state{sfx}"] if p == "formal" else r[f"{p}_state"]

    counts = {}
    for r in complete:
        key = frozenset(p for p in pillars if state(r, p) == "FLAGGED")
        counts[key] = counts.get(key, 0) + 1
    sizes = {p: sum(1 for r in complete if state(r, p) == "FLAGGED") for p in pillars}
    inter = sorted(counts.items(), key=lambda kv: (-kv[1], sorted(kv[0])))
    return pillars, inter, sizes, len(lrows) - len(complete)


def plot_targets(languages):
    """[(language, variant, filename)] of the plots for the languages present."""
    out = []
    for lang in languages:
        pillars = config.PILLARS_BY_LANGUAGE.get(lang, ())
        if len(pillars) < 2:
            continue
        if "formal" in pillars:
            out += [(lang, v, f"pillar_upset_{lang}_{v}.png") for v in config.FORMAL_VARIANTS]
        else:
            out.append((lang, config.FORMAL_VARIANTS[0], f"pillar_upset_{lang}.png"))
    return out


def draw(path, language, variant, pillars, inter, sizes, incomplete, run_id):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    n = len(inter)
    fig = plt.figure(figsize=(max(6, 1.1 * n + 3), 5.5), dpi=300)
    gs = fig.add_gridspec(2, 2, width_ratios=(1, max(n, 1)), height_ratios=(3, 1.2), wspace=0.05, hspace=0.05)
    ax_bar = fig.add_subplot(gs[0, 1])
    ax_dot = fig.add_subplot(gs[1, 1], sharex=ax_bar)
    ax_set = fig.add_subplot(gs[1, 0], sharey=ax_dot)

    xs = list(range(n))
    heights = [c for _, c in inter]
    ax_bar.bar(xs, heights, color="#333333", width=0.6)
    for x, h in zip(xs, heights):
        ax_bar.annotate(str(h), (x, h), ha="center", va="bottom", xytext=(0, 2), textcoords="offset points",
                        fontsize=8)
    ax_bar.set_ylabel("Programs (exact intersection)")
    ax_bar.tick_params(axis="x", bottom=False, labelbottom=False)
    for side in ("top", "right"):
        ax_bar.spines[side].set_visible(False)

    ys = list(range(len(pillars)))
    labels = [p if p != "dynamic" else f"dynamic ({config.DYNAMIC_METHOD_BY_LANGUAGE[language]})" for p in pillars]
    for x, (members, _) in enumerate(inter):
        on = [y for y, p in zip(ys, pillars) if p in members]
        ax_dot.scatter([x] * len(ys), ys, s=60, color="#dddddd", zorder=1)
        if on:
            ax_dot.scatter([x] * len(on), on, s=60, color="#333333", zorder=2)
            ax_dot.plot([x, x], [min(on), max(on)], color="#333333", linewidth=2, zorder=2)
    ax_dot.set_yticks(ys)
    ax_dot.set_yticklabels([])
    ax_dot.set_xticks(xs)
    ax_dot.set_xticklabels(["none" if not m else "" for m, _ in inter], fontsize=8)
    ax_dot.set_ylim(-0.5, len(pillars) - 0.5)
    for side in ("top", "right", "left"):
        ax_dot.spines[side].set_visible(False)

    ax_set.barh(ys, [sizes[p] for p in pillars], color="#777777", height=0.5)
    ax_set.invert_xaxis()
    ax_set.set_yticks(ys)
    ax_set.set_yticklabels(labels, fontsize=8)
    ax_set.set_xlabel("Flagged", fontsize=8)
    for side in ("top", "left"):
        ax_set.spines[side].set_visible(False)

    title = f"Pillar agreement, {language}"
    if "formal" in pillars:
        title += f" (formal: {variant.replace('_', ' ')})"
    fig.suptitle(f"{title}\n{sum(heights)} programs with every pillar run; {incomplete} incomplete not shown",
                 fontsize=10)
    fig.savefig(path, dpi=300, bbox_inches="tight", metadata=run_manifest.png_metadata(run_id))
    plt.close(fig)


def main():
    manifest = run_manifest.load()
    conn = connect(read_only=True)
    run_manifest.require_matrix_run(conn, manifest)
    cur = conn.execute("SELECT * FROM pillar_matrix")
    cols = [d[0] for d in cur.description]
    rows = [dict(zip(cols, r)) for r in cur.fetchall()]
    conn.close()
    if not rows:
        raise SystemExit("ERROR: pillar_matrix is empty.")
    languages = sorted({r["language"] for r in rows})
    for lang in languages:
        if len(config.PILLARS_BY_LANGUAGE.get(lang, ())) < 2:
            print(f"{lang}: one pillar ({', '.join(config.PILLARS_BY_LANGUAGE.get(lang, ()))}); no UpSet plot.")
    for lang, variant, name in plot_targets(languages):
        pillars, inter, sizes, incomplete = intersections(rows, lang, variant)
        path = results_path(name)
        draw(path, lang, variant, pillars, inter, sizes, incomplete, manifest["matrix_run_id"])
        print(f"Saved {path}")


if __name__ == "__main__":
    main()
