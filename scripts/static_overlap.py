"""
static_overlap.py
-------------------------------------------
Analyzes multi-engine static analysis tool overlap and generates Figure 4:
1. Cross-tabulates the qualifying static findings (static_flag.py) over the analysis
   set, once per flag variant (main, strict, loose, each with and without
   author-mapped findings).
2. Identifies unique vs agreed static findings across engines.
3. Renders Figure 4 per variant:
   - results/static_tool_overlap_<variant>.png
   - results/static_tool_overlap_<variant>.pdf
"""

import os
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import seaborn as sns
from config import RESULTS_DIR, CORPUS_DB, connect
import run_manifest
import static_flag
from build_pillar_matrix import static_run

DB_PATH = CORPUS_DB
os.makedirs(RESULTS_DIR, exist_ok=True)

def generate_static_tool_overlap_figure(variant, setting, include_author_mapping):
    print("=" * 70)
    print(f"GENERATING FIGURE 4 (STATIC TOOL OVERLAP), variant {variant}")
    print("=" * 70)

    conn = connect(read_only=True)
    q = static_flag.qualifying(static_flag.load_findings(conn), setting, include_author_mapping)
    s_run = static_run(conn)
    conn.close()
    per_tool = {}
    for f in q:
        progs, n = per_tool.get(f["tool"], (set(), 0))
        per_tool[f["tool"]] = (progs | {f["program_id"]}, n + 1)
    rows = sorted(((t, len(p), n) for t, (p, n) in per_tool.items()), key=lambda r: -r[2])
    prog_tool_counts = sorted(static_flag.program_counts(q).items())
    prog_tool_counts = [(pid, tools) for pid, (_, tools) in prog_tool_counts]

    agreement_dist = {}
    for pid, tc in prog_tool_counts:
        agreement_dist[f"{tc} Tool{'s' if tc > 1 else ''}"] = agreement_dist.get(f"{tc} Tool{'s' if tc > 1 else ''}", 0) + 1
        
    tools = [r[0] for r in rows]
    prog_counts = [r[1] for r in rows]
    
    # Plot dual-panel Figure 4
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(14, 5.5), dpi=300)
    plt.style.use('seaborn-v0_8-whitegrid' if 'seaborn-v0_8-whitegrid' in plt.style.available else 'default')
    
    # Panel A: Static Tool Volume
    colors_tools = ['#2b5c8f', '#d95f02', '#7570b3', '#e7298a', '#66a61e']
    bars1 = ax1.bar(tools, prog_counts, color=colors_tools[:len(tools)], edgecolor='black', alpha=0.85)
    ax1.set_title("A: Programs Flagged by Static Engine", fontsize=12, fontweight='bold', pad=12)
    ax1.set_ylabel("Unique Programs Flagged", fontsize=11, fontweight='bold')
    ax1.tick_params(axis='x', rotation=30)
    ax1.bar_label(bars1, labels=[f"{int(b.get_height()):,}" for b in bars1], padding=3, fontsize=9, fontweight='bold')

    # Panel B: Inter-Engine Agreement Distribution
    labels = list(agreement_dist.keys())
    counts = list(agreement_dist.values())
    colors_agree = sns.color_palette("mako", len(labels))
    bars2 = ax2.bar(labels, counts, color=colors_agree, edgecolor='black', alpha=0.85)
    ax2.set_title("B: Static Inter-Tool Program Agreement", fontsize=12, fontweight='bold', pad=12)
    ax2.set_ylabel("Number of Programs", fontsize=11, fontweight='bold')
    ax2.set_xlabel("Engine Concurrence", fontsize=11, fontweight='bold')
    ax2.bar_label(bars2, labels=[f"{int(b.get_height()):,}" for b in bars2], padding=3, fontsize=9, fontweight='bold')

    plt.suptitle(f"Figure 4: Static Tool Volume & Inter-Tool Overlap (qualifying findings, {variant})", fontsize=14, fontweight='bold', y=1.02)
    plt.tight_layout()
    
    png_path = os.path.join(RESULTS_DIR, f"static_tool_overlap_{variant}.png")
    pdf_path = os.path.join(RESULTS_DIR, f"static_tool_overlap_{variant}.pdf")
    plt.savefig(png_path, dpi=300, bbox_inches='tight', metadata=run_manifest.png_metadata(s_run))
    plt.savefig(pdf_path, dpi=300, bbox_inches='tight', metadata={"Subject": f"run_id {s_run}"})
    plt.close()
    
    print(f"Figure 4 PNG saved to: {png_path}")
    print(f"Figure 4 PDF saved to: {pdf_path}")
    print("=" * 70)

if __name__ == "__main__":
    for name, setting, inc in static_flag.variants():
        generate_static_tool_overlap_figure(name, setting, inc)
