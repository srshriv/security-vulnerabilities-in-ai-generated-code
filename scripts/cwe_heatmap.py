import pandas as pd
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import seaborn as sns

from config import connect, results_path
import static_flag

def generate_heatmap(variant, setting, include_author_mapping):
    """Qualifying static findings (static_flag.py) per attributed tool and CWE, for one variant."""
    conn = connect(read_only=True)
    tool_of = dict(conn.execute("SELECT program_id, attributed_tool FROM analysis_set").fetchall())
    q = static_flag.qualifying(static_flag.load_findings(conn), setting, include_author_mapping)
    df = pd.DataFrame([{"attributed_tool": tool_of[f["program_id"]], "cwe": f["cwe"]} for f in q],
                      columns=["attributed_tool", "cwe"])

    if df.empty:
        print(f"No qualifying findings under variant {variant}.")
        conn.close()
        return

    # Filter to top 10 most frequent CWEs for publication-quality readability
    top_cwes = df['cwe'].value_counts().head(10).index
    df_filtered = df[df['cwe'].isin(top_cwes)]
    
    # Create cross-tabulation matrix
    heatmap_data = pd.crosstab(df_filtered['attributed_tool'], df_filtered['cwe'])
    
    # Plot using Seaborn
    plt.figure(figsize=(11, 6), dpi=300)
    sns.heatmap(heatmap_data, annot=True, cmap="YlOrRd", cbar_kws={'label': 'Finding Count'}, fmt='d', linewidths=0.5)
    plt.title(f"Figure 2: Top CWEs of Qualifying Static Findings by Attributed Tool ({variant})", fontsize=14, fontweight='bold', pad=15)
    plt.xlabel("CWE Identifier", fontsize=12, fontweight='bold')
    plt.ylabel("Attributed AI Tool", fontsize=12, fontweight='bold')
    plt.xticks(rotation=45, ha='right')
    plt.tight_layout()
    
    # Save as 300dpi PNG
    output_path = results_path(f'cwe_heatmap_{variant}.png')
    plt.savefig(output_path, dpi=300)
    plt.close()
    print(f"Heatmap saved to {output_path}")
    
    conn.close()

if __name__ == "__main__":
    for name, setting, inc in static_flag.variants():
        generate_heatmap(name, setting, inc)