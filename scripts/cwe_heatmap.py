import os
import pandas as pd
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import seaborn as sns

from config import connect, results_path

def generate_heatmap():
    conn = connect()
    
    # Join filtered_files and static_results to get Model vs CWE (Top CWEs)
    query = """
    SELECT f.attributed_tool, s.cwe
    FROM static_results s
    JOIN analysis_set f ON s.program_id = f.program_id
    WHERE s.cwe IS NOT NULL AND s.cwe NOT IN ('UNCATEGORIZED', 'UNMAPPED')
      AND s.tool != 'TaintTracker'  -- candidate flows, not findings
    """
    df = pd.read_sql_query(query, conn)
    
    if df.empty:
        print("No categorized CWE data found.")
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
    plt.title("Figure 2: Top Vulnerability CWE Frequency by Attributed Tool", fontsize=14, fontweight='bold', pad=15)
    plt.xlabel("CWE Identifier", fontsize=12, fontweight='bold')
    plt.ylabel("Attributed AI Tool", fontsize=12, fontweight='bold')
    plt.xticks(rotation=45, ha='right')
    plt.tight_layout()
    
    # Save as 300dpi PNG
    output_path = results_path('cwe_heatmap.png')
    plt.savefig(output_path, dpi=300)
    plt.close()
    print(f"Heatmap saved to {output_path}")
    
    conn.close()

if __name__ == "__main__":
    generate_heatmap()