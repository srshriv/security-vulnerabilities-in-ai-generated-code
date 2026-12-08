"""
final_corpus_table_pure.py
--------------------------
Writes results/corpus_table.csv from database queries only: program counts per
source, attributed tool and language for Stage 1 passed files. The attribution
kappa is not part of this table; see kappa_report.py.
"""

import pandas as pd

from config import connect, results_path


def generate_pure_corpus_table():
    conn = connect()

    query = """
    SELECT
        source,
        attributed_tool,
        language,
        COUNT(*) as total_programs
    FROM analysis_set
    GROUP BY source, attributed_tool, language
    ORDER BY language ASC, total_programs DESC
    """
    df = pd.read_sql_query(query, conn)
    conn.close()

    output_path = results_path('corpus_table.csv')
    df.to_csv(output_path, index=False)
    print(f"Corpus table saved to {output_path}")
    print(f"Total programs in analysis_set: {df['total_programs'].sum()}")


if __name__ == '__main__':
    generate_pure_corpus_table()
