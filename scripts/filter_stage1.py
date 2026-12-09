"""
filter_stage1.py  - Stage-1 filter for the raw_files corpus.
Writes one filtered_files row per new raw_files row (database path from config.py).

Rejection rules, applied in this order:
  NON_CODE_EXTENSION      file extension is a documentation/data format
  TOO_SMALL               content missing or under MIN_FILE_SIZE_BYTES bytes
  KEYWORD_NOT_IN_COMMENT  raw_files.keyword_in_comment = 0 (set by
                          verify_comment_location.py for batch 1 and by import_v2.py /
                          verify_comment_location.py --batch2 for batch 2, with the same
                          comment rule; Phase 10 decision A); rows where it is NULL are not
                          processed at all (counted and reported). Both collection batches
                          are treated the same way.
  DUPLICATE               same SHA-256 of whitespace-normalised content as a file that
                          passed earlier (in this run or any earlier run)
  NEAR_DUPLICATE          same bottom-8 signature of hashed token 4-grams as an earlier
                          passed file (hashlib-based, identical across processes)

program_id is assigned only to PASSED rows (prog_NNNNNN, continuing after the highest
existing one); REJECTED rows get rej_<raw_file_id> so they stay auditable.

Do not re-run this filter on the existing corpus: it only processes raw_files rows
that have no filtered_files row yet.
"""

import hashlib
import os
import sys
import re
from config import CORPUS_DB, connect

DB_PATH = CORPUS_DB
NON_CODE_EXTENSIONS = [
    '.md', '.txt', '.rst', '.json', '.yaml', '.yml',
    '.toml', '.cfg', '.ini', '.csv', '.html', '.xml'
]

MIN_FILE_SIZE_BYTES = 150

def get_file_extension(file_path):
    _, ext = os.path.splitext(file_path.lower())
    return ext

def normalise_whitespace(content):
    """Collapse every run of whitespace (spaces, tabs, CR/LF) to one space and strip."""
    return re.sub(r'\s+', ' ', content).strip()


def content_digest(content):
    """SHA-256 of whitespace-normalised content, so whitespace-only differences match."""
    if content is None:
        return None
    return hashlib.sha256(normalise_whitespace(content).encode('utf-8')).hexdigest()


def _ngram_digest(gram):
    return int.from_bytes(hashlib.blake2b(' '.join(gram).encode('utf-8'), digest_size=8).digest(), 'big')


def near_dup_signature(content, k=8):
    """Bottom-k hashes of token 4-grams; None when fewer than 4 distinct 4-grams.

    Uses hashlib, so the signature is the same in every process (Python's built-in
    hashing is salted per process and is not used).
    """
    ngram_set = get_token_ngrams(content or '')
    if not ngram_set:
        return None
    sig = sorted(_ngram_digest(g) for g in ngram_set)[:k]
    return tuple(sig) if len(sig) >= 4 else None


def stage1_passed_contents(conn):
    """[(program_id, raw_file_id, language, file_content)] for every Stage-1 PASSED row."""
    return conn.execute(
        "SELECT f.program_id, f.raw_file_id, f.language, r.file_content "
        "FROM filtered_files f JOIN raw_files r ON r.id = f.raw_file_id "
        "WHERE f.stage1 = 'PASSED' ORDER BY f.id"
    ).fetchall()

def get_token_ngrams(content, n=4):
    tokens = re.findall(r'\w+', content.lower())
    if len(tokens) < n:
        return set()
    return set(tuple(tokens[i:i+n]) for i in range(len(tokens) - n + 1))

def jaccard_similarity(set1, set2):
    intersection = len(set1.intersection(set2))
    union = len(set1.union(set2))
    return intersection / union if union > 0 else 0

def run_stage1_filter():
    conn = connect()
    c = conn.cursor()

    # Verify the target table exists — fail loudly rather than silently.
    tables = [r[0] for r in c.execute(
        "SELECT name FROM sqlite_master WHERE type='table'"
    ).fetchall()]
    if 'filtered_files' not in tables:
        print('ERROR: filtered_files table does not exist in corpus.db.')
        print('       Run:  sqlite3 corpus.db ".read scripts/schema.sql"  first.')
        sys.exit(1)

    rows = c.execute(
        'SELECT r.id, r.file_path, r.language, r.file_content, '
        '       r.keyword_in_comment, r.ai_tool, r.repo_name, r.search_keyword '
        'FROM raw_files r '
        'LEFT JOIN filtered_files f ON r.id = f.raw_file_id '
        'WHERE f.id IS NULL AND r.keyword_in_comment IS NOT NULL'
    ).fetchall()

    batch_col = 'collection_batch' in {r[1] for r in c.execute('PRAGMA table_info(raw_files)')}
    batch_of = (dict(c.execute('SELECT id, collection_batch FROM raw_files')) if batch_col else {})
    waiting = c.execute('SELECT COUNT(*) FROM raw_files r LEFT JOIN filtered_files f ON r.id = f.raw_file_id '
                        'WHERE f.id IS NULL AND r.keyword_in_comment IS NULL').fetchone()[0]
    if waiting:
        print(f'WARNING: {waiting} new raw_files rows have no keyword_in_comment yet and are not processed: run '
              f'verify_comment_location.py (batch 1) or verify_comment_location.py --batch2 first.')
    print(f'Running Stage 1 filter on {len(rows)} files...')
    per_batch = {}
    print(f'Using DB: {DB_PATH}')

    # Hashes of files that passed in earlier runs, so a new file cannot duplicate them.
    seen_hashes = set()
    seen_ngram_sets = set()
    for _pid, _rid, _lang, old_content in stage1_passed_contents(conn):
        if old_content is None:
            continue
        seen_hashes.add(content_digest(old_content))
        sig = near_dup_signature(old_content)
        if sig:
            seen_ngram_sets.add(sig)
    print(f'Loaded {len(seen_hashes)} content hashes from earlier passed files.')
    passed   = 0
    rejected = 0

    # prog_counter only advances for PASSED rows, taking MAX existing prog_ id suffix to avoid collisions.
    max_prog = c.execute(
        "SELECT MAX(CAST(SUBSTR(program_id, 6) AS INTEGER)) FROM filtered_files WHERE program_id LIKE 'prog_%'"
    ).fetchone()[0]
    prog_counter = max_prog if max_prog is not None else 0

    model_map = {
        'copilot':  'copilot',
        'chatgpt':  'chatgpt',
        'gpt4':     'gpt4',
        'gemini':   'gemini',
        'deepseek': 'deepseek',
        'gemini-2.5-pro': 'gemini',
    }

    for row_id, file_path, language, content, kw_in_comment, ai_tool, repo_name, search_kw in rows:
        stage1 = 'PASSED'
        reason = None

        ext = get_file_extension(file_path)
        if ext in NON_CODE_EXTENSIONS:
            stage1 = 'REJECTED'
            reason = 'NON_CODE_EXTENSION'

        elif content is None or len(content.encode('utf-8')) < MIN_FILE_SIZE_BYTES:
            stage1 = 'REJECTED'
            reason = 'TOO_SMALL'

        elif kw_in_comment == 0:
            stage1 = 'REJECTED'
            reason = 'KEYWORD_NOT_IN_COMMENT'

        else:
            h = content_digest(content)
            if h in seen_hashes:
                stage1 = 'REJECTED'
                reason = 'DUPLICATE'
            else:
                # Near-duplicate check: bottom-8 signature of hashed token 4-grams.
                is_near_dup = False
                sample_sig_key = near_dup_signature(content)
                if sample_sig_key and sample_sig_key in seen_ngram_sets:
                    is_near_dup = True
                elif sample_sig_key:
                    seen_ngram_sets.add(sample_sig_key)

                if is_near_dup:
                    stage1 = 'REJECTED'
                    reason = 'NEAR_DUPLICATE'
                else:
                    seen_hashes.add(h)

        if stage1 == 'PASSED':
            prog_counter += 1
            program_id = f'prog_{prog_counter:06d}'
        else:
            program_id = f'rej_{row_id:07d}'

        model = model_map.get(ai_tool, ai_tool)
        source = 'SYNTHETIC' if repo_name == 'SYNTHETIC' else 'GITHUB'
        cwe_target = search_kw if repo_name == 'SYNTHETIC' else None

        c.execute('''
            INSERT OR IGNORE INTO filtered_files
            (raw_file_id, program_id, file_path, language, model,
             source, cwe_target, stage1, stage1_reason)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', (row_id, program_id, file_path, language, model, source, cwe_target, stage1, reason))

        if stage1 == 'PASSED':
            passed += 1
        else:
            rejected += 1
        b = per_batch.setdefault(batch_of.get(row_id) or 1, {})
        b[reason or 'PASSED'] = b.get(reason or 'PASSED', 0) + 1

    conn.commit()

    print(f'Stage 1 complete: {passed} passed, {rejected} rejected')
    for batch in sorted(per_batch):
        b = per_batch[batch]
        print(f'  collection batch {batch}: ' + ', '.join(f'{k} {v}' for k, v in sorted(b.items()))
              + f'; KEYWORD_NOT_IN_COMMENT {b.get("KEYWORD_NOT_IN_COMMENT", 0)} of {sum(b.values())}')
    print('Breakdown:')
    for row in c.execute(
        'SELECT stage1, stage1_reason, COUNT(*) FROM filtered_files '
        'GROUP BY stage1, stage1_reason ORDER BY COUNT(*) DESC'
    ).fetchall():
        print(f'  {row[0]} | {row[1]} | {row[2]}')
        
    print('Model compile rates (PASSED only):')
    for row in c.execute(
        "SELECT model, COUNT(*) FROM filtered_files WHERE stage1 = 'PASSED' "
        "GROUP BY model"
    ).fetchall():
        print(f'  {row[0]}: {row[1]}')

    conn.close()

if __name__ == '__main__':
    run_stage1_filter()
