"""
run_manifest.py - the manifest of the current reporting run (config.RUN_MANIFEST).

build_pillar_matrix.py writes it (write()); every later script of the reporting stage
reads it (load()), records its matrix_run_id in each output, and refuses to mix runs.

Manifest fields: matrix_run_id, created_at, database, languages, input_runs {static,
formal, dynamic} (run IDs read by the matrix; null when that pillar has no run),
config (values the matrix used), outputs (written by the matrix step).

Run IDs in outputs:
  JSON  top-level "run_id"
  CSV   a "Run_ID" (or "run_id") column (every row the same)
  PNG   text chunk "run_id" (matplotlib savefig metadata)
"""
import json
import os
import struct
import sys
import zlib

import config


def write(manifest):
    run_dir = os.path.join(config.MATRIX_RUNS_DIR, manifest["matrix_run_id"])
    os.makedirs(run_dir, exist_ok=True)
    os.makedirs(os.path.dirname(config.RUN_MANIFEST), exist_ok=True)
    text = json.dumps(manifest, indent=2, sort_keys=True)
    for path in (os.path.join(run_dir, "manifest.json"), config.RUN_MANIFEST):
        with open(path, "w", encoding="utf-8") as f:
            f.write(text + "\n")
    return config.RUN_MANIFEST


def load(required=True):
    """The current manifest, or None when absent and not required (exits when required)."""
    if not os.path.exists(config.RUN_MANIFEST):
        if required:
            sys.exit(f"ERROR: {config.RUN_MANIFEST} missing. Run scripts/build_pillar_matrix.py first.")
        return None
    with open(config.RUN_MANIFEST, encoding="utf-8") as f:
        return json.load(f)


def require_matrix_run(conn, manifest):
    """Exit unless every pillar_matrix row belongs to the manifest's matrix run."""
    runs = [r[0] for r in conn.execute("SELECT DISTINCT run_id FROM pillar_matrix")]
    if runs != [manifest["matrix_run_id"]]:
        sys.exit(f"ERROR: pillar_matrix holds run(s) {runs}, the manifest names "
                 f"{manifest['matrix_run_id']}. Re-run scripts/build_pillar_matrix.py.")


def png_metadata(run_id):
    return {"run_id": run_id}


def png_text(path):
    """{key: value} of the tEXt / zTXt / iTXt chunks of a PNG file ({} if not a PNG)."""
    out = {}
    with open(path, "rb") as f:
        if f.read(len(b"\x89PNG\r\n\x1a\n")) != b"\x89PNG\r\n\x1a\n":
            return out
        while True:
            head = f.read(struct.calcsize(">I4s"))
            if len(head) < struct.calcsize(">I4s"):
                return out
            length, kind = struct.unpack(">I4s", head)
            data = f.read(length)
            f.read(struct.calcsize(">I"))          # CRC
            if kind == b"tEXt":
                k, _, v = data.partition(b"\0")
                out[k.decode("latin-1")] = v.decode("latin-1")
            elif kind == b"zTXt":
                k, _, rest = data.partition(b"\0")
                out[k.decode("latin-1")] = zlib.decompress(rest[1:]).decode("latin-1")
            elif kind == b"iTXt":
                k, _, rest = data.partition(b"\0")
                compressed, rest = rest[0], rest[2:]
                _lang, _, rest = rest.partition(b"\0")
                _tk, _, text = rest.partition(b"\0")
                out[k.decode("latin-1")] = (zlib.decompress(text) if compressed else text).decode("utf-8")
            elif kind == b"IEND":
                return out


def file_run_id(path):
    """(run_id or None, how) of an output file: JSON key, CSV column or PNG text chunk."""
    ext = os.path.splitext(path)[1].lower()
    if ext == ".json":
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        return (data.get("run_id") if isinstance(data, dict) else None), "json"
    if ext == ".csv":
        import csv
        with open(path, newline="", encoding="utf-8") as f:
            rows = list(csv.reader(f))
        col = next((c for c in ("Run_ID", "run_id") if rows and c in rows[0]), None)
        if col is None:
            return None, "csv"
        i = rows[0].index(col)
        ids = {r[i] for r in rows[1:] if len(r) > i}
        if len(ids) != 1:
            return (None if not ids else "MIXED:" + ",".join(sorted(ids))), "csv"
        return ids.pop(), "csv"
    if ext == ".png":
        return png_text(path).get("run_id"), "png"
    if ext in (".txt",):
        with open(path, encoding="utf-8") as f:
            for line in f:
                if line.startswith("Run ID:"):
                    return line.split(":", 1)[1].strip(), "txt"
        return None, "txt"
    return None, ext
