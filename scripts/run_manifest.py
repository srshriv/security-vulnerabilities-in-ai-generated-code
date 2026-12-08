"""
run_manifest.py - the manifest of the current reporting run (config.RUN_MANIFEST).

build_pillar_matrix.py writes it (write()); every later script of the reporting stage
reads it (load()), records its matrix_run_id in each output, and refuses to mix runs.

full_run_status() decides whether the report reads the results of one full pipeline run
(config.PIPELINE_STAGES; author decision, Phase 8).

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


def pipeline_manifest_path(run_id):
    """results/<run_id>/manifest.json of a run_pipeline.py run."""
    return os.path.join(config.RESULTS_DIR, run_id, "manifest.json")


def full_run_status(manifest, review_run_id):
    """(full_run, pipeline_run_id or None, [reasons it is not a full run]) of the results the
    report reads: the matrix run of `manifest`, its static / formal / dynamic input runs and
    the LLM review run `review_run_id` (None when the report has none).

    Full run (author decision, Phase 8): all five carry one run ID R, and
    results/R/manifest.json shows a run_pipeline.py run of every stage (config.PIPELINE_STAGES)
    without --limit and without a failed step, finished OK, or still RUNNING when the caller
    is a step of that very run (config.PIPELINE_RUN_ID_ENV)."""
    ids = {"matrix": manifest.get("matrix_run_id"), **{k: (manifest.get("input_runs") or {}).get(k)
                                                        for k in ("static", "formal", "dynamic")},
           "llm_review": review_run_id}
    reasons = [f"no {k} run" for k, rid in ids.items() if rid is None]
    distinct = sorted({rid for rid in ids.values() if rid is not None})
    if len(distinct) > 1:
        reasons.append("mixed run IDs: " + ", ".join(f"{k}={rid}" for k, rid in ids.items() if rid is not None))
    if reasons:
        return False, None, reasons
    rid = distinct[0]
    path = pipeline_manifest_path(rid)
    if not os.path.exists(path):
        return False, None, [f"run {rid} was not made by run_pipeline.py ({path} missing)"]
    with open(path, encoding="utf-8") as f:
        pm = json.load(f)
    if list(pm.get("stages") or []) != list(config.PIPELINE_STAGES):
        reasons.append(f"run {rid} ran stages {pm.get('stages')}, not every stage (--stage all)")
    if pm.get("limit") is not None:
        reasons.append(f"run {rid} is a limited run (--limit {pm['limit']})")
    if pm.get("failed_step") or any(s.get("exit_code") != 0 for s in pm.get("steps", [])):
        reasons.append(f"run {rid} has a failed step ({pm.get('failed_step')})")
    status = pm.get("status")
    own_run = os.environ.get(config.PIPELINE_RUN_ID_ENV) == rid
    if not (status == "OK" or (status == "RUNNING" and own_run)):
        reasons.append(f"run {rid} has status {status}")
    return not reasons, rid, reasons


def full_run_warning(reasons):
    return ("WARNING: NOT A FULL RUN. Numbers for the paper may only come from a full run "
            "(one run_pipeline.py --stage all run, no --limit, every stage succeeded, all results of that run). "
            "Reasons: " + "; ".join(reasons))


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
