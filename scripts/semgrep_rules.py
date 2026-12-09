#!/usr/bin/env python3
"""
semgrep_rules.py - the Semgrep rule sets a static run uses (Phase 9, Linux fix 8).

Semgrep fetches registry rule sets (config.SEMGREP_CONFIGS, e.g. p/security-audit) from
the network at run time, so the rules behind a result could change between runs. Here
each rule set is fetched once per run (or read from a frozen local snapshot), saved with
the run's raw output, recorded (rule count and SHA-256 per config) in the static
manifest, and Semgrep is run on those saved files only.

  python3 scripts/semgrep_rules.py snapshot DIR
      download every rule set of config.SEMGREP_CONFIGS into DIR (one YAML file per
      config plus snapshot.json with source URL, date, rule count and SHA-256).
      Then set SEMGREP_RULES_SNAPSHOT=DIR (config.SEMGREP_RULES_SNAPSHOT): run_static.py
      uses the snapshot and never downloads.

resolve() returns {config name: {"source", "location", "file", "rules", "sha256",
"content"}} or exits 2 with a clear message (download failed, snapshot incomplete or
changed, no rules).
"""
import argparse
import hashlib
import json
import os
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone

import config

SNAPSHOT_INDEX = "snapshot.json"


def file_name(name):
    """File name of one rule set: 'p/security-audit' -> 'p_security-audit.yml'."""
    return name.replace("/", "_").replace(":", "_") + ".yml"


def count_rules(content, where):
    """Number of rules in a Semgrep rule file (YAML or JSON with a top-level 'rules' list)."""
    try:
        import yaml
    except ImportError:
        sys.exit("ERROR: PyYAML is not installed (needed to read the Semgrep rule sets): "
                 "'pip install -r requirements.txt'. Nothing was run.")
    try:
        data = yaml.safe_load(content)
    except yaml.YAMLError as e:
        sys.exit(f"ERROR: Semgrep rules from {where} are not valid YAML: {e}. Nothing was run.")
    rules = data.get("rules") if isinstance(data, dict) else None
    if not isinstance(rules, list) or not rules:
        sys.exit(f"ERROR: Semgrep rules from {where} contain no rules. Nothing was run.")
    return len(rules)


def download(name):
    url = config.SEMGREP_REGISTRY_URL.format(config=name)
    req = urllib.request.Request(url, headers={"User-Agent": "semgrep-rules-fetch",
                                               "Accept": "application/x-yaml, text/yaml, */*"})
    try:
        with urllib.request.urlopen(req, timeout=config.SEMGREP_DOWNLOAD_TIMEOUT_SECONDS) as r:
            return r.read(), url
    except (urllib.error.URLError, OSError, ValueError) as e:
        sys.exit(f"ERROR: could not download the Semgrep rule set {name} from {url}: {e}. Semgrep's registry "
                 f"rules are fetched over the network at run time. Check the network and DNS (WSL2: see "
                 f"README.md, Install), or use a frozen snapshot: run 'python3 scripts/semgrep_rules.py "
                 f"snapshot DIR' where the network works and set SEMGREP_RULES_SNAPSHOT=DIR. Nothing was run.")


def _entry(name, content, source, location):
    return {"source": source, "location": location, "file": file_name(name),
            "rules": count_rules(content, location), "sha256": hashlib.sha256(content).hexdigest(),
            "content": content}


def from_snapshot(directory, names):
    index_path = os.path.join(directory, SNAPSHOT_INDEX)
    try:
        with open(index_path, encoding="utf-8") as f:
            index = json.load(f)["configs"]
    except (OSError, ValueError, KeyError) as e:
        sys.exit(f"ERROR: Semgrep rules snapshot {directory} (SEMGREP_RULES_SNAPSHOT) has no readable "
                 f"{SNAPSHOT_INDEX}: {e}. Make it with 'python3 scripts/semgrep_rules.py snapshot DIR'. "
                 f"Nothing was run.")
    out = {}
    for name in names:
        path = os.path.join(directory, file_name(name))
        if name not in index or not os.path.isfile(path):
            sys.exit(f"ERROR: Semgrep rules snapshot {directory} lacks the rule set {name} ({file_name(name)}); "
                     f"config.SEMGREP_CONFIGS changed since it was made. Make a new snapshot. Nothing was run.")
        with open(path, "rb") as f:
            content = f.read()
        entry = _entry(name, content, "snapshot", path)
        if entry["sha256"] != index[name].get("sha256"):
            sys.exit(f"ERROR: {path} does not match the SHA-256 recorded in {index_path}; the snapshot was "
                     f"changed. Make a new snapshot. Nothing was run.")
        entry.update(snapshot_created_at=index[name].get("downloaded_at"), snapshot_url=index[name].get("url"))
        out[name] = entry
    return out


def resolve(names=None):
    names = list(names or config.SEMGREP_CONFIGS)
    if config.SEMGREP_RULES_SNAPSHOT:
        return from_snapshot(config.SEMGREP_RULES_SNAPSHOT, names)
    out = {}
    for name in names:
        content, url = download(name)
        out[name] = _entry(name, content, "registry", url)
    return out


def save(rules, directory):
    """Write each rule set to directory; returns {config name: path}."""
    os.makedirs(directory, exist_ok=True)
    paths = {}
    for name, e in rules.items():
        paths[name] = os.path.join(directory, e["file"])
        with open(paths[name], "wb") as f:
            f.write(e["content"])
    return paths


def manifest_record(rules):
    """{config name: source, location, file, rules, sha256} (no content) for the manifest."""
    return {name: {k: v for k, v in e.items() if k != "content"} for name, e in rules.items()}


def snapshot(directory):
    rules = {}
    for name in config.SEMGREP_CONFIGS:
        content, url = download(name)
        rules[name] = _entry(name, content, "registry", url)
    save(rules, directory)
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    index = {"configs": {name: {"url": e["location"], "file": e["file"], "rules": e["rules"],
                                "sha256": e["sha256"], "downloaded_at": now} for name, e in rules.items()}}
    with open(os.path.join(directory, SNAPSHOT_INDEX), "w", encoding="utf-8") as f:
        json.dump(index, f, indent=2)
    for name, e in rules.items():
        print(f"  {name:<22} {e['rules']:>5} rules  sha256 {e['sha256'][:16]}  {e['file']}")
    print(f"Snapshot written to {directory}. Use it with SEMGREP_RULES_SNAPSHOT={os.path.abspath(directory)}")
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("snapshot", help="download the rule sets of config.SEMGREP_CONFIGS into DIR")
    s.add_argument("dir")
    a = ap.parse_args(argv)
    return snapshot(a.dir)


if __name__ == "__main__":
    sys.exit(main())
