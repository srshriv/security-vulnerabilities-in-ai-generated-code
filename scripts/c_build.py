"""
c_build.py - build tiers of C programs and the compiler flags every tool uses (Phase 12).

compile_check.py tries each C program up the build ladder (config.C_BUILD_TIERS) under each
toolchain (config.C_TOOLCHAINS) and stores the result in c_build_tiers (one row per program and
toolchain) and filtered_files.build_tier (the reference toolchain's tier). Every tool that
compiles the file takes the same tier, macros and include directories from here:

  builds = c_build.load(conn, pids)               # {program_id: Build}
  b.allows("klee")                                # tier good enough for this use (config.C_TIER_USES)
  b.flags("klee")                                 # ["-D_GNU_SOURCE", "-I", "/hdr/<id>/<dir>", ...]
  with c_build.header_mount(builds.values(), image) as volumes:   # read-only volume, or []
      sandbox.run(..., volumes=b.volumes)

We never build projects: only the one credited file is compiled, with the project's header
files (fetched by fetch_headers.py) on the include path; no other project source file is
compiled or linked. Headers are untrusted: they reach the sandbox as a Docker volume unpacked by
a separate container and mounted read-only at config.C_HEADER_MOUNT (sandbox.project_volume);
on the host they are only hashed (checked against the store's index.json before each mount).
"""
import hashlib
import io
import json
import os
import posixpath
import re
import shlex
import sys
import tarfile
from contextlib import contextmanager
from dataclasses import dataclass, field

import c_includes
import config

TIER_COLUMNS = ("program_id", "toolchain", "tier", "gnu_source", "with_headers", "repaired", "links", "reason",
                "missing_header", "error_text", "attempts", "compiler_version", "checked_at", "permissive")


@dataclass
class Build:
    program_id: str
    raw_file_id: int | None = None
    include_dirs: list | None = None        # repository directories ('' = root); None: no header plan
    tiers: dict = field(default_factory=dict)   # toolchain -> c_build_tiers row (dict)
    volumes: list = field(default_factory=list)  # [(docker volume, mount point)] while mounted

    @property
    def has_headers(self):
        return self.include_dirs is not None

    def tier(self, toolchain):
        row = self.tiers.get(toolchain)
        return row["tier"] if row else None

    def toolchain_of(self, use):
        return config.C_TIER_USES[use][0]

    def allows(self, use):
        toolchain, tiers = config.C_TIER_USES[use]
        if use == "static":
            return True
        return self.tier(toolchain) in tiers

    def include_flags(self):
        if not self.has_headers or self.raw_file_id is None:
            return []
        out = []
        for d in self.include_dirs:
            out += ["-I", posixpath.join(config.C_HEADER_MOUNT, str(self.raw_file_id), d).rstrip("/")]
        return out

    def flags(self, use):
        """Macros and include directories of the use's toolchain tier (config.C_TIER_USES). static:
        the include directories whenever the program has headers, no macro."""
        if use == "static":
            return self.include_flags()
        row = self.tiers.get(self.toolchain_of(use)) or {}
        out = [config.C_GNU_MACRO] if row.get("gnu_source") else []
        if row.get("with_headers"):
            out += self.include_flags()
        if row.get("permissive"):
            out += list(config.C_PERMISSIVE_FLAGS)
        return out

    def permissive(self, toolchain):
        return bool((self.tiers.get(toolchain) or {}).get("permissive"))

    def needs_mount(self, use=None):
        if not self.has_headers:
            return False
        if use is None or use == "static":
            return True
        return bool((self.tiers.get(self.toolchain_of(use)) or {}).get("with_headers"))

    def describe(self, use):
        toolchain = self.toolchain_of(use)
        return f"build tier {self.tier(toolchain) or 'none recorded'} ({toolchain})"


def alone(program_id):
    """Build of a program compiled by itself with no flags (tests, calibration files)."""
    return Build(program_id)


def require_table(conn):
    have = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    cols = {r[1] for r in conn.execute("PRAGMA table_info(filtered_files)")}
    if "c_build_tiers" not in have or "build_tier" not in cols:
        sys.exit("ERROR: c_build_tiers / filtered_files.build_tier missing. Run scripts/migrate.py, then "
                 "scripts/compile_check.py --recompute.")


def load(conn, pids=None):
    """{program_id: Build} of C programs (all with a filtered_files row, or those in pids)."""
    require_table(conn)
    out = {}
    for pid, rid, dirs in conn.execute("SELECT program_id, raw_file_id, build_include_dirs FROM filtered_files "
                                       "WHERE language = 'C'"):
        if pids is not None and pid not in pids:
            continue
        out[pid] = Build(pid, rid, json.loads(dirs) if dirs else None)
    cols = ", ".join(TIER_COLUMNS)
    for row in conn.execute(f"SELECT {cols} FROM c_build_tiers"):
        r = dict(zip(TIER_COLUMNS, row))
        if r["program_id"] in out:
            out[r["program_id"]].tiers[r["toolchain"]] = r
    return out


def permissive_count(builds, toolchain):
    """Programs whose tier of `toolchain` needed config.C_PERMISSIVE_FLAGS."""
    return sum(1 for b in builds if b.permissive(toolchain))


def tier_counts(builds, toolchain=None):
    """{tier: programs} of one toolchain (default: the reference toolchain); NOT_CHECKED for no row."""
    toolchain = toolchain or config.C_REFERENCE_TOOLCHAIN
    out = {}
    for b in builds:
        t = b.tier(toolchain) or "NOT_CHECKED"
        out[t] = out.get(t, 0) + 1
    return dict(sorted(out.items()))


def quote_flags(flags):
    return " ".join(shlex.quote(f) for f in flags)


# ----------------------------------------------------------------------------- header volume

def _sha(data):
    return hashlib.sha256(data).hexdigest()


def header_archive(builds, store=None, index=None):
    """tar.gz bytes of the headers of every build that needs them: <raw_file_id>/<repo path>, plus a
    directory entry for each include directory (so '-I d' with 'd/../x.h' resolves). Each file is
    checked against index.json; exits when the store does not match what compile_check recorded."""
    import fetch_headers
    store = store or config.HEADER_STORE_DIR
    idx = index or fetch_headers.load_index(store)
    buf = io.BytesIO()
    n = 0
    with tarfile.open(fileobj=buf, mode="w:gz", format=tarfile.PAX_FORMAT) as tar:
        for b in sorted(builds, key=lambda x: x.program_id):
            plan = idx["programs"].get(str(b.raw_file_id))
            if plan is None:
                sys.exit(f"ERROR: {b.program_id} (raw file {b.raw_file_id}) uses project headers but the header "
                         f"store {store} has no entry for it. Use the store compile_check.py ran with.")
            if plan["include_dirs"] != b.include_dirs:
                sys.exit(f"ERROR: {b.program_id}: the header store's include directories differ from those "
                         f"compile_check.py recorded; the store changed. Run compile_check.py --recompute.")
            root = str(b.raw_file_id)
            dirs = {posixpath.join(root, d).rstrip("/") for d in plan["include_dirs"]}
            for p in plan["headers"]:
                name = f"{plan['store_key']}/{p}"
                meta = idx["files"][name]
                with open(os.path.join(store, *name.split("/")), "rb") as f:
                    data = f.read()
                if _sha(data) != meta["sha256"]:
                    sys.exit(f"ERROR: header {name} does not match its SHA-256 in index.json; run "
                             f"'fetch_headers.py verify --store {store}'. Nothing was run.")
                info = tarfile.TarInfo(posixpath.join(root, p))
                info.size, info.mode, info.mtime = len(data), 0o444, 0
                tar.addfile(info, io.BytesIO(data))
                n += 1
                d = posixpath.dirname(posixpath.join(root, p))
                while d and d != root:
                    dirs.discard(d)
                    d = posixpath.dirname(d)
            for d in sorted(dirs):
                info = tarfile.TarInfo(d)
                info.type, info.mode, info.mtime = tarfile.DIRTYPE, 0o555, 0
                tar.addfile(info)
    return buf.getvalue(), n


@contextmanager
def header_mount(builds, image=None, use=None, store=None):
    """Mount the headers of `builds` (those whose `use` needs them; every build with headers when
    use is None) read-only at config.C_HEADER_MOUNT: sets Build.volumes for those builds and yields
    the volume list ([] when none needs headers). The volume is removed afterwards."""
    import sandbox
    need = [b for b in builds if b.needs_mount(use)]
    if not need:
        yield []
        return
    data, _ = header_archive(need, store)
    with sandbox.project_volume(data, 0, image=image) as vol:
        volumes = [(vol, config.C_HEADER_MOUNT)]
        for b in need:
            b.volumes = volumes
        try:
            yield volumes
        finally:
            for b in need:
                b.volumes = []


# ----------------------------------------------------------------------------- the ladder

def attempts(has_headers, sources, permissive=False):
    """Ordered attempts [(tier, source, gnu, headers, mode, permissive)] of the build ladder for one
    toolchain; sources: the source keys to try, in order ('orig', 'repaired'). permissive (a
    toolchain in config.C_PERMISSIVE_TOOLCHAINS): only after every ordinary attempt of every tier
    has failed, the whole ladder is walked again with config.C_PERMISSIVE_FLAGS (the very last
    resort: an implicit declaration is assumed to return int, so a permissive build can crash
    because of the build; a clean build at any tier wins over a permissive one at an earlier tier)."""
    steps = [("ALONE", False, False, "link"), ("ALONE_GNU", True, False, "link")]
    if has_headers:
        steps += [("WITH_HEADERS", False, True, "link"), ("WITH_HEADERS", True, True, "link")]
    steps += [("WITH_HEADERS_COMPILE_ONLY", False, has_headers, "compile"),
              ("WITH_HEADERS_COMPILE_ONLY", True, has_headers, "compile")]
    ordinary = [(tier, src, gnu, hdr, mode) for tier, gnu, hdr, mode in steps for src in sources]
    return [a + (False,) for a in ordinary] + ([a + (True,) for a in ordinary] if permissive else [])


LADDER_FUNCTIONS = r"""
attempt() {{
  id=$1; src=$2; mode=$3; shift 3
  if [ "$mode" = link ]; then
    timeout -k 2 {t} $CC "$@" -c "$src" -o w/$id.o >res/$id.log 2>&1
    rc=$?
    if [ $rc = 0 ]; then
      timeout -k 2 {t} $CC w/$id.o -o w/$id.exe {libs} >>res/$id.log 2>&1
      rc=$?
      if [ $rc != 0 ] && grep -q "undefined reference to .main'" res/$id.log; then
        echo "-- no main: shared object link, every symbol resolved --" >>res/$id.log
        timeout -k 2 {t} $CC "$@" -fPIC -shared "$src" -o w/$id.so -Wl,--no-undefined {libs} >>res/$id.log 2>&1
        rc=$?
        [ $rc = 0 ] && echo shared >res/$id.kind
      fi
    fi
  else
    timeout -k 2 {t} $CC "$@" -c "$src" -o w/$id.o >res/$id.log 2>&1
    rc=$?
  fi
  echo $rc >res/$id.rc
  rm -f w/$id.o w/$id.exe w/$id.so
  return $rc
}}
"""


def ladder_script(compiler, programs, permissive=False):
    """Driver for one container: programs = [(key, {source key: sandbox path}, include flags or None,
    source keys)]; each program's attempts run in order until the first succeeds. permissive: see
    attempts()."""
    lines = ["set -u", "mkdir -p res w", f"CC={shlex.quote(compiler)}",
             LADDER_FUNCTIONS.format(t=config.C_BUILD_TIMEOUT_SECONDS, libs=quote_flags(config.C_LINK_LIBS))]
    for key, paths, inc, sources in programs:
        chain = []
        for k, (tier, src, gnu, hdr, mode, perm) in enumerate(attempts(inc is not None, sources, permissive)):
            flags = (([config.C_GNU_MACRO] if gnu else []) + (list(inc) if hdr and inc else [])
                     + (list(config.C_PERMISSIVE_FLAGS) if perm else []))
            chain.append(f"attempt {key}_{k} {shlex.quote(paths[src])} {mode} {quote_flags(flags)}".rstrip())
        lines.append(" || ".join(chain) + " || true")
    lines.append("exit 0")
    return "\n".join(lines) + "\n"


_FATAL = (re.compile(r"fatal error: ([^:\n]+): No such file or directory"),
          re.compile(r"fatal error: '([^'\n]+)' file not found"))


def missing_header(log):
    for pat in _FATAL:
        m = pat.search(log or "")
        if m:
            return m.group(1).strip()
    return None


PROJECT_MISSING = ("NOT_IN_PROJECT", "NOT_A_HEADER", "SYMLINK", "FETCH_FAILED", "LIMIT_DEPTH", "LIMIT_COUNT",
                   "LIMIT_BYTES", "MACRO_INCLUDE")


def none_reason(log, plan, source):
    """(reason, missing header) of a program that reached tier NONE, from the last attempt's log:
    a header the compiler did not find is a project header when the fetch recorded it as not
    found / not fetched in the project, third-party when recorded THIRD_PARTY_NOT_INSTALLED;
    without a fetch record, by its spelling ("..." project, <...> third-party)."""
    name = missing_header(log)
    if name is None:
        return "OTHER_ERROR", None
    missing = (plan or {}).get("missing") or {}
    if any(name in missing.get(s, ()) for s in PROJECT_MISSING):
        return "MISSING_PROJECT_HEADER", name
    if name in missing.get("THIRD_PARTY_NOT_INSTALLED", ()):
        return "MISSING_THIRD_PARTY_HEADER", name
    m = re.search(r'#\s*include\s*([<"])' + re.escape(name) + r'[>"]', log or "")
    form = m.group(1) if m else None
    if form is None:
        forms = {f for _, f, s in c_includes.includes_of(source or "") if s == name}
        form = '"' if "quote" in forms else "<" if "angle" in forms else None
    if form == '"':
        return "MISSING_PROJECT_HEADER", name
    if form == "<":
        return "MISSING_THIRD_PARTY_HEADER", name
    return "OTHER_ERROR", name


def interpret(key, files, has_headers, sources, permissive=False):
    """Tier row (dict without program_id / toolchain) of one program from the container's files,
    or None when the sandbox gave no result for the attempts that ran."""
    tried = []
    for k, (tier, src, gnu, hdr, mode, perm) in enumerate(attempts(has_headers, sources, permissive)):
        raw = files.get(f"res/{key}_{k}.rc")
        log = (files.get(f"res/{key}_{k}.log") or b"").decode("utf-8", "replace")
        if raw is None:
            return None          # the chain stops only at a success: a missing result means no result
        try:
            rc = int(raw.decode().strip())
        except ValueError:
            return None
        shared = files.get(f"res/{key}_{k}.kind") is not None
        tried.append({"tier": tier, "source": src, "gnu_source": gnu, "with_headers": hdr, "mode": mode, "rc": rc,
                      "shared_object": shared, "permissive": perm, "log_tail": log[-1500:]})
        if rc == 0:
            return {"tier": tier, "gnu_source": int(gnu), "with_headers": int(hdr), "repaired": int(src == "repaired"),
                    "links": int(mode == "link"), "reason": None, "missing_header": None, "error_text": None,
                    "attempts": json.dumps(tried), "source": src, "permissive": int(perm)}
    return dict(_none(tried, None), attempts=json.dumps(tried))


def _none(tried, reason):
    return {"tier": "NONE", "gnu_source": None, "with_headers": None, "repaired": None, "links": 0,
            "reason": reason, "missing_header": None,
            "error_text": (tried[-1]["log_tail"] if tried else None), "source": None, "permissive": 0}


def breakdown(conn, values, toolchain=None):
    """{tier: {value: programs}} for values = {program_id: value} of C programs, by the tier of
    `toolchain` (default: the reference toolchain); NOT_CHECKED for programs without a tier row.
    "NOT_RECORDED" when the database has no c_build_tiers table (before migrate.py)."""
    have = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if "c_build_tiers" not in have:
        return "NOT_RECORDED"
    toolchain = toolchain or config.C_REFERENCE_TOOLCHAIN
    tiers = dict(conn.execute("SELECT program_id, tier FROM c_build_tiers WHERE toolchain = ?", (toolchain,)))
    out = {}
    for pid, v in values.items():
        t = tiers.get(pid) or "NOT_CHECKED"
        key = "NULL" if v is None else str(v)
        out.setdefault(t, {})
        out[t][key] = out[t].get(key, 0) + 1
    order = {t: k for k, t in enumerate(config.C_BUILD_TIERS + ("NOT_CHECKED",))}
    return {t: dict(sorted(out[t].items())) for t in sorted(out, key=lambda t: order.get(t, 99))}
