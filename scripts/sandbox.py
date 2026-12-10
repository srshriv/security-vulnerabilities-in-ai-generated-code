"""
sandbox.py - run one command on corpus code inside a Docker container.

Corpus code is untrusted. Every step that compiles or executes it goes through
run(); nothing here falls back to running on the host. The container has

  * no network (--network none)
  * a read-only root file system (--read-only)
  * a tmpfs work directory /work (inputs are unpacked to /work/in); TMPDIR=/work/tmp.
    /tmp stays read-only (the KLEE base image keeps its LLVM build there).
  * a second small tmpfs /sb for the wrapper's status files (exit status, elapsed time,
    free space of /work), so they survive a full /work. A command that leaves /work
    (nearly) full gives Result.error_kind WORK_DIR_FULL (Phase 9, Linux fix 6b).
  * a non-root user (config.SANDBOX_USER), no capabilities, no-new-privileges
  * CPU, memory (no swap) and pids limits (config.SANDBOX_LIMITS)
  * a wall-clock timeout: the command runs under coreutils `timeout`; the
    container is killed if it outlives that by a margin.
  * the container's own memory cgroup is read before and after the command (Phase 11.2):
    the oom_kill counter of memory.events (cgroup v2; memory.oom_control on cgroup v1),
    memory.peak and memory.max. Result.oom_kills is the number of processes the kernel
    killed because the container reached its memory limit during the command (None when
    the counter is not readable); Result.memory holds every value read. Each pipeline
    script turns a run that did not finish and during which oom_kills > 0 into its own
    status OUT_OF_MEMORY. Result.elapsed_ms is the command's own wall time.

Input files go in as a tar stream on the container's stdin; requested output files
come back as a tar stream on its stdout. No host directory is mounted.

When Docker or the image is not available, require() exits non-zero.

Images (each built from its directory under docker/, see IMAGE_DOCKERFILES):
  config.FORMAL_SANDBOX_IMAGE   cbmc, klee, clang, gcc (formal pillar)
  config.DYNAMIC_SANDBOX_IMAGE  AFL++ (afl-clang-fast, afl-fuzz, afl-showmap), clang,
                                gcc, python3 + coverage, node (dynamic pillar,
                                compile_check.py)
  config.STATIC_C_SANDBOX_IMAGE cppcheck, Flawfinder, Semgrep, CodeQL bundle (static
                                tools on C, run_static.py)

run_script() runs a driver shell script written by the calling pipeline script
(trusted) next to the corpus files, for steps that need several commands in one
container (build, fuzz, replay). The driver runs under the same limits; files the
corpus program writes in /work are untrusted output and are parsed as data only.
"""
import io
import os
import re
import posixpath
import shutil
import subprocess
import sys
import tarfile
import threading
import time
import uuid
from contextlib import contextmanager
from dataclasses import dataclass, field

import config

# docker build directory of each image, for the error message when an image is missing.
IMAGE_DOCKERFILES = {
    config.FORMAL_SANDBOX_IMAGE: "docker/formal",
    config.DYNAMIC_SANDBOX_IMAGE: "docker/dynamic",
    config.STATIC_C_SANDBOX_IMAGE: "docker/static_c",
}
# Digest-pinned base image each image must be built from (its label
# config.SANDBOX_BASE_IMAGE_LABEL). An image with another or no label is refused.
IMAGE_BASES = {
    config.FORMAL_SANDBOX_IMAGE: config.FORMAL_BASE_IMAGE,
    config.DYNAMIC_SANDBOX_IMAGE: config.DYNAMIC_BASE_IMAGE,
    config.STATIC_C_SANDBOX_IMAGE: config.STATIC_C_BASE_IMAGE,
}
DRIVER_NAME = "sb_driver.sh"

# Extra wall-clock time, beyond the command's own timeout, for container start,
# unpacking inputs and packing outputs. Past it the container is killed.
CONTAINER_MARGIN_SECONDS = 60

STATUS_DIR = "/sb"

# Shell function that prints the container's oom_kill counter (cgroup v2 memory.events,
# else cgroup v1 memory.oom_control), or NA. Driver scripts that run several steps include
# it to attribute a kill to one step (run_dynamic.py).
OOM_COUNTER_SH = r"""sb_oom() {
  for f in /sys/fs/cgroup/memory.events /sys/fs/cgroup/memory/memory.oom_control; do
    if [ -r "$f" ]; then awk '$1 == "oom_kill" {print $2; found=1} END {if (!found) print "NA"}' "$f"; return; fi
  done
  echo NA
}
"""

_SCRIPT = r"""
set -u
sb_mem() {
  if [ -r /sys/fs/cgroup/memory.events ]; then
    echo v2 >/sb/.sb_cg
    cat /sys/fs/cgroup/memory.events >/sb/.sb_mem_$1 2>/dev/null
    if [ "$1" = after ]; then
      cat /sys/fs/cgroup/memory.peak >/sb/.sb_mem_peak 2>/dev/null
      cat /sys/fs/cgroup/memory.max >/sb/.sb_mem_max 2>/dev/null
    fi
  elif [ -r /sys/fs/cgroup/memory/memory.oom_control ]; then
    echo v1 >/sb/.sb_cg
    cat /sys/fs/cgroup/memory/memory.oom_control >/sb/.sb_mem_$1 2>/dev/null
    if [ "$1" = after ]; then
      cat /sys/fs/cgroup/memory/memory.max_usage_in_bytes >/sb/.sb_mem_peak 2>/dev/null
      cat /sys/fs/cgroup/memory/memory.limit_in_bytes >/sb/.sb_mem_max 2>/dev/null
    fi
  else
    echo none >/sb/.sb_cg
  fi
}
mkdir /work/in /work/tmp || exit 90
tar -xf - -C /work/in || exit 91
cd /work/in
sb_mem before
s=$(date +%s)
sn=$(date +%s%N)
timeout -k 5 "$SB_TIMEOUT" "$@" <"$SB_STDIN" >/work/.sb_stdout 2>/work/.sb_stderr
echo $? >/sb/.sb_rc
echo $(( ($(date +%s%N) - sn) / 1000000 )) >/sb/.sb_elapsed_ms
echo $(( $(date +%s) - s )) >/sb/.sb_elapsed
sb_mem after
df -Pk /work | awk 'NR == 2 {print $4 " " $2}' >/sb/.sb_work_kb
set --
for p in $SB_OUTPUTS; do [ -e "/work/in/$p" ] && set -- "$@" "work/in/$p"; done
cd /
exec tar -cf - sb work/.sb_stdout work/.sb_stderr "$@"
"""


@dataclass
class Result:
    returncode: int | None          # exit status of the command (None if it never finished)
    stdout: str
    stderr: str
    timed_out: bool                 # the command exceeded its timeout
    elapsed: float                  # seconds, host clock, whole container
    files: dict = field(default_factory=dict)   # output path (relative to /work/in) -> bytes
    error: str | None = None        # sandbox failure (not a failure of the command)
    error_kind: str | None = None   # WORK_DIR_FULL, SANDBOX (other failures) or None
    attempts: int = 1               # sandbox calls made (a failed call is retried once)
    elapsed_ms: int | None = None   # wall time of the command itself (inside the container)
    oom_kills: int | None = None    # processes killed at the container's memory limit during
                                    # the command; None: counter not readable
    memory: dict | None = None      # cgroup values read by the wrapper (parse_memory)

    @property
    def out_of_memory(self):
        """True when the kernel killed a process of the command at the memory limit."""
        return bool(self.oom_kills)


def check(image):
    """(True, None) when Docker runs and the image is present, else (False, reason)."""
    docker = shutil.which("docker")
    if docker is None:
        return False, "docker not found on PATH"
    try:
        r = subprocess.run([docker, "info", "--format", "{{.ServerVersion}}"],
                           capture_output=True, text=True, timeout=30)
    except subprocess.TimeoutExpired:
        return False, "'docker info' did not answer within 30 s"
    if r.returncode != 0:
        return False, f"Docker daemon not reachable: {(r.stderr or r.stdout).strip()[-500:]}"
    where = IMAGE_DOCKERFILES.get(image, "<its docker/ directory>")
    info = image_info(image)
    if info is None:
        return False, f"image {image} not found; build it with 'docker build -t {image} {where}'"
    want = IMAGE_BASES.get(image)
    if want is not None and info["base_image"] != want:
        return False, (f"image {image} was built from base {info['base_image'] or '(no label: an older Dockerfile)'}, "
                       f"not from {want} (config); rebuild it with 'docker build -t {image} {where}'")
    return True, None


def image_info(image):
    """{"id", "base_image", "dev_packages"} of a local image (base_image: the digest-pinned base
    recorded in the label config.SANDBOX_BASE_IMAGE_LABEL, None without it; dev_packages: the list
    in config.SANDBOX_DEV_PACKAGES_LABEL, Phase 13 C, None without it), or None when it is absent."""
    fmt = '{{.Id}}|{{index .Config.Labels "%s"}}|{{index .Config.Labels "%s"}}' % (
        config.SANDBOX_BASE_IMAGE_LABEL, config.SANDBOX_DEV_PACKAGES_LABEL)
    try:
        r = subprocess.run([shutil.which("docker") or "docker", "image", "inspect", "--format", fmt, image],
                           capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if r.returncode != 0 or "|" not in r.stdout:
        return None
    image_id, base, dev = (r.stdout.strip().split("|", 2) + [""])[:3]
    clean = lambda v: v if v and v != "<no value>" else None  # noqa: E731
    return {"id": image_id, "base_image": clean(base), "dev_packages": clean(dev) and clean(dev).split()}


def dev_package_versions(image):
    """{package: version} installed by the Phase 13 C layer (config.SANDBOX_DEV_PACKAGES_FILE), or
    None when the image has no such file (built from an older Dockerfile) or cannot be run."""
    try:
        r = subprocess.run([shutil.which("docker") or "docker", "run", "--rm", "--network", "none",
                            "--entrypoint", "cat", image, config.SANDBOX_DEV_PACKAGES_FILE],
                           capture_output=True, text=True, timeout=120)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if r.returncode != 0:
        return None
    return dict(line.split("=", 1) for line in r.stdout.splitlines() if "=" in line)


def require(image):
    ok, reason = check(image)
    if not ok:
        sys.exit(f"ERROR: sandbox unavailable ({reason}). Corpus code is never compiled or run "
                 f"outside the sandbox; nothing was run.")


def _safe_rel(path):
    norm = posixpath.normpath(path)
    if (not path or path.startswith("/") or norm.startswith("..") or norm == "."
            or any(c.isspace() for c in path)):
        raise ValueError(f"unsafe sandbox path: {path!r}")
    return norm


def _input_tar(files, executables=()):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as tar:
        for name, data in sorted(files.items()):
            name = _safe_rel(name)
            if isinstance(data, str):
                data = data.encode("utf-8")
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = 0o755 if name in executables else 0o644
            info.mtime = 0
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


# Environment of every sandbox command; image_env, then the caller's env, override it.
DEFAULT_ENV = {"HOME": "/work", "TMPDIR": "/work/tmp"}


def image_env(image):
    """Environment every command in `image` gets on top of DEFAULT_ENV (the caller's env goes
    on top of this): config.STATIC_C_TOOL_ENV in the static C image, nothing elsewhere."""
    return dict(config.STATIC_C_TOOL_ENV) if image == config.STATIC_C_SANDBOX_IMAGE else {}


def docker_command(image, name, timeout, outputs=(), stdin_name=None, env=None, argv=(), limits=None,
                   volumes=()):
    """volumes: [(docker volume name, mount point)], each mounted read-only (project_volume)."""
    lim = dict(config.SANDBOX_LIMITS, **(limits or {}))
    cmd = [shutil.which("docker") or "docker", "run", "--rm", "-i", "--name", name,
           "--network", "none",
           "--read-only",
           "--tmpfs", f"/work:rw,exec,nosuid,nodev,size={lim['work_tmpfs']},mode=1777",
           "--tmpfs", f"{STATUS_DIR}:rw,noexec,nosuid,nodev,size={lim['status_tmpfs']},mode=1777",
           "--user", config.SANDBOX_USER,
           "--cap-drop", "ALL",
           "--security-opt", "no-new-privileges",
           "--pids-limit", str(lim["pids"]),
           "--memory", lim["memory"], "--memory-swap", lim["memory"],
           "--cpus", str(lim["cpus"]),
           "--ulimit", "core=0",
           "--workdir", "/work",
           "-e", f"SB_TIMEOUT={int(timeout)}",
           "-e", f"SB_STDIN={_safe_rel(stdin_name) if stdin_name else '/dev/null'}",
           "-e", "SB_OUTPUTS=" + " ".join(_safe_rel(o) for o in outputs)]
    for k, v in sorted({**DEFAULT_ENV, **image_env(image), **(env or {})}.items()):
        cmd += ["-e", f"{k}={v}"]
    for vol, dst in volumes or ():
        if not vol.startswith(PROJECT_VOLUME_PREFIX) or not dst.startswith("/") or "," in dst:
            raise ValueError(f"refused volume mount {vol}:{dst}")
        cmd += ["--mount", f"type=volume,src={vol},dst={dst},readonly"]
    cmd += ["--entrypoint", "/bin/sh", image, "-c", _SCRIPT, "sandbox"] + list(argv)
    return cmd


PROJECT_VOLUME_PREFIX = "sbproj-"
PROJECT_MOUNT = "/proj"


@contextmanager
def project_volume(archive, strip_components, image=None):
    """A Docker volume holding a project snapshot (tar.gz bytes), unpacked by a separate
    container (no network, all capabilities dropped, read-only root, archive on stdin, GNU tar
    refusing absolute and '..' member names) and removed afterwards. Mount it read-only with
    run(..., volumes=[(name, PROJECT_MOUNT)]). The archive is never unpacked on the host.
    Raises RuntimeError when the volume cannot be made or the archive does not unpack."""
    docker = shutil.which("docker") or "docker"
    image = image or config.DYNAMIC_SANDBOX_IMAGE
    lim = config.SANDBOX_LIMITS
    vol = f"{PROJECT_VOLUME_PREFIX}{uuid.uuid4().hex[:16]}"
    try:
        r = subprocess.run([docker, "volume", "create", vol], capture_output=True, text=True, timeout=120)
    except subprocess.SubprocessError as e:
        raise RuntimeError(f"docker volume create failed: {e}")
    if r.returncode != 0:
        raise RuntimeError(f"docker volume create failed: {r.stderr.strip()[:500]}")
    try:
        unpack = (f"tar -xzf - -C /proj --no-same-owner --no-same-permissions "
                  f"--strip-components={int(strip_components)} && chmod -R a+rX,go-w /proj")
        cmd = [docker, "run", "--rm", "-i", "--network", "none", "--read-only", "--user", "0:0",
               # root owns what it unpacks; DAC_OVERRIDE only for archives with read-only directories
               "--cap-drop", "ALL", "--cap-add", "DAC_OVERRIDE",
               "--security-opt", "no-new-privileges", "--pids-limit", str(lim["pids"]),
               "--memory", lim["memory"], "--memory-swap", lim["memory"], "--cpus", str(lim["cpus"]),
               "--mount", f"type=volume,src={vol},dst=/proj", "--entrypoint", "/bin/sh", image, "-c", unpack]
        try:
            p = subprocess.run(cmd, input=archive, capture_output=True, timeout=600)
        except subprocess.SubprocessError as e:
            raise RuntimeError(f"project snapshot did not unpack: {e}")
        if p.returncode != 0:
            raise RuntimeError(f"project snapshot did not unpack (exit {p.returncode}): "
                               f"{p.stderr.decode('utf-8', 'replace').strip()[-500:]}")
        yield vol
    finally:
        subprocess.run([docker, "volume", "rm", "-f", vol], capture_output=True, timeout=120)


def run(image, argv, files, timeout, outputs=(), stdin_name=None, env=None, executables=(), limits=None,
        volumes=()):
    """Run argv in /work/in of a fresh container holding `files` ({relative path: bytes|str}).

    outputs: relative paths (files or directories) to copy back after the command.
    Returns a Result. Never raises for a failing command; Result.error is set when
    the sandbox itself failed (Docker error, unreadable output, full work directory),
    with Result.error_kind WORK_DIR_FULL or SANDBOX.
    limits: overrides of config.SANDBOX_LIMITS for this call: diagnose_kills.py, and steps whose
    own limits are in config.py (STATIC_C_SANDBOX_LIMITS for the static C tools).
    """
    extra = {"volumes": volumes} if volumes else {}
    res = _run_once(image, argv, files, timeout, outputs, stdin_name, env, executables, limits, **extra)
    first_error = None
    if res.error:
        # Phase 9 decision (Linux fix 7): a failed sandbox call is retried once.
        first_error = res.error
        res = _run_once(image, argv, files, timeout, outputs, stdin_name, env, executables, limits, **extra)
        res.attempts = 2
    if res.error and not res.error_kind:
        res.error_kind = "SANDBOX"
    _record(res, first_error)
    return res


# Sandbox calls of this process (one step of the pipeline), for error_budget().
_STATS_LOCK = threading.Lock()
_STATS = {"calls": 0, "retried": 0, "recovered": 0, "errors": 0, "errors_by_kind": {}, "error_samples": []}


def _record(res, first_error):
    with _STATS_LOCK:
        _STATS["calls"] += 1
        if first_error:
            _STATS["retried"] += 1
            _STATS["recovered"] += int(not res.error)
        if res.error:
            _STATS["errors"] += 1
            _STATS["errors_by_kind"][res.error_kind] = _STATS["errors_by_kind"].get(res.error_kind, 0) + 1
            if len(_STATS["error_samples"]) < 20:
                _STATS["error_samples"].append(res.error[:300])


def reset_stats():
    with _STATS_LOCK:
        _STATS.update(calls=0, retried=0, recovered=0, errors=0, errors_by_kind={}, error_samples=[])


def error_budget():
    """Sandbox error counts of this process and whether the step may pass (Phase 9 decision,
    Linux fix 7): a step fails only when the calls that still failed after their retry exceed
    config.SANDBOX_ERROR_MAX_SHARE of its sandbox calls. For the step's manifest."""
    with _STATS_LOCK:
        st = {k: (dict(v) if isinstance(v, dict) else list(v) if isinstance(v, list) else v)
              for k, v in _STATS.items()}
    share = st["errors"] / st["calls"] if st["calls"] else 0.0
    st.update(error_share=round(share, 6), max_share=config.SANDBOX_ERROR_MAX_SHARE,
              ok=share <= config.SANDBOX_ERROR_MAX_SHARE)
    return st


def report_budget(step):
    """Print the sandbox counts of a step; returns error_budget()."""
    b = error_budget()
    path = os.environ.get(config.SANDBOX_REPORT_ENV)
    if path:
        import json
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            json.dump(dict(b, step=step), f, indent=2)
    print(f"Sandbox calls ({step}): {b['calls']}, retried {b['retried']} (recovered {b['recovered']}), "
          f"failed after retry {b['errors']} = {100 * b['error_share']:.2f}% "
          f"(limit {100 * b['max_share']:.2f}%)" + (f" {b['errors_by_kind']}" if b["errors"] else ""))
    if not b["ok"]:
        print(f"ERROR: {step}: sandbox errors exceed config.SANDBOX_ERROR_MAX_SHARE "
              f"({b['errors']} of {b['calls']} calls); the step failed.", file=sys.stderr)
    return b


def _run_once(image, argv, files, timeout, outputs, stdin_name, env, executables, limits=None, volumes=()):
    name = f"sandbox-{uuid.uuid4().hex[:16]}"
    cmd = docker_command(image, name, timeout, outputs, stdin_name, env, argv, limits, volumes)
    data = _input_tar(files, executables)
    start = time.monotonic()
    proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        out, err = proc.communicate(data, timeout=timeout + CONTAINER_MARGIN_SECONDS)
    except subprocess.TimeoutExpired:
        subprocess.run([cmd[0], "kill", name], capture_output=True, timeout=60)
        proc.kill()
        proc.communicate()
        return Result(None, "", "", True, time.monotonic() - start,
                      error=f"container exceeded {timeout + CONTAINER_MARGIN_SECONDS} s and was killed")
    elapsed = time.monotonic() - start
    docker_err = err.decode("utf-8", "replace").strip()
    if len(out) > config.SANDBOX_MAX_OUTPUT_BYTES:
        return Result(None, "", "", False, elapsed, error=f"sandbox output larger than "
                      f"{config.SANDBOX_MAX_OUTPUT_BYTES} bytes")
    if proc.returncode != 0 or not out:
        note = (" (the container's main process was killed by SIGKILL; its memory counter could not be read)"
                if proc.returncode == 137 else "")
        return Result(None, "", docker_err, False, elapsed,
                      error=f"sandbox failed (docker exit {proc.returncode}){note}: {docker_err[-2000:]}")
    files_out, meta = {}, {}
    try:
        with tarfile.open(fileobj=io.BytesIO(out), mode="r:") as tar:
            for m in tar.getmembers():
                if not m.isfile():
                    continue
                norm = posixpath.normpath(m.name)
                if norm.startswith("/") or norm.startswith(".."):
                    continue
                content = tar.extractfile(m).read()
                if norm.startswith(("sb/.sb_", "work/.sb_")):
                    meta[norm.split("/", 1)[1]] = content
                elif norm.startswith("work/in/"):
                    files_out[norm[len("work/in/"):]] = content
    except tarfile.TarError as e:
        return Result(None, "", docker_err, False, elapsed, error=f"unreadable sandbox output: {e}")
    work = work_space(meta.get(".sb_work_kb"))
    full = work is not None and work[0] < config.SANDBOX_WORK_FULL_KB
    try:
        rc = int(meta[".sb_rc"].decode().strip())
        tool_elapsed = int(meta[".sb_elapsed"].decode().strip())
    except (KeyError, ValueError):
        if full:
            return Result(None, "", docker_err, False, elapsed, files_out, error=work_full_message(work),
                          error_kind="WORK_DIR_FULL")
        return Result(None, "", docker_err, False, elapsed, error="sandbox output lacks exit status")
    timed_out = rc == 124 or (rc == 137 and tool_elapsed >= int(timeout))
    memory = parse_memory(meta)
    res = Result(rc, meta.get(".sb_stdout", b"").decode("utf-8", "replace"),
                 meta.get(".sb_stderr", b"").decode("utf-8", "replace"),
                 timed_out, elapsed, files_out, elapsed_ms=_meta_int(meta, ".sb_elapsed_ms"),
                 oom_kills=memory["oom_kills"], memory=memory)
    if full:
        res.error, res.error_kind = work_full_message(work), "WORK_DIR_FULL"
    return res


def _meta_int(meta, key):
    try:
        return int(meta[key].decode().strip())
    except (KeyError, ValueError, AttributeError):
        return None


def _key_values(raw):
    out = {}
    for line in (raw or b"").decode("utf-8", "replace").splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1].lstrip("-").isdigit():
            out[parts[0]] = int(parts[1])
    return out


def parse_memory(meta):
    """Memory values the wrapper read from the container's own cgroup:
    {"cgroup": "v2"|"v1"|"none"|None, "oom_kill_before", "oom_kill_after", "oom_kills",
     "oom_events" (v2 "oom" delta: times the limit was reached and reclaim failed),
     "max_events" (v2 "max" delta: times usage hit the limit), "peak_bytes", "limit_bytes"}.
    oom_kills is None when the counter was not readable (never assumed 0)."""
    cg = meta.get(".sb_cg")
    cg = cg.decode().strip() if cg else None
    before, after = _key_values(meta.get(".sb_mem_before")), _key_values(meta.get(".sb_mem_after"))
    out = {"cgroup": cg, "oom_kill_before": before.get("oom_kill"), "oom_kill_after": after.get("oom_kill"),
           "oom_kills": None, "oom_events": None, "max_events": None,
           "peak_bytes": _meta_int(meta, ".sb_mem_peak"), "limit_bytes": _meta_int(meta, ".sb_mem_max")}
    if out["oom_kill_before"] is not None and out["oom_kill_after"] is not None:
        out["oom_kills"] = out["oom_kill_after"] - out["oom_kill_before"]
    for key, name in (("oom", "oom_events"), ("max", "max_events")):
        if key in before and key in after:
            out[name] = after[key] - before[key]
    return out


def memory_note(result):
    """One line on the memory measurements of a Result, for error texts."""
    m = result.memory or {}
    if result.oom_kills is None:
        return f"memory counter not readable (cgroup {m.get('cgroup')})"
    return (f"cgroup {m.get('cgroup')} oom_kill +{result.oom_kills}, limit {m.get('limit_bytes')} B, "
            f"peak {m.get('peak_bytes')} B")


def work_space(raw):
    """(free KiB, size KiB) of /work after the command, from the wrapper's df line, or None."""
    try:
        free, size = (int(x) for x in raw.decode().split())
        return free, size
    except (AttributeError, ValueError):
        return None


def work_full_message(work):
    free, size = work
    return (f"WORK_DIR_FULL: the sandbox work directory /work was full after the command ({free} KiB of "
            f"{size} KiB free, config.SANDBOX_LIMITS['work_tmpfs']); output files may be incomplete")


def run_script(image, script, files, timeout, outputs=(), env=None, executables=(), volumes=(), limits=None):
    """Run a driver shell script (text written by the pipeline, not corpus code) with
    /bin/sh in /work/in, next to `files`. Same limits and return value as run()."""
    if DRIVER_NAME in files:
        raise ValueError(f"{DRIVER_NAME} is reserved for the driver script")
    extra = {"volumes": volumes} if volumes else {}
    if limits:
        extra["limits"] = limits
    return run(image, ["/bin/sh", DRIVER_NAME], dict(files, **{DRIVER_NAME: script}), timeout,
               outputs=outputs, env=env, executables=executables, **extra)


def write_outputs(result, dest_dir, prefix=""):
    """Write Result.files whose path starts with prefix to dest_dir (prefix removed)."""
    written = []
    for rel, content in sorted(result.files.items()):
        if prefix and not rel.startswith(prefix):
            continue
        sub = rel[len(prefix):].lstrip("/")
        if not sub:
            continue
        path = os.path.join(dest_dir, *sub.split("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(content)
        written.append(path)
    return written


SELF_TEST_SCRIPT = r"""set -u
{cc} {cflags} selftest.c -o selftest {libs} >build.log 2>&1
echo $? >build.rc
[ "$(cat build.rc)" = 0 ] || exit 0
: >rcs
i=0
while [ $i -lt {starts} ]; do
  env {env} ./selftest </dev/null >/dev/null 2>.err
  rc=$?
  echo $rc >>rcs
  [ $rc = 0 ] || {{ [ -s first_failure.err ] || head -c 4000 .err >first_failure.err; }}
  i=$((i+1))
done
rm -f .err
"""


def self_test_settings(stage):
    """(image, compiler, cflags, libs, env) a stage builds and runs corpus programs with."""
    if stage == "dynamic":
        return (config.DYNAMIC_SANDBOX_IMAGE, config.DYNAMIC_C_CC, tuple(config.DYNAMIC_C_CFLAGS),
                tuple(config.DYNAMIC_C_LIBS), dict(config.DYNAMIC_REPLAY_ENV))
    if stage == "formal":
        return (config.FORMAL_SANDBOX_IMAGE, config.REPLAY_CC, tuple(config.REPLAY_CFLAGS), (),
                dict(config.REPLAY_ENV))
    raise ValueError(stage)


def sanitizer_self_test(stage, source=None, starts=None):
    """Build a trivial program with the stage's sanitizer settings in its sandbox image and
    start it `starts` times (config.SANITIZER_SELF_TEST_STARTS). Returns a dict for the
    manifest; "ok" is True only when the build succeeded and every start exited 0."""
    import shlex
    image, cc, cflags, libs, env = self_test_settings(stage)
    starts = starts or config.SANITIZER_SELF_TEST_STARTS
    script = SELF_TEST_SCRIPT.format(cc=shlex.quote(cc), cflags=" ".join(shlex.quote(f) for f in cflags),
                                     libs=" ".join(shlex.quote(f) for f in libs), starts=int(starts),
                                     env=" ".join(f"{k}={shlex.quote(v)}" for k, v in sorted(env.items())))
    r = run_script(image, script, {"selftest.c": source or config.SANITIZER_SELF_TEST_SOURCE},
                   timeout=120 + 10 * int(starts),
                   outputs=("build.rc", "build.log", "rcs", "first_failure.err"))
    out = {"stage": stage, "image": image, "compiler": cc, "cflags": list(cflags), "starts": int(starts),
           "build_rc": None, "started": 0, "failed": None, "exit_codes": {}, "first_failure": None,
           "error": None, "ok": False}
    if r.error or r.timed_out:
        out["error"] = f"sandbox: {r.error or 'self-test exceeded its time limit'}"
        return out
    text = {k: v.decode("utf-8", "replace") for k, v in r.files.items()}
    try:
        out["build_rc"] = int(text.get("build.rc", "").strip())
    except ValueError:
        out["error"] = "self-test recorded no build result"
        return out
    if out["build_rc"] != 0:
        out["error"] = f"self-test build failed: {text.get('build.log', '')[-2000:]}"
        return out
    rcs = [ln.strip() for ln in text.get("rcs", "").splitlines() if ln.strip()]
    for rc in rcs:
        out["exit_codes"][rc] = out["exit_codes"].get(rc, 0) + 1
    out["started"] = len(rcs)
    out["failed"] = sum(1 for rc in rcs if rc != "0") + (int(starts) - len(rcs))
    out["first_failure"] = text.get("first_failure.err", "")[-2000:] or None
    out["ok"] = out["failed"] == 0 and len(rcs) == int(starts)
    return out


def require_sanitizer_self_test(stage, source=None, starts=None):
    """sanitizer_self_test(), or exit 2 with an instruction when any start failed."""
    res = sanitizer_self_test(stage, source=source, starts=starts)
    if not res["ok"]:
        if res["error"]:
            detail = res["error"]
        else:
            detail = (f"{res['failed']} of {res['starts']} starts failed (exit codes "
                      + ", ".join(f"{k}: {v}x" for k, v in sorted(res["exit_codes"].items())) + "). "
                      + config.SANITIZER_SELF_TEST_FIX)
        sys.exit(f"ERROR: sanitizer self-test failed in {res['image']} ({res['compiler']} "
                 f"{' '.join(res['cflags'])}): {detail} Nothing was run.")
    return res


def dynamic_versions(image=None):
    """{"python3", "node", "coverage"} version strings read in the dynamic image (each the
    first output line), and a list of mismatches against config.DYNAMIC_*_VERSION."""
    import re
    image = image or config.DYNAMIC_SANDBOX_IMAGE
    got = {"python3": tool_version(image, ["python3", "--version"]),
           "node": tool_version(image, ["node", "--version"]),
           "coverage": tool_version(image, ["python3", "-m", "coverage", "--version"])}
    want = {"python3": config.DYNAMIC_PYTHON_VERSION, "node": config.DYNAMIC_NODE_VERSION,
            "coverage": config.DYNAMIC_COVERAGE_VERSION}
    bad = []
    for tool, text in got.items():
        m = re.search(r"(\d+\.\d+\.\d+)", text)
        if not m or m.group(1) != want[tool]:
            bad.append(f"{tool}: '{text}' (need {want[tool]})")
    return got, bad


def require_dynamic_versions(image=None):
    """dynamic_versions(), or exit 2 when the image holds other interpreter versions (an image
    built from an older docker/dynamic/Dockerfile)."""
    image = image or config.DYNAMIC_SANDBOX_IMAGE
    got, bad = dynamic_versions(image)
    if bad:
        print(f"ERROR: sandbox image {image} has other interpreter versions than config.py: {'; '.join(bad)}. "
              f"Rebuild it with 'docker build -t {image} {IMAGE_DOCKERFILES.get(image, 'docker/dynamic')}'. "
              f"Nothing was run.", file=sys.stderr)
        sys.exit(2)
    return got


def _canon(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def pinned_requirements(path=None):
    """{canonical name: version} of the '==' pins in config.DYNAMIC_PYTHON_REQUIREMENTS."""
    out = {}
    with open(path or config.DYNAMIC_PYTHON_REQUIREMENTS, encoding="utf-8") as f:
        for line in f:
            m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)==([^\s;\\]+)", line)
            if m:
                out[_canon(m.group(1))] = m.group(2)
    return out


def parse_freeze(text):
    """{canonical name: version} of `pip freeze --all` output ('name==version' lines)."""
    out = {}
    for line in (text or "").splitlines():
        if "==" in line and not line.startswith("#"):
            name, _, ver = line.strip().partition("==")
            out[_canon(name)] = ver
    return out


def package_problems(pinned, frozen):
    """Differences between the pinned requirements and the image's installed packages, and
    any of config.DYNAMIC_PYTHON_NOT_INSTALLED that is installed."""
    bad = [f"{n}: pinned {v}, installed {frozen.get(n, 'nothing')}" for n, v in sorted(pinned.items())
           if frozen.get(n) != v]
    bad += [f"{n} is installed but must not be" for n in config.DYNAMIC_PYTHON_NOT_INSTALLED if _canon(n) in frozen]
    return bad


def require_python_packages(image=None):
    """`pip freeze --all` of the image's python3 ({name: version}), or exit 2 when it differs
    from config.DYNAMIC_PYTHON_REQUIREMENTS (an image built from another Dockerfile)."""
    image = image or config.DYNAMIC_SANDBOX_IMAGE
    r = run(image, ["python3", "-m", "pip", "freeze", "--all", "--disable-pip-version-check"],
            {".keep": ""}, timeout=120)
    if r.error or r.returncode != 0:
        sys.exit(f"ERROR: 'pip freeze' failed in sandbox image {image}: {failure_text(r)}")
    frozen = parse_freeze(r.stdout)
    bad = package_problems(pinned_requirements(), frozen)
    if bad:
        print(f"ERROR: sandbox image {image} does not hold the pinned Python packages of "
              f"{os.path.relpath(config.DYNAMIC_PYTHON_REQUIREMENTS, config.REPO_ROOT)}: {'; '.join(bad[:10])}"
              f"{' ...' if len(bad) > 10 else ''}. Rebuild it with 'docker build -t {image} docker/dynamic'. "
              f"Nothing was run.", file=sys.stderr)
        sys.exit(2)
    return dict(sorted(frozen.items()))


def last_lines(text, n=12, limit=2000):
    """The last n non-empty lines of a command's output (at most `limit` characters)."""
    lines = [ln.rstrip() for ln in (text or "").splitlines() if ln.strip()]
    return "\n".join(lines[-n:])[-limit:]


def failure_text(r):
    """Why a sandbox command failed, for error messages: the sandbox error or the exit status,
    then the last lines of stderr and of stdout (each said to be empty when it is), and a
    memory note when the kernel killed a process at the memory limit."""
    parts = [f"sandbox error: {r.error}" if r.error else
             ("timed out" if r.timed_out else f"exit status {r.returncode}")]
    for name, text in (("stderr", r.stderr), ("stdout", r.stdout)):
        tail = last_lines(text)
        parts.append(f"{name} (last lines):\n    " + tail.replace("\n", "\n    ") if tail else f"{name}: empty")
    if r.out_of_memory:
        parts.append(memory_note(r))
    return "; ".join(parts)


def tool_version(image, argv):
    """First output line of a version command run in the sandbox, or exit non-zero with
    failure_text (exit status, last lines of stderr and stdout)."""
    r = run(image, argv, {".keep": ""}, timeout=60)
    text = (r.stdout or r.stderr).strip()
    if r.error or r.returncode != 0 or not text:
        sys.exit(f"ERROR: '{' '.join(argv)}' failed in sandbox image {image}: {failure_text(r)}")
    return text.splitlines()[0]
