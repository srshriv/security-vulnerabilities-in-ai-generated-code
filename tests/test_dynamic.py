"""Phase 5: dynamic pillar (run_dynamic.py, deduplicate_crashes.py, dynamic_summary.py,
compile_check.py, sandbox.py).

Tests marked `needs_sandbox` build and run the fixture programs for real in the Docker
sandbox (config.DYNAMIC_SANDBOX_IMAGE: AFL++, python3 + coverage); they are skipped
when Docker or the image is absent. The other tests use sanitizer output shaped like
ASan / UBSan output and a fake sandbox.
"""
import json
import os
import sqlite3

import pytest

import build_analysis_set
import compile_check
import config
import deduplicate_crashes as dd
import dynamic_summary
import run_dynamic
import sandbox

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIX = os.path.join(REPO, "tests", "fixtures", "dynamic")
SANDBOX_OK, SANDBOX_REASON = sandbox.check(config.DYNAMIC_SANDBOX_IMAGE)
REAL_PREFLIGHT = run_dynamic.preflight
needs_sandbox = pytest.mark.skipif(not SANDBOX_OK, reason=f"dynamic sandbox unavailable: {SANDBOX_REASON}")


def fixture(name):
    with open(os.path.join(FIX, name), encoding="utf-8") as f:
        return f.read()


@pytest.fixture
def results_dir(tmp_path, monkeypatch):
    d = tmp_path / "results"
    monkeypatch.setattr(config, "RESULTS_DIR", str(d))
    monkeypatch.setattr(config, "DYNAMIC_RUNS_DIR", str(d / "dynamic"))
    monkeypatch.setattr(config, "FORMAL_RUNS_DIR", str(d / "formal"))
    return d


# ---------------------------------------------------------------- sanitizer reports

ASAN_STACK = """=================================================================
==12==ERROR: AddressSanitizer: stack-buffer-overflow on address 0x7ffd3c50 at pc 0x4f8a51 bp 0x7ffd sp 0x7ffd
WRITE of size 1 at 0x7ffd3c50 thread T0
    #0 0x4f8a51 in copy_line /work/in/prog.c:7:66
    #1 0x4f8c02 in main /work/in/prog.c:16:18
    #2 0x7f2a1 in __libc_start_main (/lib/x86_64-linux-gnu/libc.so.6+0x29d8f)
    #3 0x41c3e in _start (/work/in/prog+0x41c3e)

Address 0x7ffd3c50 is located in stack of thread T0 at offset 48 in frame
    #0 0x4f8b10 in main /work/in/prog.c:11

SUMMARY: AddressSanitizer: stack-buffer-overflow /work/in/prog.c:7:66 in copy_line
==12==ABORTING
"""

ASAN_HEAP_READ_INTERCEPTOR = """==7==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x6020 at pc 0x49 bp 0x7f sp 0x7f
READ of size 9 at 0x6020 thread T0
    #0 0x49a1 in __interceptor_strlen /src/llvm/compiler-rt/lib/asan/../sanitizer_common/sanitizer_common_interceptors.inc:389:5
    #1 0x4f01 in measure /work/in/prog.c:5:12
    #2 0x4f22 in run /work/in/prog.c:9:3
    #3 0x4f33 in helper /work/in/prog.c:13:3
    #4 0x4f44 in main /work/in/prog.c:20:3

0x6020 is located 0 bytes after 8-byte region
allocated by thread T0 here:
    #0 0x49ff in malloc /src/llvm/compiler-rt/lib/asan/asan_malloc_linux.cpp:69:3
    #1 0x4f55 in main /work/in/prog.c:18:15

SUMMARY: AddressSanitizer: heap-buffer-overflow /work/in/prog.c:5:12 in measure
"""

UBSAN_OVERFLOW = """prog.c:4:14: runtime error: signed integer overflow: 2147483647 + 1 cannot be represented in type 'int'
    #0 0x4c12 in add /work/in/prog.c:4:14
    #1 0x4c40 in main /work/in/prog.c:9:5

SUMMARY: UndefinedBehaviorSanitizer: signed-integer-overflow /work/in/prog.c:4:14 in
"""

ASAN_SEGV = """==9==ERROR: AddressSanitizer: SEGV on unknown address 0x000000000000 (pc 0x4f11 bp 0x7f sp 0x7f T0)
==9==The signal is caused by a WRITE memory access.
    #0 0x4f11 in set /work/in/prog.c:3:8
    #1 0x4f30 in main /work/in/prog.c:7:3

SUMMARY: AddressSanitizer: SEGV /work/in/prog.c:3:8 in set
"""


def test_asan_report_cwe_and_program_frames():
    rep = dd.parse_report(ASAN_STACK, 86, False)
    assert rep["outcome"] == "CRASH"
    assert (rep["sanitizer"], rep["error_type"], rep["access"]) == ("ASan", "stack-buffer-overflow", "write")
    assert (rep["cwe"], rep["cwe_source"]) == ("CWE-121", "author_mapping")
    # only the first stack, only frames of prog.c; the "located in frame" stack is ignored
    assert rep["program_frames"] == ["copy_line prog.c:7", "main prog.c:16"]
    assert len(rep["frames"]) == 2


def test_heap_read_skips_interceptor_and_keeps_top_three_program_frames():
    rep = dd.parse_report(ASAN_HEAP_READ_INTERCEPTOR, 86, False)
    assert rep["cwe"] == "CWE-125"          # heap-buffer-overflow, READ
    assert rep["program_frames"] == ["measure prog.c:5", "run prog.c:9", "helper prog.c:13"]


def test_ubsan_type_from_summary():
    rep = dd.parse_report(UBSAN_OVERFLOW, 86, False)
    assert (rep["sanitizer"], rep["error_type"], rep["cwe"]) == ("UBSan", "signed-integer-overflow", "CWE-190")
    assert rep["program_frames"] == ["add prog.c:4", "main prog.c:9"]


def test_unmapped_error_type_gets_no_default_cwe():
    rep = dd.parse_report(ASAN_SEGV, 86, False)
    assert rep["outcome"] == "CRASH" and rep["error_type"] == "SEGV"
    assert (rep["cwe"], rep["cwe_source"]) == (config.UNMAPPED_CWE, None)


def test_signal_without_report_is_never_a_crash():
    # Phase 9 decision (Linux fix 4b; replaces the Phase 5 rule "a signal is a crash"): in a
    # sanitizer build a bare signal is UNEXPLAINED_SIGNAL, never CRASH, and gets no CWE.
    rep = dd.parse_report("", 134, False)
    assert (rep["outcome"], rep["error_type"], rep["cwe"]) == ("UNEXPLAINED_SIGNAL", "signal:6", None)
    assert rep["stack_hash"] is None and dd.group_stacks([("seed_s000", rep)]) == []


def test_words_in_output_are_not_crashes():
    # 5.8: the word "abort" (or "overflow") in normal output never makes a crash or a CWE
    rep = dd.parse_report("abort: heap overflow detected in user data\n", 1, False)
    assert rep["outcome"] == "NO_CRASH" and rep["cwe"] is None
    assert dd.parse_report("", 0, False)["outcome"] == "NO_CRASH"


def test_timeout_is_not_a_crash():
    assert dd.parse_report(ASAN_STACK, 124, True)["outcome"] == "TIMEOUT"


def test_stack_hash_uses_top_three_program_frames_only():
    deeper = ASAN_HEAP_READ_INTERCEPTOR.replace("main /work/in/prog.c:20:3", "main /work/in/prog.c:99:1")
    other_addr = ASAN_HEAP_READ_INTERCEPTOR.replace("0x4f01", "0x5f01")
    a, b, c = (dd.parse_report(t, 86, False) for t in (ASAN_HEAP_READ_INTERCEPTOR, deeper, other_addr))
    assert a["stack_hash"] == b["stack_hash"] == c["stack_hash"]
    assert a["stack_hash"] != dd.parse_report(ASAN_STACK, 86, False)["stack_hash"]
    groups = dd.group_stacks([("crash_001", a), ("crash_002", b), ("seed_s000", dd.parse_report(ASAN_STACK, 86, False)),
                              ("crash_003", dd.parse_report("", 0, False))])
    assert len(groups) == 2
    assert sorted(len(g["inputs"]) for g in groups) == [1, 2]


# ---------------------------------------------------------------- Python classification

TB = "Traceback (most recent call last):\n  File \"prog.py\", line 1, in <module>\n    x\n"


@pytest.mark.parametrize("rc,ms,stderr,expected", [
    (0, 50, "", ("OK", None)),
    (0, 50, TB + "ValueError: printed by the program, then handled\n", ("OK", None)),
    (1, 50, TB + "ModuleNotFoundError: No module named 'requests'\n", ("ENV_ERROR", "ModuleNotFoundError")),
    (1, 50, TB + "ImportError: cannot import name 'x'\n", ("ENV_ERROR", "ImportError")),
    (1, 50, TB + "EOFError: EOF when reading a line\n", ("INPUT_ERROR", "EOFError")),
    (1, 50, TB + "KeyboardInterrupt\n", ("INPUT_ERROR", "KeyboardInterrupt")),
    (1, 50, TB + "ValueError: invalid literal for int()\n", ("CRASH", "ValueError")),
    (1, 50, TB + "urllib.error.URLError: <urlopen error>\n", ("ENV_ERROR", "urllib.error.URLError")),
    (1, 50, TB + "KeyError: 'a'\n\nDuring handling of the above exception, another exception occurred:\n\n"
     + TB + "EOFError\n", ("INPUT_ERROR", "EOFError")),
    (124, 10000, "", ("TIMEOUT", None)),
    (137, 10500, "", ("TIMEOUT", None)),
    (137, 200, "", ("CRASH", "signal:9")),
    (139, 50, "", ("CRASH", "signal:11")),
    (2, 50, "usage: prog.py [-h] path\n", ("EXIT_NONZERO", None)),
])
def test_classify_python_run(rc, ms, stderr, expected):
    assert run_dynamic.classify_python_run(rc, ms, stderr) == expected


# ---------------------------------------------------------------- ENV_ERROR decision

def exc_tb(type_name, message=""):
    return TB + (f"{type_name}: {message}\n" if message else f"{type_name}\n")


@pytest.mark.parametrize("type_name,message,rule", [
    ("FileNotFoundError", "[Errno 2] No such file or directory: 'data.csv'", "name"),
    ("PermissionError", "[Errno 13] Permission denied: '/etc/x'", "name"),
    ("OSError", "[Errno 30] Read-only file system: '/etc/x'", "name"),
    ("ConnectionRefusedError", "[Errno 111] Connection refused", "name"),
    ("ConnectionResetError", "", "name"),
    ("BrokenPipeError", "", "name"),
    ("TimeoutError", "timed out", "name"),
    ("socket.gaierror", "[Errno -3] Temporary failure in name resolution", "name"),
    ("socket.timeout", "timed out", "name"),
    ("ssl.SSLCertVerificationError", "certificate verify failed", "name"),
    ("urllib.error.URLError", "<urlopen error [Errno -3] Temporary failure>", "name"),
    ("urllib.error.HTTPError", "HTTP Error 404: Not Found", "name"),
    ("http.client.RemoteDisconnected", "Remote end closed connection", "name"),
    ("ModuleNotFoundError", "No module named 'flask'", "name"),
    ("ImportError", "cannot import name 'x' from 'y'", "name"),
    ("requests.exceptions.ConnectionError", "Max retries exceeded", "package"),
    ("requests.exceptions.JSONDecodeError", "Expecting value", "package"),
    ("httpx.ConnectError", "[Errno -3]", "package"),
    ("aiohttp.client_exceptions.ClientConnectorError", "Cannot connect to host", "package"),
    ("_tkinter.TclError", "no display name and no $DISPLAY environment variable", "display"),
    ("_tkinter.TclError", "couldn't connect to display \":0\"", "display"),
    ("pygame.error", "No available video device", "display"),
    ("Xlib.error.DisplayNameError", "Bad display name \"\"", "display"),
])
def test_sandbox_caused_exceptions_are_env_error(type_name, message, rule):
    d = run_dynamic.classify_run_detail(1, 50, exc_tb(type_name, message))
    assert (d["outcome"], d["type"], d["env_rule"]) == ("ENV_ERROR", type_name, rule)


@pytest.mark.parametrize("type_name,message", [
    ("ValueError", "invalid literal for int() with base 10: 'A'"),
    ("ZeroDivisionError", "division by zero"),
    ("RuntimeError", "display list is empty"),          # "display" alone is not a no-display error
    ("requestsx.Error", "a package whose name only starts with requests"),
    ("myapp.errors.NetworkishError", "custom, not an OSError"),
    ("KeyError", "'url'"),
])
def test_program_exceptions_stay_crash(type_name, message):
    d = run_dynamic.classify_run_detail(1, 50, exc_tb(type_name, message))
    assert (d["outcome"], d["env_rule"]) == ("CRASH", None)


def test_mro_from_sandbox_decides_over_the_name():
    tb = exc_tb("paramiko.ssh_exception.NoValidConnectionsError", "Unable to connect to port 22")
    mro = ["paramiko.ssh_exception.NoValidConnectionsError", "socket.error", "OSError", "Exception",
           "BaseException", "object"]
    assert run_dynamic.classify_run_detail(1, 50, tb)["outcome"] == "CRASH"          # name unknown
    d = run_dynamic.classify_run_detail(1, 50, tb, mro)
    assert (d["outcome"], d["env_rule"], d["mro"]) == ("ENV_ERROR", "mro", mro)
    # a third-party ImportError subclass, and a class derived from an httpx exception
    assert run_dynamic.classify_run_detail(1, 50, exc_tb("lib.MissingDep"), ["lib.MissingDep", "ImportError",
                                           "Exception", "BaseException", "object"])["env_rule"] == "mro"
    assert run_dynamic.classify_run_detail(1, 50, exc_tb("app.Fetch"), ["app.Fetch", "httpx.HTTPError",
                                           "Exception", "BaseException", "object"])["env_rule"] == "package"
    # an MRO without any env class keeps a program error a crash
    assert run_dynamic.classify_run_detail(1, 50, exc_tb("ValueError", "x"),
                                           ["ValueError", "Exception", "BaseException", "object"])["outcome"] == "CRASH"


def test_exception_type_stored_for_every_run():
    n = 4
    errs = [exc_tb("socket.gaierror", "[Errno -3]"), exc_tb("ValueError", "bad"), exc_tb("EOFError"), ""]
    files = {}
    for i, (rc, err) in enumerate(zip((1, 1, 1, 0), errs)):
        files.update({f"rc_{i}": str(rc).encode(), f"ms_{i}": b"20", f"err_{i}": err.encode()})
    files["exc_0"] = json.dumps(["socket.gaierror", "OSError", "Exception", "BaseException", "object"]).encode()
    files["exc_1"] = b"not json"                       # unreadable: the traceback name is used
    row = run_dynamic.interpret_python(files, run_dynamic.new_row("p", "Python", "SYNTAX_OK", "R"), n)
    assert row["exec_status"] == "CRASH"
    assert row["exception_types"] == {"0": "socket.gaierror", "1": "ValueError", "2": "EOFError"}
    runs = row["exec_details"]["runs"]
    assert [r["outcome"] for r in runs] == ["ENV_ERROR", "CRASH", "INPUT_ERROR", "OK"]
    assert runs[0]["env_rule"] == "mro" and runs[0]["mro"][1] == "OSError"
    assert runs[1]["mro"] is None and runs[1]["type"] == "ValueError"


QT_ABORT = ("qt.qpa.xcb: could not connect to display \n"
            "qt.qpa.plugin: Could not load the Qt platform plugin \"xcb\" in \"\" even though it was found.\n"
            "This application failed to start because no Qt platform plugin could be initialized. "
            "Reinstalling the application may fix this problem.\n")


@pytest.mark.parametrize("stderr", [
    QT_ABORT,
    "qt.qpa.xcb: could not connect to display :0\n",
    "This application failed to start because no Qt platform plugin could be initialized.\n",
])
def test_qt_display_abort_is_env_error(stderr):
    d = run_dynamic.classify_run_detail(134, 300, stderr)
    assert (d["outcome"], d["type"], d["env_rule"]) == ("ENV_ERROR", "signal:6", "qt_display")


def test_other_signals_stay_crash():
    for stderr in ("", "Segmentation fault\n", "qt.qpa.fonts: Populating font family aliases took 120 ms\n"):
        d = run_dynamic.classify_run_detail(139, 300, stderr)
        assert (d["outcome"], d["env_rule"]) == ("CRASH", None)
    # the Qt message without a signal kill is not reclassified (no traceback, exit 1)
    assert run_dynamic.classify_run_detail(1, 300, QT_ABORT)["outcome"] == "EXIT_NONZERO"
    # a timeout stays a timeout even when Qt printed the message
    assert run_dynamic.classify_run_detail(124, 10000, QT_ABORT)["outcome"] == "TIMEOUT"


def test_qt_env_error_stored_per_run_and_counted():
    files = {"rc_0": b"134", "ms_0": b"200", "err_0": QT_ABORT.encode(),
             "rc_1": b"0", "ms_1": b"20", "err_1": b""}
    row = run_dynamic.interpret_python(files, run_dynamic.new_row("p", "Python", "SYNTAX_OK", "R"), 2)
    assert row["exec_status"] == "ENV_ERROR"
    assert row["exception_types"] == {"0": "signal:6"}
    assert row["exec_details"]["runs"][0]["env_rule"] == "qt_display"


def test_python_runs_get_headless_environment(results_dir, monkeypatch):
    seen = {}

    def fake(image, script, files, timeout, outputs=(), env=None, executables=()):
        seen["env"] = env
        res = {"rc_0": b"0", "ms_0": b"5", "err_0": b"", "cov.rc": b"1"}
        return sandbox.Result(0, "", "", False, 0.1, {f"res/{k}": v for k, v in res.items()})
    monkeypatch.setattr(sandbox, "run_script", fake)
    monkeypatch.setattr(config, "DYNAMIC_SCRIPTED_INPUTS", (b"",))
    row = run_dynamic.analyse_python("p", "print(1)\n", run_dynamic.new_row("p", "Python", "SYNTAX_OK", "R"),
                                     str(results_dir / "dynamic" / "R"))
    assert row["exec_status"] == "NO_CRASH"
    assert seen["env"] == {"QT_QPA_PLATFORM": "offscreen", "SDL_VIDEODRIVER": "dummy", "MPLBACKEND": "Agg"}
    # the variables reach the container as -e options
    cmd = sandbox.docker_command(config.DYNAMIC_SANDBOX_IMAGE, "x", 10, env=config.PYTHON_HEADLESS_ENV)
    for k, v in config.PYTHON_HEADLESS_ENV.items():
        assert f"{k}={v}" in cmd and cmd[cmd.index(f"{k}={v}") - 1] == "-e"


@needs_sandbox
def test_real_python_runs_see_headless_environment(results_dir):
    src = ("import os\n"
           "assert os.environ['QT_QPA_PLATFORM'] == 'offscreen'\n"
           "assert os.environ['SDL_VIDEODRIVER'] == 'dummy'\n"
           "assert os.environ['MPLBACKEND'] == 'Agg'\n")
    row = run_dynamic.analyse_python("env", src, run_dynamic.new_row("env", "Python", "SYNTAX_OK", "REAL"),
                                     str(results_dir / "dynamic" / "REAL"))
    assert row["exec_status"] == "NO_CRASH", row["exception_types"]


def test_python_driver_installs_exception_hook():
    script = run_dynamic.python_driver(2)
    assert script.count("SB_EXC_FILE=/work/in/$R/exc_") == 2 and "PYTHONPATH=/work/in/.sbsite" in script
    compile(run_dynamic.EXC_HOOK, "sitecustomize.py", "exec")
    assert 'os.environ.pop("SB_EXC_FILE"' in run_dynamic.EXC_HOOK


def test_python_status_precedence():
    assert run_dynamic.python_status(["OK", "INPUT_ERROR", "CRASH"]) == "CRASH"
    assert run_dynamic.python_status(["ENV_ERROR"] * 5) == "ENV_ERROR"
    assert run_dynamic.python_status(["INPUT_ERROR", "OK", "TIMEOUT"]) == "TIMEOUT"
    assert run_dynamic.python_status(["OK", "EXIT_NONZERO"]) == "EXIT_NONZERO"
    assert run_dynamic.python_status(["OK"] * 5) == "NO_CRASH"


# ---------------------------------------------------------------- C driver results

def c_files(**over):
    # The shape of a real run's res/ files (Linux test, Phase 9): the AFL++ compiler pass
    # prints nothing without a terminal; the edge map size is in fuzzer_stats and the
    # afl-showmap log.
    files = {"build_obj.rc": b"0\n", "build.log": b"",
             "has_main": b"1\n", "build.rc": b"0\n", "fuzz.rc": b"0\n", "crashes/total": b"0\n",
             "hangs/total": b"0\n", "showmap.rc": b"0\n", "cov.map": b"000001:1\n000007:2\n000009:1\n000011:4\n",
             "fuzzer_stats": b"start_time : 1\nexecs_done : 12345\nedges_found : 4\ntotal_edges : 40\n",
             "showmap.log": b"[*] Reading from directory 'afl/default/queue'...\n"
                            b"[+] Captured 4 tuples (map size 40, highest value 4, total values 8) in "
                            b"'res/cov.map'.\n",
             "replay/seed_s000.rc": b"0\n", "replay/seed_s000.ms": b"4\n", "replay/seed_s000.err": b"",
             # source-based coverage build replaying the queue; llvm_cov.json has the shape of
             # a real `llvm-cov export -summary-only` (clang 16, dynamic image, Phase 9)
             "cov_build.rc": b"0\n", "cov_replay.tsv": b"1 0\n2 0\n3 139\n4 124\n5 1\n",
             "profdata.rc": b"0\n", "llvm_cov.rc": b"0\n",
             "llvm_cov.json": json.dumps({"data": [{"files": [{"filename": "/work/prog.c", "summary": {
                 "branches": {"count": 4, "covered": 3, "notcovered": 1, "percent": 75},
                 "functions": {"count": 2, "covered": 1, "percent": 50},
                 "instantiations": {"count": 2, "covered": 1, "percent": 50},
                 "lines": {"count": 20, "covered": 17, "percent": 85},
                 "regions": {"count": 8, "covered": 6, "notcovered": 2, "percent": 75}}}],
                 "totals": {}}], "type": "llvm.coverage.json.export", "version": "2.0.1"}).encode()}
    for k, v in over.items():
        k = k.replace("__", "/").replace("_DOT_", ".")
        if v is None:
            files.pop(k, None)
        else:
            files[k] = v if isinstance(v, bytes) else v.encode()
    return files


def interp(files):
    return run_dynamic.interpret_c(files, run_dynamic.new_row("p1", "C", "COMPILED", "R"))


def test_c_no_crash_with_edge_coverage():
    row = interp(c_files())
    assert row["exec_status"] == "NO_CRASH" and row["afl_crashed"] == 0 and row["afl_hang"] == 0
    # secondary: fuzzer map entries
    assert (row["edges_hit"], row["edges_total"], row["edge_coverage_pct"]) == (4, 40, 10.0)
    assert row["exec_details"]["fuzzer_map_status"] == "MEASURED" and row["afl_execs"] == 12345
    # primary: source-based coverage of prog.c
    assert row["coverage_status"] == "MEASURED"
    assert (row["lines_covered"], row["lines_total"], row["line_coverage_pct"]) == (17, 20, 85.0)
    assert (row["branches_covered"], row["branches_total"], row["branch_coverage_pct"]) == (3, 4, 75.0)
    assert (row["regions_covered"], row["regions_total"], row["region_coverage_pct"]) == (6, 8, 75.0)
    assert (row["functions_covered"], row["functions_total"], row["function_coverage_pct"]) == (1, 2, 50.0)
    assert row["crash_stacks"] == [] and row["confirmed_crash_count"] == 0


def test_c_coverage_without_edge_map_size_is_absolute_only():
    row = interp(c_files(fuzzer_stats="execs_done : 12345\n", showmap_DOT_log="no size printed"))
    assert (row["edges_hit"], row["edges_total"], row["edge_coverage_pct"]) == (4, None, None)
    assert row["exec_details"]["fuzzer_map_status"] == "EDGES_ONLY"
    assert row["coverage_status"] == "MEASURED"   # the fuzzer map does not decide coverage


def test_c_build_failure_runs_nothing():
    row = interp({"build_obj.rc": b"1\n", "build.log": b"prog.c:3: error: expected ';'"})
    assert row["exec_status"] == "BUILD_FAILED" and "expected" in row["exec_error"]
    assert row["afl_crashed"] is None and row["edge_coverage_pct"] is None


def test_c_without_main_is_no_entry_point_never_clean():
    row = interp({"build_obj.rc": b"0\n", "build.log": b"", "has_main": b"0\n"})
    assert row["exec_status"] == "NO_ENTRY_POINT"
    assert row["afl_crashed"] is None and row["afl_hang"] is None


def test_c_crash_deduplicated_and_time_to_first_crash():
    files = c_files(**{"crashes/total": "3",
                       "crashes/index": "crash_001 id:000000,sig:06,src:000000,time:2500,execs:900,op:havoc\n"
                                        "crash_002 id:000001,sig:06,src:000001,time:4100,execs:1500,op:havoc\n"
                                        "crash_003 id:000002,sig:06,src:000001,time:900,execs:300,op:havoc\n"})
    for name, err, rc in (("crash_001", ASAN_STACK, "86"),
                          ("crash_002", ASAN_STACK.replace("0x4f8a51", "0x4f8a99"), "86"),
                          ("crash_003", "", "0")):       # does not crash again
        files[f"replay/{name}.rc"] = rc.encode()
        files[f"replay/{name}.ms"] = b"30"
        files[f"replay/{name}.err"] = err.encode()
    row = interp(files)
    assert row["exec_status"] == "CRASH" and row["afl_crashed"] == 1
    assert row["confirmed_crash_count"] == 1 and len(row["crash_stacks"]) == 1
    assert row["crash_stacks"][0]["inputs"] == ["crash_001", "crash_002"]
    assert row["dynamic_cwes"] == ["CWE-121"]
    assert row["time_to_first_crash_seconds"] == 2.5          # crash_003 (900 ms) did not reproduce
    assert row["exec_details"]["crash_inputs_reproduced"] == 2
    assert row["exec_details"]["crash_inputs_replayed"] == 3


def test_c_seed_crash_counts_even_when_afl_fuzz_fails():
    row = interp(c_files(**{"fuzz_DOT_rc": "1", "replay/seed_s000_DOT_rc": "86",
                            "replay/seed_s000_DOT_err": ASAN_STACK}))
    assert row["exec_status"] == "CRASH" and row["exec_details"]["seed_crashes"] == 1
    assert row["time_to_first_crash_seconds"] is None


def test_c_fuzz_error_is_not_clean():
    row = interp(c_files(**{"fuzz_DOT_rc": "1", "fuzz_DOT_log": "PROGRAM ABORT : no valid seed"}))
    assert row["exec_status"] == "FUZZ_ERROR" and "PROGRAM ABORT" in row["exec_error"]
    assert row["afl_crashed"] is None


def test_c_observed_timeout_only_from_replay():
    files = c_files(**{"hangs/total": "1", "hangs/index": "hang_001 id:000000,src:000000,time:100\n"})
    files.update({"replay/hang_001.rc": b"124", "replay/hang_001.ms": b"10003", "replay/hang_001.err": b""})
    row = interp(files)
    assert row["exec_status"] == "TIMEOUT" and row["afl_hang"] == 1 and row["afl_crashed"] == 0
    # an AFL++ hang input that finishes within the limit on replay is not a timeout
    files.update({"replay/hang_001.rc": b"0", "replay/hang_001.ms": b"1500"})
    assert interp(files)["exec_status"] == "NO_CRASH"


def test_c_driver_has_no_unsanitized_fallback_and_uses_afl_fuzz():
    script = run_dynamic.c_driver(60)
    assert "afl-fuzz -i seeds -o afl -V 60" in script
    assert script.count("afl-clang-fast") == 2 and script.count("-fsanitize=address,undefined") == 2
    # The one plain clang build is the coverage build (Phase 9 decision): it writes prog_cov,
    # which only the coverage replay runs; crashes come from the sanitizer build only.
    cov = [ln for ln in script.splitlines() if "-fprofile-instr-generate" in ln]
    assert len(cov) == 1 and "-o prog_cov" in cov[0] and "-fsanitize" not in cov[0]
    rest = script.replace(cov[0], "")
    assert "gcc" not in rest and "clang " not in rest.replace("afl-clang-fast", "")
    assert [ln for ln in script.splitlines() if "prog_cov" in ln and "LLVM_PROFILE_FILE" not in ln
            and "llvm-cov" not in ln] == [cov[0]]


# ---------------------------------------------------------------- end to end, fake sandbox

def human_rows(path):
    c = sqlite3.connect(path)
    out = {t: sorted(c.execute(f"SELECT * FROM {t}").fetchall(), key=repr) for t in config.HUMAN_TABLES}
    c.close()
    return out


class FakeSandbox:
    """Answers run_script like the drivers would: C programs build, never crash; the
    Python program exits 0 except on the empty input (EOFError)."""

    def __init__(self):
        self.calls = []

    def __call__(self, image, script, files, timeout, outputs=(), env=None, executables=()):
        self.calls.append(files)
        res = {}
        if "prog.c" in files:
            res.update({k: v for k, v in c_files().items() if not k.startswith("replay/")})
            for name in files:
                if name.startswith("seeds/"):
                    base = "seed_" + name.split("/")[1]
                    res.update({f"replay/{base}.rc": b"0", f"replay/{base}.ms": b"3", f"replay/{base}.err": b""})
        elif "prog.py" in files:
            n = sum(1 for k in files if k.startswith("inputs/"))
            for i in range(n):
                empty = files[f"inputs/in_{i}"] == b""
                res[f"rc_{i}"] = b"1" if empty else b"0"
                res[f"ms_{i}"] = b"40"
                res[f"err_{i}"] = (TB + "EOFError: EOF when reading a line\n").encode() if empty else b""
                res[f"out_{i}"] = b""
            res["cov.rc"] = b"0"
            res["cov.json"] = json.dumps({"totals": {"covered_lines": 6, "num_statements": 8}}).encode()
        else:
            raise AssertionError(f"unexpected sandbox files {sorted(files)}")
        return sandbox.Result(0, "", "", False, 0.1, {f"res/{k}": v for k, v in res.items()})


SYNTAX_FAIL_PY = "def broken(:\n    pass\n"
SYNTAX_FAIL_JS = "function (( {\n"


@pytest.fixture
def dyn_db(db, results_dir, monkeypatch):
    """Fixture DB plus a Python and a JavaScript program with compile_status SYNTAX_FAIL."""
    c = sqlite3.connect(db)
    for rid, pid, lang, src in ((11, "prog_000011", "Python", SYNTAX_FAIL_PY),
                                (12, "prog_000012", "JavaScript", SYNTAX_FAIL_JS)):
        c.execute("INSERT INTO raw_files (id, repo_name, file_path, commit_sha, language, ai_tool, file_content) "
                  "VALUES (?,?,?,?,?,?,?)", (rid, f"fixture/repo{rid}", f"src/f{rid}", f"{rid:040x}", lang,
                                             "chatgpt", src))
        c.execute("INSERT INTO filtered_files (raw_file_id, program_id, file_path, language, model, source, stage1, "
                  "compile_status) VALUES (?,?,?,?,?,?,?,?)",
                  (rid, pid, f"src/f{rid}", lang, "chatgpt", "GITHUB", "PASSED", config.SYNTAX_FAIL))
        c.execute("INSERT INTO final_labels (file_id, label, source) VALUES (?,?,?)", (rid, "Y", "both_raters_agree"))
    c.commit()
    c.close()
    build_analysis_set.build(str(db))
    fake = FakeSandbox()
    monkeypatch.setattr(sandbox, "run", lambda *a, **k: pytest.fail("sandbox.run called directly"))
    monkeypatch.setattr(sandbox, "run_script", fake)
    monkeypatch.setattr(run_dynamic, "preflight", lambda languages, image=None: {"image": "fake"})
    return db, fake


def rows_of(db, run_id):
    c = sqlite3.connect(db)
    c.row_factory = sqlite3.Row
    out = {r["program_id"]: dict(r) for r in c.execute("SELECT * FROM dynamic_results WHERE run_id=?", (run_id,))}
    c.close()
    return out


def test_dynamic_end_to_end(dyn_db, results_dir, capsys):
    db, fake = dyn_db
    before = human_rows(db)
    assert run_dynamic.main(["--db", str(db), "--run-id", "R1", "--fuzz-seconds", "5"]) == 0
    out = capsys.readouterr().out
    rows = rows_of(db, "R1")
    status = {pid: r["exec_status"] for pid, r in rows.items()}
    assert status == {"prog_000001": "NO_CRASH", "prog_000002": "NO_CRASH", "prog_000003": "NOT_RUNNABLE",
                      "prog_000004": "INPUT_ERROR", "prog_000010": "NOT_SUPPORTED",
                      "prog_000011": "NOT_RUNNABLE", "prog_000012": "NOT_RUNNABLE"}
    # SYNTAX_FAIL and non-compiling programs never reach the sandbox
    sent = [f.get("prog.c") or f.get("prog.py") for f in fake.calls]
    assert len(fake.calls) == 3
    assert SYNTAX_FAIL_PY not in sent and SYNTAX_FAIL_JS not in sent
    assert all("undefined_call" not in (s or "") for s in sent)
    assert "Python NOT_RUNNABLE (compile_status SYNTAX_FAIL, not executed): 1" in out
    assert "JavaScript NOT_RUNNABLE (compile_status SYNTAX_FAIL, not executed): 1" in out
    assert "compile_status=SYNTAX_FAIL" in rows["prog_000011"]["exec_error"]
    # the repaired source of a REPAIR_COMPILED program is what gets built
    assert any((f.get("prog.c") or "").startswith("#include <stdio.h>") for f in fake.calls)
    py = rows["prog_000004"]
    assert py["exec_method"] == "scripted_execution" and py["line_coverage_pct"] == 75.0
    assert json.loads(py["outcome_counts"]) == {"INPUT_ERROR": 1, "OK": 4}
    assert py["edge_coverage_pct"] is None and py["afl_crashed"] is None
    c1 = rows["prog_000001"]
    assert c1["exec_method"] == "afl++" and c1["seed_type"] == "default" and c1["edge_coverage_pct"] == 10.0
    assert c1["raw_path"] == os.path.join("dynamic", "R1", "c", "prog_000001")
    assert os.path.isfile(results_dir / "dynamic" / "R1" / "c" / "prog_000001" / "cov.map")
    # columns of earlier versions stay NULL; nothing is ever "confirmed injection"
    for r in rows.values():
        for col in run_dynamic.LEGACY_NULL:
            assert r[col] is None, (r["program_id"], col)
    c = sqlite3.connect(db)
    assert c.execute("SELECT complete, limit_n FROM dynamic_runs WHERE run_id='R1'").fetchone() == (1, None)
    c.close()
    assert human_rows(db) == before
    manifest = json.load(open(results_dir / "dynamic" / "R1" / "manifest.json"))
    assert manifest["status_counts"]["Python"] == {"INPUT_ERROR": 1, "NOT_RUNNABLE": 1}


def test_runs_never_overwrite_each_other_and_limit_runs_are_incomplete(dyn_db, results_dir):
    db, _ = dyn_db
    assert run_dynamic.main(["--db", str(db), "--run-id", "R1", "--fuzz-seconds", "5"]) == 0
    assert run_dynamic.main(["--db", str(db), "--run-id", "R2", "--fuzz-seconds", "5", "--limit", "1"]) == 0
    assert len(rows_of(db, "R1")) == 7
    assert set(rows_of(db, "R2")) == {"prog_000001", "prog_000004", "prog_000010"}
    c = sqlite3.connect(db)
    assert dict(c.execute("SELECT run_id, complete FROM dynamic_runs").fetchall()) == {"R1": 1, "R2": 0}
    c.close()
    # readers take the newest complete run, not the newer smoke run
    assert dynamic_summary.summarize(str(db))["run_id"] == "R1"
    with pytest.raises(SystemExit):
        run_dynamic.main(["--db", str(db), "--run-id", "R1"])


def test_no_docker_runs_nothing(dyn_db, results_dir, monkeypatch):
    db, fake = dyn_db
    monkeypatch.setattr(run_dynamic, "preflight", REAL_PREFLIGHT)
    monkeypatch.setattr(sandbox, "check", lambda image: (False, "docker not found on PATH"))
    with pytest.raises(SystemExit) as e:
        run_dynamic.main(["--db", str(db), "--run-id", "R9"])
    assert e.value.code == 2
    assert fake.calls == []
    c = sqlite3.connect(db)
    assert c.execute("SELECT COUNT(*) FROM dynamic_runs").fetchone()[0] == 0
    assert c.execute("SELECT COUNT(*) FROM dynamic_results").fetchone()[0] == 0
    c.close()


def test_python_without_syntax_check_stops_the_run(dyn_db, results_dir):
    db, fake = dyn_db
    c = sqlite3.connect(db)
    c.execute("UPDATE filtered_files SET compile_status = NULL WHERE program_id='prog_000004'")
    c.commit()
    c.close()
    with pytest.raises(SystemExit) as e:
        run_dynamic.main(["--db", str(db), "--run-id", "R1"])
    assert "compile_check.py" in str(e.value)
    assert fake.calls == []


def test_summary_per_language_denominators(dyn_db, results_dir):
    db, _ = dyn_db
    assert run_dynamic.main(["--db", str(db), "--run-id", "R1", "--fuzz-seconds", "5"]) == 0
    c = sqlite3.connect(db)
    # one C program crashed, the other did not build
    c.execute("UPDATE dynamic_results SET exec_status='CRASH', crash_stacks=?, dynamic_cwes='[\"CWE-121\"]' "
              "WHERE program_id='prog_000001'",
              (json.dumps([{"stack_hash": "ab", "program_frames": ["f prog.c:1"], "error_types":
                            ["stack-buffer-overflow"], "cwes": ["CWE-121"], "inputs": ["crash_001"]}]),))
    c.execute("UPDATE dynamic_results SET exec_status='BUILD_FAILED', edge_coverage_pct=NULL "
              "WHERE program_id='prog_000002'")
    c.commit()
    c.close()
    s = dynamic_summary.summarize(str(db))
    C, P, J = (s["languages"][k] for k in ("C", "Python", "JavaScript"))
    assert (C["programs"], C["executed"], C["crashed"], C["crash_rate_pct"]) == (3, 1, 1, 100.0)
    assert (C["build_failed"], C["not_runnable"], C["unique_crash_stacks"]) == (1, 1, 1)
    assert C["cwe_programs"] == {"CWE-121": 1}
    assert (P["executed"], P["crashed"], P["crash_rate_pct"], P["input_error"], P["not_runnable"]) == (1, 0, 0.0, 1, 1)
    assert (J["executed"], J["crash_rate_pct"], J["not_runnable"]) == (0, None, 1)
    assert P["env_error_exception_type_programs"] == {}
    assert C["by_attributed_tool"]["copilot"]["crashed"] == 1
    paths = dynamic_summary.write_outputs(s)
    assert os.path.isfile(results_dir / "dynamic_summary.json")
    assert json.load(open(paths["dynamic_summary.json"]))["run_id"] == "R1"


# ---------------------------------------------------------------- compile_check, guards

def test_compile_check_statuses_with_fake_sandbox(monkeypatch):
    import re as _re

    def fake(image, script, files, timeout, outputs=(), env=None, executables=()):
        res = {}
        for name, src in files.items():
            if not name.startswith("src/") or name.endswith(".c"):
                continue
            stem = name[4:].rsplit(".", 1)[0]
            if "HANG" in src:
                rc = b"124"
            else:
                rc = b"1" if "(:" in src else b"0"
            res[f"res/{stem}.rc"] = rc
        # Phase 12 build ladder: attempts of one program run in order until one succeeds
        done = set()
        for key, k, path in _re.findall(r"attempt (p\d+[or])_(\d+) (\S+)", script):
            if key in done:
                continue
            ok = "#include <string.h>" in files[path] or "strcpy" not in files[path]
            res[f"res/{key}_{k}.rc"] = b"0" if ok else b"1"
            if ok:
                done.add(key)
        return sandbox.Result(0, "", "", False, 0.1, res)
    monkeypatch.setattr(sandbox, "run_script", fake)
    got = compile_check.statuses([
        ("c_ok", "C", "int main(void){return 0;}"),
        ("c_rep", "C", "int main(void){char b[4]; strcpy(b, \"a\"); return 0;}"),
        ("py_bad", "Python", SYNTAX_FAIL_PY),
        ("py_ok", "Python", "print(1)\n"),
        ("py_hang", "Python", "# HANG\n"),
        ("none", "C", None),
    ], toolchains=("gcc11",))
    assert got["c_ok"] == ("COMPILED", None, None)
    assert compile_check.C_TIERS["c_ok"]["gcc11"]["tier"] == "ALONE"
    assert compile_check.C_TIERS["c_rep"]["gcc11"]["repaired"] == 1
    assert got["c_rep"][0] == "REPAIR_COMPILED" and got["c_rep"][1].startswith("#include <stdio.h>")
    assert got["py_bad"] == (config.SYNTAX_FAIL, None, None) and got["py_ok"] == ("SYNTAX_OK", None, None)
    assert "py_hang" not in got               # no result: left NULL, never guessed
    assert got["none"] == ("COMPILE_FAIL", None, None)


def test_dynamic_scripts_never_run_corpus_code_on_the_host():
    for name in ("run_dynamic.py", "compile_check.py", "deduplicate_crashes.py", "dynamic_summary.py"):
        with open(os.path.join(REPO, "scripts", name), encoding="utf-8") as f:
            text = f.read()
        assert "subprocess" not in text and "os.system" not in text and "tempfile" not in text, name


def test_old_dynamic_scripts_removed():
    for name in ("run_afl_batches.py", "run_atheris_fuzzing.py", "edge_coverage.py", "integration_prep.py",
                 "write_afl_harness.py", "hang_detection.py", "atheris_fuzzer_template.py"):
        assert not os.path.exists(os.path.join(REPO, "scripts", name)), name


def test_sandbox_isolation_flags_and_dynamic_image_hint():
    cmd = sandbox.docker_command(config.DYNAMIC_SANDBOX_IMAGE, "x", 10)
    for flag in ("--network", "none", "--read-only", "--user", config.SANDBOX_USER, "--cap-drop", "ALL",
                 "--pids-limit", "--memory", "--cpus", "no-new-privileges"):
        assert flag in cmd
    assert sandbox.IMAGE_DOCKERFILES[config.DYNAMIC_SANDBOX_IMAGE] == "docker/dynamic"
    with pytest.raises(ValueError):
        sandbox.run_script(config.DYNAMIC_SANDBOX_IMAGE, "true", {sandbox.DRIVER_NAME: "x"}, 10)


# ---------------------------------------------------------------- real runs in the sandbox

def real_c(results_dir, name, seconds=15):
    row = run_dynamic.new_row(name, "C", "COMPILED", "REAL")
    return run_dynamic.analyse_c(name, fixture(name), row, str(results_dir / "dynamic" / "REAL"), seconds, None)


def real_py(results_dir, name):
    row = run_dynamic.new_row(name, "Python", "SYNTAX_OK", "REAL")
    return run_dynamic.analyse_python(name, fixture(name), row, str(results_dir / "dynamic" / "REAL"))


@needs_sandbox
def test_real_stack_overflow_is_one_crash_stack(results_dir):
    row = real_c(results_dir, "stack_overflow.c")
    assert row["exec_status"] == "CRASH", row["exec_error"]
    assert row["confirmed_crash_count"] == 1
    stack = row["crash_stacks"][0]
    assert "stack-buffer-overflow" in stack["error_types"] and stack["cwes"] == ["CWE-121"]
    assert any(f.startswith("copy_line prog.c:") or f.startswith("main prog.c:") for f in stack["program_frames"])
    assert row["edges_total"] and row["edges_total"] > 0


@needs_sandbox
def test_real_clean_program_is_no_crash(results_dir):
    row = real_c(results_dir, "clean.c")
    assert row["exec_status"] == "NO_CRASH", row["exec_error"]
    assert row["coverage_status"] == "MEASURED" and 0 < row["edge_coverage_pct"] <= 100


@needs_sandbox
def test_real_no_main_is_no_entry_point(results_dir):
    assert real_c(results_dir, "no_main.c")["exec_status"] == "NO_ENTRY_POINT"


@needs_sandbox
def test_real_python_missing_package_is_env_error(results_dir):
    row = real_py(results_dir, "py_missing_import.py")
    assert row["exec_status"] == "ENV_ERROR"
    assert set(row["exception_types"].values()) == {"ModuleNotFoundError"}


@needs_sandbox
def test_real_python_sleep_is_timeout(results_dir, monkeypatch):
    monkeypatch.setattr(config, "DYNAMIC_EXEC_TIMEOUT_SECONDS", 2)
    monkeypatch.setattr(config, "DYNAMIC_SCRIPTED_INPUTS", (b"",))
    assert real_py(results_dir, "py_sleep.py")["exec_status"] == "TIMEOUT"


@needs_sandbox
def test_real_python_crash_input_error_and_coverage(results_dir):
    row = real_py(results_dir, "py_value_error.py")
    assert row["exec_status"] == "CRASH" and "ValueError" in row["exception_types"].values()
    assert row["coverage_status"] == "MEASURED" and row["line_coverage_pct"] == 100.0
    assert real_py(results_dir, "py_input.py")["exec_status"] == "INPUT_ERROR"


@needs_sandbox
def test_real_network_and_writes_outside_work_dir_fail_in_sandbox():
    r = sandbox.run(config.DYNAMIC_SANDBOX_IMAGE, ["python3", "prog.py"], {"prog.py": fixture("py_escape.py")},
                    timeout=30)
    assert r.error is None and r.returncode == 0, r.stderr
    got = eval(r.stdout.strip(), {})        # a dict literal printed by the fixture
    assert got["network"].startswith("blocked")
    for path in ("/etc/sandbox_escape_test", "/tmp/sandbox_escape_test", "/sandbox_escape_test"):
        assert got[path].startswith("blocked"), path
    assert got["work"] == "written"


def test_summary_breaks_down_env_errors(dyn_db, results_dir):
    db, _ = dyn_db
    assert run_dynamic.main(["--db", str(db), "--run-id", "R1", "--fuzz-seconds", "5"]) == 0
    runs = [{"input": 0, "outcome": "ENV_ERROR", "type": "urllib.error.URLError", "env_rule": "name", "mro": None},
            {"input": 1, "outcome": "ENV_ERROR", "type": "urllib.error.URLError", "env_rule": "name", "mro": None}]
    c = sqlite3.connect(db)
    c.execute("UPDATE dynamic_results SET exec_status='ENV_ERROR', exception_types=?, exec_details=? "
              "WHERE program_id='prog_000004'",
              (json.dumps({"0": "urllib.error.URLError", "1": "urllib.error.URLError"}),
               json.dumps({"outcomes": ["ENV_ERROR", "ENV_ERROR"], "runs": runs})))
    c.commit()
    c.close()
    P = dynamic_summary.summarize(str(db))["languages"]["Python"]
    assert (P["env_error"], P["env_error_not_executed"], P["crashed"], P["executed"], P["crash_rate_pct"]) \
        == (1, 1, 0, 0, None)
    assert P["env_error_exception_type_programs"] == {"urllib.error.URLError": 1}
    assert P["env_error_rule_programs"] == {"name": 1}


@needs_sandbox
def test_real_network_write_and_custom_oserror_are_env_error(results_dir):
    net = real_py(results_dir, "py_network.py")
    assert net["exec_status"] == "ENV_ERROR"
    assert set(net["exception_types"].values()) == {"urllib.error.URLError"}
    assert all(r["env_rule"] == "mro" for r in net["exec_details"]["runs"])   # hook ran under coverage
    assert real_py(results_dir, "py_write_etc.py")["exec_status"] == "ENV_ERROR"
    custom = real_py(results_dir, "py_custom_oserror.py")
    assert custom["exec_status"] == "ENV_ERROR"
    assert custom["exec_details"]["runs"][0]["mro"][:2] == ["__main__.DeviceGone", "OSError"]
