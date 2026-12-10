"""Phase 13 B: input through files.

Route detection (c_input_route), the fuzzing driver per route (run_dynamic.route_commands /
c_driver), CBMC replay of a counterexample that reads the program's input file
(replay_inputs / c_functions.plan_replay / replay_cbmc), KLEE's command line, seeds and
replay per route. Real runs (AFL++, replay builds) use the dynamic sandbox and skip with a
reason without it; KLEE itself needs the formal image (Linux).
"""
import struct

import pytest

import c_functions
import c_input_route as cir
import config
import klee_runner
import klee_seed_prep
import replay_cbmc
import replay_inputs as ri
import replay_klee
import run_dynamic
import sandbox
from test_p11_3_replay import assign, call, ce_of, ktest, put_klee_tests, res, results_dir, ret  # noqa: F401

DYN_OK, DYN_REASON = sandbox.check(config.DYNAMIC_SANDBOX_IMAGE)
needs_dynamic = pytest.mark.skipif(not DYN_OK, reason=f"dynamic sandbox unavailable: {DYN_REASON}")


# ------------------------------------------------------------------ detection

@pytest.mark.parametrize("src,route,file,usable", [
    ('int main(int c, char **v) { FILE *f = fopen(v[1], "r"); }', "STDIN", None, 1),   # v, not argv
    ('int main(int argc, char **argv) { FILE *f = fopen(argv[1], "rb"); }', "ARGV_FILE", "input.bin", 1),
    ('int main(int argc, char **argv) {\n const char *path = argv[1];\n FILE *f = fopen(path, "r");\n}',
     "ARGV_FILE", "input.bin", 1),
    ('int main(int argc, char **argv) { int fd = open(argv[1], O_RDONLY); }', "ARGV_FILE", "input.bin", 1),
    ('int main(void) { FILE *f = fopen("data/in.txt", "r"); }', "FIXED_FILE", "data/in.txt", 1),
    ('int main(void) { FILE *f = fopen("/etc/app.conf", "r"); }', "FIXED_FILE", "/etc/app.conf", 0),
    ('int main(void) { FILE *f = fopen("../x", "r"); }', "FIXED_FILE", "../x", 0),
    ('int main(void) { FILE *f = fopen("out.txt", "w"); int n; scanf("%d", &n); }', "STDIN", None, 1),
    ('int main(void) { int fd = open("log", O_WRONLY | O_CREAT); }', "STDIN", None, 1),
    ('int main(void) { /* fopen("in.txt", "r") */ // fopen("b", "r")\n char s[] = "fopen(\\"q\\", \\"r\\")"; }',
     "STDIN", None, 1),
    ('int main(int argc, char **argv) { FILE *a = fopen("cfg", "r"); FILE *b = fopen(argv[1], "r"); }',
     "ARGV_FILE", "input.bin", 1),
    # a file the program creates itself is its state, not input
    ('int main(void) { FILE *m = fopen("state.marker", "r"); if (!m) m = fopen("state.marker", "w"); }',
     "STDIN", None, 1),
])
def test_route_detection(src, route, file, usable):
    r = cir.detect(src)
    assert (r["route"], r["file"], r["usable"]) == (route, file, usable)
    assert cir.effective(r) == (route if usable else "STDIN")


def test_route_records_open_calls_and_stdin_use():
    r = cir.detect('#include <stdio.h>\nint main(int argc, char **argv) {\n int n; scanf("%d", &n);\n'
                   ' FILE *f = fopen(argv[1], "r");\n}\n')
    assert r["reads_stdin"] and r["opens"] == [{"function": "fopen", "line": 4, "kind": "argv1", "path": "argv[1]"}]
    assert cir.opens_route_file(r, "", 4) and not cir.opens_route_file(r, "", 3)


# ------------------------------------------------------------------ fuzzing driver

def test_driver_per_route():
    stdin = run_dynamic.c_driver(30)
    assert "-m none -- ./prog >$R/.fuzz" in stdin and './prog <"$1"' in stdin and "@@" not in stdin
    argv = run_dynamic.c_driver(30, route="ARGV_FILE", route_file="input.bin")
    assert "-m none -- ./prog @@ >$R/.fuzz" in argv and "-m none -- ./prog @@ >$R/.showmap" in argv
    assert 'cp "$1" input.bin; env' in argv and "./prog input.bin </dev/null" in argv
    assert 'cp "$f" input.bin; LLVM_PROFILE_FILE' in argv and "./prog_cov input.bin </dev/null" in argv
    fixed = run_dynamic.c_driver(30, route="FIXED_FILE", route_file="data/in.txt")
    assert "-f data/in.txt -- ./prog >$R/.fuzz" in fixed and "\nmkdir -p data\n" in fixed
    assert 'cp "$1" data/in.txt; env' in fixed and './prog <"$1"' not in fixed
    with pytest.raises(ValueError):
        run_dynamic.route_commands("SOCKET")


ARGV_SRC = r'''#include <stdio.h>
#include <string.h>
int main(int argc, char **argv) {
    if (argc < 2) return 1;
    FILE *f = fopen(argv[1], "rb");
    if (!f) return 1;
    char line[64]; char small[4];
    if (fgets(line, sizeof line, f) && line[0] == 'X') { strcpy(small, line); puts(small); }
    fclose(f);
    return 0;
}
'''
FIXED_SRC = ARGV_SRC.replace("int main(int argc, char **argv) {\n    if (argc < 2) return 1;\n",
                             "int main(void) {\n").replace("fopen(argv[1], ", 'fopen("data/in.txt", ')


@needs_dynamic
@pytest.mark.parametrize("name,src,route", [("argv", ARGV_SRC, "ARGV_FILE"), ("fixed", FIXED_SRC, "FIXED_FILE")])
def test_real_fuzzing_through_the_file(tmp_path, name, src, route):
    row = run_dynamic.analyse_c(name, src, run_dynamic.new_row(name, "C", "COMPILED", "R"), str(tmp_path), 20, None)
    assert row["input_route"] == route and row["input_route_detail"]["route"] == route
    assert row["exec_status"] == "CRASH", row["exec_error"]
    assert any("stack-buffer-overflow" in s["error_types"] for s in row["crash_stacks"])
    assert row["coverage_status"] == "MEASURED" and row["line_coverage_pct"] > 50


# ------------------------------------------------------------------ CBMC replay through the file

def fgets_steps(open_line, read_line, value="{ 'X', 'Y', 'Z', 'W', 'V', 0 }", opened="&dynamic_object$0",
                stream_fn="fgets"):
    return [call("fopen", open_line), assign("fopen#return_value", opened, func="fopen",
                                              file="<builtin-library-fopen>"), ret("fopen", open_line),
            call(stream_fn, read_line), assign("main::1::line", value, func=stream_fn,
                                               file=f"<builtin-library-{stream_fn}>"),
            assign(f"{stream_fn}#return_value", "&line[0]", func=stream_fn, file=f"<builtin-library-{stream_fn}>"),
            ret(stream_fn, read_line)]


def test_file_reads_become_the_file_content():
    route = cir.detect(ARGV_SRC)
    ce = ce_of(fgets_steps(5, 8), fail_line=8)
    data, details = ri.stdin_bytes(ce, ARGV_SRC, route)
    assert data == b"XYZWV\n" and details[0]["open"] == "OPENED"
    plan = c_functions.plan_replay("main", ce, source=ARGV_SRC, route=route)
    assert plan["ok"] and plan["routes"] == ["file"] and plan["require_match"]
    assert plan["file"] == {"name": "input.bin", "bytes": b"XYZWV\n", "present": 1, "open": "OPENED"}
    assert plan["stdin"] == b"" and plan["input_route"] == "ARGV_FILE"
    # without a route (as before Phase 13) the same trace stays FILE_INPUT
    assert c_functions.plan_replay("main", ce, source=ARGV_SRC)["code"] == "FILE_INPUT"


def test_argv1_is_the_file_name_and_other_arguments_need_the_trace():
    route = cir.detect(ARGV_SRC)
    ce = ce_of(fgets_steps(5, 8) + [], fail_line=8)
    ce["inputs"] = [{"id": "argc'", "values": ["2"]}]
    plan = c_functions.plan_replay("main", ce, source=ARGV_SRC, route=route)
    assert plan["ok"] and plan["args"] == [b"input.bin"] and plan["argc"] == 2
    ce["inputs"] = [{"id": "argc'", "values": ["3"]}]
    plan = c_functions.plan_replay("main", ce, source=ARGV_SRC, route=route)
    assert plan["code"] == "ARGV_UNKNOWN" and "argv[2]" in plan["reason"]


def test_failed_open_replays_without_the_file_and_other_cases_keep_a_reason():
    route = cir.detect(FIXED_SRC)                      # fopen on line 4, fgets on line 7
    plan = c_functions.plan_replay("main", ce_of(fgets_steps(4, 7, opened="NULL")[:3], fail_line=5),
                                   source=FIXED_SRC, route=route)
    assert plan["ok"] and plan["file"]["present"] == 0 and plan["file"]["open"] == "FAILED"
    assert plan["file"]["bytes"] is None
    # an open call that is not the route's file (the route saw no open on that line)
    plan = c_functions.plan_replay("main", ce_of(fgets_steps(4, 7), fail_line=7), source=FIXED_SRC,
                                   route=dict(route, opens=[]))
    assert plan["code"] == "FILE_INPUT" and "another file" in plan["reason"]
    # the trace also reads stdin (scanf on line 6)
    src = FIXED_SRC.replace("    char line[64];", '    int n; scanf("%d", &n);\n    char line[64];')
    steps = fgets_steps(4, 8)[:3] + [call("scanf", 6), assign("main::1::n", "1", func="vfscanf",
                                                              file="<builtin-library-vfscanf>", hidden="true"),
                                     assign("scanf#return_value", "1", func="scanf"), ret("scanf", 6)]
    plan = c_functions.plan_replay("main", ce_of(steps, fail_line=8), source=src, route=cir.detect(src))
    assert plan["code"] == "STDIN_AND_FILE"
    # an unusable fixed name stays FILE_INPUT, as before
    abs_src = FIXED_SRC.replace("data/in.txt", "/etc/in.txt")
    plan = c_functions.plan_replay("main", ce_of(fgets_steps(4, 7), fail_line=7), source=abs_src,
                                   route=cir.detect(abs_src))
    assert plan["code"] == "FILE_INPUT"


@needs_dynamic
@pytest.mark.parametrize("src", [ARGV_SRC, FIXED_SRC], ids=["argv", "fixed"])
def test_real_cbmc_replay_through_the_file_confirms(tmp_path, src):
    route = cir.detect(src)
    open_line = 5 if route["route"] == "ARGV_FILE" else 4
    read_line = open_line + 3
    ce = ce_of(fgets_steps(open_line, read_line), prop="main.overflow.1", fail_line=read_line,
               reason="strcpy overflow")
    if route["route"] == "ARGV_FILE":
        ce["inputs"] = [{"id": "argc'", "values": ["2"]}]
    plan = c_functions.plan_replay("main", ce, source=src, route=route)
    assert plan["ok"], plan["reason"]
    plan["property_class"] = "array_bounds"                  # a class whose sanitizer report is accepted
    st, reason, summary, sb, match = replay_cbmc.replay(src, str(tmp_path / "r"), plan,
                                                        image=config.DYNAMIC_SANDBOX_IMAGE)
    assert st == "CONFIRMED" and match["matched"], (st, reason, match)
    assert open(tmp_path / "r" / "input_file.bin", "rb").read() == b"XYZWV\n"
    details = replay_cbmc.details_of(plan, match)
    assert details["input_route"] == route["route"] and details["input_file"]["bytes"] == 6
    # the same trace with a short line: no overflow, NOT_CONFIRMED
    plan2 = c_functions.plan_replay("main", ce_of(fgets_steps(open_line, read_line, value="{ 'X', 'Y', 0 }"),
                                                  fail_line=read_line), source=src, route=route)
    if route["route"] == "ARGV_FILE":
        plan2["args"] = [b"input.bin"]
    assert replay_cbmc.replay(src, str(tmp_path / "r2"), plan2, image=config.DYNAMIC_SANDBOX_IMAGE)[0] == \
        "NOT_CONFIRMED"


# ------------------------------------------------------------------ KLEE

def test_klee_command_per_route():
    assert "--sym-args" in klee_runner.klee_command(True)
    cmd = klee_runner.klee_command(True, "ARGV_FILE")
    assert cmd.endswith(f"prog.bc A --sym-files 1 {config.KLEE_SYM_FILE_BYTES} "
                        f"--sym-stdin {config.KLEE_SYM_STDIN_BYTES}") and "--sym-args" not in cmd


def test_klee_seeds_take_the_symbolic_file(results_dir):  # noqa: F811
    put_klee_tests("R1", "p1", [("test000001", None, ktest([("A-data", b"FILE"), ("stdin", b"in")])),
                                ("test000002", None, ktest([("stdin", b"only")]))])
    st, seeds, n, problems = klee_seed_prep.seeds_for("R1", "p1", "posix", "OK")
    assert (st, seeds, n, problems) == ("klee", [b"FILE", b"only"], 2, [])


def test_klee_replay_per_route(results_dir, monkeypatch):  # noqa: F811
    put_klee_tests("R1", "p1", [("test000002", "ptr", ktest([("A-data", b"XYZWV"), ("stdin", b"")]))])
    seen = {}

    def run(image, argv, files, timeout, outputs=(), env=None, **kw):
        seen.update(files)
        return res({"build.rc": "0", "t0.rc": "0", "t0.err": ""}, oom_kills=0, memory={})
    monkeypatch.setattr(sandbox, "run", run)
    r = replay_klee.analyse_program("R1", "p1", ARGV_SRC, "main")
    assert seen["t0.file"] == b"XYZWV" and seen["t0_arg0.txt"] == b"A"
    assert "cp t0.file A" in seen["run.sh"] and r["details"]["input_route"] == "ARGV_FILE"
    assert r["details"]["tests"][0]["args"] == ["A"] and r["details"]["tests"][0]["file_bytes"] == 5
    r = replay_klee.analyse_program("R1", "p1", FIXED_SRC, "main")
    assert r["status"] == "NOT_REPLAYED" and r["reason"].startswith("FIXED_FILE")


@needs_dynamic
def test_real_klee_test_replay_through_argv_file(results_dir):  # noqa: F811
    put_klee_tests("R1", "p1", [("test000003", "ptr", ktest([("A-data", b"XLONGLINE\n"), ("stdin", b"")])),
                                ("test000004", "ptr", ktest([("A-data", b"no\n"), ("stdin", b"")]))])
    r = replay_klee.analyse_program("R1", "p1", ARGV_SRC, "main", image=config.DYNAMIC_SANDBOX_IMAGE)
    assert r["status"] == "CONFIRMED", r
    assert [t["outcome"] for t in r["details"]["tests"]] == ["CONFIRMED", "NO_REPORT"]
