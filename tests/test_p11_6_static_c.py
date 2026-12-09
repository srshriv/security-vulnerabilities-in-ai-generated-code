"""Phase 11.6: cppcheck and CodeQL (C/C++, build-mode none, security-extended) join Flawfinder and
Semgrep on C; every tool that reads C runs in the static C sandbox image; agreement between
the C tools is reported.

The static C image could not be built on this machine (no ubuntu base cached, DNS failures
reaching github.com for the CodeQL bundle); the real-image test skips until it is built.
The cppcheck XML below follows cppcheck's --xml-version=2 format.
"""
import json
import os
import re

import pytest

import config
import run_static
import sandbox
import static_flag
import static_summary

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
IMG_OK, IMG_REASON = sandbox.check(config.STATIC_C_SANDBOX_IMAGE)

CPPCHECK_XML = """<?xml version="1.0" encoding="UTF-8"?>
<results version="2">
    <cppcheck version="2.13.0"/>
    <errors>
        <error id="arrayIndexOutOfBounds" severity="error" msg="Array 'b[4]' accessed at index 9, which is out of bounds." verbose="Array 'b[4]' accessed at index 9, which is out of bounds." cwe="788" file0="src/prog_000001.c">
            <location file="src/prog_000001.c" line="6" column="6" info="Array index out of bounds"/>
            <symbol>b</symbol>
        </error>
        <error id="uninitvar" severity="warning" msg="Uninitialized variable: x" verbose="Uninitialized variable: x" cwe="457" inconclusive="true" file0="src/prog_000001.c">
            <location file="src/prog_000001.c" line="9" column="12"/>
        </error>
        <error id="invalidPrintfArgType_sint" severity="portability" msg="%d in format string requires int" verbose="x" cwe="686" file0="src/prog_000001.c">
            <location file="src/prog_000001.c" line="11" column="5"/>
        </error>
        <error id="syntaxError" severity="error" msg="syntax error" verbose="syntax error" file0="src/prog_000001.c">
            <location file="src/prog_000001.c" line="13" column="1"/>
        </error>
        <error id="missingIncludeSystem" severity="information" msg="Include file not found" verbose="x"/>
    </errors>
</results>
"""


def test_dockerfile_and_config():
    text = open(os.path.join(REPO, "docker", "static_c", "Dockerfile")).read()
    args = dict(re.findall(r"^ARG (\w+)=(\S+)$", text, re.M))
    assert args["UBUNTU_IMAGE"] == config.STATIC_C_BASE_IMAGE and "@sha256:" in config.STATIC_C_BASE_IMAGE
    for k in ("CODEQL_SHA256_AMD64", "CODEQL_SHA256_ARM64", "FLAWFINDER_SHA256"):
        assert re.fullmatch(r"[0-9a-f]{64}", args[k])
    assert "cpp-security-extended.qls" in text and config.CODEQL_SUITES["C"].endswith("cpp-security-extended.qls")
    assert config.STATIC_TOOLS["C"] == ("Flawfinder", "Semgrep", "Cppcheck", "CodeQL")
    assert set(config.STATIC_C_SANDBOXED_TOOLS) == set(config.STATIC_TOOLS["C"])
    assert sandbox.IMAGE_BASES[config.STATIC_C_SANDBOX_IMAGE] == config.STATIC_C_BASE_IMAGE
    assert run_static.host_tools("C") == [] and "CodeQL" in run_static.host_tools("Python")
    lim = config.STATIC_C_SANDBOX_LIMITS
    assert int(lim["memory"][:-1]) * 1024 >= int(lim["work_tmpfs"][:-1]) * 1024 + config.CODEQL_C_RAM_MB


def test_codeql_c_runs_without_a_build_and_offline():
    script = run_static.c_codeql_script()
    assert "--language=cpp" in script and "--build-mode=none" in script and "--download" not in script
    assert config.CODEQL_SUITES["C"] in script


def test_parse_cppcheck():
    st, found, err = run_static.parse_cppcheck(CPPCHECK_XML, "prog_000001")
    assert st == "OK" and err is None
    got = [(f["rule_id"], f["cwe"], f["severity_native"], f["severity"], f["line_number"], f["confidence_native"])
           for f in found]
    assert got == [("arrayIndexOutOfBounds", "CWE-788", "error", "HIGH", 6, None),
                   ("uninitvar", "CWE-457", "warning", "MEDIUM", 9, "inconclusive"),
                   ("invalidPrintfArgType_sint", "CWE-686", "portability", "LOW", 11, None),
                   ("syntaxError", config.UNMAPPED_CWE, "error", "HIGH", 13, None)]
    assert all(f["file_path"] == "prog_000001.c" and f["security_rule"] == 1 for f in found)
    assert run_static.parse_cppcheck("not xml", "p")[0] == "ERROR"
    assert run_static.parse_cppcheck("<results/>", "p")[0] == "ERROR"


def test_cppcheck_qualifying_rules():
    _, found, _ = run_static.parse_cppcheck(CPPCHECK_XML, "prog_000001")
    for f in found:
        f["tool_count"] = None

    def rules(setting):
        return sorted(f["rule_id"] for f in static_flag.qualifying(found, setting))
    assert rules("main") == ["arrayIndexOutOfBounds", "uninitvar"]               # error or warning, with a CWE
    assert rules("strict") == ["arrayIndexOutOfBounds"]                          # error only
    assert rules("loose") == ["arrayIndexOutOfBounds", "invalidPrintfArgType_sint", "uninitvar"]


SARIF = {"runs": [{"tool": {"driver": {"name": "CodeQL", "rules": [
    {"id": "cpp/overflow-buffer", "properties": {"tags": ["security", "external/cwe/cwe-120"],
                                                "security-severity": "9.3"}}]}},
    "results": [{"ruleId": "cpp/overflow-buffer", "level": "error", "message": {"text": "overflow"},
                 "locations": [{"physicalLocation": {"artifactLocation": {"uri": "prog_000001.c"},
                                                     "region": {"startLine": 6}}}]}]}]}


def fake_sandbox(monkeypatch, codeql_rc=0, codeql_oom=0, per_file=None):
    calls = []

    def run_script(image, script, files, timeout, outputs=(), env=None, executables=(), volumes=(), limits=None):
        calls.append({"image": image, "script": script, "files": sorted(files), "limits": limits})
        out = {}
        if "flawfinder --csv" in script:
            out.update(per_file or {})
        elif "semgrep scan" in script:
            out.update({"out/semgrep.rc": b"0\n", "out/semgrep.json": json.dumps({"results": [], "errors": []}).encode()})
        elif "codeql database create" in script:
            out["out/codeql.rc"] = f"{codeql_rc}\n".encode()
            out["out/codeql_create.log"] = b"Extracting ...\n"
            if codeql_rc == 0:
                out["out/codeql.sarif"] = json.dumps(SARIF).encode()
        return sandbox.Result(0, "", "", False, 1.0, out, oom_kills=codeql_oom if "codeql" in script else 0,
                              memory={})
    monkeypatch.setattr(sandbox, "run_script", run_script)
    return calls


def per_file_files(ff_rc=0, cc_rc=0, cc_oom="0 0"):
    files = {}
    for pid in ("prog_000001", "prog_000002"):
        files.update({f"out/Flawfinder/{pid}.rc": f"{ff_rc}\n".encode(), f"out/Flawfinder/{pid}.oom": b"0 0\n",
                      f"out/Flawfinder/{pid}.csv": b"File,Line,Column,DefaultLevel,Level,Category,Name,Warning,"
                                                    b"Suggestion,Note,CWEs,Context,Fingerprint,ToolVersion,"
                                                    b"RuleId,HelpUri\n",
                      f"out/Cppcheck/{pid}.rc": f"{cc_rc}\n".encode(), f"out/Cppcheck/{pid}.oom": f"{cc_oom}\n".encode(),
                      f"out/Cppcheck/{pid}.xml": CPPCHECK_XML.replace("prog_000001", pid).encode()})
    return files


def tools_c(tmp_path):
    rule_files = {}
    for i, c in enumerate(config.SEMGREP_CONFIGS):
        p = tmp_path / f"rules{i}.yml"
        p.write_text("rules: []\n")
        rule_files[c] = str(p)
    return {t: {"path": "img (sandbox)", "version": "v", **({"rule_files": rule_files} if t == "Semgrep" else {})}
            for t in config.STATIC_C_SANDBOXED_TOOLS}


def test_run_c_sandbox_statuses(tmp_path, monkeypatch):
    calls = fake_sandbox(monkeypatch, per_file=per_file_files())
    raw = tmp_path / "raw"
    recs, ok = run_static.run_c_sandbox([("prog_000001", "int main(){}"), ("prog_000002", "")], tools_c(tmp_path),
                                        str(raw))
    assert ok == {"Semgrep/C": True, "CodeQL/C": True}
    assert {k: v["status"] for k, v in recs.items()} == {(p, t): "OK" for p in ("prog_000001", "prog_000002")
                                                         for t in config.STATIC_C_SANDBOXED_TOOLS}
    assert [f["cwe"] for f in recs[("prog_000001", "CodeQL")]["findings"]] == ["CWE-120"]
    assert len(recs[("prog_000002", "Cppcheck")]["findings"]) == 4
    assert all(c["image"] == config.STATIC_C_SANDBOX_IMAGE and c["limits"] == config.STATIC_C_SANDBOX_LIMITS
               for c in calls)
    assert "src/prog_000001.c" in calls[0]["files"] and any(f.startswith("rules/") for f in calls[1]["files"])


def test_run_c_sandbox_timeout_and_out_of_memory(tmp_path, monkeypatch):
    fake_sandbox(monkeypatch, codeql_rc=137, codeql_oom=1, per_file=per_file_files(ff_rc=124, cc_rc=137, cc_oom="0 1"))
    recs, ok = run_static.run_c_sandbox([("prog_000001", ""), ("prog_000002", "")], tools_c(tmp_path),
                                        str(tmp_path / "raw"))
    assert recs[("prog_000001", "Flawfinder")]["status"] == "TIMEOUT"
    assert recs[("prog_000001", "Cppcheck")]["status"] == "OUT_OF_MEMORY"
    assert recs[("prog_000001", "CodeQL")]["status"] == "OUT_OF_MEMORY" and ok["CodeQL/C"] is False
    assert "exit 137" in recs[("prog_000001", "CodeQL")]["error"]


def test_preflight_names_the_missing_c_sandbox(monkeypatch):
    monkeypatch.setattr(sandbox, "check", lambda image: (False, f"image {image} not found"))
    found, problems = run_static.check_c()
    assert found == {} and "static C sandbox unavailable" in problems[0] and "Cppcheck" in problems[0]


def test_c_tool_agreement():
    def f(pid, tool, cwe, line):
        return {"program_id": pid, "tool": tool, "cwe": cwe, "line_number": line}
    q = [f("p1", "Cppcheck", "CWE-788", 6), f("p1", "CodeQL", "CWE-788", 7), f("p2", "Flawfinder", "CWE-120", 3),
         f("p3", "Cppcheck", "CWE-457", 1), f("py", "CodeQL", "CWE-78", 1)]
    ok = {t: {"p1", "p2", "p3", "p4"} for t in config.STATIC_TOOLS["C"]}
    out = static_summary.c_tool_agreement(q, ok, {"p1", "p2", "p3", "p4"})
    pair = out["pairs"]["Cppcheck+CodeQL"]
    assert pair == {"programs_both_ok": 4, "both": 1, "only_Cppcheck": 1, "only_CodeQL": 0, "neither": 2,
                    "jaccard": 0.5, "kappa": pytest.approx(0.5)}
    assert out["findings"]["Cppcheck"] == {"qualifying_findings": 2, "confirmed_by_another_c_tool": 1}
    assert out["programs_flagged_by_tool"]["CodeQL"] == 1                      # the Python finding is not C
    assert static_summary.binary_kappa(set(), set(), 4) is None


@pytest.mark.skipif(not IMG_OK, reason=f"static C sandbox unavailable: {IMG_REASON}")
def test_real_static_c_image(tmp_path):
    found, problems = run_static.check_c()
    assert not problems and found["CodeQL"]["version"] == "2.27.6" and found["CodeQL"]["queries"] > 0
    src = "#include <string.h>\nint main(int c, char **v) {\n    char b[4];\n    strcpy(b, v[1]);\n" \
          "    b[9] = 0;\n    return 0;\n}\n"
    from semgrep_rules import resolve, save
    tc = dict(found)
    tc["Semgrep"]["rule_files"] = save(resolve(), str(tmp_path / "rules"))
    recs, ok = run_static.run_c_sandbox([("prog_000001", src)], tc, str(tmp_path / "raw"))
    assert all(ok.values()), {k: v["error"] for k, v in recs.items() if v["status"] != "OK"}
    assert any(f["cwe"] == "CWE-788" for f in recs[("prog_000001", "Cppcheck")]["findings"])
    assert recs[("prog_000001", "Flawfinder")]["findings"]
