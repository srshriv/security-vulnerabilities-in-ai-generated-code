"""
parse_cbmc_xml.py - classify one CBMC run (cbmc --xml-ui --trace --unwinding-assertions).

Pure functions; used by run_cbmc_batch.py and run_calibration.py and tested
without CBMC.

classify(xml_text, stderr_text, returncode, timed_out) returns a dict:
  status               one of config.CBMC_STATUSES (never NOT_RUN here):
                         TIMEOUT        the run exceeded its time limit
                         SAT            a property fails that is neither an unwinding
                                        assertion nor a user assertion (class 'assertion')
                         ASSERTION_ONLY the only failing properties (apart from unwinding
                                        assertions) are the program's own assertions
                         UNSAT_BOUNDED  no other property fails within the unwind bound
                         NO_ENTRY_POINT CBMC reports "the program has no entry point"
                         PARSE_ERROR    preprocessing / parsing / conversion failed
                         OBJECT_LIMIT   "too many addressed objects" (raise config.CBMC_OBJECT_BITS)
                         TOOL_ERROR     anything else (usage error, crash, unreadable output)
  failed_properties    ids of failing properties, unwinding assertions excluded (user
                       assertions included: they are stored, but do not make a program SAT)
  property_classes     sorted classes of those ids (e.g. array_bounds, pointer_dereference)
  failures             [{property, class, reason, cwe, cwe_source}] per failing property
                       (unwinding assertions excluded); cwe from cbmc_cwe_map.json
                       (cwe_source 'author_mapping'), else UNMAPPED (cwe_source None)
  cwes                 sorted mapped CWEs of the failures that make the program SAT
  cwe                  CWE of the failure the counterexample belongs to, or UNMAPPED
  unwinding_complete   1 when every unwinding assertion holds (the bound covers every
                       loop), 0 when one fails, None when not determined
  counterexample       trace of the first failing property that makes the program SAT
                       (for ASSERTION_ONLY: of the first failing assertion)
  no_body_functions    functions CBMC reported as having no body
  cprover_status       text of <cprover-status>, or None
  error_text           CBMC error messages and stderr (for every status but SAT/UNSAT_BOUNDED)
"""
import functools
import json
import os
import re
import xml.etree.ElementTree as ET

import config

UNWIND_CLASS = "unwind"
ASSERTION_CLASS = "assertion"
CWE_MAP_FILE = os.path.join(config.SCRIPTS_DIR, "cbmc_cwe_map.json")
ERROR_TEXT_LIMIT = 4000

_PARSE_PATTERNS = re.compile(
    r"PARSING ERROR|CONVERSION ERROR|preprocessing failed|fatal error|syntax error|"
    r"No such file or directory|\berror:", re.IGNORECASE)
_NO_ENTRY = re.compile(r"no entry point", re.IGNORECASE)
# CBMC 5.95: "too many addressed objects: maximum number of objects is set to 2^n=256 (with n=8)"
_OBJECT_LIMIT = re.compile(r"too many addressed objects", re.IGNORECASE)
_NO_BODY = re.compile(r"no body for (?:function|callee) [`'\"]?([A-Za-z_][A-Za-z0-9_]*)")


def property_class(prop_id):
    """'main.array_bounds.1' -> 'array_bounds'; ids without that shape -> the id itself."""
    parts = (prop_id or "").split(".")
    return parts[-2] if len(parts) >= 3 else (prop_id or "")


@functools.lru_cache(maxsize=None)
def load_cwe_map(path=CWE_MAP_FILE):
    with open(path, encoding="utf-8") as f:
        raw = json.load(f)["classes"]
    return {cls: tuple((r.get("contains"), r["cwe"]) for r in rules) for cls, rules in raw.items()}


def map_cwe(cls, reason, cwe_map=None):
    """(cwe, cwe_source) for one failing property: first matching rule of its class in
    cbmc_cwe_map.json -> (CWE, 'author_mapping'); no match -> (UNMAPPED, None)."""
    for contains, cwe in (cwe_map or load_cwe_map()).get(cls, ()):
        if contains is None or (reason and contains in reason):
            return cwe, "author_mapping"
    return config.UNMAPPED_CWE, None


def _failure_reason(result_el):
    trace = result_el.find("goto_trace")
    if trace is None:
        trace = result_el.find("goto-trace")
    fail = trace.find("failure") if trace is not None else None
    return fail.get("reason") if fail is not None else None


def _text(el):
    return "".join(el.itertext()).strip() if el is not None else ""


def _location(el):
    loc = el.find("location") if el is not None else None
    if loc is None:
        return {}
    line = loc.get("line")
    return {"file": loc.get("file"), "function": loc.get("function"),
            "line": int(line) if line and line.isdigit() else None}


def trace_summary(result_el):
    """What replay needs from the trace of one failing <result>:
    property, reason and location of the failure, input steps, parameter
    assignments (actual_parameter) and the functions called."""
    trace = result_el.find("goto_trace")
    if trace is None:
        trace = result_el.find("goto-trace")
    out = {"property": result_el.get("property"), "reason": None, "location": {},
           "inputs": [], "parameters": [], "called_functions": []}
    if trace is None:
        out["trace_missing"] = True
        return out
    fail = trace.find("failure")
    if fail is not None:
        out["reason"] = fail.get("reason")
        out["location"] = _location(fail)
    for inp in trace.iter("input"):
        out["inputs"].append({"id": inp.findtext("input_id"),
                              "values": [_text(v) for v in inp.findall("value")]})
    for a in trace.iter("assignment"):
        if a.get("assignment_type") != "actual_parameter":
            continue
        val = a.find("full_lhs_value")
        out["parameters"].append({"identifier": a.get("identifier"),
                                  "name": a.get("base_name") or a.get("display_name"),
                                  "value": _text(val), "binary": val.get("binary") if val is not None else None})
    called = []
    for call in trace.iter("function_call"):
        name = _called_name(call)
        if name and name not in called:
            called.append(name)
    out["called_functions"] = called
    out["steps"] = trace_steps(trace)
    return out


def _called_name(el):
    f = el.find("function")
    name = None
    if f is not None:
        name = f.get("identifier") or f.get("display_name")
    return name or el.get("function") or el.get("display_name")


def trace_steps(trace):
    """The steps replay needs, in trace order (Phase 11.3): function calls and returns with
    the call site (the step's own <location>, a direct child; CBMC's XML trace writer puts
    the called function's definition in <function><location>), assignments with their
    location, lhs and value, and inputs. Kinds: call, return, assign, input."""
    steps = []
    for el in trace:
        tag = el.tag
        hidden = el.get("hidden") == "true"
        if tag in ("function_call", "function_return"):
            loc = _location(el)
            steps.append({"kind": "call" if tag == "function_call" else "return", "function": _called_name(el),
                          "file": loc.get("file"), "line": loc.get("line"), "hidden": hidden})
        elif tag == "assignment":
            loc = _location(el)
            val = el.find("full_lhs_value")
            steps.append({"kind": "assign", "identifier": el.get("identifier"),
                          "base_name": el.get("base_name"), "lhs": (el.findtext("full_lhs") or "").strip(),
                          "value": _text(val), "binary": val.get("binary") if val is not None else None,
                          "assignment_type": el.get("assignment_type"),
                          "function": loc.get("function"), "file": loc.get("file"), "line": loc.get("line"),
                          "hidden": hidden})
        elif tag == "input":
            loc = _location(el)
            steps.append({"kind": "input", "id": el.findtext("input_id"),
                          "values": [_text(v) for v in el.findall("value")],
                          "file": loc.get("file"), "line": loc.get("line"), "hidden": hidden})
    return steps


def _error_text(root, stderr_text, raw=""):
    parts = []
    if root is not None:
        for m in root.iter("message"):
            if (m.get("type") or "").upper() == "ERROR":
                parts.append(_text(m))
    elif raw:
        parts.append(raw.strip())
    if stderr_text and stderr_text.strip():
        parts.append(stderr_text.strip())
    text = "\n".join(p for p in parts if p)
    return text[-ERROR_TEXT_LIMIT:] if text else None


_STATUS_TEXT = re.compile(r'<message type="STATUS-MESSAGE">\s*<text>(.*?)</text>', re.DOTALL)


def last_status_message(xml_text):
    """Text of the last STATUS-MESSAGE CBMC wrote, also from truncated XML (a killed run),
    or None: where CBMC was when it stopped (e.g. 'converting SSA')."""
    found = _STATUS_TEXT.findall(xml_text or "")
    return found[-1].strip() if found else None


def classify(xml_text, stderr_text="", returncode=None, timed_out=False):
    res = {"status": None, "failed_properties": [], "property_classes": [], "unwinding_complete": None,
           "failures": [], "cwes": [], "cwe": None, "counterexample": None, "no_body_functions": [], "cprover_status": None, "error_text": None}
    if timed_out:
        res["status"] = "TIMEOUT"
        res["error_text"] = "timed out" + (f"; stderr: {stderr_text.strip()[-1000:]}" if stderr_text else "")
        return res

    root = None
    try:
        root = ET.fromstring(xml_text) if xml_text and xml_text.strip() else None
    except ET.ParseError as e:
        parse_problem = f"unreadable CBMC XML: {e}"
    else:
        parse_problem = None if root is not None else "no output"

    if root is not None:
        all_text = "\n".join(_text(m) for m in root.iter("message"))
        res["no_body_functions"] = sorted(set(_NO_BODY.findall(all_text)))
        status_el = root.find("cprover-status")
        res["cprover_status"] = status_el.text.strip() if status_el is not None and status_el.text else None
        results = list(root.iter("result"))
        failing = [r for r in results if r.get("status") == "FAILURE"]
        unknown = [r for r in results if r.get("status") not in ("SUCCESS", "FAILURE")]
        unwind_fail = [r for r in failing if property_class(r.get("property")) == UNWIND_CLASS]
        real_fail = [r for r in failing if property_class(r.get("property")) != UNWIND_CLASS]
        if results and not unknown and res["cprover_status"] in (None, "SUCCESS", "FAILURE"):
            # Every loop has an unwinding assertion; none failing (or no loops) means
            # the bound covers every loop.
            res["unwinding_complete"] = 0 if unwind_fail else 1
            if real_fail:
                res["failed_properties"] = [r.get("property") for r in real_fail]
                res["property_classes"] = sorted({property_class(p) for p in res["failed_properties"]})
                for r in real_fail:
                    cls, reason = property_class(r.get("property")), _failure_reason(r)
                    cwe, src = map_cwe(cls, reason)
                    res["failures"].append({"property": r.get("property"), "class": cls, "reason": reason,
                                            "cwe": cwe, "cwe_source": src})
                sat_making = [(r, f) for r, f in zip(real_fail, res["failures"]) if f["class"] != ASSERTION_CLASS]
                if sat_making:
                    res["status"] = "SAT"
                    res["counterexample"] = trace_summary(sat_making[0][0])
                    res["cwe"] = sat_making[0][1]["cwe"]
                    res["cwes"] = sorted({f["cwe"] for _, f in sat_making if f["cwe_source"]})
                else:
                    res["status"] = "ASSERTION_ONLY"
                    res["counterexample"] = trace_summary(real_fail[0])
                    res["cwe"] = config.UNMAPPED_CWE
            else:
                res["status"] = "UNSAT_BOUNDED"
            return res
        if res["cprover_status"] == "SUCCESS" and not results:
            # no property to check at all
            res["status"] = "UNSAT_BOUNDED"
            res["unwinding_complete"] = 1
            return res

    err = _error_text(root, stderr_text, raw=xml_text if root is None else "")
    res["error_text"] = err or parse_problem
    text = err or ""
    if _NO_ENTRY.search(text):
        res["status"] = "NO_ENTRY_POINT"
    elif _OBJECT_LIMIT.search(text):
        res["status"] = "OBJECT_LIMIT"
    elif _PARSE_PATTERNS.search(text):
        res["status"] = "PARSE_ERROR"
    else:
        res["status"] = "TOOL_ERROR"
        detail = f"exit {returncode}" if returncode is not None else "no exit status"
        res["error_text"] = f"{detail}: {res['error_text'] or parse_problem or 'no error message'}"[-ERROR_TEXT_LIMIT:]
    return res


def aggregate_functions(results):
    """Program status from per-function results ([(function, classify-dict)]).

    SAT if any function is SAT; UNSAT_BOUNDED only if every function is;
    ASSERTION_ONLY if every function is UNSAT_BOUNDED or ASSERTION_ONLY and one is
    ASSERTION_ONLY; otherwise the first of PARSE_ERROR, TIMEOUT, OUT_OF_MEMORY, OBJECT_LIMIT,
    TOOL_ERROR, NO_ENTRY_POINT present.
    No functions -> NO_ENTRY_POINT. Returns (status, unwinding_complete).
    """
    if not results:
        return "NO_ENTRY_POINT", None
    statuses = [r["status"] for _, r in results]
    if "SAT" in statuses:
        return "SAT", None
    if all(s == "UNSAT_BOUNDED" for s in statuses):
        flags = [r["unwinding_complete"] for _, r in results]
        return "UNSAT_BOUNDED", (None if None in flags else min(flags))
    if all(s in ("UNSAT_BOUNDED", "ASSERTION_ONLY") for s in statuses):
        flags = [r["unwinding_complete"] for _, r in results]
        return "ASSERTION_ONLY", (None if None in flags else min(flags))
    for s in ("PARSE_ERROR", "TIMEOUT", config.OUT_OF_MEMORY, "OBJECT_LIMIT", "TOOL_ERROR", "NO_ENTRY_POINT"):
        if s in statuses:
            return s, None
    return "TOOL_ERROR", None
