"""
parse_cbmc_xml.py - classify one CBMC run (cbmc --xml-ui --trace --unwinding-assertions).

Pure functions; used by run_cbmc_batch.py and run_calibration.py and tested
without CBMC.

classify(xml_text, stderr_text, returncode, timed_out) returns a dict:
  status               one of config.CBMC_STATUSES (never NOT_RUN here):
                         TIMEOUT        the run exceeded its time limit
                         SAT            a property other than an unwinding assertion fails
                         UNSAT_BOUNDED  no other property fails within the unwind bound
                         NO_ENTRY_POINT CBMC reports "the program has no entry point"
                         PARSE_ERROR    preprocessing / parsing / conversion failed
                         TOOL_ERROR     anything else (usage error, crash, unreadable output)
  failed_properties    ids of failing properties, unwinding assertions excluded
  property_classes     sorted classes of those ids (e.g. array_bounds, pointer_dereference)
  unwinding_complete   1 when every unwinding assertion holds (the bound covers every
                       loop), 0 when one fails, None when not determined
  counterexample       trace of the first failing property (dict, see trace_summary)
  no_body_functions    functions CBMC reported as having no body
  cprover_status       text of <cprover-status>, or None
  error_text           CBMC error messages and stderr (for every status but SAT/UNSAT_BOUNDED)
"""
import re
import xml.etree.ElementTree as ET

UNWIND_CLASS = "unwind"
ERROR_TEXT_LIMIT = 4000

_PARSE_PATTERNS = re.compile(
    r"PARSING ERROR|CONVERSION ERROR|preprocessing failed|fatal error|syntax error|"
    r"No such file or directory|\berror:", re.IGNORECASE)
_NO_ENTRY = re.compile(r"no entry point", re.IGNORECASE)
_NO_BODY = re.compile(r"no body for (?:function|callee) [`'\"]?([A-Za-z_][A-Za-z0-9_]*)")


def property_class(prop_id):
    """'main.array_bounds.1' -> 'array_bounds'; ids without that shape -> the id itself."""
    parts = (prop_id or "").split(".")
    return parts[-2] if len(parts) >= 3 else (prop_id or "")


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
        f = call.find("function")
        name = None
        if f is not None:
            name = f.get("identifier") or f.get("display_name")
        name = name or call.get("function") or call.get("display_name")
        if name and name not in called:
            called.append(name)
    out["called_functions"] = called
    return out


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


def classify(xml_text, stderr_text="", returncode=None, timed_out=False):
    res = {"status": None, "failed_properties": [], "property_classes": [], "unwinding_complete": None,
           "counterexample": None, "no_body_functions": [], "cprover_status": None, "error_text": None}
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
                res["status"] = "SAT"
                res["failed_properties"] = [r.get("property") for r in real_fail]
                res["property_classes"] = sorted({property_class(p) for p in res["failed_properties"]})
                res["counterexample"] = trace_summary(real_fail[0])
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
    otherwise the first of PARSE_ERROR, TIMEOUT, TOOL_ERROR, NO_ENTRY_POINT present.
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
    for s in ("PARSE_ERROR", "TIMEOUT", "TOOL_ERROR", "NO_ENTRY_POINT"):
        if s in statuses:
            return s, None
    return "TOOL_ERROR", None
