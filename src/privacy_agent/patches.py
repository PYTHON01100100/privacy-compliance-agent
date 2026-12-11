"""Narrow, reviewable remediation patches.

Supported in this version: one transformation only - a single-line ``%``-style log
call flagged by a log-minimisation finding is rewritten to log the *length* of each
argument instead of its content. The patch is produced as a unified diff and
validated in a temporary copy (re-parse + re-scan); it is never applied to the target.
"""
from __future__ import annotations

import ast
import difflib
import os
import shutil
import tempfile
from typing import Any, Dict, Optional

from .safety import is_within, resolve_root
from .scanners.python_ai import PythonAIScanner


class PatchError(ValueError):
    pass


def _find_finding(report: Dict[str, Any], finding_id: str) -> Dict[str, Any]:
    for p in report["packs"]:
        for f in p["findings"]:
            if f["finding_id"] == finding_id:
                return f
    raise PatchError("finding not found in report")


def suggest(report: Dict[str, Any], target: str, finding_id: str) -> Dict[str, Any]:
    f = _find_finding(report, finding_id)
    if f["control"] != "log_minimization" or f["outcome"] not in ("Potential issue", "Needs evidence"):
        raise PatchError("no supported patch: only log-minimisation findings with an open outcome are supported")
    ev = {e["evidence_id"]: e for e in report["evidence"]}
    sink = next((ev[x] for x in f["evidence_ids"] if x in ev and ev[x]["kind"] == "log_sink"), None)
    if sink is None:
        raise PatchError("finding has no log-call evidence")
    root = resolve_root(target)
    rel = sink["location"]["path"]
    path = os.path.join(root, rel)
    if not is_within(root, path) or os.path.islink(path) or not os.path.isfile(path):
        raise PatchError("evidence path is outside the target or not a regular file")
    with open(path, encoding="utf-8") as fh:
        original = fh.read()
    line_no = sink["location"]["line"]
    new_src = _rewrite_log_call(original, line_no)
    diff = "".join(difflib.unified_diff(original.splitlines(True), new_src.splitlines(True),
                                        fromfile=f"a/{rel}", tofile=f"b/{rel}"))
    validation = _validate(root, rel, new_src, line_no)
    return {
        "finding_id": finding_id, "file": rel, "line": line_no, "diff": diff,
        "expected_effect": "The log line keeps its message and records argument lengths instead of content.",
        "assumptions": ["Operational value of logging the full content is not needed",
                        "Other copies of the content (provider, vector store) are unaffected by this patch"],
        "review_required": True, "validation": validation,
    }


def _rewrite_log_call(src: str, line_no: int) -> str:
    tree = ast.parse(src)
    calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and n.lineno == line_no]
    call = next((c for c in calls if isinstance(c.func, ast.Attribute)), None)
    if call is None or call.end_lineno != line_no:
        raise PatchError("unsupported: log call spans several lines or was not found")
    if not call.args or not (isinstance(call.args[0], ast.Constant) and isinstance(call.args[0].value, str)):
        raise PatchError("unsupported: first argument is not a %-style format string (f-strings are not rewritten)")
    fmt = call.args[0].value
    if fmt.count("%s") != len(call.args) - 1 or "%" in fmt.replace("%s", ""):
        raise PatchError("unsupported: format string must use only %s placeholders matching the arguments")
    lines = src.splitlines(True)
    line = lines[line_no - 1]
    seg = ast.get_source_segment(src, call)
    if not seg:
        raise PatchError("unsupported: could not recover the log-call source segment")
    # AST columns are UTF-8 byte offsets. Locate the recovered source text in
    # the decoded line instead of slicing with those byte offsets.
    start = line.find(seg)
    if start < 0 or line.find(seg, start + 1) >= 0:
        raise PatchError("unsupported: log-call source segment is ambiguous")
    func_src = ast.get_source_segment(src, call.func)
    new_fmt = fmt.replace("%s", "[redacted: %d chars]")
    def safe_kw(keyword):
        value = keyword.value
        if any(isinstance(n, ast.Name) and any(x in n.id.lower() for x in ("email", "phone", "name", "address", "token", "secret", "password"))
               for n in ast.walk(value)):
            raise PatchError("unsupported: logging keyword may contain sensitive content; no patch proposed")
        if not all(isinstance(n, (ast.Constant, ast.Dict, ast.List, ast.Tuple, ast.Load)) for n in ast.walk(value)):
            raise PatchError("unsupported: logging keyword is not a literal safe option; no patch proposed")
        source = ast.get_source_segment(src, value)
        if keyword.arg is None or source is None:
            raise PatchError("unsupported: **kwargs are not safely reviewable")
        return f"{keyword.arg}={source}"
    new_args = ", ".join([repr(new_fmt)] + [f"len(str({ast.get_source_segment(src, a)}))" for a in call.args[1:]]
                         + [safe_kw(k) for k in call.keywords])
    new_call = f"{func_src}({new_args})"
    lines[line_no - 1] = line[:start] + new_call + line[start + len(seg):]
    out = "".join(lines)
    ast.parse(out)
    return out


def _validate(root: str, rel: str, new_src: str, line_no: int) -> Dict[str, Any]:
    checks = []
    with tempfile.TemporaryDirectory() as tmp:
        dst = os.path.join(tmp, rel)
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        shutil.copyfile(os.path.join(root, rel), dst + ".orig")
        with open(dst, "w", encoding="utf-8") as fh:
            fh.write(new_src)
        try:
            ast.parse(new_src)
            checks.append({"check": "patched file parses", "passed": True})
        except SyntaxError:
            checks.append({"check": "patched file parses", "passed": False})
        with open(dst + ".orig", encoding="utf-8") as fh:
            before = PythonAIScanner().scan(rel, fh.read())
        after = PythonAIScanner().scan(rel, new_src)
    still = [e for e in after if e.kind == "log_sink" and e.location["line"] == line_no and e.attributes["data_labels"]]
    checks.append({"check": "log call no longer carries personal-data/prompt labels", "passed": not still})
    same = sorted(e.kind for e in before if e.kind != "log_sink") == sorted(e.kind for e in after if e.kind != "log_sink")
    checks.append({"check": "other privacy evidence in the file unchanged", "passed": same})
    return {"checks": checks, "passed": all(c["passed"] for c in checks),
            "note": "Validation is static (re-parse and re-scan in a temporary copy); the project's own tests were not run."}
