"""Baseline comparison, suppressions and configurable gating for CI.

Defaults are deliberately conservative:
- mode "report-only": never fails the build.
- Only "Potential issue" findings can gate, and only when a rule in ``fail_on`` matches.
- "Needs evidence" (unresolved facts or legal interpretation) never gates unless explicitly listed.
- Rules whose legal source is unverified are excluded from gating unless allowed.
"""
from __future__ import annotations

import datetime as _dt
import json
from typing import Any, Dict, List, Optional, Tuple

from .models import confidence_rank, severity_rank
from .safety import mask_text

DEFAULT_GATE = {"mode": "report-only", "fail_on": [], "allow_unverified_rules": False}


class ConfigError(ValueError):
    pass


def _index(report: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    out = {}
    for p in report["packs"]:
        for f in p["findings"]:
            out[f["finding_id"]] = {**f, "pack_version": p["pack_version"]}
    return out


def diff(baseline: Dict[str, Any], current: Dict[str, Any]) -> Dict[str, Any]:
    """Classify findings as new / resolved / changed / unchanged and attribute the cause."""
    b, c = _index(baseline), _index(current)
    pack_changes = []
    bp = {p["pack_id"]: p["pack_version"] for p in baseline["packs"]}
    for p in current["packs"]:
        if p["pack_id"] in bp and bp[p["pack_id"]] != p["pack_version"]:
            pack_changes.append({"pack_id": p["pack_id"], "from": bp[p["pack_id"]], "to": p["pack_version"]})
    out: Dict[str, List[Dict[str, Any]]] = {"new": [], "resolved": [], "changed": [], "unchanged": []}
    for fid, f in c.items():
        if fid not in b:
            cause = "rule_pack" if not any(x["rule_id"] == f["rule_id"] for x in b.values()) else "product"
            out["new"].append({"finding_id": fid, "rule_id": f["rule_id"], "subject": f["subject"],
                               "outcome": f["outcome"], "cause": cause})
            continue
        old = b[fid]
        if (old["outcome"], old["severity"], old["confidence"]) != (f["outcome"], f["severity"], f["confidence"]):
            cause = "rule_pack" if old["rule_version"] != f["rule_version"] else "product_or_scope"
            out["changed"].append({"finding_id": fid, "rule_id": f["rule_id"], "subject": f["subject"],
                                   "from": old["outcome"], "to": f["outcome"], "cause": cause,
                                   "rule_version": [old["rule_version"], f["rule_version"]]})
        else:
            out["unchanged"].append({"finding_id": fid})
    for fid, f in b.items():
        if fid not in c:
            cause = "rule_pack" if not any(x["rule_id"] == f["rule_id"] for x in c.values()) else "product"
            out["resolved"].append({"finding_id": fid, "rule_id": f["rule_id"], "subject": f["subject"],
                                    "outcome": f["outcome"], "cause": cause})
    return {"pack_version_changes": pack_changes, **out,
            "counts": {k: len(v) for k, v in out.items()}}


def load_gate(path: Optional[str]) -> Dict[str, Any]:
    if not path:
        return dict(DEFAULT_GATE)
    try:
        with open(path, encoding="utf-8") as fh:
            g = json.load(fh)
    except (OSError, ValueError):
        raise ConfigError("cannot read gate configuration") from None
    if g.get("mode", "report-only") not in ("report-only", "enforce"):
        raise ConfigError("gate.mode must be 'report-only' or 'enforce'")
    for i, r in enumerate(g.get("fail_on", [])):
        for k in ("outcome",):
            if k not in r:
                raise ConfigError(f"gate.fail_on[{i}] needs '{k}'")
        if r["outcome"] not in ("Potential issue", "Needs evidence"):
            raise ConfigError(f"gate.fail_on[{i}].outcome must be 'Potential issue' or 'Needs evidence'")
    return {**DEFAULT_GATE, **g}


def load_suppressions(path: Optional[str], today: str) -> Tuple[List[Dict[str, Any]], List[str]]:
    if not path:
        return [], []
    try:
        with open(path, encoding="utf-8") as fh:
            items = json.load(fh)
    except (OSError, ValueError):
        raise ConfigError("cannot read suppressions file") from None
    active, warnings = [], []
    for i, s in enumerate(items):
        if not (s.get("finding_id") or s.get("rule_id")):
            raise ConfigError(f"suppression[{i}] needs finding_id or rule_id")
        for k in ("owner", "reason", "expires"):
            if not s.get(k):
                raise ConfigError(f"suppression[{i}] needs '{k}'")
        try:
            _dt.date.fromisoformat(s["expires"])
        except ValueError:
            raise ConfigError(f"suppression[{i}].expires must be YYYY-MM-DD") from None
        if s["expires"] < today:
            warnings.append(f"suppression[{i}] for {s.get('finding_id') or s.get('rule_id')} expired on {s['expires']} and was ignored")
        else:
            active.append(s)
    return active, warnings


def _suppressed(f: Dict[str, Any], sups: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    for s in sups:
        if s.get("finding_id") == f["finding_id"] or (s.get("rule_id") == f["rule_id"] and not s.get("finding_id")):
            return s
    return None


def evaluate_gate(current: Dict[str, Any], gate: Dict[str, Any], sups: List[Dict[str, Any]],
                  delta: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    new_ids = {x["finding_id"] for x in (delta or {}).get("new", [])} | \
              {x["finding_id"] for x in (delta or {}).get("changed", [])}
    violations, suppressed = [], []
    for p in current["packs"]:
        for f in p["findings"]:
            s = _suppressed(f, sups)
            if s:
                suppressed.append({"finding_id": f["finding_id"], "owner": s["owner"], "reason": mask_text(s["reason"]),
                                   "expires": s["expires"]})
                continue
            if f["rule_review_status"] == "unverified" and not gate.get("allow_unverified_rules"):
                continue
            for r in gate.get("fail_on", []):
                if f["outcome"] != r["outcome"]:
                    continue
                if severity_rank(f["severity"]) < severity_rank(r.get("min_severity", "info")):
                    continue
                if confidence_rank(f["confidence"]) < confidence_rank(r.get("min_confidence", "low")):
                    continue
                if r.get("rule_ids") and f["rule_id"] not in r["rule_ids"]:
                    continue
                if r.get("packs") and f["pack_id"] not in r["packs"]:
                    continue
                if r.get("only_new") and delta is not None and f["finding_id"] not in new_ids:
                    continue
                violations.append({"finding_id": f["finding_id"], "rule_id": f["rule_id"], "subject": f["subject"],
                                   "outcome": f["outcome"], "severity": f["severity"], "confidence": f["confidence"]})
                break
    fail = gate.get("mode") == "enforce" and bool(violations)
    return {"mode": gate.get("mode"), "violations": violations, "suppressed": suppressed, "fail": fail}


def summary_markdown(delta: Optional[Dict[str, Any]], gate_result: Dict[str, Any], warnings: List[str]) -> str:
    L = ["## Privacy check (privacy-agent)", "",
         "_Engineering assistance only; not a compliance verdict. Missing evidence is not a pass._", ""]
    if delta:
        c = delta["counts"]
        L.append(f"Compared with baseline: {c['new']} new, {c['changed']} changed, {c['resolved']} resolved, {c['unchanged']} unchanged.")
        for pc in delta["pack_version_changes"]:
            L.append(f"- Rule pack `{pc['pack_id']}` changed {pc['from']} -> {pc['to']} (findings may change without product changes).")
        for k in ("new", "changed", "resolved"):
            for x in delta[k][:20]:
                tail = f"{x.get('from', '')} -> {x.get('to', x.get('outcome'))}" if k == "changed" else x.get("outcome", "")
                L.append(f"- **{k}** `{x['finding_id']}` {x['rule_id']} - {mask_text(x['subject'])}: {tail} (cause: {x['cause']})")
    else:
        L.append("No baseline supplied; all findings are reported as current state.")
    L += ["", f"Gate mode: **{gate_result['mode']}**; matching findings: {len(gate_result['violations'])}; "
              f"suppressed: {len(gate_result['suppressed'])}; build {'FAILS' if gate_result['fail'] else 'passes'}."]
    for v in gate_result["violations"][:20]:
        L.append(f"- `{v['finding_id']}` {v['rule_id']} {mask_text(v['subject'])} ({v['severity']}/{v['confidence']})")
    for w in warnings:
        L.append(f"- warning: {w}")
    return "\n".join(L) + "\n"


def github_annotations(current: Dict[str, Any], gate_result: Dict[str, Any]) -> List[str]:
    ev = {e["evidence_id"]: e for e in current["evidence"]}
    ids = {v["finding_id"] for v in gate_result["violations"]}
    lines = []
    for p in current["packs"]:
        for f in p["findings"]:
            if f["outcome"] != "Potential issue":
                continue
            loc = next((ev[x]["location"] for x in f["evidence_ids"] if x in ev and ev[x]["location"].get("path")), None)
            level = "error" if f["finding_id"] in ids and gate_result["fail"] else "warning"
            msg = mask_text(f"{f['rule_id']}: {f['title']} - {f['subject']}").replace("\n", " ")
            where = f" file={loc['path']},line={loc.get('line') or 1}" if loc else ""
            lines.append(f"::{level}{where}::{msg}")
    return lines
