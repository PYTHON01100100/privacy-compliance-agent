"""Cross-pack comparison and coverage accounting (no global compliance score)."""
from __future__ import annotations

from typing import Any, Dict, List, Optional

from .models import (DOES_NOT_APPLY, NEEDS_EVIDENCE, NOT_APPLICABLE, NOT_EVALUATED, OUTCOMES, PASSED,
                     POTENTIAL_ISSUE)

TOPICS = {
    "external_disclosure": "Q1. Does personal data reach external model providers, and is each provider relationship documented?",
    "retention_deletion": "Q2. Is retention defined and enforced for stores holding personal data (including logs), and can a person's data be deleted?",
    "cross_border": "Q3. Where is personal data processed, and is a transfer mechanism and notice in place where data leaves a jurisdiction?",
}
SHARED = "Shared requirement"
SPECIFIC = "Jurisdiction-specific requirement"
COMPATIBLE = "Compatible difference"
CONFLICT = "Potential conflict"
INSUFFICIENT = "Insufficient evidence"


def _union(findings, key) -> List[Any]:
    out: List[Any] = []
    for f in findings:
        for x in f[key]:
            if x not in out:
                out.append(x)
    return out


def _refs(findings) -> List[Dict[str, Any]]:
    seen, out = set(), []
    for f in findings:
        for r in f["source_refs"]:
            k = (r["source_id"], r["provision"])
            if k not in seen:
                seen.add(k)
                out.append(r)
    return out


def compare(results: List[Dict[str, Any]], scope: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
    out = []
    for topic, question in TOPICS.items():
        cells = []
        by_control: Dict[str, List[Dict[str, Any]]] = {}
        topic_findings = []
        for res in results:
            fs = [f for f in res["findings"] if f["topic"] == topic]
            counts = {o: sum(1 for f in fs if f["outcome"] == o) for o in OUTCOMES}
            note = res["topic_notes"].get(topic)
            cells.append({"pack_id": res["pack_id"], "applicability": res["applicability"],
                          "rule_ids": sorted({f["rule_id"] for f in fs}), "outcome_counts": counts,
                          "topic_note": note,
                          "summary": _cell_summary(res["applicability"], counts, note)})
            if res["applicability"] == DOES_NOT_APPLY:
                continue
            topic_findings += fs
            for r in res["rules"]:
                if r["topic"] == topic and r["implemented"]:
                    by_control.setdefault(r["control"], []).append(
                        {"pack_id": res["pack_id"], "rule": r,
                         "findings": [f for f in fs if f["rule_id"] == r["rule_id"]]})
        classes = []
        for control, entries in sorted(by_control.items()):
            fs = [f for e in entries for f in e["findings"]]
            packs = [e["pack_id"] for e in entries]
            base = {"control": control, "packs": packs, "rule_ids": [e["rule"]["rule_id"] for e in entries],
                    "evidence_ids": _union(fs, "evidence_ids"), "assumptions": _union(fs, "assumptions"),
                    "missing_inputs": _union(fs, "missing_evidence"), "source_refs": _refs(fs)}
            if len(entries) >= 2:
                classes.append({"classification": SHARED, **base,
                                "explanation": f"One engineering control ('{control}') can support the requirement in {', '.join(packs)}; "
                                               "per-pack legal details still differ and are listed in each finding."})
                mechs = {e["pack_id"]: e["rule"]["params"].get("mechanism") for e in entries if e["rule"]["params"].get("mechanism")}
                if len(set(mechs.values())) > 1:
                    classes.append({"classification": COMPATIBLE, **base,
                                    "explanation": "Packs rely on different instruments for this control; nothing in the evaluated "
                                                   "facts shows they cannot be maintained together: "
                                                   + "; ".join(f"{k}: {v}" for k, v in mechs.items())})
            else:
                others = [r["pack_id"] for r in results if r["pack_id"] not in packs and r["applicability"] != DOES_NOT_APPLY]
                classes.append({"classification": SPECIFIC, **base,
                                "explanation": f"Only {packs[0]} has an implemented rule for '{control}' in this topic"
                                               + (f"; no equivalent rule is implemented in {', '.join(others)} (which is not a statement that none exists)." if others else ".")})
        for res in results:
            note = res["topic_notes"].get(topic)
            if note and res["applicability"] != DOES_NOT_APPLY:
                classes.append({"classification": SPECIFIC, "control": "(no rule implemented)", "packs": [res["pack_id"]],
                                "rule_ids": [], "evidence_ids": [], "assumptions": [], "missing_inputs": [],
                                "source_refs": [], "explanation": f"{res['pack_id']}: {note['note']}"})
        classes += _conflicts(topic, results, scope or {})
        needs = [f for f in topic_findings if f["outcome"] == NEEDS_EVIDENCE]
        if needs:
            classes.append({"classification": INSUFFICIENT, "control": "*",
                            "packs": sorted({f["pack_id"] for f in needs}),
                            "rule_ids": sorted({f["rule_id"] for f in needs}),
                            "evidence_ids": _union(needs, "evidence_ids"), "assumptions": _union(needs, "assumptions"),
                            "missing_inputs": _union(needs, "missing_evidence"), "source_refs": _refs(needs),
                            "explanation": f"{len(needs)} finding(s) in this topic cannot be concluded from the available evidence."})
        out.append({"topic": topic, "question": question, "cells": cells, "classifications": classes})
    return out


def _conflicts(topic: str, results, scope) -> List[Dict[str, Any]]:
    """Potential conflicts are raised only from declared facts that create competing duties."""
    if topic != "retention_deletion":
        return []
    out = []
    for ob in scope.get("legal_retention_obligations", []) or []:
        store = (ob.get("store") or "").lower()
        hits = []
        for res in results:
            if res["pack_id"] == ob.get("market") or res["applicability"] == DOES_NOT_APPLY:
                continue
            for f in res["findings"]:
                if f["control"] in ("deletion_capability", "retention_control") and store and store in f["subject"].lower():
                    hits.append(f)
        if hits:
            out.append({"classification": CONFLICT, "control": "retention vs deletion",
                        "packs": sorted({ob.get("market")} | {f["pack_id"] for f in hits}),
                        "rule_ids": sorted({f["rule_id"] for f in hits}), "evidence_ids": _union(hits, "evidence_ids"),
                        "assumptions": ["Declared retention obligation is accurate: " + str(ob.get("basis", "basis not given"))],
                        "missing_inputs": ["Whether the statutory retention exceptions in each pack resolve this (e.g. PDPL Art 18(2), PIPL Art 47, CCPA 1798.105(d))"],
                        "source_refs": _refs(hits),
                        "explanation": f"A declared {ob.get('market')} retention obligation for '{ob.get('store')}' "
                                       f"({ob.get('minimum', 'period not given')}) may compete with deletion/retention limits "
                                       "in other packs for the same store. Requires review; not a confirmed conflict."})
    return out


def _cell_summary(app: str, counts: Dict[str, int], note) -> str:
    if app == DOES_NOT_APPLY:
        return "Not applicable (declared scope)"
    if note and not any(counts.values()):
        return "No rule implemented"
    parts = [f"{n} {o}" for o, n in counts.items() if n]
    pre = "Applicability unknown; " if app == "unknown" else ""
    return pre + (", ".join(parts) if parts else "No findings")


def coverage(results: List[Dict[str, Any]]) -> Dict[str, Any]:
    per = []
    for res in results:
        rules = res["rules"]
        impl = [r for r in rules if r["implemented"]]
        by_rule: Dict[str, List[str]] = {}
        for f in res["findings"]:
            by_rule.setdefault(f["rule_id"], []).append(f["outcome"])
        concluded = [r for r in impl if by_rule.get(r["rule_id"]) and all(
            o in (PASSED, POTENTIAL_ISSUE, NOT_APPLICABLE) for o in by_rule[r["rule_id"]])]
        unresolved = [r for r in impl if NEEDS_EVIDENCE in by_rule.get(r["rule_id"], [])]
        not_eval = [r for r in impl if by_rule.get(r["rule_id"]) and all(o == NOT_EVALUATED for o in by_rule[r["rule_id"]])]
        per.append({
            "pack_id": res["pack_id"], "pack_version": res["pack_version"], "applicability": res["applicability"],
            "rules_total": len(rules), "rules_implemented": len(impl),
            "placeholders_unsupported": [r["rule_id"] for r in rules if not r["implemented"]],
            "rules_concluded": [r["rule_id"] for r in concluded],
            "rules_unresolved_needs_evidence": [r["rule_id"] for r in unresolved],
            "rules_not_evaluated": [r["rule_id"] for r in not_eval],
            "rules_unverified_source": [r["rule_id"] for r in impl if r["review_status"] == "unverified"],
            "finding_outcomes": {o: sum(1 for f in res["findings"] if f["outcome"] == o) for o in OUTCOMES},
            "not_covered": res["not_covered"],
        })
    return {"packs": per,
            "note": "No overall compliance score is computed. Concluded, unresolved, not-evaluated and unsupported rules are reported separately."}
