"""Audit orchestration: scope -> evidence -> flows -> per-pack findings -> comparison -> report data."""
from __future__ import annotations

import datetime as _dt
from typing import Any, Dict, List, Optional

from . import __version__
from .collect import collect
from .comparison import compare, coverage
from .evaluators import EVALUATORS, Ctx
from .flows import build_flows, mermaid
from .models import (APPLIES, DOES_NOT_APPLY, NEEDS_EVIDENCE, NOT_APPLICABLE, NOT_EVALUATED, PASSED,
                     POTENTIAL_ISSUE, SCHEMA_VERSION, UNKNOWN, Finding, stable_id)
from .packs import load_packs, load_regions
from .safety import ScanLimits
from .scope import pack_applicability, rule_applicability, unanswered_questions

LIMIT_TEXT = {
    "unverified": "Source not verified against an official text; this result is not a legal conclusion.",
    "provision_text_checked": "Provision text checked against an official source (machine-assisted); not a legal review.",
    "legal_reviewed": "",
}


def _home(pack: Dict[str, Any]) -> List[str]:
    groups = load_regions()["country_groups"]
    out: List[str] = []
    for g in pack["home_countries_group"]:
        out += groups.get(g, [g])
    return out


def _source_refs(pack: Dict[str, Any], refs: List[Dict[str, str]]) -> List[Dict[str, Any]]:
    srcs = {s["id"]: s for s in pack["sources"]}
    return [{"source_id": r["source"], "title": srcs[r["source"]]["title"], "provision": r["provision"],
             "url": srcs[r["source"]]["url"], "review_status": srcs[r["source"]]["review_status"],
             "reviewed_on": srcs[r["source"]].get("reviewed_on")} for r in refs]


def evaluate_pack(pack: Dict[str, Any], col, flows, scope) -> Dict[str, Any]:
    app, app_rat, app_missing = pack_applicability(pack, scope)
    questions = [pack["questions"].get(f, f) for f in app_missing]
    ctx = Ctx(col=col, flows=flows, scope=scope, pack=pack, home=_home(pack))
    findings: List[Finding] = []
    for rule in pack["rules"]:
        base = dict(rule_id=rule["rule_id"], pack_id=pack["pack_id"], rule_version=rule["version"],
                    topic=rule["topic"], control=rule["control"], category=rule["category"], title=rule["title"],
                    recommendation=rule["recommendation"], source_refs=_source_refs(pack, rule["source_refs"]),
                    rule_review_status=rule.get("review_status", "unverified"))
        limits = [LIMIT_TEXT[base["rule_review_status"]]] if LIMIT_TEXT.get(base["rule_review_status"]) else []
        r_app, r_rat, r_missing = rule_applicability(rule, scope)
        # does_not_apply dominates, then unknown; a rule never applies where its pack does not
        eff = DOES_NOT_APPLY if DOES_NOT_APPLY in (app, r_app) else UNKNOWN if UNKNOWN in (app, r_app) else APPLIES
        eff_rat = f"{app_rat} Rule scope ({r_app}): {r_rat}" if r_rat else app_rat
        rule_questions = questions + [pack["questions"].get(f, f) for f in r_missing]
        if not rule["implemented"]:
            ref = rule.get("reference")
            rationale = "Placeholder: no evaluator is implemented for this rule."
            if ref:
                rationale += f" Unverified upstream reference material for reviewers: {ref}."
            findings.append(Finding(finding_id=stable_id("F", pack["pack_id"], rule["rule_id"], "placeholder"),
                                    subject="(unsupported placeholder)", applicability=eff,
                                    applicability_rationale=eff_rat,
                                    outcome=NOT_APPLICABLE if eff == DOES_NOT_APPLY else NOT_EVALUATED,
                                    severity="info", confidence="low", human_review_required=False,
                                    rationale=rationale, missing_evidence=rule_questions if eff == UNKNOWN else [],
                                    limitations=limits + ["Unsupported placeholder - not an implemented check"], **base))
            continue
        if eff == DOES_NOT_APPLY:
            findings.append(Finding(finding_id=stable_id("F", pack["pack_id"], rule["rule_id"], "pack"),
                                    subject="(pack scope)" if app == DOES_NOT_APPLY else "(rule scope)",
                                    applicability=DOES_NOT_APPLY, applicability_rationale=eff_rat,
                                    outcome=NOT_APPLICABLE, severity="info", confidence="medium",
                                    human_review_required=False,
                                    rationale="Declared scope facts place this processing outside the "
                                              + ("pack's" if app == DOES_NOT_APPLY else "rule's") + " scope.",
                                    assumptions=["Scope declarations are accurate"], limitations=limits, **base))
            continue
        for r in EVALUATORS[rule["evaluator"]](ctx, rule.get("params", {})):
            outcome, applicability, rationale = r.outcome, r.subject_applicability, r.rationale
            outcome_if = None
            missing = list(r.missing)
            if eff == UNKNOWN and outcome != NOT_EVALUATED:
                outcome_if, outcome = outcome, NEEDS_EVIDENCE
                applicability = UNKNOWN
                missing = rule_questions + missing
                rationale = f"Applicability is unknown. If applicable, the technical result would be '{outcome_if}': {rationale}"
            elif eff == UNKNOWN:
                applicability = UNKNOWN
            sev = rule["severity"] if outcome in (POTENTIAL_ISSUE, NEEDS_EVIDENCE) else "info"
            review = outcome in (POTENTIAL_ISSUE, NEEDS_EVIDENCE) or r.doc_based or \
                base["rule_review_status"] == "unverified" and outcome != NOT_EVALUATED
            f = Finding(finding_id=stable_id("F", pack["pack_id"], rule["rule_id"], r.subject),
                        subject=r.subject, applicability=applicability,
                        applicability_rationale=eff_rat if applicability != DOES_NOT_APPLY
                        else f"Pack applies, but this subject is out of the rule's scope: {r.rationale}",
                        outcome=outcome, severity=sev, confidence=r.confidence, human_review_required=review,
                        rationale=rationale, evidence_ids=sorted(set(r.evidence_ids)), missing_evidence=missing,
                        assumptions=r.assumptions, limitations=limits, outcome_if_applicable=outcome_if, **base)
            findings.append(f)
    return {"pack_id": pack["pack_id"], "name": pack["name"], "pack_version": pack["pack_version"],
            "coverage_statement": pack["coverage_statement"], "not_covered": pack["not_covered"],
            "applicability": app, "applicability_rationale": app_rat, "applicability_missing": app_missing,
            "sources": pack["sources"], "topic_notes": pack["topic_notes"],
            "rules": [{"rule_id": r["rule_id"], "version": r["version"], "implemented": r["implemented"],
                       "topic": r["topic"], "control": r["control"], "category": r["category"],
                       "review_status": r["review_status"], "verified_on": r["verified_on"],
                       "effective_dates": r["effective_dates"], "params": r.get("params", {}),
                       "source_refs": r["source_refs"], "required_evidence": r["required_evidence"],
                       "applicability": r.get("applicability"), "reference": r.get("reference")}
                      for r in pack["rules"]],
            "findings": [f.to_dict() for f in findings]}


def run_audit(target: str, scope: Dict[str, Any], pack_ids: Optional[List[str]] = None,
              limits: Optional[ScanLimits] = None, excludes: Optional[List[str]] = None,
              now: Optional[str] = None, git_history: int = 0) -> Dict[str, Any]:
    packs = load_packs(pack_ids)
    col = collect(target, scope, limits=limits, excludes=excludes, git_history=git_history)
    flows = build_flows(col, scope)
    results = [evaluate_pack(p, col, flows, scope) for p in packs]
    infra = infrastructure_observations(col)
    generated = now or _dt.datetime.now(_dt.timezone.utc).replace(microsecond=0).isoformat()
    cov = coverage(results)
    for c, p in zip(cov["packs"], packs):
        c["source_currency"] = source_currency(p, generated[:10])
    return {
        "schema_version": SCHEMA_VERSION,
        "tool": {"name": "privacy-compliance-agent", "version": __version__,
                 "mode": "deterministic-local", "external_calls": False},
        "generated_at": generated,
        "target": {"name": scope.get("product", {}).get("name") or "(unnamed)",
                   "python_files_analysed": col.python_files, "terraform_files_analysed": col.terraform_files,
                   "parse_errors": col.parse_errors, "walk": col.walk.to_dict(), "git_history": col.git_history},
        "scope": {"product": scope.get("product", {}), "sector": scope.get("sector"),
                  "customer_types": scope.get("customer_types", []), "markets": scope.get("markets", {}),
                  "processing_activities": scope.get("processing_activities", []),
                  "deployment": scope.get("deployment", {})},
        "unanswered_questions": unanswered_questions(packs, scope),
        "evidence": [e.to_dict() for e in col.evidence],
        "flows": flows,
        "flow_mermaid": mermaid(flows),
        "packs": results,
        "comparison": compare(results, scope),
        "coverage": cov,
        "open_items": open_items(results),
        "infrastructure_observations": infra,
        "repository_observations": repository_observations(col),
        "model_assisted": [],
        "limitations": LIMITATIONS,
    }


LIMITATIONS = [
    "Engineering assistance only: not legal advice, an audit, a certification or market-entry authorisation.",
    "No rule has been reviewed by a qualified lawyer. 'provision_text_checked' means the provision's location and gist were checked against an official text with machine assistance.",
    "Static analysis is limited to the documented Python patterns and Terraform/AWS resources; other languages and frameworks are not analysed.",
    "Data-flow inference is intra-function and name-based; cross-module flows, containers and dynamic code are not tracked.",
    "Terraform describes declared infrastructure, never verified deployed state.",
    "Documents are recorded as declared/located; their content is not parsed or reviewed.",
    "Masking is pattern-based and may miss unusual personal-data or secret formats; review reports before sharing.",
    "A 'Check passed' result applies only to the evaluated subject and evidence; it is not a compliance statement.",
]


STALE_AFTER_DAYS = 180


def source_currency(pack: Dict[str, Any], today: str) -> List[Dict[str, Any]]:
    """Age of each source's review; sources never reviewed or older than STALE_AFTER_DAYS are flagged."""
    out = []
    t = _dt.date.fromisoformat(today)
    for s in pack["sources"]:
        rd = s.get("reviewed_on")
        if not rd:
            out.append({"source_id": s["id"], "status": "never reviewed", "age_days": None})
            continue
        age = (t - _dt.date.fromisoformat(rd)).days
        out.append({"source_id": s["id"], "status": "stale" if age > STALE_AFTER_DAYS else "current",
                    "reviewed_on": rd, "age_days": age})
    return out


def open_items(results: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Every missing input across packs, deduplicated: the 'documents and facts to provide' list."""
    items: Dict[str, Dict[str, Any]] = {}
    for res in results:
        for f in res["findings"]:
            if f["outcome"] not in (NEEDS_EVIDENCE, POTENTIAL_ISSUE):
                continue
            for m in f["missing_evidence"]:
                it = items.setdefault(m, {"item": m, "packs": [], "rule_ids": []})
                if res["pack_id"] not in it["packs"]:
                    it["packs"].append(res["pack_id"])
                if f["rule_id"] not in it["rule_ids"]:
                    it["rule_ids"].append(f["rule_id"])
    return sorted(items.values(), key=lambda x: (-len(x["packs"]), x["item"]))


def repository_observations(col) -> List[Dict[str, Any]]:
    """Repository hygiene (upstream DF-01/02/05, SC-01/03). Engineering observations, not legal findings."""
    out = []

    def obs(text, ev, note="", level="review"):
        out.append({"observation": text, "category": "engineering_recommendation", "level": level,
                    "evidence_ids": [ev.evidence_id], "note": note})
    for e in col.by_kind("pii_match"):
        a = e.attributes
        where = e.location["path"]
        if a.get("counts") and a.get("data_file"):
            kinds = ", ".join(f"{k} x{v}" for k, v in sorted(a["counts"].items()))
            obs(f"Real-looking personal data in {'git history ' if a.get('git_history') else ''}{where}: {kinds}", e,
                "Confirm whether this is production data. If it is, removing it from history and assessing whether "
                "it was exposed may be needed. Values are masked.", "action")
        elif a.get("counts"):
            obs(f"Personal-data-like values in code/text {'(git history) ' if a.get('git_history') else ''}{where}", e,
                "Often test fixtures or examples; confirm they are synthetic. Values are masked.", "review")
        elif a.get("likely_test_counts") and a.get("data_file"):
            obs(f"Synthetic-looking identifiers in {where}", e, "Pattern heuristic only.", "info")
    for e in col.by_kind("data_dump_file"):
        obs(f"Database dump/backup-like file committed: {e.location['path']}", e,
            "Dumps often contain personal data; keep them out of the repository.", "action")
    for e in col.by_kind("secret_match"):
        obs(f"Possible {e.attributes['secret_type']} at {e.location['path']}"
            + (f":{e.location['line']}" if e.location.get("line") else ""), e,
            "Rotate first if real, then remove from history. Value withheld.", "action")
    for e in col.by_kind("env_not_ignored"):
        obs(e.summary, e, e.attributes["note"], "action")
    for e in col.by_kind("sensitive_file_present"):
        obs(f"Credential-like file present (not opened): {e.location['path']}", e,
            "Make sure it is not committed and holds no production secrets.", "info")
    return out


def infrastructure_observations(col) -> List[Dict[str, Any]]:
    """Engineering observations from declared IaC (not legal findings)."""
    out = []
    for e in col.by_kind("iac_bucket_controls"):
        a = e.attributes
        if a.get("public_block") is not True:
            out.append({"observation": f"S3 bucket '{a['bucket']}': public access block not fully declared",
                        "category": "engineering_recommendation", "state": a["state"], "evidence_ids": [e.evidence_id],
                        "note": "Declared IaC only. Account-level public access blocks are not visible."})
        if not a.get("encryption"):
            out.append({"observation": f"S3 bucket '{a['bucket']}': no server-side encryption configuration declared",
                        "category": "engineering_recommendation", "state": a["state"], "evidence_ids": [e.evidence_id],
                        "note": "Newer AWS defaults may still apply; customer-managed keys are not treated as universally required."})
    for e in col.by_kind("iac_log_group"):
        state = e.attributes.get("retention_state", "absent")
        text = (f"CloudWatch log group '{e.attributes.get('name')}' has no retention set" if state == "absent"
                else (f"CloudWatch log group '{e.attributes.get('name')}' explicitly sets zero retention"
                      if state == "explicit_zero" else f"CloudWatch log group '{e.attributes.get('name')}' retention is not resolvable from supported literals"))
        note = ("Unset retention keeps logs indefinitely." if state == "absent" else
                ("Explicit zero retention keeps logs indefinitely." if state == "explicit_zero" else
                 "The expression was not resolved; it must not be treated as indefinite retention."))
        out.append({"observation": text,
                    "category": "engineering_recommendation", "state": e.attributes["state"], "evidence_ids": [e.evidence_id],
                    "note": note})
    for e in col.by_kind("iac_store"):
        a = e.attributes
        if a.get("resource_type") == "aws_db_instance":
            if a.get("publicly_accessible") is True:
                out.append({"observation": f"RDS '{a['name']}' declared publicly_accessible = true",
                            "category": "engineering_recommendation", "state": a["state"], "evidence_ids": [e.evidence_id], "note": ""})
            if a.get("storage_encrypted") is not True:
                out.append({"observation": f"RDS '{a['name']}' storage_encrypted not declared true",
                            "category": "engineering_recommendation", "state": a["state"], "evidence_ids": [e.evidence_id], "note": ""})
    for e in col.by_kind("iac_region"):
        a = e.attributes
        if a.get("region") and not a.get("country"):
            out.append({"observation": f"AWS region '{a['region']}' is not in the reviewed region map",
                        "category": "engineering_recommendation", "state": a["state"], "evidence_ids": [e.evidence_id],
                        "note": "Geography unknown; confirm against AWS documentation."})
        elif a.get("country") and not a.get("region_mapping_verified"):
            out.append({"observation": f"AWS region '{a['region']}' mapped to {a['country']} from an unverified entry",
                        "category": "engineering_recommendation", "state": a["state"], "evidence_ids": [e.evidence_id], "note": ""})
    return out
