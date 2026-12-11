"""Scope profile: markets, sector, roles, data, purposes, providers, deployment, documents.

Unknown facts are ``null``. Applicability uses three-valued logic so that an
unanswered question yields ``unknown`` (and a question), never ``does_not_apply``.
"""
from __future__ import annotations

import copy
import json
from typing import Any, Dict, List, Optional, Tuple

from .models import APPLIES, DOES_NOT_APPLY, UNKNOWN

SCOPE_SCHEMA_VERSION = "1"
ROLES = ("controller", "processor", "joint_controller", "unknown")
PROVIDER_ROLES = ("processor", "independent", "unknown")
DOC_TYPES = ("provider_agreement", "transfer_mechanism", "separate_consent_record", "privacy_notice",
             "retention_schedule", "provider_retention_terms", "deletion_procedure", "pia",
             "transfer_risk_assessment", "other")
DOC_STATUSES = ("present", "absent", "unknown")
# Sectors. "financial", "health" and "government" correspond to the upstream Saudi sector notes
# (references/sectors/sama.md, health.md, government.md). Aliases are accepted on input.
SECTORS = ("general", "financial", "health", "government", "other")
SECTOR_ALIASES = {"fintech": "financial", "sama": "financial", "finance": "financial", "banking": "financial",
                  "gov": "government", "public_sector": "government", "healthcare": "health"}


def sector_list(value: Any) -> Optional[List[str]]:
    """Canonical sector list from a scope value (string or list); None when unknown."""
    if value is None:
        return None
    items = [value] if isinstance(value, str) else list(value)
    return sorted({SECTOR_ALIASES.get(str(v).strip().lower(), str(v).strip().lower()) for v in items})

TEMPLATE: Dict[str, Any] = {
    "schema_version": SCOPE_SCHEMA_VERSION,
    "product": {"name": "", "description": ""},
    "sector": None,  # general | financial (alias: sama, fintech) | health | government (alias: gov) | other; or a list
    "customer_types": ["consumer"],
    "markets": {
        "eu": {"established_in_eu": None, "offers_to_or_monitors_individuals_in_eu": None},
        "us_california": {"does_business_in_california": None, "meets_ccpa_business_definition": None},
        "china": {"processes_in_mainland_china": None, "offers_to_or_analyses_individuals_in_china": None},
        "saudi_arabia": {"processes_in_kingdom": None, "processes_residents_data": None},
    },
    "facts": {"china": {"cross_border_pathway": None, "ciio_or_volume_threshold": None}},
    "processing_activities": [
        {"id": "main", "description": "", "role": "unknown", "purposes": [], "data_categories": [],
         "data_subjects": []}
    ],
    "providers": [],
    "data_stores": [],
    "deployment": {"hosting_countries": None, "remote_access_from_countries": None},
    "documents": [],
    "legal_retention_obligations": [],
}


class ScopeError(ValueError):
    pass


def template() -> Dict[str, Any]:
    return copy.deepcopy(TEMPLATE)


def validate_scope(scope: Dict[str, Any]) -> List[str]:
    errs: List[str] = []
    if not isinstance(scope, dict):
        return ["scope must be a JSON object"]
    if scope.get("schema_version") != SCOPE_SCHEMA_VERSION:
        errs.append(f"unsupported scope schema_version {scope.get('schema_version')!r}")
    sec = scope.get("sector", "general")
    if sec is not None:
        if not (isinstance(sec, str) or (isinstance(sec, list) and all(isinstance(x, str) for x in sec))):
            errs.append("sector must be null, a string or a list of strings")
        else:
            bad = [x for x in sector_list(sec) if x not in SECTORS]
            if bad:
                errs.append(f"sector values {bad} not in {SECTORS} (aliases: {sorted(SECTOR_ALIASES)})")
    markets = scope.get("markets", {})
    if not isinstance(markets, dict):
        errs.append("markets must be an object")
    else:
        for m, facts in markets.items():
            if not isinstance(facts, dict):
                errs.append(f"markets.{m} must be an object")
                continue
            for k, v in facts.items():
                if v not in (True, False, None):
                    errs.append(f"markets.{m}.{k} must be true, false or null")
    for i, a in enumerate(scope.get("processing_activities", []) or []):
        if a.get("role", "unknown") not in ROLES:
            errs.append(f"processing_activities[{i}].role must be one of {ROLES}")
        for k in ("purposes", "data_categories", "data_subjects"):
            if not isinstance(a.get(k, []), list):
                errs.append(f"processing_activities[{i}].{k} must be a list")
    for i, p in enumerate(scope.get("providers", []) or []):
        if not p.get("name"):
            errs.append(f"providers[{i}] needs a name")
        if p.get("role", "unknown") not in PROVIDER_ROLES:
            errs.append(f"providers[{i}].role must be one of {PROVIDER_ROLES}")
        locs = p.get("processing_countries")
        if locs is not None and not (isinstance(locs, list) and all(isinstance(c, str) and len(c) == 2 for c in locs)):
            errs.append(f"providers[{i}].processing_countries must be null or a list of ISO 3166-1 alpha-2 codes")
    for i, d in enumerate(scope.get("documents", []) or []):
        if d.get("type") not in DOC_TYPES:
            errs.append(f"documents[{i}].type must be one of {DOC_TYPES}")
        if d.get("status", "unknown") not in DOC_STATUSES:
            errs.append(f"documents[{i}].status must be one of {DOC_STATUSES}")
        if not d.get("id"):
            errs.append(f"documents[{i}] needs an id")
    for i, s in enumerate(scope.get("data_stores", []) or []):
        if not s.get("name"):
            errs.append(f"data_stores[{i}] needs a name")
    dep = scope.get("deployment", {}) or {}
    for k in ("hosting_countries", "remote_access_from_countries"):
        v = dep.get(k)
        if v is not None and not isinstance(v, list):
            errs.append(f"deployment.{k} must be null or a list")
    return errs


def load_scope(path: str) -> Dict[str, Any]:
    try:
        with open(path, encoding="utf-8") as fh:
            scope = json.load(fh)
    except OSError:
        raise ScopeError("cannot read scope profile") from None
    except ValueError as exc:
        raise ScopeError(f"scope profile is not valid JSON (line {getattr(exc, 'lineno', '?')})") from None
    errs = validate_scope(scope)
    if errs:
        raise ScopeError("invalid scope profile: " + "; ".join(errs))
    return scope


def save_scope(scope: Dict[str, Any], path: str) -> None:
    errs = validate_scope(scope)
    if errs:
        raise ScopeError("invalid scope profile: " + "; ".join(errs))
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(scope, fh, indent=2, ensure_ascii=False)
        fh.write("\n")


def get_fact(scope: Dict[str, Any], dotted: str) -> Any:
    cur: Any = scope
    for part in dotted.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur


def eval_condition(cond: Dict[str, Any], scope: Dict[str, Any], missing: List[str]) -> Optional[bool]:
    """Kleene three-valued evaluation. Records referenced facts that are null in ``missing``."""
    if "any" in cond:
        vals = [eval_condition(c, scope, missing) for c in cond["any"]]
        if any(v is True for v in vals):
            return True
        return None if any(v is None for v in vals) else False
    if "all" in cond:
        vals = [eval_condition(c, scope, missing) for c in cond["all"]]
        if any(v is False for v in vals):
            return False
        return None if any(v is None for v in vals) else True
    if "not" in cond:
        v = eval_condition(cond["not"], scope, missing)
        return None if v is None else not v
    if "fact" in cond:
        v = get_fact(scope, cond["fact"])
        if v is None:
            missing.append(cond["fact"])
            return None
        if cond["fact"] == "sector":
            v = sector_list(v)
        if "contains" in cond:
            items = v if isinstance(v, list) else [v]
            return cond["contains"] in items
        if "equals" in cond:
            return v == cond["equals"]
        if "in" in cond:
            return v in cond["in"]
        return bool(v)
    raise ScopeError(f"unsupported condition {sorted(cond)}")


def rule_applicability(rule: Dict[str, Any], scope: Dict[str, Any]) -> Tuple[str, str, List[str]]:
    """Rule-level condition (optional), evaluated after the pack-level one."""
    app = rule.get("applicability")
    if not app:
        return APPLIES, "", []
    missing: List[str] = []
    res = eval_condition(app["condition"], scope, missing)
    if res is True:
        return APPLIES, app["rationale"], []
    if res is False:
        return DOES_NOT_APPLY, app["rationale"], []
    return UNKNOWN, app["rationale"], sorted(set(missing))


def pack_applicability(pack: Dict[str, Any], scope: Dict[str, Any]) -> Tuple[str, str, List[str]]:
    missing: List[str] = []
    res = eval_condition(pack["applicability"]["condition"], scope, missing)
    rationale = pack["applicability"]["rationale"]
    if res is True:
        return APPLIES, "Declared facts meet the scope condition. " + rationale, []
    if res is False:
        return DOES_NOT_APPLY, "Declared facts do not meet the scope condition. " + rationale, []
    return UNKNOWN, "Scope facts are missing, so applicability cannot be decided. " + rationale, sorted(set(missing))


def unanswered_questions(packs: List[Dict[str, Any]], scope: Dict[str, Any]) -> List[Dict[str, str]]:
    out = []
    seen = set()
    for p in packs:
        for fact, q in p.get("questions", {}).items():
            if get_fact(scope, fact) is None and fact not in seen:
                seen.add(fact)
                out.append({"fact": fact, "pack": p["pack_id"], "question": q})
    if sector_list(scope.get("sector", "general")) is None:
        out.append({"fact": "sector", "pack": "*",
                    "question": "Which sector(s) does the product operate in (general, financial, health, government, other)?"})
    if not scope.get("processing_activities"):
        out.append({"fact": "processing_activities", "pack": "*", "question": "Which processing activities, purposes and data categories are in scope?"})
    else:
        for a in scope["processing_activities"]:
            if a.get("role", "unknown") == "unknown":
                out.append({"fact": f"processing_activities.{a.get('id')}.role", "pack": "*",
                            "question": f"What is the organisation's role (controller/processor) for activity '{a.get('id')}'?"})
            if not a.get("data_categories"):
                out.append({"fact": f"processing_activities.{a.get('id')}.data_categories", "pack": "*",
                            "question": f"Which personal data categories does activity '{a.get('id')}' process?"})
    for p in scope.get("providers", []) or []:
        if p.get("role", "unknown") == "unknown":
            out.append({"fact": f"providers.{p['name']}.role", "pack": "*",
                        "question": f"Does {p['name']} act on your instructions (processor/service provider/entrusted party) or for its own purposes?"})
        if p.get("processing_countries") is None:
            out.append({"fact": f"providers.{p['name']}.processing_countries", "pack": "*",
                        "question": f"In which countries does {p['name']} process or store the data you send (per contract or account settings)?"})
    return out


def declared_categories(scope: Dict[str, Any]) -> List[str]:
    cats = []
    for a in scope.get("processing_activities", []) or []:
        cats += a.get("data_categories", []) or []
    return sorted(set(cats))
