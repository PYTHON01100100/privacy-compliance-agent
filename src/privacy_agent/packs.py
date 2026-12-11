"""Versioned jurisdiction-pack loading and validation."""
from __future__ import annotations

import json
import os
import re
from typing import Any, Dict, List, Optional

from .models import REVIEW_STATUSES, RULE_CATEGORIES, SEVERITIES

PACK_SCHEMA_VERSION = "1"
DATA_DIR = os.path.join(os.path.dirname(__file__), "data")
# One folder per jurisdiction so each pack (rules, sources, review notes) can be reviewed on its own.
PACK_DIR = os.path.join(os.path.dirname(__file__), "jurisdictions")
DEFAULT_PACKS = ("eu", "us_california", "china", "saudi_arabia")
TOPICS = ("external_disclosure", "retention_deletion", "cross_border", "other")
EVALUATORS = {"provider_agreement", "retention_defined", "notice_discloses", "log_minimization",
              "deletion_supported", "transfer_mechanism", "separate_consent", "document_required"}
_VERSION = re.compile(r"^\d+\.\d+\.\d+$")
_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


class PackError(ValueError):
    pass


def validate_pack(pack: Dict[str, Any]) -> List[str]:
    """Return a list of validation errors (empty if valid)."""
    errs: List[str] = []

    def need(obj, key, typ, where):
        if key not in obj:
            errs.append(f"{where}: missing '{key}'")
            return None
        if not isinstance(obj[key], typ):
            errs.append(f"{where}: '{key}' must be {getattr(typ, '__name__', typ)}")
            return None
        return obj[key]

    if not isinstance(pack, dict):
        return ["pack must be a JSON object"]
    if pack.get("schema_version") != PACK_SCHEMA_VERSION:
        errs.append(f"pack: unsupported schema_version {pack.get('schema_version')!r}")
    pid = need(pack, "pack_id", str, "pack")
    need(pack, "name", str, "pack")
    ver = need(pack, "pack_version", str, "pack")
    if ver and not _VERSION.match(ver):
        errs.append("pack: pack_version must be MAJOR.MINOR.PATCH")
    need(pack, "coverage_statement", str, "pack")
    need(pack, "not_covered", list, "pack")
    need(pack, "questions", dict, "pack")
    need(pack, "home_countries_group", list, "pack")
    need(pack, "topic_notes", dict, "pack")
    sources = need(pack, "sources", list, "pack") or []
    source_ids = set()
    for i, s in enumerate(sources):
        w = f"source[{i}]"
        sid = need(s, "id", str, w)
        if sid:
            source_ids.add(sid)
        need(s, "title", str, w)
        need(s, "url", str, w)
        st = need(s, "review_status", str, w)
        if st and st not in REVIEW_STATUSES:
            errs.append(f"{w}: invalid review_status {st}")
        rd = s.get("reviewed_on")
        if st in ("provision_text_checked", "legal_reviewed") and not (isinstance(rd, str) and _DATE.match(rd)):
            errs.append(f"{w}: reviewed sources need reviewed_on YYYY-MM-DD")
        if st == "unverified" and rd:
            errs.append(f"{w}: unverified source must not carry reviewed_on")
        need(s, "review_note", str, w)
    app = need(pack, "applicability", dict, "pack")
    if app:
        need(app, "condition", dict, "applicability")
        need(app, "rationale", str, "applicability")
        for ref in app.get("source_refs", []):
            if ref.get("source") not in source_ids:
                errs.append(f"applicability: unknown source {ref.get('source')}")
    rules = need(pack, "rules", list, "pack") or []
    seen = set()
    for i, r in enumerate(rules):
        w = f"rule[{i}]"
        rid = need(r, "rule_id", str, w)
        if rid in seen:
            errs.append(f"{w}: duplicate rule_id {rid}")
        seen.add(rid)
        w = f"rule {rid}"
        rv = need(r, "version", str, w)
        if rv and not _VERSION.match(rv):
            errs.append(f"{w}: version must be MAJOR.MINOR.PATCH")
        impl = need(r, "implemented", bool, w)
        topic = need(r, "topic", str, w)
        if topic and topic not in TOPICS:
            errs.append(f"{w}: unknown topic {topic}")
        need(r, "control", str, w)
        cat = need(r, "category", str, w)
        if cat and cat not in RULE_CATEGORIES:
            errs.append(f"{w}: invalid category {cat}")
        need(r, "title", str, w)
        need(r, "requirement", str, w)
        sev = need(r, "severity", str, w)
        if sev and sev not in SEVERITIES:
            errs.append(f"{w}: invalid severity {sev}")
        need(r, "recommendation", str, w)
        need(r, "required_evidence", list, w)
        refs = need(r, "source_refs", list, w) or []
        ev = r.get("evaluator")
        if impl:
            if ev not in EVALUATORS:
                errs.append(f"{w}: implemented rule needs a known evaluator, got {ev!r}")
            if not refs:
                errs.append(f"{w}: implemented rule needs at least one source reference")
        elif ev is not None:
            errs.append(f"{w}: placeholder rule must have evaluator null")
        rapp = r.get("applicability")
        if rapp is not None:
            if not (isinstance(rapp, dict) and isinstance(rapp.get("condition"), dict)
                    and isinstance(rapp.get("rationale"), str)):
                errs.append(f"{w}: applicability needs a condition object and a rationale")
        rref = r.get("reference")
        if rref is not None and rref not in {m.get("path") for m in pack.get("reference_material", [])}:
            errs.append(f"{w}: reference {rref!r} is not listed in reference_material")
        if impl and rref is not None:
            errs.append(f"{w}: implemented rules cite sources, not reference material")
        for ref in refs:
            if ref.get("source") not in source_ids:
                errs.append(f"{w}: unknown source {ref.get('source')}")
            if not ref.get("provision"):
                errs.append(f"{w}: source reference needs a provision")
    for i, m in enumerate(pack.get("reference_material", [])):
        w = f"reference_material[{i}]"
        for k in ("path", "title", "origin", "note"):
            need(m, k, str, w)
        if m.get("review_status") not in REVIEW_STATUSES:
            errs.append(f"{w}: invalid review_status")
        if m.get("used_as_rule_source") is not False:
            errs.append(f"{w}: reference material must declare used_as_rule_source = false")
        if isinstance(m.get("path"), str) and (m["path"].startswith(("/", "\\")) or ".." in m["path"].split("/")):
            errs.append(f"{w}: path must stay inside the pack folder")
    if pid and not re.match(r"^[a-z_]+$", pid):
        errs.append("pack: pack_id must be lowercase snake_case")
    return errs


def load_pack(path: str) -> Dict[str, Any]:
    try:
        with open(path, encoding="utf-8") as fh:
            pack = json.load(fh)
    except (OSError, ValueError) as exc:
        raise PackError(f"cannot read pack {os.path.basename(path)}: {exc.__class__.__name__}") from None
    errs = validate_pack(pack)
    for m in pack.get("reference_material", []) if isinstance(pack, dict) else []:
        if isinstance(m.get("path"), str) and not os.path.isfile(os.path.join(os.path.dirname(path), m["path"])):
            errs.append(f"reference_material: file not found: {m['path']}")
    if errs:
        raise PackError(f"invalid pack {os.path.basename(path)}: " + "; ".join(errs))
    # derive per-rule review status from its sources (weakest wins)
    order = {s: i for i, s in enumerate(REVIEW_STATUSES)}
    srcs = {s["id"]: s for s in pack["sources"]}
    for r in pack["rules"]:
        statuses = [srcs[ref["source"]]["review_status"] for ref in r["source_refs"]] or ["unverified"]
        r["review_status"] = min(statuses, key=lambda s: order[s])
        dates = [srcs[ref["source"]].get("reviewed_on") for ref in r["source_refs"]]
        r["verified_on"] = None if r["review_status"] == "unverified" or None in dates else min(dates)
        r["effective_dates"] = sorted({srcs[ref["source"]].get("effective_date") for ref in r["source_refs"]
                                       if srcs[ref["source"]].get("effective_date")})
    return pack


def load_packs(pack_ids: Optional[List[str]] = None, pack_dir: Optional[str] = None) -> List[Dict[str, Any]]:
    pack_dir = pack_dir or PACK_DIR
    ids = list(pack_ids or DEFAULT_PACKS)
    packs = []
    for pid in ids:
        if not re.match(r"^[a-z_]+$", pid):
            raise PackError(f"invalid pack id {pid!r}")
        path = pack_path(pid, pack_dir)
        if not os.path.isfile(path):
            raise PackError(f"pack not found: {pid}")
        packs.append(load_pack(path))
    return packs


def pack_path(pack_id: str, pack_dir: Optional[str] = None) -> str:
    return os.path.join(pack_dir or PACK_DIR, pack_id, "pack.json")


def available_packs(pack_dir: Optional[str] = None) -> List[str]:
    pack_dir = pack_dir or PACK_DIR
    return sorted(d for d in os.listdir(pack_dir) if os.path.isfile(os.path.join(pack_dir, d, "pack.json")))


def load_regions() -> Dict[str, Any]:
    with open(os.path.join(DATA_DIR, "regions.json"), encoding="utf-8") as fh:
        return json.load(fh)
