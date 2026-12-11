"""Shared rule evaluators.

Each evaluator turns common evidence + flows into per-subject results for one
rule. Jurisdiction differences come from pack parameters (home countries,
document types, roles), never from separate scanning. Evaluators return the
*technical* result; applicability is combined in ``engine``.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional

from .collect import Collection
from .flows import PD_DECLARED_NONE, PD_ESTABLISHED, PD_POSSIBLE
from .models import (APPLIES, DOES_NOT_APPLY, NEEDS_EVIDENCE, NOT_APPLICABLE, NOT_EVALUATED, PASSED,
                     POTENTIAL_ISSUE)
from .scope import get_fact, sector_list

DOC_ASSUMPTION = "Document existence is declared/located only; its content was not reviewed by the tool."


@dataclass
class Result:
    subject: str
    outcome: str
    confidence: str
    rationale: str
    evidence_ids: List[str] = field(default_factory=list)
    missing: List[str] = field(default_factory=list)
    assumptions: List[str] = field(default_factory=list)
    subject_applicability: str = APPLIES
    doc_based: bool = False


@dataclass
class Ctx:
    col: Collection
    flows: Dict[str, Any]
    scope: Dict[str, Any]
    pack: Dict[str, Any]
    home: List[str]

    # ------------------------------------------------------------- helpers
    def node(self, nid: str) -> Dict[str, Any]:
        return next(n for n in self.flows["nodes"] if n["id"] == nid)

    def inbound(self, nid: str) -> List[Dict[str, Any]]:
        return [e for e in self.flows["edges"] if e["to"] == nid]

    def pd_of(self, nid: str) -> str:
        order = [PD_DECLARED_NONE, "not_established", PD_POSSIBLE, PD_ESTABLISHED]
        vals = [e["personal_data"] for e in self.inbound(nid)] or ["not_established"]
        return max(vals, key=order.index)

    def nodes_of(self, *types: str) -> List[Dict[str, Any]]:
        return [n for n in self.flows["nodes"] if n["type"] in types]

    def pd_destinations(self) -> List[Dict[str, Any]]:
        types = ("model_provider", "external_service", "declared_provider", "vector_store", "log_store", "unknown_destination",
                 "iac_store", "remote_access")
        return [n for n in self.nodes_of(*types) if self.pd_of(n["id"]) in (PD_ESTABLISHED, PD_POSSIBLE)]

    def location_status(self, n: Dict[str, Any]) -> str:
        c = n.get("countries")
        if not c:
            return "unknown"
        return "inside" if all(x in self.home for x in c) else "outside"

    def doc(self, doc_type: str, provider: Optional[str] = None, context: Optional[str] = None):
        best = None
        rank = {"present": 2, "absent": 1, "unknown": 0}
        for e in self.col.by_kind("document"):
            a = e.attributes
            if a["type"] != doc_type:
                continue
            if "*" not in a["jurisdictions"] and self.pack["pack_id"] not in a["jurisdictions"]:
                continue
            if provider and "*" not in a["providers"] and not any(p.lower() in provider.lower() for p in a["providers"]):
                continue
            if context and a["attributes"].get("context") not in (None, context):
                continue
            if best is None or rank[a["status"]] > rank[best.attributes["status"]]:
                best = e
        return best

    def edge_evidence(self, nid: str) -> List[str]:
        return sorted({x for e in self.inbound(nid) for x in e["evidence_ids"]} | set(self.node(nid)["evidence_ids"]))


def _doc_result(ctx: Ctx, subject: str, doc, base_ev: List[str], label: str, pd: str,
                missing_extra: Optional[List[str]] = None) -> Result:
    missing = list(missing_extra or [])
    if doc is not None and doc.attributes["status"] == "present":
        return Result(subject, PASSED, "medium" if doc.attributes["located"] else "low",
                      f"{label} is declared present ('{doc.attributes['doc_id']}').",
                      base_ev + [doc.evidence_id], missing, [DOC_ASSUMPTION], doc_based=True)
    if doc is not None and doc.attributes["status"] == "absent":
        if pd in (PD_ESTABLISHED, PD_POSSIBLE):
            return Result(subject, POTENTIAL_ISSUE, "medium" if pd == PD_ESTABLISHED else "low",
                          f"{label} is declared absent while personal data is {pd} on this path.",
                          base_ev + [doc.evidence_id], missing, [], doc_based=True)
        return Result(subject, NEEDS_EVIDENCE, "low", f"{label} declared absent; personal data on this path is not established.",
                      base_ev + [doc.evidence_id], missing + ["Confirm whether personal data reaches this destination"])
    return Result(subject, NEEDS_EVIDENCE, "low", f"No evidence found: {label}.", base_ev,
                  missing + [f"{label} (declare in scope profile documents[])"])


# ----------------------------------------------------------------- evaluators

def provider_agreement(ctx: Ctx, params: Dict[str, Any]) -> List[Result]:
    roles = params.get("roles")
    out = []
    provs = ctx.nodes_of("model_provider", "external_service", "declared_provider", "unknown_destination")
    if not provs:
        cands = [e.evidence_id for e in ctx.col.by_kind("dependency_candidate") if "AI" in e.attributes["category"]]
        if cands:
            return [Result("AI provider (dependency only)", NEEDS_EVIDENCE, "low",
                           "An AI SDK is declared as a dependency but no supported call site was found.",
                           cands, ["Confirm whether the SDK is used and what data it receives"],
                           ["A dependency is a candidate integration, not proof of processing."])]
        return [Result("external providers", NOT_EVALUATED, "low",
                       "No external model provider was observed in supported code patterns or declared in scope.",
                       [], [], ["Only supported Python patterns were analysed."])]
    for n in provs:
        pd = ctx.pd_of(n["id"])
        ev = ctx.edge_evidence(n["id"])
        role = n.get("role", "unknown")
        if n["type"] == "unknown_destination":
            out.append(Result(n["label"], NEEDS_EVIDENCE, "low", "Outbound call to an endpoint whose owner is not identified.",
                              ev, ["Identify the organisation operating this endpoint and its role"]))
            continue
        if pd == PD_DECLARED_NONE:
            out.append(Result(n["label"], NOT_APPLICABLE, "low", "Scope declares that no personal data is sent to this provider.",
                              ev, [], ["Declaration not verified against code paths"], DOES_NOT_APPLY))
            continue
        if roles and role not in roles:
            out.append(Result(n["label"], NOT_APPLICABLE, "medium",
                              f"Provider role declared '{role}'; this rule covers roles {roles}.", ev, [], [], DOES_NOT_APPLY))
            continue
        missing = [] if role != "unknown" else [f"Role of {n['label']} (processor/service provider vs independent)"]
        out.append(_doc_result(ctx, n["label"], ctx.doc(params["doc_type"], n["label"]), ev,
                               f"Provider agreement for {n['label']}", pd, missing))
    return out


def separate_consent(ctx: Ctx, params: Dict[str, Any]) -> List[Result]:
    context = params["context"]
    out = []
    if context == "provider_disclosure":
        provs = ctx.nodes_of("model_provider", "external_service", "declared_provider")
        if not provs:
            return [Result("external providers", NOT_EVALUATED, "low", "No external provider observed or declared.")]
        for n in provs:
            ev = ctx.edge_evidence(n["id"])
            role = n.get("role", "unknown")
            if role == "unknown":
                out.append(Result(n["label"], NEEDS_EVIDENCE, "low",
                                  "Whether separate consent is needed depends on the provider's role, which is not declared.",
                                  ev, [f"Role of {n['label']}"]))
            elif role not in params.get("roles", ["independent"]):
                out.append(Result(n["label"], NOT_APPLICABLE, "medium",
                                  f"Provider declared as '{role}' (entrusted processing), not an independent handler.",
                                  ev, [], [], DOES_NOT_APPLY))
            else:
                out.append(_doc_result(ctx, n["label"], ctx.doc("separate_consent_record", n["label"], context), ev,
                                       f"Separate consent for disclosure to {n['label']}", ctx.pd_of(n["id"])))
        return out
    # cross-border
    dests = ctx.pd_destinations()
    if not dests:
        return [Result("cross-border provision", NOT_EVALUATED, "low", "No destination with personal data established.")]
    outside = [n for n in dests if ctx.location_status(n) == "outside"]
    unknown = [n for n in dests if ctx.location_status(n) == "unknown"]
    ev = sorted({x for n in outside + unknown for x in ctx.edge_evidence(n["id"])})
    if not outside and not unknown:
        return [Result("cross-border provision", NOT_APPLICABLE, "low",
                       "All destinations with personal data are declared inside the jurisdiction.",
                       sorted({x for n in dests for x in ctx.edge_evidence(n["id"])}), [],
                       ["No remote access from abroad; provider onward transfers not analysed"], DOES_NOT_APPLY)]
    missing = [f"Processing countries of {n['label']}" for n in unknown]
    if not outside:
        return [Result("cross-border provision", NEEDS_EVIDENCE, "low",
                       "Destination locations are unknown, so cross-border provision cannot be determined.", ev, missing)]
    r = _doc_result(ctx, "cross-border provision", ctx.doc("separate_consent_record", None, "cross_border"), ev,
                    "Separate consent for cross-border provision", PD_ESTABLISHED, missing)
    r.rationale += " Outside destinations: " + ", ".join(n["label"] for n in outside) + "."
    return [r]


def _sector_inputs(ctx: Ctx, params: Dict[str, Any]) -> List[str]:
    """Sector-specific open questions for transfers (pack-provided text; not evaluated)."""
    notes = params.get("sector_inputs") or {}
    if not notes:
        return []
    sectors = sector_list(ctx.scope.get("sector", "general"))
    if sectors is None:
        return ["Sector not declared: sector-specific transfer or hosting rules may apply ("
                + ", ".join(sorted(notes)) + ") - not evaluated"]
    return [notes[s] for s in sectors if s in notes]


def transfer_mechanism(ctx: Ctx, params: Dict[str, Any]) -> List[Result]:
    dests = ctx.pd_destinations()
    if not dests:
        return [Result("destinations", NOT_EVALUATED, "low", "No destination with personal data established.")]
    out = []
    remote = ctx.scope.get("deployment", {}).get("remote_access_from_countries")
    for n in dests:
        ev = ctx.edge_evidence(n["id"])
        pd = ctx.pd_of(n["id"])
        status = ctx.location_status(n)
        loc = ", ".join(n["countries"] or []) or "unknown"
        if status == "unknown":
            out.append(Result(n["label"], NEEDS_EVIDENCE, "low",
                              "Processing location is unknown; location alone would not decide legality, but the transfer question cannot be framed without it.",
                              ev, [f"Processing countries of {n['label']} (contract, account settings or IaC)"]
                              + _sector_inputs(ctx, params)))
            continue
        if status == "inside":
            assumptions = ["Provider onward transfers/subprocessors not analysed"]
            if remote is None:
                assumptions.append("No remote access from outside the jurisdiction (not declared)")
            if n["location_basis"] == "declared_iac":
                assumptions.append("Location taken from declared Terraform, not verified deployed state")
            out.append(Result(n["label"], NOT_APPLICABLE, "low" if n["location_basis"] != "observed_config" else "medium",
                              f"Declared/observed location ({loc}, basis: {n['location_basis']}) is inside the jurisdiction perimeter.",
                              ev, [] if remote is not None else ["Remote/support access countries"], assumptions, DOES_NOT_APPLY))
            continue
        missing = _sector_inputs(ctx, params)
        if params.get("pathway_fact") and get_fact(ctx.scope, params["pathway_fact"]) is None:
            missing.append("Declared transfer pathway (" + params["pathway_fact"] + ")")
        if params.get("threshold_fact") and get_fact(ctx.scope, params["threshold_fact"]) is None:
            missing.append("CIIO / volume-threshold status (" + params["threshold_fact"] + ") - thresholds are not evaluated by the tool")
        r = _doc_result(ctx, n["label"], ctx.doc(params["doc_type"], n["label"]), ev,
                        f"Transfer mechanism for {n['label']} ({loc})", pd, missing)
        r.assumptions.append(f"Mechanism family for this pack: {params.get('mechanism', 'n/a')}")
        lf = params.get("collection_location_fact")
        if lf and get_fact(ctx.scope, lf) is False:
            # The organisation processes outside the jurisdiction and collects directly from its residents.
            r.missing.append("Legal interpretation: whether direct collection by an organisation outside the "
                             "jurisdiction is a 'transfer' under this rule (not decided by the tool)")
            if r.outcome == POTENTIAL_ISSUE:
                r.outcome = NEEDS_EVIDENCE
                r.rationale += " Downgraded: the transfer premise depends on an unresolved legal interpretation."
        if n["location_basis"] == "declared_iac":
            r.assumptions.append("Location taken from declared Terraform, not verified deployed state")
        if r.outcome == PASSED and missing:
            r.outcome, r.rationale = NEEDS_EVIDENCE, r.rationale + " Pathway/threshold facts still missing."
        out.append(r)
    return out


def notice_discloses(ctx: Ctx, params: Dict[str, Any]) -> List[Result]:
    attr = params["attribute"]
    missing = []
    if params.get("only_if_transfer"):
        dests = ctx.pd_destinations()
        statuses = {ctx.location_status(n) for n in dests}
        if dests and statuses == {"inside"}:
            return [Result("privacy notice", NOT_APPLICABLE, "low", "No destination outside the jurisdiction is known.",
                           [], [], ["Based on declared/observed locations only"], DOES_NOT_APPLY)]
        if not dests:
            return [Result("privacy notice", NOT_EVALUATED, "low", "No destination with personal data established.")]
        if "outside" not in statuses:
            missing.append("Processing countries of destinations (needed to know whether a transfer notice is required)")
    doc = ctx.doc("privacy_notice")
    if doc is None or doc.attributes["status"] == "unknown":
        return [Result("privacy notice", NEEDS_EVIDENCE, "low", "No privacy notice evidence supplied.", [],
                       missing + ["Privacy notice (documents[] type privacy_notice)"])]
    if doc.attributes["status"] == "absent":
        return [Result("privacy notice", POTENTIAL_ISSUE, "medium", "Privacy notice declared absent.", [doc.evidence_id], missing)]
    val = doc.attributes["attributes"].get(attr)
    if val is True:
        r = Result("privacy notice", PASSED, "low", f"Notice declared to address '{attr}'.", [doc.evidence_id], missing,
                   [DOC_ASSUMPTION], doc_based=True)
        if missing:
            r.outcome = NEEDS_EVIDENCE
        return [r]
    if val is False:
        return [Result("privacy notice", POTENTIAL_ISSUE, "medium", f"Notice declared NOT to address '{attr}'.",
                       [doc.evidence_id], missing, [], doc_based=True)]
    return [Result("privacy notice", NEEDS_EVIDENCE, "low", f"Notice present but '{attr}' not declared.",
                   [doc.evidence_id], missing + [f"Whether the notice addresses {attr} (documents[].attributes.{attr})"])]


def log_minimization(ctx: Ctx, params: Dict[str, Any]) -> List[Result]:
    if ctx.col.python_files == 0:
        return [Result("application logs", NOT_EVALUATED, "low", "No Python files were analysed.")]
    sinks = ctx.col.by_kind("log_sink")
    out = []
    for e in sinks:
        labels = e.attributes.get("data_labels", [])
        where = f"{e.location.get('path')}:{e.location.get('line')}"
        if e.attributes.get("sanitized") and not labels:
            out.append(Result(f"log call {where}", PASSED, "medium", "Logged values pass through a redaction helper.",
                              [e.evidence_id], [], ["Redaction helper behaviour itself was not verified"]))
        elif any(l.startswith("personal_data_field:") for l in labels):
            out.append(Result(f"log call {where}", POTENTIAL_ISSUE, "medium",
                              f"Log call includes personal-data-labelled values: {', '.join(labels)}.", [e.evidence_id]))
        else:
            out.append(Result(f"log call {where}", POTENTIAL_ISSUE, "low",
                              f"Log call includes content that may contain personal data: {', '.join(labels)}.", [e.evidence_id],
                              [], ["Free-text prompts and model output may contain personal data"]))
    if not out:
        incomplete = bool(ctx.col.parse_errors) or ctx.col.walk.truncated or any(
            p.endswith(".py") for p in ctx.col.walk.skipped_large + ctx.col.walk.skipped_binary)
        if incomplete:
            return [Result("application logs", NEEDS_EVIDENCE, "low",
                           "No relevant log call was found, but Python analysis was incomplete.", [],
                           ["Analyse Python files skipped due to parsing errors or scan limits"],
                           ["Absence-based passes require complete supported Python coverage."])]
        out.append(Result("application logs", PASSED, "low",
                          "No log call with personal-data-labelled, prompt or model-output values was found in analysed Python files.",
                          [], [], ["Absence of a detected pattern is limited to supported, intra-function analysis"]))
    return out


def retention_defined(ctx: Ctx, params: Dict[str, Any]) -> List[Result]:
    out = []
    rs = ctx.col.by_kind("retention_setting")
    dests = ctx.pd_destinations()
    if not dests:
        return [Result("stores", NOT_EVALUATED, "low", "No store or provider with personal data established.")]
    for n in dests:
        ev = ctx.edge_evidence(n["id"])
        pd = ctx.pd_of(n["id"])
        t = n["type"]
        if t in ("unknown_destination", "remote_access"):
            continue
        if t == "vector_store":
            store = n["id"].split(":", 1)[1]
            hits = [e for e in rs if e.attributes.get("target") == "vector_store" and e.attributes.get("store") == store]
            if hits:
                out.append(Result(n["label"], PASSED, "medium", "Time-based purge of the store is implemented in code.",
                                  ev + [h.evidence_id for h in hits], [],
                                  ["The purge function is assumed to run on a schedule (scheduler not analysed)"]))
                continue
        elif t == "log_store":
            local = [e for e in rs if e.attributes.get("target") == "local_logs" and e.attributes.get("bounded")]
            cloud = [e for e in rs if e.attributes.get("target") == "cloud_logs" and e.attributes.get("bounded")]
            if local and n["id"] != "logs:stdout":
                out.append(Result(n["label"], PASSED, "medium", "Bounded log rotation is configured in code.",
                                  ev + [e.evidence_id for e in local], [],
                                  ["Log shipping to central systems not analysed"]))
                continue
            if cloud:
                out.append(Result(n["label"], PASSED, "low", "A bounded log-group retention is declared in Terraform.",
                                  ev + [e.evidence_id for e in cloud], [],
                                  ["Application logs are assumed to go to that log group (not verified)",
                                   "Declared IaC, not verified deployed state"]))
                continue
        elif t == "iac_store":
            name = n["id"].rsplit(":", 1)[1]
            hits = [e for e in rs if e.attributes.get("target") == f"s3:{name}" and e.attributes.get("bounded") is True
                    and e.attributes.get("coverage") == "whole_bucket"]
            if hits:
                out.append(Result(n["label"], PASSED, "low", "Lifecycle expiration declared in Terraform.",
                                  ev + [h.evidence_id for h in hits], [], ["Declared IaC, not verified deployed state"]))
                continue
        elif t in ("model_provider", "external_service", "declared_provider"):
            store_ev = [e.evidence_id for e in rs if e.attributes.get("target") == "provider_request"]
            r = _doc_result(ctx, n["label"], ctx.doc("provider_retention_terms", n["label"]), ev + store_ev,
                            f"Provider retention terms for {n['label']}", pd)
            if store_ev:
                r.assumptions.append("A request-level 'store' setting was observed; it does not establish provider-wide "
                                     "retention or zero-data-retention terms.")
            out.append(r)
            continue
        out.append(_doc_result(ctx, n["label"], ctx.doc("retention_schedule"), ev,
                               f"Retention period or purge mechanism for {n['label']}", pd))
    return out


def deletion_supported(ctx: Ctx, params: Dict[str, Any]) -> List[Result]:
    out = []
    stores = [n for n in ctx.pd_destinations() if n["type"] in ("vector_store", "iac_store")]
    dels = ctx.col.by_kind("vector_store_delete")
    if not stores:
        out.append(Result("stores", NOT_EVALUATED, "low", "No store with personal data established in analysed code."))
    for n in stores:
        ev = ctx.edge_evidence(n["id"])
        if n["type"] == "vector_store":
            store = n["id"].split(":", 1)[1]
            mine = [d for d in dels if d.attributes.get("store") == store]
            subj = [d for d in mine if d.attributes.get("by_subject")]
            if subj:
                out.append(Result(n["label"], PASSED, "medium", "A subject-scoped delete on this store exists in code.",
                                  ev + [d.evidence_id for d in subj], [],
                                  ["Backups, replicas and provider-side copies not covered",
                                   "Request intake, identity verification and authorisation not analysed"]))
                continue
            if mine:
                out.append(Result(n["label"], NEEDS_EVIDENCE, "low", "Deletes exist but none is scoped to a data subject.",
                                  ev + [d.evidence_id for d in mine], ["How a single person's data is located and deleted"]))
                continue
        doc = ctx.doc("deletion_procedure")
        if doc is not None and doc.attributes["status"] == "present":
            out.append(Result(n["label"], PASSED, "low", "A deletion procedure is declared.", ev + [doc.evidence_id], [],
                              [DOC_ASSUMPTION], doc_based=True))
        elif n["type"] == "vector_store":
            out.append(Result(n["label"], POTENTIAL_ISSUE, "low",
                              "Personal data is written to this store but no delete call was found in analysed code.",
                              ev, ["Deletion path outside analysed code, if any"],
                              ["Deletion may exist in code or tooling not analysed"]))
        else:
            out.append(Result(n["label"], NEEDS_EVIDENCE, "low", "Deletion path for declared infrastructure is unknown.",
                              ev, ["Deletion procedure for " + n["label"]]))
    if params.get("propagate_to_providers"):
        for n in ctx.nodes_of("model_provider", "external_service", "declared_provider"):
            pd = ctx.pd_of(n["id"])
            if pd not in (PD_ESTABLISHED, PD_POSSIBLE):
                continue
            doc = ctx.doc("deletion_procedure")
            covers = doc is not None and doc.attributes["status"] == "present" and \
                doc.attributes["attributes"].get("notifies_providers") is True
            if covers:
                out.append(Result(f"deletion notice to {n['label']}", PASSED, "low",
                                  "Deletion procedure declared to notify providers.", ctx.edge_evidence(n["id"]) + [doc.evidence_id],
                                  [], [DOC_ASSUMPTION], doc_based=True))
            else:
                out.append(Result(f"deletion notice to {n['label']}", NEEDS_EVIDENCE, "low",
                                  "No evidence that deletion requests are passed to this provider.",
                                  ctx.edge_evidence(n["id"]),
                                  ["Process for notifying the provider of deletion requests (documents[] deletion_procedure with attributes.notifies_providers)"]))
    return out


def document_required(ctx: Ctx, params: Dict[str, Any]) -> List[Result]:
    dests = ctx.pd_destinations()
    external = [n for n in dests if n["type"] in ("model_provider", "external_service", "declared_provider", "unknown_destination")]
    outside = [n for n in dests if ctx.location_status(n) == "outside"]
    if not dests:
        return [Result(params["doc_type"], NOT_EVALUATED, "low", "No destination with personal data established.")]
    if not external and not outside:
        unknown = [n for n in dests if ctx.location_status(n) == "unknown"]
        if unknown:
            return [Result(params["doc_type"], NEEDS_EVIDENCE, "low", "Trigger depends on unknown locations.", [],
                           [f"Processing countries of {n['label']}" for n in unknown])]
        return [Result(params["doc_type"], NOT_APPLICABLE, "low", "No external provider or outside destination found.",
                       [], [], [], DOES_NOT_APPLY)]
    ev = sorted({x for n in external + outside for x in ctx.edge_evidence(n["id"])})
    return [_doc_result(ctx, "impact assessment", ctx.doc(params["doc_type"]), ev, "Impact assessment", PD_ESTABLISHED)]


EVALUATORS: Dict[str, Callable[[Ctx, Dict[str, Any]], List[Result]]] = {
    "provider_agreement": provider_agreement,
    "separate_consent": separate_consent,
    "transfer_mechanism": transfer_mechanism,
    "notice_discloses": notice_discloses,
    "log_minimization": log_minimization,
    "retention_defined": retention_defined,
    "deletion_supported": deletion_supported,
    "document_required": document_required,
}
