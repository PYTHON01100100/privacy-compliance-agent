"""Limited data-flow inventory built from collected evidence and declarations.

Edges carry two separate facts: whether the *path* was observed in code/config,
and whether *personal data* on that path is inferred, declared or not established.
Unsupported paths (backups, support access, provider subprocessors) are listed as
explicit gaps instead of being guessed.
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

from .collect import Collection
from .models import stable_id
from .packs import load_regions
from .scope import declared_categories

PD_ESTABLISHED = "established"
PD_POSSIBLE = "possible"
PD_NOT_ESTABLISHED = "not_established"
PD_DECLARED_NONE = "declared_none"


def _pd_status(labels: List[str], declared: Optional[List[str]]) -> str:
    if declared:
        return PD_ESTABLISHED
    if any(l.startswith("personal_data_field:") for l in labels):
        return PD_ESTABLISHED
    if any(l in ("free_text_user_input", "retrieved_context", "prompt_content") for l in labels):
        return PD_POSSIBLE
    if declared is not None and declared == []:
        return PD_DECLARED_NONE
    return PD_NOT_ESTABLISHED


def _match_provider(name: str, declared: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    low = name.lower()
    for d in declared:
        keys = [d["name"]] + list(d.get("aliases") or [])
        if any(k.lower() == low or k.lower() in low for k in keys):
            return d
    return None


def build_flows(col: Collection, scope: Dict[str, Any]) -> Dict[str, Any]:
    regions = load_regions()["aws"]["regions"]
    nodes: Dict[str, Dict[str, Any]] = {}
    edges: List[Dict[str, Any]] = []
    gaps: List[str] = []
    declared_providers = [e.attributes for e in col.by_kind("declared_provider")]
    declared_stores = [e for e in col.by_kind("declared_store")]
    dep = scope.get("deployment", {}) or {}
    iac_regions = [e for e in col.by_kind("iac_region") if e.attributes.get("country")]
    app_countries = dep.get("hosting_countries")
    app_basis = "declared" if app_countries else None
    app_ev: List[str] = []
    if not app_countries and iac_regions:
        app_countries = sorted({e.attributes["country"] for e in iac_regions if not e.attributes.get("alias")}) or None
        app_basis = "declared_iac" if app_countries else None
        app_ev = [e.evidence_id for e in iac_regions]

    def node(nid, label, ntype, countries=None, basis=None, evidence=None, **extra):
        n = nodes.setdefault(nid, {"id": nid, "label": label, "type": ntype, "countries": countries,
                                   "location_basis": basis or ("unknown" if countries is None else "declared"),
                                   "evidence_ids": [], **extra})
        for e in evidence or []:
            if e not in n["evidence_ids"]:
                n["evidence_ids"].append(e)
        return n

    def edge(src, dst, kind, path_status, labels, pd, evidence, note=""):
        eid = stable_id("FL", src, dst, kind)
        for e in edges:
            if e["edge_id"] == eid:
                e["data_labels"] = sorted(set(e["data_labels"]) | set(labels))
                e["evidence_ids"] = sorted(set(e["evidence_ids"]) | set(evidence))
                order = [PD_DECLARED_NONE, PD_NOT_ESTABLISHED, PD_POSSIBLE, PD_ESTABLISHED]
                if order.index(pd) > order.index(e["personal_data"]):
                    e["personal_data"] = pd
                return e
        e = {"edge_id": eid, "from": src, "to": dst, "kind": kind, "path_status": path_status,
             "personal_data": pd, "data_labels": sorted(set(labels)), "evidence_ids": sorted(set(evidence)),
             "note": note}
        edges.append(e)
        return e

    def provider_node_id(provider: str, client=None) -> str:
        """Keep independently configured clients distinct when their location differs."""
        base = "provider:" + re.sub(r"[^a-z0-9]+", "-", provider.lower()).strip("-")
        region = client.attributes.get("region") if client is not None else None
        return base + (":" + re.sub(r"[^a-z0-9-]+", "-", region.lower()) if isinstance(region, str) and region else "")

    subjects = sorted({s for a in scope.get("processing_activities", []) or [] for s in a.get("data_subjects", []) or []})
    node("subject", "Data subjects: " + (", ".join(subjects) if subjects else "end users (not declared)"), "data_subject")
    node("app", "Application (scanned code)", "application", app_countries, app_basis, app_ev)
    cats = declared_categories(scope)
    collected_labels = sorted({l for e in col.by_kind("model_call", "log_sink", "vector_store_write")
                               for l in e.attributes.get("data_labels", []) if l.startswith("personal_data_field:")})
    edge("subject", "app", "collection", "declared" if cats else "inferred",
         collected_labels + [f"declared:{c}" for c in cats],
         PD_ESTABLISHED if (cats or collected_labels) else PD_POSSIBLE,
         [], "Collection point inferred from personal-data-labelled names in code" if not cats else
         "Data categories declared in scope profile")

    # model providers
    for e in col.by_kind("model_call"):
        prov = e.attributes["provider"]
        client = col.get(e.attributes.get("client_evidence_id") or "")
        nid = provider_node_id(prov, client)
        decl = _match_provider(prov, declared_providers)
        countries, basis, evs = None, None, [e.evidence_id]
        if client is not None:
            evs.append(client.evidence_id)
            reg = client.attributes.get("region")
            if reg and reg in regions:
                countries, basis = [regions[reg]["country"]], "observed_config"
        if countries is None and decl and decl.get("processing_countries"):
            countries, basis = decl["processing_countries"], "declared"
        label = prov + (f" (configured region {client.attributes['region']})" if client and client.attributes.get("region") else "")
        n = node(nid, label, "model_provider", countries, basis, evs,
                 role=(decl or {}).get("role", "unknown"), declared=bool(decl),
                 custom_endpoint=bool(client and client.attributes.get("custom_endpoint")))
        if n["countries"] is None and countries:
            n["countries"], n["location_basis"] = countries, basis
        declared_cats = decl.get("receives_data_categories") if decl else None
        labels = e.attributes.get("data_labels", [])
        edge("app", nid, "inference", "observed", labels, _pd_status(labels, declared_cats), [e.evidence_id],
             "Model API call observed in code; data content inferred from variable names")
        if "retrieved_context" in labels:
            for w in col.by_kind("vector_store_write"):
                sid = "store:" + w.attributes["store"]
                node(sid, f"Vector store ({w.attributes['store']})", "vector_store")
                edge(sid, nid, "retrieval_into_prompt", "inferred", ["retrieved_context"] + w.attributes.get("data_labels", []),
                     _pd_status(w.attributes.get("data_labels", []), None), [e.evidence_id, w.evidence_id],
                     "Retrieved documents are sent in the prompt; indexed content determines what is disclosed")
    # non-LLM third-party services (analytics, error tracking, messaging)
    for e in col.by_kind("service_call"):
        prov = e.attributes["provider"]
        nid = "provider:" + re.sub(r"[^a-z0-9]+", "-", prov.lower()).strip("-")
        decl = _match_provider(prov, declared_providers)
        countries = decl.get("processing_countries") if decl else None
        n = node(nid, prov, "external_service", countries, "declared" if countries else None, [e.evidence_id],
                 role=(decl or {}).get("role", "unknown"), declared=bool(decl), category=e.attributes["category"])
        labels = e.attributes.get("data_labels", [])
        declared_cats = decl.get("receives_data_categories") if decl else None
        edge("app", nid, "telemetry" if e.attributes["category"] in ("analytics", "error tracking") else "disclosure",
             "observed", labels, _pd_status(labels, declared_cats), [e.evidence_id],
             f"{e.attributes['category']} SDK call observed; data content inferred from variable names")
    # declared providers without observed calls
    for d in col.by_kind("declared_provider"):
        a = d.attributes
        if not any(n.get("declared") and _match_provider(n["label"], [a]) for n in nodes.values()) and \
                not any(_match_provider(n["label"], [a]) for n in nodes.values() if n["type"] in ("model_provider", "external_service")):
            nid = "provider:" + re.sub(r"[^a-z0-9]+", "-", a["name"].lower()).strip("-")
            node(nid, a["name"], "declared_provider", a.get("processing_countries"),
                 "declared" if a.get("processing_countries") else None, [d.evidence_id], role=a.get("role", "unknown"),
                 declared=True)
            edge("app", nid, "disclosure", "declared", [f"declared:{c}" for c in a.get("receives_data_categories") or []],
                 _pd_status([], a.get("receives_data_categories")), [d.evidence_id], "Declared in scope; no call observed")
    # vector stores
    vs_hosting = [e for e in col.by_kind("vector_store")]
    for w in col.by_kind("vector_store_write"):
        store = w.attributes["store"]
        sid = "store:" + store
        decl = next((s for s in declared_stores if s.attributes["match"].lower() in store.lower()), None)
        countries, basis, evs = None, None, [w.evidence_id] + [v.evidence_id for v in vs_hosting]
        local = any(v.attributes.get("location_known") for v in vs_hosting)
        if decl and decl.attributes.get("processing_countries"):
            countries, basis = decl.attributes["processing_countries"], "declared"
            evs.append(decl.evidence_id)
        elif local and app_countries:
            countries, basis = app_countries, "same_as_application"
        n = node(sid, f"Vector store ({store})", "vector_store", countries, basis, evs,
                 hosting=", ".join(sorted({v.attributes.get("hosting", "") for v in vs_hosting})) or "unknown")
        if n["countries"] is None and countries:
            n["countries"], n["location_basis"] = countries, basis
        cats_decl = decl.attributes.get("contains_data_categories") if decl else None
        edge("app", sid, "storage", "observed", w.attributes.get("data_labels", []),
             _pd_status(w.attributes.get("data_labels", []), cats_decl), [w.evidence_id])
    # logs
    for e in col.by_kind("log_sink"):
        sink = e.attributes["sink"]
        nid = "logs:stdout" if sink == "print/stdout" else "logs:application"
        node(nid, "Application logs" + (" (stdout)" if sink == "print/stdout" else ""), "log_store",
             app_countries if app_countries else None, "same_as_application" if app_countries else None)
        edge("app", nid, "logging", "observed", e.attributes.get("data_labels", []),
             _pd_status(e.attributes.get("data_labels", []), None) if not e.attributes.get("sanitized") else PD_NOT_ESTABLISHED,
             [e.evidence_id])
    # Direct HTTP calls are as much an observed disclosure as SDK calls.  Known
    # hosts reuse provider rules; unknown hosts remain explicitly unknown.
    for e in col.by_kind("outbound_http"):
        host = e.attributes.get("host")
        provider = e.attributes.get("provider")
        labels = e.attributes.get("data_labels", [])
        if provider:
            nid = provider_node_id(provider)
            decl = _match_provider(provider, declared_providers)
            countries = decl.get("processing_countries") if decl else None
            node(nid, provider, "model_provider", countries, "declared" if countries else None, [e.evidence_id],
                 role=(decl or {}).get("role", "unknown"), declared=bool(decl), direct_http=True)
            edge("app", nid, "disclosure", "observed", labels, _pd_status(labels, decl.get("receives_data_categories") if decl else None),
                 [e.evidence_id], "Direct HTTP call to a known provider endpoint observed in code")
            continue
        nid = "external:" + (host or "unknown")
        node(nid, f"External endpoint {host or '(not literal)'}", "unknown_destination", None, None, [e.evidence_id])
        edge("app", nid, "disclosure", "observed", labels, _pd_status(labels, None), [e.evidence_id],
             "Destination owner and location unknown")
    # IaC stores (declared infrastructure)
    for e in col.by_kind("iac_store"):
        a = e.attributes
        nid = f"iac:{a['resource_type']}:{a['name']}"
        decl = next((s for s in declared_stores if s.attributes["match"].lower() in a["name"].lower()), None)
        node(nid, f"{a['resource_type']} '{a['name']}' (declared in IaC)", "iac_store",
             [a["country"]] if a.get("country") else None, "declared_iac" if a.get("country") else None,
             [e.evidence_id] + ([decl.evidence_id] if decl else []))
        cats_decl = decl.attributes.get("contains_data_categories") if decl else None
        edge("app", nid, "storage", "declared_iac", [f"declared:{c}" for c in cats_decl or []],
             _pd_status([], cats_decl), [e.evidence_id], "Declared infrastructure; contents and deployed state not verified")

    gaps += [
        "Backups and replicas: not analysed unless declared in Terraform (deployed state never verified).",
        "Provider subprocessors and onward transfers: not visible in code; require provider documentation.",
        "Support / administrator remote access: not analysed; declare in deployment.remote_access_from_countries.",
        "Provider-side retention (including abuse monitoring): not visible in code; requires provider terms.",
        "Cross-module and dynamic data paths: analysis is intra-function and name-based.",
    ]
    if any(n["countries"] is None for n in nodes.values() if n["type"] not in ("data_subject",)):
        gaps.append("Some destinations have unknown processing locations (see nodes with countries = null).")
    if dep.get("remote_access_from_countries"):
        node("remote_access", "Remote/support access", "remote_access", dep["remote_access_from_countries"], "declared")
        edge("app", "remote_access", "support_access", "declared", [], PD_POSSIBLE, [], "Declared remote access")
    return {"nodes": list(nodes.values()), "edges": edges, "gaps": gaps}


def mermaid(flows: Dict[str, Any]) -> str:
    ids = {n["id"]: f"N{i}" for i, n in enumerate(flows["nodes"])}
    lines = ["flowchart LR"]
    for n in flows["nodes"]:
        loc = ", ".join(n["countries"]) if n["countries"] else "location unknown"
        label = f"{n['label']}<br/>{loc} ({n['location_basis']})".replace('"', "'")
        lines.append(f'  {ids[n["id"]]}["{label}"]')
    for e in flows["edges"]:
        arrow = "-->" if e["path_status"] == "observed" else "-.->"
        pd = {"established": "PD inferred/declared", "possible": "PD possible", "not_established": "PD not established",
              "declared_none": "no PD declared"}[e["personal_data"]]
        lines.append(f'  {ids[e["from"]]} {arrow}|"{e["kind"]}: {pd}"| {ids[e["to"]]}')
    return "\n".join(lines)
