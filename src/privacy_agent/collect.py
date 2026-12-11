"""Evidence collection: run local scanners and convert declarations/documents into evidence."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from .models import Evidence
from .safety import ScanLimits, WalkReport, iter_files, is_within, resolve_root
from .scanners import manifests, pii, python_ai, repo, secrets, terraform


@dataclass
class Collection:
    root: str
    evidence: List[Evidence] = field(default_factory=list)
    walk: WalkReport = field(default_factory=WalkReport)
    python_files: int = 0
    python_files_discovered: int = 0
    terraform_files: int = 0
    parse_errors: List[str] = field(default_factory=list)
    git_history: Dict[str, Any] = field(default_factory=lambda: {"status": "disabled"})

    def by_kind(self, *kinds: str) -> List[Evidence]:
        return [e for e in self.evidence if e.kind in kinds]

    def get(self, evidence_id: str) -> Optional[Evidence]:
        for e in self.evidence:
            if e.evidence_id == evidence_id:
                return e
        return None


def collect(root: str, scope: Dict[str, Any], limits: Optional[ScanLimits] = None,
            excludes: Optional[List[str]] = None, git_history: int = 0) -> Collection:
    root = resolve_root(root)
    col = Collection(root=root)
    ai = python_ai.PythonAIScanner()
    tf = terraform.TerraformScanner()
    seen = set()

    def add(items):
        for e in items:
            if e.evidence_id not in seen:
                seen.add(e.evidence_id)
                col.evidence.append(e)

    seen_paths: List[str] = []
    for rel, text in iter_files(root, limits=limits, excludes=excludes, report=col.walk):
        seen_paths.append(rel)
        if rel.endswith(".py"):
            col.python_files_discovered += 1
            add(ai.scan(rel, text))
            if rel not in ai.parse_errors:
                col.python_files += 1
        if rel.endswith(".tf"):
            col.terraform_files += 1
            tf.add_file(rel, text)
        add(manifests.scan_file(rel, text))
        add(pii.scan_file(rel, text))
        add(secrets.scan_file(rel, text))
    add(tf.finish())
    all_paths = seen_paths + col.walk.skipped_binary + col.walk.skipped_large
    add(repo.dump_files(all_paths))
    add(repo.governance_candidates(all_paths))
    add(repo.env_ignore_status(root, col.walk.skipped_sensitive))
    max_bytes = (limits or ScanLimits()).max_file_bytes * 10
    for rel in col.walk.skipped_binary:
        if rel.lower().endswith(".xlsx"):
            text = repo.read_xlsx_text(os.path.join(root, rel), max_bytes)
            if text:
                add(pii.scan_file(rel, text))
    if git_history:
        ev, col.git_history = repo.scan_git_history(root, git_history, excludes)
        add(ev)
    col.parse_errors = ai.parse_errors + tf.parse_errors
    for rel in col.walk.skipped_sensitive:
        add([Evidence(kind="sensitive_file_present", origin="static_scan", basis="observed", confidence="high",
                      summary=f"Credential-like file present and not opened: {rel}",
                      location={"path": rel}, attributes={"opened": False})])
    add(declaration_evidence(scope, root))
    return col


def declaration_evidence(scope: Dict[str, Any], root: str) -> List[Evidence]:
    out: List[Evidence] = []
    for i, p in enumerate(scope.get("providers", []) or []):
        out.append(Evidence(
            kind="declared_provider", origin="declaration", basis="declared", confidence="medium",
            summary=f"Declared provider {p['name']} (role: {p.get('role', 'unknown')}; processing countries: "
                    f"{', '.join(p['processing_countries']) if p.get('processing_countries') else 'not declared'})",
            location={"declaration": f"providers[{i}]"},
            attributes={"name": p["name"], "aliases": p.get("aliases", []), "role": p.get("role", "unknown"),
                        "processing_countries": p.get("processing_countries"),
                        "receives_data_categories": p.get("receives_data_categories"),
                        "service": p.get("service")},
        ))
    for i, s in enumerate(scope.get("data_stores", []) or []):
        out.append(Evidence(
            kind="declared_store", origin="declaration", basis="declared", confidence="medium",
            summary=f"Declared data store {s['name']}", location={"declaration": f"data_stores[{i}]"},
            attributes={"name": s["name"], "match": s.get("match", s["name"]),
                        "processing_countries": s.get("processing_countries"),
                        "contains_data_categories": s.get("contains_data_categories")},
        ))
    for i, d in enumerate(scope.get("documents", []) or []):
        path = d.get("path")
        located = False
        if path and d.get("status") == "present":
            full = path if os.path.isabs(path) else os.path.join(root, path)
            # existence check only; document content is not parsed or legally reviewed
            located = os.path.isfile(full) and (os.path.isabs(path) or is_within(root, full))
        out.append(Evidence(
            kind="document", origin="document" if located else "declaration",
            basis="document" if located else "declared", confidence="medium" if located else "low",
            summary=(f"Document '{d['id']}' ({d['type']}) declared {d.get('status', 'unknown')}"
                     + ("; file located (content not reviewed by the tool)" if located else "")),
            location={"document": d["id"], "path": path if located else None, "declaration": f"documents[{i}]"},
            attributes={"doc_id": d["id"], "type": d["type"], "status": d.get("status", "unknown"),
                        "providers": d.get("applies_to_providers", ["*"]),
                        "jurisdictions": d.get("jurisdictions", ["*"]),
                        "attributes": d.get("attributes", {}), "located": located},
        ))
    return out
