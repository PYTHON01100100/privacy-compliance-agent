"""Shared evidence and finding schema.

Technical facts (Evidence) are kept separate from jurisdiction-specific
interpretations (Finding). The same Evidence objects are referenced by findings
from every jurisdiction pack.
"""
from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional

SCHEMA_VERSION = "1"

# Finding outcomes (exact strings are part of the public JSON contract).
PASSED = "Check passed"
POTENTIAL_ISSUE = "Potential issue"
NEEDS_EVIDENCE = "Needs evidence"
NOT_APPLICABLE = "Not applicable"
NOT_EVALUATED = "Not evaluated"
OUTCOMES = (PASSED, POTENTIAL_ISSUE, NEEDS_EVIDENCE, NOT_APPLICABLE, NOT_EVALUATED)

# Applicability is tracked separately from outcome. "unknown" never collapses
# into "not_applicable".
APPLIES = "applies"
DOES_NOT_APPLY = "does_not_apply"
UNKNOWN = "unknown"
APPLICABILITY = (APPLIES, DOES_NOT_APPLY, UNKNOWN)

SEVERITIES = ("info", "low", "medium", "high", "critical")
CONFIDENCES = ("low", "medium", "high")

# Where a piece of evidence came from.
ORIGINS = ("static_scan", "configuration", "document", "declaration", "runtime_observation")
# How it is known. "observed" = read directly from the input; "inferred" = derived
# by analysis; "declared" = stated by the user; "document" = a supplied document
# says so (content not legally reviewed by the tool).
BASES = ("observed", "inferred", "declared", "document")

# What kind of statement a rule or recommendation is.
RULE_CATEGORIES = (
    "legal_requirement",
    "sector_control",
    "provider_commitment",
    "engineering_recommendation",
)

# Source-review status for legal sources and rules.
#   unverified              - not checked against an official text by this project
#   provision_text_checked  - provision location and gist checked against an official
#                             text (machine-assisted); NOT a legal review
#   legal_reviewed          - reviewed by a qualified person (none yet)
REVIEW_STATUSES = ("unverified", "provision_text_checked", "legal_reviewed")


def stable_id(prefix: str, *parts: Any) -> str:
    h = hashlib.sha256("|".join(str(p) for p in parts).encode("utf-8")).hexdigest()[:12]
    return f"{prefix}-{h}"


def severity_rank(s: str) -> int:
    return SEVERITIES.index(s) if s in SEVERITIES else 0


def confidence_rank(c: str) -> int:
    return CONFIDENCES.index(c) if c in CONFIDENCES else 0


@dataclass
class Evidence:
    kind: str                     # e.g. model_call, pii_match, log_sink, declared_provider
    origin: str                   # one of ORIGINS
    basis: str                    # one of BASES
    confidence: str               # one of CONFIDENCES
    summary: str                  # masked, human-readable
    location: Dict[str, Any] = field(default_factory=dict)   # path/line, config_path, document, declaration
    attributes: Dict[str, Any] = field(default_factory=dict)  # masked structured detail
    evidence_id: str = ""

    def __post_init__(self) -> None:
        if self.origin not in ORIGINS:
            raise ValueError(f"invalid evidence origin: {self.origin}")
        if self.basis not in BASES:
            raise ValueError(f"invalid evidence basis: {self.basis}")
        if self.confidence not in CONFIDENCES:
            raise ValueError(f"invalid confidence: {self.confidence}")
        if not self.evidence_id:
            loc = self.location
            self.evidence_id = stable_id(
                "E", self.kind, loc.get("path"), loc.get("line"), loc.get("config_path"),
                loc.get("document"), loc.get("declaration"), self.summary,
            )

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class SourceRef:
    source_id: str
    title: str
    provision: str
    url: Optional[str]
    review_status: str
    reviewed_on: Optional[str]


@dataclass
class Finding:
    finding_id: str
    rule_id: str
    pack_id: str
    rule_version: str
    topic: str
    control: str
    category: str
    title: str
    subject: str                  # what the finding is about (provider, data store, ...)
    applicability: str            # one of APPLICABILITY
    applicability_rationale: str
    outcome: str                  # one of OUTCOMES
    severity: str
    confidence: str
    human_review_required: bool
    rationale: str
    evidence_ids: List[str] = field(default_factory=list)
    missing_evidence: List[str] = field(default_factory=list)
    assumptions: List[str] = field(default_factory=list)
    recommendation: str = ""
    recommendation_category: str = "engineering_recommendation"
    source_refs: List[Dict[str, Any]] = field(default_factory=list)
    rule_review_status: str = "unverified"
    limitations: List[str] = field(default_factory=list)
    # When pack applicability is unknown, the outcome is "Needs evidence" and the
    # technical result that would hold if the pack applies is kept here.
    outcome_if_applicable: Optional[str] = None
    generated_by: str = "deterministic"  # never "model" for core findings

    def __post_init__(self) -> None:
        if self.outcome not in OUTCOMES:
            raise ValueError(f"invalid outcome: {self.outcome}")
        if self.applicability not in APPLICABILITY:
            raise ValueError(f"invalid applicability: {self.applicability}")
        if self.severity not in SEVERITIES:
            raise ValueError(f"invalid severity: {self.severity}")
        if self.confidence not in CONFIDENCES:
            raise ValueError(f"invalid confidence: {self.confidence}")
        # Unknown applicability can never be reported as "Not applicable".
        if self.applicability == UNKNOWN and self.outcome == NOT_APPLICABLE:
            raise ValueError("unknown applicability cannot produce 'Not applicable'")

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)
