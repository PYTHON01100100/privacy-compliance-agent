# Product Vision, Ideas & Priorities

## Vision

`privacy-compliance-agent` aims to evaluate the same software product across multiple privacy jurisdictions, starting with the **European Union, US/California, China, and Saudi Arabia**.

The tool will combine technical evidence, deployment context, and supporting documents to explain applicable requirements, shared controls, jurisdiction-specific differences, potential conflicts, and missing evidence.

**Core question:**

> What needs to change in this product to support the selected markets, and what evidence supports each recommendation?

The global comparison tool is the main project. A separate Saudi-focused proof of concept can contribute reusable scanners, test cases, and lessons to its Saudi jurisdiction pack.

> **Roadmap status:** Statuses below reflect version 0.1.0 and are marked implemented only where the stated acceptance criteria were met on synthetic fixtures. A jurisdiction being included does not mean comprehensive coverage or verified legal compliance.

## Priority Guide

| Priority | Meaning | Delivery target |
| --- | --- | --- |
| **P0 — Foundation** | Required for trustworthy findings and meaningful comparisons | Build first |
| **P1 — Initial Product** | Required for the first useful end-to-end release | Build after the foundation works |
| **P2 — Integrations & Workflow** | Makes the working product easier to adopt and maintain | Build after initial validation |
| **P3 — Expansion** | Adds breadth, convenience, or advanced automation | Build after the core is reliable |

Priorities describe build order, not the importance of a legal requirement. Only change an item's status when its acceptance criteria have been met.

## Priority Overview

| # | Idea | Priority | Status |
| --- | --- | --- | --- |
| 1 | Applicability & Scoping Engine | **P0** | Implemented |
| 2 | Evidence Model & Versioned Jurisdiction Packs | **P0** | Partially implemented (GDPR sources unverified) |
| 3 | Audit Data Protection | **P0** | Implemented |
| 4 | Evaluation & Benchmark Fixtures | **P0** | Implemented (synthetic fixtures only) |
| 5 | Multi-Jurisdiction Requirements & Conflict Matrix | **P1** | Implemented (initial scope) |
| 6 | AI & LLM Privacy Checks | **P1** | Implemented (Python, initial scope) |
| 7 | Data Flow & Cross-Border Transfer Mapper | **P1** | Implemented (initial scope) |
| 8 | CLI, Reports & Agent Integration | **P1** | Implemented |
| 9 | Cloud Infrastructure Checks | **P2** | Initial subset implemented (Terraform/AWS) |
| 10 | CI/CD Privacy Gate & Change Tracking | **P2** | Implemented (CLI; example workflow not yet run on a CI service) |
| 11 | Reviewable Remediation Patches | **P2** | Implemented (one patch type) |
| 12 | Processing Inventory, Policy Drafts & DSR Assistance | **P3** | Implemented (drafts only) |
| 13 | Additional Jurisdictions & Interfaces | **P3** | Planned (blocked: no reviewed sources yet) |

## 1. Applicability & Scoping Engine

**Priority: P0 — Foundation**  
**Status: Implemented** — JSON scope profile (`privacy-agent scope init|validate|questions`); three-valued applicability; unknown facts become questions and `Needs evidence`.

Collect the context needed to decide which rules require evaluation before interpreting a code finding.

**Inputs:**

- Target markets and relevant establishments.
- Sector and customer type, including consumer, enterprise, government, and regulated use cases.
- Types of personal data, processing purposes, and relevant scale or thresholds.
- The organization's role for each processing activity.
- Providers, subprocessors, deployment locations, and known cross-border access.
- Existing contracts, policies, assessments, and configuration evidence.

**Output:** A reusable scope profile with applicability decisions, reasons, assumptions, and unanswered questions.

**Done when:** A user can save and reuse a scope profile, and missing context produces an explicit question or `Needs evidence` outcome.

## 2. Evidence Model & Versioned Jurisdiction Packs

**Priority: P0 — Foundation**  
**Status: Partially implemented** — shared evidence/finding schema and four validated, versioned packs work. The criterion "cites reviewed sources" is met for the California, China and Saudi packs (provision text checked against official texts on 2026-12-11; not a legal review) but **not for the EU pack**: the official GDPR text could not be retrieved, so EU rules are marked `unverified`, carry that limitation in reports and are excluded from CI gating by default. The Saudi transfer rule also cites the unreviewed Transfer Regulation.

Separate discovered technical facts from jurisdiction-specific interpretations. Reuse the same evidence across all selected packs.

**Each finding should include:**

- Stable finding ID and rule ID.
- File and line, configuration path, document reference, or user declaration.
- Evidence origin: static scan, runtime observation, configuration, document, or declaration.
- Whether the evidence is observed or inferred, and its confidence level.
- Applicable jurisdiction, requirement, and official source.
- Rule version, effective date where verified, and last-reviewed date.
- Applicability rationale, missing evidence, and recommended action.

**Finding outcomes:** `Check passed`, `Potential issue`, `Needs evidence`, `Not applicable`, and `Not evaluated`.

Track technical severity, confidence, and need for human review separately. `Check passed` applies only to the evaluated check and is not a compliance certification.

**Initial jurisdiction packs:**

| Pack | Initial coverage target |
| --- | --- |
| EU | Selected GDPR requirements and relevant ePrivacy checks |
| US/California | Selected CCPA/CPRA requirements; separate federal, state, and sector modules as coverage grows |
| China | Selected PIPL requirements and applicable cross-border transfer rules |
| Saudi Arabia | Selected PDPL requirements and implementing and transfer rules; separate sector and cybersecurity modules |

California coverage must not be presented as complete US coverage. Likewise, EU coverage must not imply coverage of every European jurisdiction. AI governance and cybersecurity frameworks should be separately labeled and scoped.

**Done when:** Each pack evaluates a small documented set of checks against common evidence, cites reviewed sources, and clearly exposes unsupported areas.

## 3. Audit Data Protection

**Priority: P0 — Foundation**  
**Status: Implemented** — local-only, no execution, bounded and symlink-safe walking, credential files not opened, masking in reports/CLI/errors; tested. No external model analysis exists yet. Limits: `docs/data-handling.md`.

Define how the tool handles the code, documents, and data it inspects.

- Provide a local scanner path that does not require an external LLM.
- Make external model analysis an explicit configuration choice, with clear disclosure of what may be transmitted.
- Limit scanned paths and exclude sensitive files by default where appropriate.
- Mask detected secrets and personal data in findings and reports.
- Minimize retained evidence and support deletion of temporary artifacts.
- Keep external document and repository content as untrusted input; prevent it from overriding audit instructions or authorizing actions.

**Done when:** Fixtures verify masking, configured exclusions, and that local scanning does not transmit content externally. Document remaining limits of masking and model-assisted review.

## 4. Evaluation & Benchmark Fixtures

**Priority: P0 — Foundation**  
**Status: Implemented (synthetic fixtures only)** — every implemented rule has positive, negative and insufficient-evidence cases (`tests/test_rule_matrix.py`). No precision/recall is claimed; see `docs/evaluation.md`.

Build synthetic fixtures alongside each scanner and rule. Include known issues, safe patterns, incomplete context, and non-applicable cases.

Measure precision, recall where ground truth is available, false positives, applicability outcomes, and runtime. Evaluate deterministic checks separately from model-generated interpretations.

**Done when:** Every implemented rule has meaningful positive, negative, and insufficient-evidence cases. Publish benchmark scope and measured limitations without inventing accuracy claims.

## 5. Multi-Jurisdiction Requirements & Conflict Matrix

**Priority: P1 — Initial Product**  
**Status: Implemented (initial scope)** — `examples/rag_app` produces a four-pack comparison with the five classifications; potential conflicts are raised only from declared retention obligations.  
**Depends on: 1, 2, 3, 4**

Compare one product and its evidence across the four initial jurisdiction packs.

**Classify comparison results as:**

- **Shared requirement:** A common engineering control can support multiple requirements.
- **Jurisdiction-specific requirement:** Additional work is needed for a particular scope.
- **Compatible difference:** Different requirements can be satisfied together.
- **Potential conflict:** Requirements may compete under the stated facts and require review.
- **Insufficient evidence:** The available information cannot support a conclusion.

Differences in opt-in and opt-out models must not automatically be labeled legal conflicts. Avoid a single global compliance score that hides coverage gaps.

**Illustrative report layout, not a legal assessment:**

| Topic | EU | US/California | China | Saudi Arabia |
| --- | --- | --- | --- | --- |
| External model processing | Evidence + scoped result | Evidence + scoped result | Evidence + scoped result | Evidence + scoped result |
| Retention and deletion | Evidence + scoped result | Evidence + scoped result | Evidence + scoped result | Evidence + scoped result |
| Cross-border transfers | Evidence + scoped result | Evidence + scoped result | Evidence + scoped result | Evidence + scoped result |

**Done when:** One fixture produces a four-pack comparison with traceable evidence, explicit scope, and clear unsupported or unknown results.

## 6. AI & LLM Privacy Checks

**Priority: P1 — Initial Product**  
**Status: Implemented (Python, initial scope)** — see `docs/supported-inputs.md` for supported SDKs and patterns.  
**Depends on: 1, 2, 3, 4**

Start with Python applications using external model APIs, then expand provider and language coverage.

**Initial checks:**

- Detect supported model client calls and known outbound endpoints.
- Identify potential personal data in prompts, uploaded files, RAG context, and logs where supported analysis can establish a path.
- Inspect visible masking, logging, retention, and deletion configuration.
- Record unknown destinations and incomplete data-flow analysis.
- Separate application settings from provider account settings and contractual commitments.

An external API call or a personal-data match alone is not proof of a violation. Zero-data-retention claims require supporting provider documentation and account or contract evidence where relevant; request headers alone are insufficient to establish the full commitment.

**Done when:** Supported fixtures produce evidence-backed findings, safe patterns avoid known false positives, and unresolvable settings remain `Needs evidence`.

## 7. Data Flow & Cross-Border Transfer Mapper

**Priority: P1 — Initial Product**  
**Status: Implemented (initial scope)** — Mermaid + JSON flow inventory with observed/inferred/declared paths and explicit gaps. China pathways and thresholds are asked, not evaluated.  
**Depends on: 1, 2, 6**

Create a common data-flow model from source code, configuration, infrastructure files, documents, and user declarations.

Distinguish collection, storage, inference, logs, backups, support access, and subprocessors. Keep inferred edges separate from confirmed observations.

Map transfer-related questions and missing safeguards against the selected jurisdiction packs. Location alone must not determine legality. For China, evaluate applicable transfer pathways, thresholds, and exemptions rather than assuming every transfer requires the same procedure.

**Output:** A Mermaid diagram, a machine-readable flow inventory, and scoped transfer findings with evidence gaps.

**Done when:** A sample application produces a traceable flow map, with uncertainty and missing contract or provider evidence visible in the report.

## 8. CLI, Reports & Agent Integration

**Priority: P1 — Initial Product**  
**Status: Implemented** — `privacy-agent audit` writes Markdown and JSON; `skills/privacy-audit/SKILL.md` calls the same CLI (not yet exercised in a live agent session).  
**Depends on: 5, 6, 7**

Expose a shared scanner and reporting core through a CLI and an agent skill. Keep deterministic collection and rule evaluation reusable outside an agent session.

**Report contents:**

- Scope, evaluated rule versions, and coverage summary.
- Four-jurisdiction comparison and data-flow map.
- Findings, masked evidence, missing inputs, and recommended actions.
- Explicit separation of completed checks, unassessed checks, and review requirements.

**Formats:** Markdown for review and JSON for integrations. Clearly label model-generated explanations.

**Done when:** A documented command audits the sample project and generates both formats, and the agent integration reuses the same findings.

## 9. Cloud Infrastructure Checks

**Priority: P2 — Integrations & Workflow**  
**Status: Initial subset implemented** — Terraform/AWS: provider region (geography checked against AWS documentation), S3 public access block/encryption/lifecycle, CloudWatch retention, RDS flags; always labelled declared, not deployed. Kubernetes, CloudFormation, Helm, OCI, Azure and GCP remain planned.  
**Depends on: 2, 7, 8**

Start with Terraform for AWS, then expand to Kubernetes, CloudFormation, Helm, OCI, Azure, and GCP.

Inspect region configuration, public access, encryption settings, key management, retention, logging, and relevant access controls. Identify whether evidence describes declared infrastructure or verified deployed state.

Validate provider region mappings. For example, AWS `me-central-1` is the UAE region, not Riyadh. Regional deployment, customer-managed keys, and a particular TLS setting must not be treated as universal proof of privacy compliance. Evaluate them against scoped requirements and organizational policies.

**Done when:** Supported configurations produce accurate evidence and findings without confusing geography, planned infrastructure, and runtime state.

## 10. CI/CD Privacy Gate & Change Tracking

**Priority: P2 — Integrations & Workflow**  
**Status: Implemented (CLI)** — `privacy-agent ci` / `baseline diff`: report-only default, configurable gate, suppressions with owner/reason/expiry, masked GitHub annotations; a simulated pull request is tested. `examples/ci/github-actions-privacy.yml` has not been run on GitHub Actions.  
**Depends on: 4, 8**

Run checks on pull requests, compare against a baseline, and report new or changed findings. Also distinguish product changes from rule-pack updates.

Make merge blocking configurable by rule, confidence, and severity. Start with report-only operation. Route ambiguous legal interpretations to review rather than automatically treating them as confirmed violations.

Support documented suppressions with an owner, reason, and expiry. Reports and CI annotations must mask personal data and secrets.

**Done when:** A sample pull request shows a meaningful change report and configured gating behaves predictably.

## 11. Reviewable Remediation Patches

**Priority: P2 — Integrations & Workflow**  
**Status: Implemented (one patch type)** — log-call redaction for log-minimisation findings; diff validated by re-parse and re-scan in a temporary copy, and checked with `git apply`. The project's own functional tests are not run by the tool.  
**Depends on: 4, 8**

Generate proposed patches tied to specific findings. Begin with narrow, testable changes such as log masking or explicitly configured retention settings.

Show the diff, expected effect, assumptions, and relevant checks before application. Keep infrastructure changes, deletion behavior, consent logic, and contract decisions subject to appropriate review.

**Done when:** A supported fixture can receive a reviewed patch and pass the relevant functional and privacy checks without exposing sensitive data.

## 12. Processing Inventory, Policy Drafts & DSR Assistance

**Priority: P3 — Expansion**  
**Status: Implemented (drafts only)** — `privacy-agent draft inventory|notice|dsr-plan`, tagged OBSERVED / DECLARED / CANDIDATE / OPEN and linked to evidence IDs. No export/deletion endpoint code is generated.  
**Depends on: 1, 2, 7, 8**

Use discovered providers and data flows to draft a processing inventory and suggest documentation updates.

Dependency manifests reveal candidate integrations, not proof that a processor is active or receiving data. Require confirmation and document evidence gaps before presenting the inventory as verified.

Draft privacy notice updates and data-subject-request implementation plans. Generated export or deletion scaffolding must account for identity verification, authorization, downstream systems, and applicable retention exceptions before production use.

**Done when:** Drafts link back to evidence and explicitly distinguish verified facts, assumptions, and unanswered questions.

## 13. Additional Jurisdictions & Interfaces

**Priority: P3 — Expansion**  
**Status: Planned** — blocked on reviewed official sources for UK and Australia, and on completing EU source verification. No dashboard or API: no validated workflow requires one yet.  
**Depends on: validated initial release**

- Add UK and Australian jurisdiction packs using reviewed official sources.
- Expand US state and sector-specific coverage as separate modules.
- Extend EU national and sector-specific checks where needed.
- Expand AI governance and cybersecurity modules with their own applicability logic.
- Add provider connectors, runtime checks, a dashboard, or an API when validated workflows justify them.

Every new pack should follow the same evidence schema, source-review process, and benchmark requirements. A dashboard is optional; it is not a dependency for the first release.

## Suggested Project Structure

The originally proposed structure is kept below for reference. The implementation uses a flatter layout: `src/privacy_agent/` (modules `scope`, `models`, `collect`, `scanners/`, `evaluators`, `comparison`, `report`, `cli`, `ci`, `patches`, `drafts`), one folder per jurisdiction in `src/privacy_agent/jurisdictions/<pack>/` (`pack.json` + generated review `README.md`), skills `skills/privacy-audit/` (comparison) and `skills/{eu,california,china,saudi}-audit/` (single jurisdiction), `examples/`, `tests/`, `docs/`.

```text
src/privacy_agent/
  scope/
  evidence/
  scanners/
  rules/
  comparison/
  reports/
  cli/
jurisdictions/
  eu/
  us_california/
  china/
  saudi_arabia/
skills/privacy-audit/
examples/
tests/fixtures/
docs/
```

## Build Order & Release Criteria

| Stage | Priorities | Deliverable | Exit criteria |
| --- | --- | --- | --- |
| Foundation | P0 | Scope schema, evidence model, local scanning protections, small rule packs, fixtures | Each initial pack has reviewed checks and meaningful tests; unknowns remain visible |
| First end-to-end release | P1 | Python AI sample, supported scanners, flow map, four-pack comparison, CLI and reports | A reproducible audit generates traceable Markdown and JSON results across all four packs |
| Developer workflow | P2 | Infrastructure coverage, CI reporting, baselines, reviewed patches | Documented integration works on representative projects with measured limitations |
| Expansion | P3 | Additional packs, documentation assistance, optional interfaces | New coverage meets the same review and evaluation requirements |

### First Release Scope

Use one synthetic Python AI/RAG application with a documented external model integration. Compare a small, explicitly listed set of questions across all four initial packs, focusing on data disclosure, retention/deletion, and cross-border processing.

Include Terraform inputs for region and data-flow discovery where useful; broader infrastructure-control auditing belongs to P2. Use the separate Saudi proof of concept as one source of reusable components and fixtures, while preserving the global tool's shared evidence model.

**A limited comparison across four packs is the target; comprehensive coverage of four legal systems is not a first-release claim.**

## Source Maintenance & Project Boundaries

- Use official primary sources for implemented legal rules and preserve references to the relevant provisions.
- Distinguish legal obligations, sector-specific controls, provider commitments, and engineering recommendations.
- Track source language, review status, effective dates, amendments, and rule versions. Surface stale or unreviewed references.
- Preserve original licenses, copyright notices, and attribution when reusing upstream work.
- Treat assessments as engineering support. The tool does not provide legal advice, regulatory certification, or market-entry authorization.
- A clean scan means no issue was found within the evaluated scope and available evidence; it does not establish complete compliance.

### Starting Reference Portals

These are research starting points, not a claim that every rule has been verified:

- [EU GDPR — EUR-Lex](https://eur-lex.europa.eu/eli/reg/2016/679/oj)
- [European Commission — Data Protection](https://commission.europa.eu/law/law-topic/data-protection_en)
- [California Privacy Protection Agency — Law & Regulations](https://cppa.ca.gov/regulations/)
- [Cyberspace Administration of China](https://www.cac.gov.cn/)
- [SDAIA — Personal Data Protection Platform](https://dgp.sdaia.gov.sa/)

