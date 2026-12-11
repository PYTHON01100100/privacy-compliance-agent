# privacy-compliance-agent

[English](README.md) | [العربية](README.ar.md)

**One product. Multiple privacy jurisdictions. Evidence you can review.**

An early-stage privacy engineering project designed to compare the same software product across the **European Union, US/California, China, and Saudi Arabia**.

The planned tool combines technical evidence, deployment context, and supporting documents to identify applicable requirements, shared controls, jurisdiction-specific differences, potential conflicts, and missing evidence.

> **Project status: Planning / pre-implementation.** This repository currently contains project documentation and the roadmap. The scanner, CLI, agent skill, and integrations are planned. Installation and audit commands will be documented when a working implementation is available.

## Why this project?

Expanding a software or AI product into another market raises questions that source-code scanning alone cannot answer:

- Which requirements apply to this product and its processing activities?
- What personal data reaches external providers, logs, storage, and model pipelines?
- Which controls can support several jurisdictions, and where is additional work needed?
- What can be verified technically, and what needs documents or human review?

The goal is to give engineering, privacy, security, and product teams a common, traceable assessment rather than a broad claim of compliance.

## Initial jurisdiction targets

All coverage below is **planned**. The first release targets a small, documented set of checks across all four packs.

| Pack | Initial target |
| --- | --- |
| European Union | Selected GDPR requirements and relevant ePrivacy checks |
| US/California | Selected CCPA/CPRA requirements, with other state, federal, and sector modules added separately |
| China | Selected PIPL requirements and applicable cross-border transfer rules |
| Saudi Arabia | Selected PDPL requirements and implementing and transfer rules, with sector and cybersecurity modules scoped separately |

California coverage will not represent complete US coverage. EU coverage will not represent every European jurisdiction. Applicability will depend on the stated facts, not just the selected country or hosting region.

## Planned capabilities

- **Applicability and scoping:** Capture markets, sector, processing roles, data types, purposes, and deployment context before evaluating requirements.
- **Shared evidence model:** Record source locations, observations, assumptions, confidence, rule versions, and reviewed references.
- **Multi-jurisdiction comparison:** Explain shared requirements, compatible differences, jurisdiction-specific work, potential conflicts, and evidence gaps.
- **AI and LLM privacy checks:** Inspect supported model calls, prompts, RAG flows, logging, and visible retention or masking settings.
- **Data-flow mapping:** Distinguish collection, storage, inference, logs, backups, and external access; label inferred flows explicitly.
- **Developer workflow:** Introduce infrastructure checks, CI reporting, baselines, and reviewable remediation patches after the core assessment works.

An external API call or personal-data match will not automatically be treated as a violation. Provider retention commitments and contractual safeguards may require evidence that is unavailable in source code.

## Priorities

| Priority | Focus | Status |
| --- | --- | --- |
| **P0 — Foundation** | Scope engine, evidence schema, versioned jurisdiction packs, audit data protection, synthetic fixtures | Planned |
| **P1 — Initial product** | Four-pack comparison, AI checks, flow mapping, CLI, Markdown/JSON reports, agent integration | Planned |
| **P2 — Integrations** | Broader cloud checks, CI/CD reporting and configurable gates, baselines, reviewed patches | Planned |
| **P3 — Expansion** | Additional jurisdictions, processing inventories, policy drafts, data-subject-request assistance, optional interfaces | Planned |

See [IDEAS.md](IDEAS.md) for feature priorities, dependencies, acceptance criteria, and release scope. These priorities describe build order, not the severity of legal requirements.

## First release target

Use a synthetic Python AI/RAG application with a documented external model integration. Compare a limited set of questions about data disclosure, retention/deletion, and cross-border processing across the four initial packs.

The planned outputs are:

- A scope and coverage summary.
- A comparison matrix with evidence and references.
- A data-flow map with uncertainty clearly identified.
- Markdown and JSON findings with missing inputs and recommended actions.

Finding outcomes will include `Check passed`, `Potential issue`, `Needs evidence`, `Not applicable`, and `Not evaluated`. A passed check applies only to its evaluated scope.

The global tool is the main project. A separate Saudi-focused proof of concept may contribute reusable components and test cases to its Saudi pack.

## Example use case

> A company operates an AI assistant and wants to serve customers in the EU, California, China, and Saudi Arabia. It provides its application code, deployment configuration, processing context, and relevant documents. The tool is intended to explain which checks apply, what the evidence shows, what differs between markets, and what needs further review.

This is the intended workflow, not an available audit command.

## Development

To obtain the project documentation and follow development:

```bash
git clone https://github.com/PYTHON01100100/privacy-compliance-agent.git
cd privacy-compliance-agent
```

Start with the **P0** items in [IDEAS.md](IDEAS.md). Runtime requirements, installation instructions, and tested CLI or agent commands will be added alongside implementation.

Contributions should keep both README versions aligned, distinguish implemented features from planned ones, use synthetic fixtures, and cite official sources for legal-rule changes. Legal interpretations, provider commitments, and engineering recommendations should be labeled separately.

## Original project & acknowledgments

This project is inspired by **[AliCreating/PDPL](https://github.com/AliCreating/PDPL)**, the original Saudi-focused `pdpl-audit` project.

Thank you to **[AliCreating](https://github.com/AliCreating)** and the **pdpl-audit contributors** for publishing their work. Its agent workflow, scanning scripts, reference organization, and evidence-based reporting provide a useful foundation to study and adapt as this project develops.

The planned direction here is to extend those ideas into a shared evidence model and multi-jurisdiction comparison tool. This acknowledgment describes the project's inspiration and intended reuse; it does not claim that upstream code has already been integrated. This project is independently maintained, and no upstream endorsement is implied.

When upstream material is incorporated, preserve its original copyright and license notices, record the source and revision, and document adaptations. Upstream legal summaries must be reviewed against official sources before inclusion in evaluated rule packs.

- **Original repository:** [AliCreating/PDPL](https://github.com/AliCreating/PDPL)
- **Original license:** [MIT license — pdpl-audit contributors](https://github.com/AliCreating/PDPL/blob/main/LICENSE)

## Data handling & limitations

The planned design includes local scanning, explicit configuration for external model analysis, masked report evidence, and limited temporary-data retention. These are implementation targets, not current guarantees.

The tool is intended for engineering assistance. It does not provide legal advice, a formal security audit, regulatory certification, or market-entry authorization. Findings may be incomplete or incorrect, and missing evidence must remain visible. Review decisions against current official requirements and involve qualified specialists where needed.

Do not assume code or document analysis is safe for real personal data or secrets without first reviewing the implemented data-handling behavior and any configured model provider. This project is not affiliated with a regulator or endorsed by the providers it may analyze.

## License

[MIT](LICENSE). Reused upstream material must retain the copyright and permission notices required by its original license. Acknowledgment does not replace those notices.

