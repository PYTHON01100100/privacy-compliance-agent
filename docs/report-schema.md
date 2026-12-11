# JSON report contract (schema_version "1")

`privacy-report.json` is the authoritative output; the Markdown report is rendered from it.
`privacy_agent.report.validate_report()` checks this contract and is run before every report is written.

| Key | Content |
|---|---|
| `schema_version`, `tool`, `generated_at` | `tool.mode = "deterministic-local"`, `tool.external_calls = false` |
| `target` | Files analysed, parse errors, `walk` (files read, skipped symlinks / credential files / oversize / binary / excluded, limit reached) |
| `scope` | Echo of declared scope facts used |
| `unanswered_questions[]` | `{fact, pack, question}` |
| `evidence[]` | `{evidence_id, kind, origin, basis, confidence, summary, location{path,line,config_path,document,declaration}, attributes}` - masked |
| `flows` | `nodes[]` `{id, label, type, countries, location_basis, evidence_ids}`; `edges[]` `{edge_id, from, to, kind, path_status, personal_data, data_labels, evidence_ids, note}`; `gaps[]` |
| `flow_mermaid` | Mermaid flowchart text |
| `packs[]` | `{pack_id, pack_version, applicability, applicability_rationale, applicability_missing, sources[], rules[], findings[], not_covered[], topic_notes}` |
| `packs[].findings[]` | `{finding_id, rule_id, pack_id, rule_version, topic, control, category, title, subject, applicability, applicability_rationale, outcome, outcome_if_applicable, severity, confidence, human_review_required, rationale, evidence_ids[], missing_evidence[], assumptions[], recommendation, recommendation_category, source_refs[], rule_review_status, limitations[], generated_by}` |
| `comparison[]` | Per topic: `cells[]` per pack and `classifications[]` `{classification, control, packs, rule_ids, evidence_ids, assumptions, missing_inputs, source_refs, explanation}` |
| `coverage` | Per pack: implemented, concluded, unresolved (needs evidence), not evaluated, unsupported placeholders, unverified-source rules, outcome counts. No overall score. |
| `infrastructure_observations[]` | Engineering observations from declared IaC (not legal findings) |
| `model_assisted[]` | Always empty in this version |
| `limitations[]` | Method limitations |

Enumerations: outcome ∈ {Check passed, Potential issue, Needs evidence, Not applicable, Not evaluated};
applicability ∈ {applies, does_not_apply, unknown}; origin ∈ {static_scan, configuration, document,
declaration, runtime_observation}; basis ∈ {observed, inferred, declared, document};
severity ∈ {info, low, medium, high, critical}; confidence ∈ {low, medium, high};
review status ∈ {unverified, provision_text_checked, legal_reviewed}.

Finding IDs are stable hashes of pack, rule and subject, so baselines can be compared across runs.
