# Expected results for the synthetic sample (asserted in tests)

Everything in this directory is fabricated. Values in `data/sample_tickets.csv` and `.env` are fake.

Scope (`privacy-scope.json`): EU, China and Saudi packs apply by declaration; California applicability
is **unknown** (the CCPA "business" threshold question is left unanswered on purpose).

| Expected | Where | Test |
|---|---|---|
| Model call to OpenAI with name/email and retrieved context in the prompt | `app.py:31` | `test_ai_scanner.SampleAppTests` |
| `store=False` recorded, explicitly not treated as zero data retention | `app.py:31` | `test_store_false_is_recorded_but_not_zdr`, `test_missing_evidence_stays_needs_evidence` |
| Prompt with personal data written to logs -> `Potential issue` (EU, China, Saudi); California `Needs evidence` with `outcome_if_applicable = Potential issue` | `app.py:30` | `test_known_issue_log_pii_across_packs` |
| Indexed personal data with no delete path -> `Potential issue` (low confidence) | `app.py:22` | `test_workflow.GateTests` |
| Provider retention terms unknown -> `Needs evidence` | scope | `test_missing_evidence_stays_needs_evidence` |
| China Art 23 rule `Not applicable` (provider declared as processor); China transfer `Needs evidence` with legal-interpretation and threshold inputs | scope | `test_china_role_and_direct_collection_interpretation` |
| S3 lifecycle (90 days) passes retention as declared IaC; log group without retention and no SSE reported as engineering observations | `infra/main.tf` | `test_infrastructure.EngineIntegrationTests` |
| `.env` listed, never opened; no raw synthetic value in any output | `.env`, `data/` | `test_reports_contain_no_raw_values` |
| Log-redaction patch validates and resolves the log finding in a copy | `app.py:30` | `test_log_patch_resolves_finding_in_copy` |
