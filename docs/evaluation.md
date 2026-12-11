# Evaluation scope and measured results

## What exists

All fixtures are synthetic.

| Fixture | Purpose |
|---|---|
| `examples/rag_app` | Sample Python RAG app with known issues (PII in prompt and logs, indexed PII without deletion/retention, unset log-group retention), safe-looking `store=False`, synthetic CSV, fake `.env`, Terraform. Expected results: `examples/rag_app/EXPECTED.md`. |
| `tests/fixtures/safe_app` | Safe patterns: redaction before logging/prompting, subject-scoped delete, time-based purge, bounded log rotation, non-PII log values. |
| `tests/test_rule_matrix.py` | Six generated scenarios (issues + absent documents with two provider roles, safe code + present documents with two roles, unknown facts, no code). Asserts that **every implemented rule** (27) produces a positive, a negative and an insufficient-evidence outcome. |
| Other tests | Scanner edge cases, unsupported cases, path boundaries, masking, pack/scope validation, Terraform geography, CI gating, patch round trip, drafts. |

## Measured (2026-12-11, Windows 11, Python 3.14)

- Test suite: 107 tests, all passing (`python -m unittest discover -s tests`).
- Sample audit runtime: about 0.01 s for `examples/rag_app` (5 runs, min 0.009 s, max 0.010 s).
- On the synthetic fixtures, every expected finding listed in `EXPECTED.md` is asserted by tests.

## Not measured

No precision or recall figures are published. The fixtures were written alongside the scanners, so
results on them say nothing about accuracy on real projects. A labelled corpus of real-world
repositories does not exist yet. Deterministic checks and model-generated interpretation would be
evaluated separately; there is no model-generated interpretation in this version.
