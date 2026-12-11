# AGENTS.md

This file provides guidance to Codex and other coding agents that read AGENTS.md when working with code in this repository.

## What this is

`privacy-agent` is a local, deterministic privacy engineering tool: it scans one software project and evaluates it against small, versioned rule packs for the EU (GDPR), US/California (CCPA), China (PIPL) and Saudi Arabia (PDPL), then compares results across packs. Python 3.9+, **stdlib only** at runtime (keep it that way). Not legal advice; the project's credibility depends on never overstating certainty.

## Commands

```bash
pip install -e .                                   # editable install; provides the `privacy-agent` CLI
python -m unittest discover -s tests               # full suite (~140 tests, <2 s); no install needed
python -m unittest discover -s tests -p test_sectors.py                   # one file
python -m unittest test_end_to_end.SampleAuditTests.test_report_validates # one test (run from tests/)
python -W error::ResourceWarning -m unittest discover -s tests            # stricter run used before commits

# run without installing
PYTHONPATH=src python -m privacy_agent audit examples/rag_app --scope examples/rag_app/privacy-scope.json --out <dir>
privacy-agent audit <project> --scope <scope.json> --packs eu --split-reports --git-history 50
privacy-agent packs validate        # pack JSON schema checks
privacy-agent packs docs            # regenerate jurisdictions/*/README.md and docs/rules.md (required after any pack edit)
privacy-agent packs docs --check    # what the drift test enforces
privacy-agent skills install --dest <dir>   # install bundled agent skills (don't target the real ~ in tests)
```

There is no linter or formatter configured. Tests use stdlib `unittest`; `tests/helpers.py` puts `src/` on `sys.path`, so tests run without installation. Write outputs to a temp/scratch dir, not the repo (`privacy-agent-out/` is git-ignored and excluded from scans).

## Architecture (pipeline)

`engine.run_audit()` drives everything; read it first.

1. **Scope** (`scope.py`): JSON profile of markets, sector, roles, providers, stores, deployment, declared documents. Unknown facts are `null`. Conditions are evaluated with **three-valued (Kleene) logic**; `pack_applicability` and `rule_applicability` return `applies | does_not_apply | unknown`.
2. **Collect** (`collect.py` + `scanners/`): `safety.iter_files` (bounded, no symlinks, default excludes incl. `ref/`, credential files listed but never opened) feeds per-file scanners: `python_ai` (AST label propagation: PII-named variables → prompts, logs, vector stores, third-party SDK calls), `pii`, `secrets`, `manifests`, `terraform`, `repo` (dumps, XLSX, governance docs, `.env` ignore status, opt-in git history). Everything becomes `models.Evidence` with `origin`, `basis` (`observed|inferred|declared|document`) and `confidence`. Scope declarations and documents are also converted to Evidence.
3. **Flows** (`flows.py`): nodes (providers, external services, stores, logs, IaC stores) and edges with `path_status` (observed/inferred/declared) separate from `personal_data` (established/possible/not_established). Geography comes only from declarations or reviewed region config (`data/regions.json`); unknown stays `null`.
4. **Evaluate** (`engine.evaluate_pack` + `evaluators.py`): each pack rule names a shared evaluator plus `params`; evaluators return per-subject `Result`s (technical outcome). The engine then combines pack- and rule-level applicability (`does_not_apply` dominates, then `unknown`). Unknown applicability turns any outcome into `Needs evidence` and keeps the would-be result in `outcome_if_applicable`. Placeholders (`implemented: false`) are always `Not evaluated`/`Not applicable`.
5. **Compare / summarise** (`comparison.py`, `engine.py`): per-topic classification across packs (shared requirement via a common `control` name, jurisdiction-specific, compatible difference via differing `params.mechanism`, potential conflict only from declared retention obligations, insufficient evidence), per-pack coverage (no global score, by design), source currency, open items, repository/infra observations.
6. **Report** (`report.py`): JSON is authoritative and is checked by `validate_report()` before writing; Markdown renders from it; `split_report()` gives single-pack views. `ci.py` (baseline diff, gate, suppressions), `patches.py` (one log-redaction transformation, validated in a temp copy) and `drafts.py` all consume the JSON report.

## Jurisdiction packs

- One folder per pack: `src/privacy_agent/jurisdictions/<pack_id>/pack.json` + a **generated** `README.md` (never hand-edit; `test_split` fails if stale). The Saudi folder also holds upstream reference material under `references/` (verbatim copies, `used_as_rule_source: false`).
- Each source carries `review_status` (`unverified | provision_text_checked | legal_reviewed`) and `reviewed_on`; a rule's status is the weakest of its sources. GDPR is currently `unverified` (official text could not be fetched); unverified rules get a limitation and are excluded from CI gating by default. Do not mark anything verified or add provisions, thresholds or dates without checking an official source.
- Pack changes require version bumps (rule `version`, `pack_version`), `packs validate`, `packs docs`.
- `tests/test_rule_matrix.py` asserts every implemented rule yields a positive, a negative and an insufficient-evidence outcome; new rules must keep it green (extend its scenarios if needed).

## Invariants that tests enforce

- Unknown applicability is never `Not applicable` (also enforced in `models.Finding.__post_init__`).
- Scanned code is parsed, never imported or executed; git history runs with textconv/external diff/system config disabled (`test_parity` uses a hostile repo config).
- No raw personal data or secrets in any output: mask at detection time and pass free text through `safety.mask_text`. `tests/helpers.RAW_VALUES` are planted fixture values checked against every output.
- Findings are `generated_by: "deterministic"`; any model-written content must go in `model_assisted` and be labelled.
- Fixtures are synthetic only (`examples/rag_app` has a deliberately fake `.env`, re-included in `.gitignore`).

## Other conventions

- Agent skills live in `src/privacy_agent/skills/<name>/SKILL.md` (shipped as package data). They must call the CLI and must not reference repo paths (use `privacy-agent packs path <id>`). Per-pack skill names are registered in `packdocs.AUDIT_SKILLS`.
- `README.md` and `README.ar.md` must stay aligned in meaning; update both in the same change. Update `IDEAS.md` statuses only when acceptance criteria are met; record upstream-derived material in `ATTRIBUTION.md` and parity in `docs/upstream-parity.md`.
- `ref/PDPL-main/` is a local, git-ignored copy of the upstream AliCreating/PDPL project: study material only, never modify it or import from it.
- Contributor rules (review process, PR checklist) are in `CONTRIBUTING.md`.
