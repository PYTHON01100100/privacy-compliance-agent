# Contributing

Thanks for helping. This project gives engineering, privacy and legal teams a traceable, evidence-based
comparison across jurisdictions. Contributions are judged on that: **every result must be explainable
from its evidence and sources, and nothing may claim more certainty than the evidence supports.**

There are two main ways to contribute:

- **Reviewing a jurisdiction** (lawyers, privacy specialists): check one pack's rules against the official
  text. No coding needed. See [Reviewing a jurisdiction](#reviewing-a-jurisdiction).
- **Code** (engineers): scanners, evaluators, reports, CI, skills. See [Code contributions](#code-contributions).

[العربية](#ملخص-بالعربية) - a short Arabic summary is at the end.

## Ground rules

1. **Synthetic data only.** Never add real personal data, real secrets or production dumps to fixtures,
   tests, issues or pull requests. Use reserved domains (`.invalid`, `example.com`) and fabricated
   identifiers. Fake keys must be obviously fake.
2. **No invented law.** Do not add provisions, thresholds, exceptions, effective dates or verification
   dates that you have not checked against an official source. If you could not verify something, mark it
   `unverified`; that is a valid, useful contribution.
3. **Keep outcomes honest.** Unknown applicability is never `Not applicable`. Missing evidence is
   `Needs evidence`, not a pass. A code pattern or an external API call alone is not a violation.
4. **Separate kinds of statement.** Keep legal requirements, sector controls, provider commitments and
   engineering recommendations apart (`category` in the pack, `recommendation_category` in findings).
5. **Local and deterministic core.** The core must run offline, must not execute the scanned project,
   and must mask personal data and secrets in every output. Model-assisted features, if ever added, must be
   optional and labelled as model-generated.
6. **Respect upstream licences.** Material from [AliCreating/PDPL](https://github.com/AliCreating/PDPL)
   keeps its MIT notice; record any new adaptation in [ATTRIBUTION.md](ATTRIBUTION.md).

## Setup

Python 3.9+, no third-party runtime dependencies.

```bash
git clone https://github.com/PYTHON01100100/privacy-compliance-agent.git
cd privacy-compliance-agent
python -m venv .venv
# Windows: .venv\Scripts\activate    macOS/Linux: source .venv/bin/activate
pip install -e .
python -m unittest discover -s tests
```

The tests must pass before and after your change. `ref/` (a local copy of the upstream project) is
optional and git-ignored; one test is skipped without it.

## Project layout

| Path | What it holds |
|---|---|
| `src/privacy_agent/jurisdictions/<pack>/pack.json` | Rules, sources, review status, applicability for one jurisdiction |
| `src/privacy_agent/jurisdictions/<pack>/README.md` | Generated review document - do not edit by hand |
| `src/privacy_agent/jurisdictions/saudi_arabia/references/` | Upstream `pdpl-audit` summaries, verbatim, **unverified**, not rule sources |
| `src/privacy_agent/scanners/` | Evidence collection (Python AST, PII, secrets, manifests, Terraform, repository) |
| `src/privacy_agent/evaluators.py` | Shared rule logic, parameterised by packs |
| `src/privacy_agent/engine.py`, `comparison.py`, `report.py` | Findings, cross-pack comparison, Markdown/JSON |
| `src/privacy_agent/skills/` | Agent skills (installed with `privacy-agent skills install`) |
| `examples/rag_app/` | Synthetic sample; expected results in `EXPECTED.md` |
| `tests/` | Unit and end-to-end tests; `test_rule_matrix.py` covers every rule |
| `docs/` | Supported inputs, data handling, report schema, evaluation, upstream parity, rule index |

## Reviewing a jurisdiction

Each jurisdiction can be reviewed on its own. Open its folder (`privacy-agent packs path <pack>` prints
it) and follow the **Reviewer checklist** at the end of its `README.md`. In short, for each rule:

1. The provision exists at the cited number and the requirement summary is accurate, not overstated.
2. The applicability condition matches the law's territorial and material scope.
3. The required evidence would actually show the requirement is met.
4. Exceptions, thresholds and dates the rule does not evaluate are listed as limitations or not-covered items.

Record the result in `pack.json`:

- On the **source**: set `review_status` (`unverified`, `provision_text_checked` or `legal_reviewed`),
  `reviewed_on` (`YYYY-MM-DD`) and a `review_note` saying which official text and language version you
  used, and what you did not check. `legal_reviewed` means review by a qualified person; say who reviewed
  in the pull request, not necessarily in the file.
- On changed **rules**: bump the rule `version`; bump the pack `pack_version` for any change.
- Prefer official primary sources (legislature, regulator or official gazette). Law-firm summaries may help
  you find a provision but are not a source for a rule.

Not a coder? Open an issue or pull request with your findings per rule ID; a maintainer can make the
`pack.json` edit.

## Code contributions

### Adding or changing a rule

1. Edit `pack.json` in the jurisdiction folder. Required fields are checked by the validator
   (`src/privacy_agent/packs.py`): IDs, `version`, `topic`, `control`, `category`, `evaluator`,
   `source_refs` with provisions, `severity`, `recommendation`, `required_evidence`.
2. Reuse an existing evaluator where possible (`provider_agreement`, `retention_defined`,
   `notice_discloses`, `log_minimization`, `deletion_supported`, `transfer_mechanism`,
   `separate_consent`, `document_required`) and express jurisdiction differences through `params`.
   Use the same `control` name as other packs when one engineering control serves several laws; that is
   what makes the comparison work.
3. A rule you cannot implement yet goes in as a placeholder: `"implemented": false`, `"evaluator": null`.
   It is reported as `Not evaluated`, never as a pass. Placeholders may point at reference material with
   `reference`; implemented rules must cite `source_refs`.
4. Rule-specific scope (for example a sector) goes in an optional `applicability` block with a condition
   and rationale.
5. Run `privacy-agent packs validate` and `privacy-agent packs docs`, and commit the regenerated
   `README.md` files and `docs/rules.md` (a test fails if they are stale).
6. Tests: `tests/test_rule_matrix.py` must show a positive (`Potential issue`), negative
   (`Check passed` or `Not applicable`) and insufficient-evidence case for every implemented rule. Extend its
   scenarios if your rule needs new facts.

### Adding a jurisdiction

Create `src/privacy_agent/jurisdictions/<pack_id>/pack.json` (lowercase snake_case id), add its market facts
to the scope template in `scope.py`, add a skill under `src/privacy_agent/skills/<name>-audit/` and register
it in `AUDIT_SKILLS` in `packdocs.py`, then regenerate docs and add tests. New packs follow the same
evidence schema, source-review process and test requirements; do not present partial coverage as
coverage of a whole country or region.

### Scanners

- Parse, never execute. Do not import scanned code, run its build tools, or follow symlinks.
- Bound everything (file size, count, decompressed size, subprocess output and time).
- Mask at detection time; never store raw values in evidence. Add a test that the raw value appears in no
  output (`tests/helpers.py` has `RAW_VALUES`).
- Label evidence correctly: `origin` (where it came from), `basis` (`observed`, `inferred`, `declared`,
  `document`) and `confidence`. A dependency is a candidate, not proof of use.
- Add safe-pattern tests (no false positive) alongside detection tests.

### Infrastructure and geography

Terraform evidence is declared infrastructure, never deployed state. Region-to-country mappings in
`data/regions.json` must come from provider documentation, with `verified: false` when not checked (for
example, AWS `me-central-1` is the UAE, not Saudi Arabia).

### Skills

Skills must call the `privacy-agent` CLI rather than produce findings themselves, must not reference repo
paths (use `privacy-agent packs path <id>`), and must require any model-written explanation to be labelled.

## Documentation

- Keep `README.md` and `README.ar.md` aligned in meaning in the same pull request.
- Update `IDEAS.md` statuses only when the stated acceptance criteria are met.
- Do not document commands you have not run; mark untested examples as such.
- Update `docs/upstream-parity.md` when you add a feature that corresponds to an upstream check.

## Pull request checklist

- [ ] `python -m unittest discover -s tests` passes
- [ ] `privacy-agent packs validate` and `privacy-agent packs docs --check` pass (if packs changed)
- [ ] Only synthetic data; no raw personal data or secrets in code, fixtures, reports or the PR text
- [ ] New legal content cites an official source with provision, review status and date; unverified content is marked as such
- [ ] Rule and pack versions bumped for rule changes
- [ ] README (English and Arabic) and docs updated where behaviour changed
- [ ] Upstream-derived material credited in `ATTRIBUTION.md`

## Reporting problems

- **False positives / negatives:** open an issue with a minimal synthetic snippet, the rule ID and the
  finding ID.
- **Legal content that looks wrong or outdated:** open an issue with the rule ID, the official source and
  the provision.
- **Security issues in the tool** (for example, a way to make the scanner execute code or leak unmasked
  values): please report privately to the maintainer through GitHub rather than in a public issue.

This project provides engineering assistance, not legal advice. Contributions do not create any
advisory relationship.

## ملخص بالعربية

- **بيانات اصطناعية فقط:** لا تُضف بيانات شخصية حقيقية أو أسرارًا حقيقية في الاختبارات أو الأمثلة أو الطلبات.
- **لا قواعد نظامية دون مصدر رسمي:** وثّق المادة والمصدر الرسمي وحالة المراجعة وتاريخها في `pack.json`، وضع
  `unverified` لكل ما لم يُتحقق منه.
- **مراجعة نظام واحد:** افتح مجلد النظام (`privacy-agent packs path <pack>`) واتبع «قائمة التحقق للمراجع» في
  `README.md` الخاص به، ثم حدّث حالة المصدر والإصدارات، وشغّل `privacy-agent packs docs`.
- **الكود:** لا تشغّل كود المشروع المفحوص أبدًا، وأخفِ القيم الحساسة عند اكتشافها، وأضف اختبارات للحالة
  الإيجابية والسلبية وحالة نقص الأدلة لكل قاعدة.
- **التوثيق:** حافظ على تطابق المعنى بين `README.md` و`README.ar.md` في الطلب نفسه.
- شغّل `python -m unittest discover -s tests` قبل فتح طلب الدمج.
