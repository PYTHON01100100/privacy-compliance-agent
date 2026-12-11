# User guide

`privacy-compliance-agent` is a local, deterministic privacy-engineering tool. It scans supported inputs without executing the target project, then evaluates the evidence against selected jurisdiction packs. It is engineering assistance, not legal advice, a legal audit, or a compliance certificate.

This guide uses the repository's Saudi synthetic example. Every value under `examples/rag_app/` is fabricated, including the fake `.env` and sample ticket data. Do not substitute production data merely to try the tool.

## 1. Install and check the CLI

From this repository, create and activate a virtual environment if desired, then install the package:

```powershell
python -m pip install .
privacy-agent --version
privacy-agent packs list
```

The runtime has no third-party dependencies. The tool does not contact external services and does not execute scanned application code.

## 2. Saudi synthetic-data example

The synthetic scope declares that the product processes Saudi residents' data, uses OpenAI as a processor, and has processing in the United States. It deliberately leaves some provider-retention evidence unknown.

Run only the Saudi pack:

```powershell
privacy-agent audit examples/rag_app `
  --scope examples/rag_app/privacy-scope.json `
  --packs saudi_arabia `
  --out privacy-agent-out/saudi
```

Read the JSON report first; it is the authoritative output:

```powershell
Get-Content privacy-agent-out/saudi/privacy-report.json -Raw
Get-Content privacy-agent-out/saudi/privacy-report.md -Raw
```

Expected synthetic results include:

| Result | Why it appears |
|---|---|
| Saudi pack applies | The sample scope says the product processes Saudi residents' data. |
| Potential issue: personal data in logs | The example logs an AI prompt that includes name/email-labelled fields. |
| Potential issue: no subject-scoped vector-store delete found | The example indexes support-ticket context without a detected delete path. |
| Needs evidence: provider retention terms | `store=False` is observed, but it is not evidence of provider-wide retention or zero-data-retention terms. |
| Needs evidence: transfer mechanism | The example declares an outside-Kingdom destination; supporting transfer evidence is needed. |
| Check passed, scoped to declared IaC | The synthetic S3 lifecycle has a 90-day expiration. This is declared configuration, not verified deployed state. |
| Engineering observations | The synthetic Terraform includes a CloudWatch log group with no retention and an S3 bucket without declared SSE. |

The report masks detected personal-data and secret patterns. Credential-like files such as `.env` are listed as present but are never opened. Masking is pattern-based, so review any report before sharing it.

## 3. Read the Saudi result correctly

Use these meanings exactly:

| Outcome | Meaning |
|---|---|
| `Potential issue` | A supported technical pattern was found and needs review or remediation. It is not a legal conclusion. |
| `Needs evidence` | The tool cannot conclude without a declaration, document, or supported technical evidence. |
| `Check passed` | The evaluated technical control was observed for that subject and scope. It is not a general compliance claim. |
| `Not applicable` | The rule does not apply under the declared scope. |
| `Not evaluated` | The rule is a deliberate placeholder or outside the implemented scanner/rule coverage. |

The Saudi pack covers selected PDPL questions: provider arrangements, retention, notice content, minimisation in logs, deletion capability, and transfer questions. It does **not** implement NCA controls, Implementing/Transfer Regulation details, or SAMA, health, and government sector modules. The sector placeholders (`SA-SAMA-00`, `SA-HEALTH-00`, `SA-GOV-00`) are `Not evaluated` when their sector is declared or the sector is unknown, and `Not applicable` otherwise; in this example the scope declares `sector: general`, so all three show `Not applicable`.

To see the exact Saudi rule sources, source-review status, inputs and limitations:

```powershell
privacy-agent packs path saudi_arabia
```

Open the generated `README.md` in the printed folder. Treat `provision_text_checked` as a source-location check, not legal review.

## 4. Run all supported regions

The same scan can produce one combined comparison plus one report per jurisdiction:

```powershell
privacy-agent audit examples/rag_app `
  --scope examples/rag_app/privacy-scope.json `
  --out privacy-agent-out/all-regions `
  --split-reports
```

This writes:

```text
privacy-report.json
privacy-report.md
privacy-report.eu.json / .md
privacy-report.us_california.json / .md
privacy-report.china.json / .md
privacy-report.saudi_arabia.json / .md
```

The scan is shared, but outcomes can differ by jurisdiction because the packs have different implemented rules and the scope can make a pack applicable, not applicable, or unknown. Do not treat the four reports as equivalent legal coverage.

## 5. Use it on your project

Create a scope profile, state only known facts, and leave unknown facts as `null`:

```powershell
privacy-agent scope init --out privacy-scope.json
privacy-agent scope validate privacy-scope.json
privacy-agent scope questions privacy-scope.json --packs saudi_arabia

privacy-agent audit path/to/project `
  --scope privacy-scope.json `
  --packs saudi_arabia `
  --out privacy-agent-out/saudi
```

For Saudi review, the most important facts to provide are whether the product processes Saudi residents' data, the organisation's role, provider and storage locations, whether recipients are processors or independent handlers, and the status of relevant documents. Do not invent these details to make a result pass.

Optional Git-history scanning is off by default. It reads added lines from recent commits for personal-data and secret patterns, so enable it only when appropriate:

```powershell
privacy-agent audit path/to/project --scope privacy-scope.json --packs saudi_arabia --git-history 200 --out privacy-agent-out/saudi
```

## 6. Use with Codex

Install the bundled skills for Codex-compatible Agent Skills readers:

```powershell
privacy-agent skills install --agent codex
```

Restart Codex after installation. In a chat, ask for example:

```text
Use the saudi-audit skill to assess this repository. Keep unknown scope facts null, run only the Saudi pack, and summarise the authoritative JSON report without making legal conclusions.
```

For a comparison request, ask:

```text
Use the privacy-audit skill to compare this repository across the EU, California, China, and Saudi packs. Generate split reports and clearly list open scope questions.
```

Codex should run the local CLI, avoid executing the audited project, quote only masked evidence, and distinguish deterministic findings from any explanation it writes.

## 7. Use with Claude Code

Install the skills for Claude Code:

```powershell
privacy-agent skills install
```

For a project-local Claude skill installation instead:

```powershell
privacy-agent skills install --scope project
```

Restart Claude Code, then use one of these prompts:

```text
/saudi-audit
```

or:

```text
Run the privacy-audit skill on this repository. Use the Saudi pack only, write reports to privacy-agent-out/saudi, and show unresolved evidence separately from potential issues.
```

For all four packs, use `/privacy-audit` or ask for the `privacy-audit` skill and request `--split-reports`.

## 8. Safe follow-up actions

The tool does not change audited files. If you want a reviewable patch for a supported log-minimisation finding, generate a diff only:

```powershell
privacy-agent patch suggest `
  --report privacy-agent-out/saudi/privacy-report.json `
  --target path/to/project `
  --finding F-xxxxxxxxxxxx `
  --out log-redaction.patch
```

Review and apply the patch yourself. The patcher does not modify the target project automatically.

You can also generate evidence-linked drafts, which remain drafts rather than legal documents:

```powershell
privacy-agent draft inventory --report privacy-agent-out/saudi/privacy-report.json --out processing-inventory.md
privacy-agent draft notice --report privacy-agent-out/saudi/privacy-report.json --out privacy-notice-points.md
privacy-agent draft dsr-plan --report privacy-agent-out/saudi/privacy-report.json --out dsr-plan.md
```

## 9. Before sharing or acting on results

1. Review the scope declarations and open questions.
2. Read the JSON report and each rule's source-review status.
3. Verify locations, provider terms, contracts, retention settings and legal interpretation with the responsible people.
4. Treat reports as engineering evidence, not a release approval or compliance certificate.
