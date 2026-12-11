# privacy-compliance-agent

[English](README.md) | [العربية](README.ar.md)

**One product. Multiple privacy jurisdictions. Evidence you can review.**

A local privacy engineering tool that evaluates the same software product against a small, documented set of checks for the **European Union, US/California, China, and Saudi Arabia**, and shows where requirements are shared, where they differ, and where evidence is missing.

> **Project status: early working version (0.1.0).** The CLI, the four initial jurisdiction packs, Python AI/RAG checks, data-flow mapping, Markdown/JSON reports, an agent skill, a Terraform/AWS subset, report-only CI support, one patch type and evidence-linked drafts work and are tested on synthetic fixtures. Coverage is deliberately narrow, and **no rule has been reviewed by a lawyer**. GDPR references are unverified in this version (see [Jurisdiction coverage](#jurisdiction-coverage)).

## Why this project?

Expanding a software or AI product into another market raises questions that source-code scanning alone cannot answer:

- Which requirements apply to this product and its processing activities?
- What personal data reaches external providers, logs, storage, and model pipelines?
- Which controls can support several jurisdictions, and where is additional work needed?
- What can be verified technically, and what needs documents or human review?

The tool gives engineering, privacy, security, and product teams a common, traceable assessment rather than a broad claim of compliance.

## What works today

| Capability | What it does | Limits |
|---|---|---|
| Scope profile | JSON profile of markets, sector, roles, purposes, data categories, providers, stores, deployment, documents. Unknown facts stay `null` and become explicit questions. | The tool does not compute legal thresholds (e.g. CCPA "business" revenue). |
| Evidence model | Every finding links to evidence with origin (`static_scan`, `configuration`, `document`, `declaration`), basis (`observed`, `inferred`, `declared`, `document`) and confidence. | `runtime_observation` is defined but unused. |
| Python AI/RAG checks | AST analysis (code is never executed) of OpenAI, Anthropic, Gemini, Cohere, Mistral and Bedrock clients, prompts, logs, Chroma/LangChain-style vector stores, deletes, log rotation, `store=` | Intra-function, name-based inference; Python only. |
| Third-party services | Python calls to Sentry (incl. `send_default_pii`), PostHog, Mixpanel, Segment, Twilio, SendGrid feed the same provider rules; `requirements.txt`, `pyproject.toml` and `package.json` dependencies listed as candidate integrations | JavaScript code is not analysed, only its dependencies. |
| Repository hygiene | Real-looking personal data in data files (CSV, JSON, SQL, XLSX ...), committed database dumps, possible secrets, `.env` not git-ignored, governance-document candidates; optional `--git-history N` over recent commits | Observations, not legal findings. |
| Data-flow map | Mermaid diagram and JSON inventory; observed vs inferred vs declared paths; unknown locations and unanalysed paths listed as gaps | Backups, subprocessors and support access only if declared. |
| Four-pack comparison | Classifies each topic as shared requirement, jurisdiction-specific requirement, compatible difference, potential conflict or insufficient evidence | Potential conflicts come only from declared facts. |
| Reports | Markdown and JSON; coverage per pack (no global score), open items to provide, source-currency warnings, and a protected public-output boundary for scope declarations and evidence | Pattern-based masking can miss unusual values; review before sharing. |
| Terraform/AWS (P2) | Region (with reviewed AWS geography), S3 public access block / encryption / lifecycle, CloudWatch retention, RDS settings — always labelled *declared, not deployed state* | Small resource subset; no modules or plan files. |
| CI (P2) | Baseline diff (product vs rule-pack changes), report-only default, configurable gate, suppressions with owner/reason/expiry, GitHub annotations | The example workflow has not been run on GitHub Actions. |
| Patches (P2) | One transformation: rewrite a flagged `%`-style log call to log lengths instead of content; diff validated in a temporary copy | Target files are never modified by the tool. |
| Drafts (P3) | Processing inventory, privacy-notice points, data-subject-request plan — tagged OBSERVED / DECLARED / CANDIDATE / OPEN | Drafts only; no endpoint code. |
| Agent skills | [`privacy-audit`](src/privacy_agent/skills/privacy-audit/SKILL.md) (four-jurisdiction comparison) and one per jurisdiction: [`eu-audit`](src/privacy_agent/skills/eu-audit/SKILL.md), [`california-audit`](src/privacy_agent/skills/california-audit/SKILL.md), [`china-audit`](src/privacy_agent/skills/china-audit/SKILL.md), [`saudi-audit`](src/privacy_agent/skills/saudi-audit/SKILL.md). All run the same CLI and require model-written explanation to be labelled. | Not exercised in a live agent session by tests. |

## Setup

Requires Python 3.9+ and no third-party runtime dependencies. Tested on Windows 11 with Python 3.14 using a clean virtual environment.

```bash
git clone https://github.com/PYTHON01100100/privacy-compliance-agent.git
cd privacy-compliance-agent
python -m venv .venv
# Windows: .venv\Scripts\activate    macOS/Linux: source .venv/bin/activate
pip install .
privacy-agent --version
```

## Use with Claude Code, Codex and other agents

The skills ship inside the package. After `pip install .`:

```bash
privacy-agent skills list
privacy-agent skills install                      # Claude Code, all projects: ~/.claude/skills/
privacy-agent skills install --scope project      # Claude Code, this project: ./.claude/skills/
privacy-agent skills install --agent codex        # Codex and other Agent Skills readers: ~/.agents/skills/
privacy-agent skills install --dest <folder>      # any other agent
```

Add `--only saudi-audit` (comma-separated) to install some skills, and `--force` to replace an existing install. Restart the agent session, then ask, for example, "run the saudi-audit skill on this repo" (Claude Code: `/saudi-audit`). Locations were taken from the Claude Code and Codex documentation on 2026-12-11; if your Codex version reads another folder (some pages mention `~/.codex/skills`), use `--dest`. The skills call the `privacy-agent` CLI, so keep the package installed where the agent runs.

## Usage

Audit the synthetic sample (all four packs):

```bash
privacy-agent audit examples/rag_app --scope examples/rag_app/privacy-scope.json --out privacy-agent-out
```

This writes `privacy-agent-out/privacy-report.md` and `privacy-agent-out/privacy-report.json`.

One jurisdiction at a time (for example, to hand to a reviewer of that law):

```bash
privacy-agent audit examples/rag_app --scope examples/rag_app/privacy-scope.json --packs eu --out privacy-agent-out/eu
privacy-agent audit examples/rag_app --scope examples/rag_app/privacy-scope.json --out privacy-agent-out --split-reports
```

`--split-reports` adds `privacy-report.<pack>.md/.json` for each jurisdiction, built from the same scan and evidence as the combined report.

Your own project:

```bash
privacy-agent scope init --out privacy-scope.json        # fill in only facts you know; leave unknowns null
privacy-agent scope validate privacy-scope.json
privacy-agent scope questions privacy-scope.json         # what is still unanswered
privacy-agent audit path/to/project --scope privacy-scope.json --out privacy-agent-out --exclude "legacy/*"
```

Packs, CI, patches and drafts:

```bash
privacy-agent packs list
privacy-agent packs validate
privacy-agent packs docs --check     # per-jurisdiction review documents match pack.json
privacy-agent baseline diff --baseline old/privacy-report.json --current privacy-agent-out/privacy-report.json
privacy-agent ci path/to/project --scope privacy-scope.json --baseline old/privacy-report.json --gate examples/ci/privacy-gate.json --annotations github
privacy-agent patch suggest --report privacy-agent-out/privacy-report.json --target path/to/project --finding F-xxxxxxxxxxxx --out fix.patch
privacy-agent draft inventory --report privacy-agent-out/privacy-report.json --out inventory.md   # also: notice, dsr-plan
```

`ci` exits 0 in report-only mode. In `enforce` mode it exits 1 only when a `Potential issue` matches the gate's rules; `Needs evidence` never gates unless listed explicitly, and rules with unverified sources are excluded unless `allow_unverified_rules` is set.

Optional history scan (off by default; reads only lines added in the last N commits of the scanned folder; git runs with filters and external diff disabled):

```bash
privacy-agent audit path/to/project --scope privacy-scope.json --git-history 200
```

Run the tests:

```bash
python -m unittest discover -s tests
```

Contributing (jurisdiction reviews and code): see [CONTRIBUTING.md](CONTRIBUTING.md).

Feature comparison with the original `pdpl-audit` project: [docs/upstream-parity.md](docs/upstream-parity.md).

## Finding outcomes

`Check passed`, `Potential issue`, `Needs evidence`, `Not applicable`, `Not evaluated`. Applicability (`applies`, `does_not_apply`, `unknown`) is tracked separately: unknown applicability gives `Needs evidence` (with the result that would hold if the pack applies), never `Not applicable`. Severity, confidence and need for human review are separate fields. A passed check applies only to its evaluated subject and evidence. Details: [docs/supported-inputs.md](docs/supported-inputs.md), [docs/report-schema.md](docs/report-schema.md).

The first release compares three questions: (1) external disclosure to model providers, (2) retention and deletion, including logs, and (3) cross-border processing.

## Jurisdiction coverage

| Pack | Implemented (v0.1.0) | Source review | Not covered |
|---|---|---|---|
| European Union | 7 GDPR checks + 1 ePrivacy placeholder | **Unverified** — the official EUR-Lex text could not be retrieved; results carry this limitation and are excluded from CI gating by default | Member State law, ePrivacy, DPIA/DPO/records, AI Act, UK/Swiss law |
| US/California | 5 CCPA checks | Provision text checked 2026-12-11 against the CPPA-hosted statute | CCPA regulations, opt-out/sensitive-data rules, all other US laws |
| China | 8 PIPL checks | Provision text checked 2026-12-11 against the CAC-hosted text | CAC cross-border measures and thresholds (pathways are asked, not decided), DSL/CSL |
| Saudi Arabia | 7 PDPL checks + 3 sector placeholders (SAMA, health, government; selected by the declared sector, not evaluated) | Provision text checked 2026-12-11 against the SDAIA platform text; Transfer Regulation unverified | Implementing/Transfer Regulation details, NCA controls, SAMA/health/government modules |

"Provision text checked" means the provision's location and gist were compared with an official text (machine-assisted); it is **not** a legal review. California coverage is not US coverage; EU coverage is not coverage of every European jurisdiction. Each jurisdiction lives in its own folder, `src/privacy_agent/jurisdictions/<pack>/`, with `pack.json` (rules, sources, review status) and a generated `README.md` listing provisions, required evidence, dates and a reviewer checklist: [EU](src/privacy_agent/jurisdictions/eu/README.md), [US/California](src/privacy_agent/jurisdictions/us_california/README.md), [China](src/privacy_agent/jurisdictions/china/README.md), [Saudi Arabia](src/privacy_agent/jurisdictions/saudi_arabia/README.md). A reviewer for one law only needs that folder. The Saudi folder also carries the upstream `pdpl-audit` reference summaries, including the SAMA, health and government sector notes, copied verbatim under `references/` as **unverified reviewer material**: no rule or finding is derived from them. After editing a pack, run `privacy-agent packs validate` and `privacy-agent packs docs`; a test fails if the documents are stale. Index: [docs/rules.md](docs/rules.md).

## Priorities

| Priority | Focus | Status |
|---|---|---|
| **P0 — Foundation** | Scope engine, evidence schema, versioned jurisdiction packs, audit data protection, synthetic fixtures | Implemented, except verified GDPR sources (pending) |
| **P1 — Initial product** | Four-pack comparison, AI checks, flow mapping, CLI, Markdown/JSON reports, agent integration | Implemented (initial scope) |
| **P2 — Integrations** | Terraform/AWS checks, CI reporting and configurable gates, baselines, reviewed patches | Initial subset implemented |
| **P3 — Expansion** | Additional jurisdictions, processing inventories, policy drafts, data-subject-request assistance, optional interfaces | Drafts implemented; new jurisdictions and interfaces planned |

See [IDEAS.md](IDEAS.md) for acceptance criteria and per-item status.

## Example use case

> A company operates an AI assistant and wants to serve customers in the EU, California, China, and Saudi Arabia. It provides its application code, deployment configuration, processing context, and relevant documents. The tool explains which checks apply, what the evidence shows, what differs between markets, and what needs further review.

`examples/rag_app` is a synthetic version of this case; its expected results are in [examples/rag_app/EXPECTED.md](examples/rag_app/EXPECTED.md).

## Original project & acknowledgments

This project is inspired by **[AliCreating/PDPL](https://github.com/AliCreating/PDPL)**, the original Saudi-focused `pdpl-audit` project.

Thank you to **[AliCreating](https://github.com/AliCreating)** and the **pdpl-audit contributors** for publishing their work. Its agent workflow, scanning scripts, reference organization, and evidence-based reporting were a useful foundation to study and adapt.

Parts of the upstream personal-data and secret scanners and its service list were adapted (upstream version 0.1.0, 2026-12-08); the original MIT notice and a list of changes are in [ATTRIBUTION.md](ATTRIBUTION.md). Upstream legal summaries were not used as rule sources and are not described as verified. This project is independently maintained, and no upstream endorsement is implied.

- **Original repository:** [AliCreating/PDPL](https://github.com/AliCreating/PDPL)
- **Original license:** [MIT license — pdpl-audit contributors](https://github.com/AliCreating/PDPL/blob/main/LICENSE)

## Data handling & limitations

- Scanning runs locally and makes no network calls; there is no model-assisted analysis in this version.
- Target code is parsed, never executed. Symlinks are not followed; credential files (`.env`, keys, `*.tfstate`) are listed but not opened; `ref/` and the output directory are excluded by default; file size and count are bounded.
- Personal data and secrets are masked in reports, CLI output, CI summaries and errors. Masking is pattern-based and can miss unusual formats — review reports before sharing.
- Details and limits: [docs/data-handling.md](docs/data-handling.md).

The tool is for engineering assistance. It does not provide legal advice, a formal security audit, regulatory certification, or market-entry authorization. Findings may be incomplete or incorrect, and missing evidence remains visible. Review decisions against current official requirements and involve qualified specialists where needed. This project is not affiliated with a regulator or endorsed by the providers it may analyze.

## License

[MIT](LICENSE). Adapted upstream material retains its original MIT notice in [ATTRIBUTION.md](ATTRIBUTION.md).
