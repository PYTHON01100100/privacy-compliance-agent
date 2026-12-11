# Supported inputs, configuration and limitations

## Inputs

| Input | What is read | Evidence origin / basis |
|---|---|---|
| Python source (`*.py`) | Parsed with `ast` (never imported or executed). Model clients/calls for the OpenAI, Anthropic (incl. Bedrock/Vertex wrappers), Google Gemini, Cohere and Mistral SDKs and boto3 `bedrock-runtime`; `requests`/`httpx` calls with literal URLs; `logging`/`print` calls; Chroma/LangChain-style vector store writes and deletes; `RotatingFileHandler`/`TimedRotatingFileHandler`; OpenAI `store=` parameter | `static_scan` / `observed` (call sites), `inferred` (data labels) |
| Dependency manifests | `requirements*.txt`, `pyproject.toml` dependency list, `package.json` (dependencies, devDependencies, optional, peer) | `configuration` / `inferred` - candidate integrations only |
| Third-party SDK calls (Python) | Sentry (`init` incl. `send_default_pii`, `set_user`, `capture_*`), PostHog, Mixpanel, Segment, Twilio, SendGrid | `static_scan` / `observed` call, `inferred` data labels; feed provider rules as `external_service` destinations |
| Config files | `*.yaml|yml|toml|json|ini|cfg` keys that look like retention/TTL settings | `configuration` / `observed` (meaning must be confirmed) |
| Data-like files | `csv, tsv, json, jsonl, sql, log, txt, xml, yaml, md, py`, and `xlsx` (shared strings and sheets; at most 10x the file-size limit on disk and 20 MB uncompressed) for personal-data patterns incl. IPv4 | `static_scan` / `observed`, masked |
| Repository files | Dump-like files (`.sql .dump .bak .sqlite .sqlite3 .db`), governance-document candidates by file name, `.env` files not matched by the scanned folder's root `.gitignore` | `static_scan` / `observed`; reported as repository hygiene observations |
| Git history (opt-in) | `--git-history N`: lines added in the last N commits under the scanned folder, for personal data and secrets | `static_scan` / `observed`, location `git:<commit>:<path>`, masked |
| Terraform (`*.tf`) | AWS provider region (literal or `var.x` with literal default), `aws_s3_bucket` + public access block / SSE / lifecycle, `aws_cloudwatch_log_group`, `aws_db_instance` | `configuration` / `declared`, state `declared_iac` |
| Scope profile (JSON) | Markets, sector (`general`, `financial`, `health`, `government`, `other`; aliases `sama`, `fintech`, `gov`; string or list), roles, purposes, data categories, providers, stores, deployment, documents, retention obligations | `declaration` / `declared` |
| Documents | Declared in the scope profile; if `path` is given and the file exists it is marked located. **Content is never parsed.** | `document` or `declaration` |

### Personal-data labelling (how "personal data on a path" is inferred)

Values are labelled by variable/attribute/key *names* (e.g. `email`, `phone`, `full_name`,
`national_id`, `customer`), free-text inputs (`question`, `query`, `message`) and retrieved RAG
context. Labels propagate through assignments inside one function. Calls named like
`redact`/`mask`/`anonymize`/`hash` label their own result as sanitized; combining that result with
a raw labelled value preserves the raw label. `len(...)` clears labels. Unknown calls pass labels
through (conservative).

Sensitive column names in CSV-like headers are matched against the upstream `pdpl-audit` keyword table (English and Arabic) on whole tokens of each column name (snake, kebab, camel case; the Arabic article ال is allowed). Deliberately truncated Latin stems such as `diagnos` match as prefixes. Token matching avoids substring hits such as `sect` in `section`, but generic words can still produce hints (for example `minor_version`). Header hits are hints, not findings.

Not supported: cross-module or cross-function flows (beyond direct arguments), class attributes,
containers mutated after creation, dynamic dispatch, other languages, frameworks' implicit logging,
and runtime behaviour.

## Configuration and exclusions

- Excluded directories by default: `.git`, `node_modules`, `vendor`, `dist`, `build`, virtualenvs,
  caches, `.terraform`, `ref` (upstream reference material), `privacy-agent-out` (generated reports).
- Credential-like files are **listed but never opened**: `.env`, `.env.*` (except `*.example|sample|template`),
  `*.pem`, `*.key`, `*.p12`, `*.pfx`, `id_rsa*`, `*.tfstate`, `credentials*`, `.netrc`, `.npmrc`, `.pypirc`.
- `--exclude GLOB` (repeatable) matches relative paths or names.
- Bounds: `--max-file-bytes` (default 1,000,000), `--max-files` (default 5,000), 50 MB total. Binary
  files (NUL byte) are skipped. Symlinks (files and directories) are never followed. Every skip is
  listed in the report (`target.walk`).
- Git history is scanned only with `--git-history N`. git runs with textconv filters, external diff drivers, fsmonitor and system config disabled, so repository configuration cannot make it run other programs; output is capped at 50 MB and 300 s.

## Sectors

The declared sector selects the Saudi sector placeholders `SA-SAMA-00` (financial), `SA-HEALTH-00` and `SA-GOV-00`. They are always `Not evaluated` (or `Not applicable` when another sector is declared) and point at the unverified upstream notes in `jurisdictions/saudi_arabia/references/sectors/`. For Saudi transfers, a declared financial, health or government sector adds an open question about sector hosting rules, which keeps the result at `Needs evidence`. An undeclared sector (`null`) is asked about and never treated as `general`.

## Outcome semantics

| Outcome | Meaning |
|---|---|
| Check passed | The evaluated subject meets the check *within the evidence and scope shown*. Document-based passes rely on declared documents whose content was not reviewed. |
| Potential issue | Evidence suggests a gap. Requires human review; never a confirmed violation. |
| Needs evidence | The evidence or scope facts cannot support a conclusion. Missing inputs are listed. Unknown pack applicability always yields this (with `outcome_if_applicable`). |
| Not applicable | Declared facts place the subject or pack outside the rule. Never produced from unknown applicability. |
| Not evaluated | Nothing to evaluate with the supported analysis, or an unsupported placeholder rule. |

Severity, confidence and `human_review_required` are separate fields.

## Known limitations

- Static analysis only; no runtime probing and no provider-account inspection.
- Name-based inference produces false negatives (unusual names) and false positives (non-personal values
  named like personal data). Results are leads with evidence, not proof.
- Provider processing locations come only from declarations or observed region configuration
  (e.g. Bedrock `region_name`, Terraform). No provider geography is assumed.
- A request parameter such as OpenAI `store=False` is recorded but never treated as provider-wide
  zero-data-retention.
- Terraform is read as declared infrastructure; modules, workspaces, `-var` overrides, drift and
  resources outside Terraform are invisible. AWS region geography was checked against AWS
  documentation on 2026-12-11; China regions are marked unverified.
- Masking is pattern-based (see `docs/data-handling.md`).
