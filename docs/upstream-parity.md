# Upstream parity: AliCreating/PDPL `pdpl-audit` 0.1.0

Which upstream features this project reflects, builds on, or deliberately leaves out. Status as of
version 0.1.0 (2026-12-11). Check IDs refer to upstream `references/checks-catalog.md` (copied to
`src/privacy_agent/jurisdictions/saudi_arabia/references/`).

**Legend:** **Built** = implemented and tested here · **Partial** = part of the upstream scope ·
**Not built** = not implemented (reason given) · **By design** = intentionally different.

## Tooling

| Upstream feature | Status | Here |
|---|---|---|
| `bin/install.js` (copy skill into `~/.claude/skills`, `--project`, `--force`, symlink-safe) | **Built** | `privacy-agent skills install` - Claude Code (`.claude/skills`), Codex and other Agent Skills readers (`.agents/skills`), any `--dest`; user or project scope; no overwrite without `--force`; a symlinked target is removed as a link only. No Node needed. |
| `npx skills add` / skills.sh listing | Not built | Requires publishing to that registry; not requested. Skills ship inside the Python package. |
| `SKILL.md` single Saudi skill | **Built, extended** | Five skills: `privacy-audit` (comparison) plus `eu-audit`, `california-audit`, `china-audit`, `saudi-audit`. All call the deterministic CLI. |
| `scripts/detect_stack.py` - services by dependency | **Built** | Python (`requirements*.txt`, `pyproject.toml`) and JavaScript (`package.json`, upstream service table). Candidates only. Upstream "typical location" strings not adopted (unverified). |
| `detect_stack.py` - region hints in config | **Partial** | Terraform/AWS region with reviewed geography, Bedrock `region_name`. Vercel/Wrangler/Fly/Firebase region hints not built: their region codes are not mapped to reviewed geography. |
| `detect_stack.py` - env var names | By design | `.env` files are not opened at all; only presence and ignore status are reported. |
| `detect_stack.py` - governance docs by file name | **Built** | `governance_doc_candidate` evidence; never counts as a document until declared in the scope profile. |
| `detect_stack.py` - iOS/Android permissions, locales/Arabic, ORM schemas, migrations, CI files, public dirs | Not built | Mobile and web-UI analysis is outside the first release; listed as planned. |
| `scripts/scan_pii.py` - Saudi IDs, Iqama, mobile, IBAN, cards, email | **Built** | Same validators (Luhn, mod-97), plus CN resident ID and US SSN. |
| `scan_pii.py` - IPv4 | **Built** | Upstream ignore list plus RFC 5737 documentation ranges; masked in output. |
| `scan_pii.py` - XLSX | **Built** | Shared strings and sheets, with size and decompression bounds. |
| `scan_pii.py` - sensitive column dictionary | **Built** | Full upstream table (English + Arabic), token-based matching instead of substrings. |
| `scan_pii.py` - git history (`--git-history N`) | **Built (opt-in)** | `audit --git-history N`; added lines only; limited to the scanned folder; git run with textconv, external diff and system config disabled (tested against a hostile repository config). |
| `scan_pii.py --all-text` | Partial | Python and Markdown are scanned as text; other source languages are not. |
| `scripts/scan_secrets.sh` - regex set | **Built** | Python re-implementation; type and `file:line` only; also over git history when enabled. |
| `scan_secrets.sh` - gitleaks / trufflehog | Not built | External tools are not invoked; recommend running them separately. |
| `scripts/score.py` | By design | No single score: it hides unassessed rules. Coverage, open items and source currency are reported instead. |
| Report template (`PDPL-COMPLIANCE-REPORT.md`) | **Built, extended** | Disclaimer, scope, inventory/flow map, findings with evidence, compliance matrix (four packs), open items (documents & processes to-do), source currency (law currency), method & limitations. Remediation order is not ranked automatically. |
| Phase 1 law-change web search | **Partial** | Deterministic source-currency flags in every report; the skills may run an optional web check, labelled model-generated and never altering findings. |
| Phase 6 live checks (headers, privacy page, trackers before consent) | Not built | Runtime probing needs explicit configuration and data-handling rules; planned (IDEAS #13). |

## Check catalogue (upstream sections A-N)

| Area | Upstream checks | Status here |
|---|---|---|
| A Notice (NT-01..06) | Policy exists, content, Arabic version, just-in-time notice | **Partial**: notice content declared in scope (`discloses_retention`, `discloses_cross_border_transfer`) evaluated per pack; Arabic version, just-in-time notices and policy-vs-reality not built (need UI/web analysis). `draft notice` lists facts the notice should reflect. |
| B Consent (CN-01..07) | Pre-ticked boxes, bundling, records, withdrawal, cookies, ATT | **Partial**: China separate consent (disclosure, cross-border) via declared records. UI consent checks not built. |
| C Minimisation (MN-01..05) | Unused fields, permissions, ID copies, full national ID | **Partial**: personal data in logs and prompts (all packs). Others not built. |
| D Data subject rights (DR-01..06) | Export, correct, delete, propagate, intake, identity | **Partial**: delete (subject-scoped delete in code) and propagation to providers (CA). `draft dsr-plan` covers export, intake and identity verification as planning items; no endpoint code. |
| E Retention (RT-01..05) | Schedule, purge jobs, soft delete, logs/backups, inactive accounts | **Partial**: retention per store (purge code, log rotation, S3 lifecycle, CloudWatch), provider retention terms, notices. Soft-delete and inactive-account checks not built. |
| F Third parties (TP-01..07) | Inventory, analytics PII, error tracking PII, LLM prompts, session replay, DPAs, public APIs | **Built for TP-01, 02, 03, 04, 06** (Python SDKs: OpenAI, Anthropic, Gemini, Cohere, Mistral, Bedrock, Sentry incl. `send_default_pii`, PostHog, Mixpanel, Segment, Twilio, SendGrid). Session replay and public API exposure not built (front-end/runtime). |
| G Cross-border (XB-01..04) | Hosting region, safeguards, sensitive data abroad, disclosure | **Built (XB-01, 02, 04)** across EU, China and Saudi packs; XB-03 sensitivity-based escalation not built. Saudi sector hosting questions (SAMA, health, government) added. |
| H Sensitive / children (SD-01..06) | Field dictionary, explicit consent, encryption, biometrics, age gate, credit | **Partial**: SD-01 field dictionary. Others not built. |
| I Marketing (MK-01..04) | Opt-in, unsubscribe, separation | Not built (outside the first-release questions). |
| J Breach & logging (BR-01..05) | Incident plan, security logging, no secrets/IDs in logs, alerting, security.txt | **Partial**: personal data in logs (BR-03, privacy part). Others are security-programme checks; not built. |
| K Governance documents (GV-01..09) | RoPA, DPIA, DPO, register, DPAs, transfers, retention schedule | **Partial**: DPAs, transfer safeguards, retention schedule, PIA (China) as declared documents; governance-doc candidates by file name; `draft inventory` as a RoPA draft. DPO/register not built. |
| L Security (SC-01..24, NCA) | Secrets, auth, injection, XSS, headers, crypto, IaC | **Partial**: SC-01 secrets, SC-03 `.env` ignore status, SC-13/SC-21 subset via Terraform (encryption, public RDS, S3 public access). General application security is out of scope; use dedicated security tools. NCA controls remain reference material. |
| M Data files (DF-01..05) | Real data in dumps, history, public assets, synthetic test data, committed dumps | **Built (DF-01, 02 opt-in, 04, 05)** as repository-hygiene observations. DF-03 public assets not distinguished. |
| N Live (LV-01..09) | Live URL checks | Not built (see phase 6). |
| Sector: SAMA, health, government | SAMA-01..09, HLT-01..11, GOV-01..10 | **Placeholders** `SA-SAMA-00`, `SA-HEALTH-00`, `SA-GOV-00` selected by the declared sector (never evaluated) plus sector hosting questions on Saudi transfers. Upstream notes kept as unverified reference material. Becoming rules requires official-source review. |

## Where this project goes beyond upstream

- Four jurisdictions compared on shared evidence, with five comparison classes; per-jurisdiction folders, reports and skills.
- Applicability is three-valued and separate from outcome; unknown never becomes "not applicable".
- Source review status, versions and dates per rule; unverified rules excluded from CI gating by default.
- Deterministic local core (no model needed), AST analysis instead of grep for Python, masked evidence everywhere.
- Data-flow map, Terraform/AWS declared-infrastructure checks, baseline diff and CI gate, reviewable patch, evidence-linked drafts.
