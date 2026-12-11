# Attribution and upstream adaptations

This project studied and partially adapted **[AliCreating/PDPL](https://github.com/AliCreating/PDPL)**
(`pdpl-audit`), released under the MIT License:

```
MIT License

Copyright (c) 2026 pdpl-audit contributors

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## Upstream revision studied

- Local copy: `ref/PDPL-main/` (a source archive without git metadata, so no commit hash is available).
- Identified by `package.json` version **0.1.0** and `CHANGELOG.md` entry **0.1.0 - 2026-12-08**.
- The reference copy is not modified, not imported at runtime and is excluded from scans by default.
  It is listed in `.gitignore`; it is not vendored into this repository.

## What was adapted

| Upstream file | Used in | Adaptation |
|---|---|---|
| `pdpl-audit/scripts/scan_pii.py` | `src/privacy_agent/scanners/pii.py` | Kept: Luhn check, IBAN mod-97 check, Saudi national ID / Iqama / mobile patterns, "looks synthetic" heuristic, first-2/last-2 masking rule, sensitive column keyword dictionary (full upstream table, English + Arabic, matched on whole tokens instead of substrings; three categories added). Changed: generic IBAN lengths; added Chinese resident ID (GB 11643 checksum) and US SSN shape; masking applied at detection time; output is one aggregated evidence record per file; no git-history scan (unbounded input); RFC 2606 reserved domains ignored. |
| `pdpl-audit/scripts/scan_secrets.sh` | `src/privacy_agent/scanners/secrets.py`, `safety.py` | Regex list re-implemented in Python; reports type and `file:line` only. No shell, no external tools (gitleaks/trufflehog) and no git-history scan. Placeholder values ignored. |
| `pdpl-audit/scripts/detect_stack.py` | `src/privacy_agent/scanners/manifests.py`, `safety.py` | Python-package subset of the service table and the skip-directory list. Upstream "typical location" strings were **not** carried over (they are unverified defaults). A dependency is reported as a *candidate* integration only. Env files are not opened at all (upstream read variable names). |
| `pdpl-audit/scripts/scan_pii.py` (`read_xlsx_text`, `scan_git`, `IP_IGNORE`) | `src/privacy_agent/scanners/repo.py`, `pii.py` | XLSX reading with decompression bounds; git-history scan made opt-in, limited to the scanned folder and run with textconv/external diff/system config disabled; IPv4 with upstream ignore list plus RFC 5737 ranges. |
| `pdpl-audit/scripts/detect_stack.py` (`SERVICES` JS names, `GOV_DOCS`) | `src/privacy_agent/scanners/manifests.py`, `repo.py` | `package.json` dependencies as candidate integrations (no location strings); governance-document candidates by file name. |
| `bin/install.js` | `src/privacy_agent/skills_install.py` | Python re-implementation: Claude Code and Agent Skills (`.agents`) targets, `--dest`, no overwrite without `--force`, symlinked target removed as a link only. |
| `pdpl-audit/scripts/score.py` | not used | Deliberately not adapted: this project does not compute a single readiness score, because it would hide unassessed and unresolved rules. Coverage is reported per pack instead. |
| `pdpl-audit/references/checks-catalog.md` | rule design | Status discipline informed the outcome model ("never pass by default", "needs document"). Check IDs and severities were not copied. |
| `pdpl-audit/references/**` (all 10 files, incl. `sectors/`) | `src/privacy_agent/jurisdictions/saudi_arabia/references/` | **Copied verbatim** as reviewer reference material, with the MIT notice in that folder's `README.md` and an entry per file in the Saudi `pack.json` (`reference_material`, `review_status: unverified`, `used_as_rule_source: false`). No finding is produced from them; Saudi rules cite the SDAIA platform text. A test checks the copies stay byte-identical to upstream when `ref/` is present. |
| `pdpl-audit/SKILL.md`, `assets/report-template.md` | `skills/privacy-audit/SKILL.md`, `report.py` | Ideas adopted: read-only audit, masked evidence, explicit "not verified" states, disclaimer at the top of the report. The upstream instruction hierarchy and phases were not imported; the skill here calls the deterministic CLI. |

## What remains Saudi-specific

Saudi identifier patterns are labelled with a Saudi jurisdiction hint in evidence; NCA controls and the
SAMA / health / government sector modules remain upstream-only and are listed as not covered in the Saudi pack.

No upstream endorsement is implied. Upstream legal summaries are not described as independently verified.
