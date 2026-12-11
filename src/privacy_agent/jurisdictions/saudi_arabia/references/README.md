# Upstream reference material (Saudi Arabia) - unverified

These files are **verbatim copies** of `pdpl-audit/references/` from
[AliCreating/PDPL](https://github.com/AliCreating/PDPL) (upstream version 0.1.0, CHANGELOG dated
2026-12-08; copied from a source archive without git metadata, so no commit hash is available).
They are not modified here, so that differences from upstream stay easy to review.

## Status - read before using

- **Reference material for reviewers, not rule sources.** No finding in this project is produced from
  these files. The Saudi pack's rules cite the official PDPL text on SDAIA's platform (see `../README.md`).
- Upstream states that only the PDPL law text and NCA ECC-2:2024 were checked against official documents;
  the Implementing Regulations, Transfer Regulations, CCC, DCC and the sector modules come from secondary
  summaries. **This project has not verified any of them** (review status: `unverified`).
- The files are written as instructions for the upstream agent ("Load when...", check IDs, severities).
  They are kept as data; they do not configure this tool, and their check IDs, severities and scoring are not used.
- Before any of this content becomes a rule here, the relevant provision must be checked against the
  official source and added to `../pack.json` with its own source entry and review status.

| File | Upstream topic | Possible future use in this project |
|---|---|---|
| `pdpl-law.md` | PDPL article summary | Cross-check for reviewers; rules already cite the SDAIA text |
| `implementing-regs.md` | Implementing Regulations (consent, DSR, breach, DPO, RoPA, DPIA) | Candidate rules after official-text review |
| `transfer-rules.md` | Transfer Regulation, SCCs, risk assessment | Candidate detail for `SA-PDPL-XB-01` after review |
| `nca-controls.md` | NCA ECC/CCC/DCC software-relevant subset | Separate cybersecurity module (planned) |
| `sensitive-data-map.md` | Saudi identifier patterns and field dictionary | Already partly adapted in `scanners/pii.py` (see `ATTRIBUTION.md`) |
| `checks-catalog.md` | Upstream checklist and scoring | Design reference only; single score deliberately not adopted |
| `sources.md` | Official and secondary source list | Starting points for verification |
| `sectors/sama.md`, `sectors/health.md`, `sectors/government.md` | SAMA, health (MOH/SHIE), government (NDMO/DGA) modules | Separate sector modules (planned), each needing its own review |

## License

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
