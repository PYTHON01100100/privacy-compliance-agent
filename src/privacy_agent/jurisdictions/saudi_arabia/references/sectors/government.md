# Government sector module (NDMO / DGA / NCA)

Load when the project is built by or for a government entity, semi-government body, government-owned company, or processes government data. Verified as of: 2026-12-08.

## Sources
- **NDMO (National Data Management Office, under SDAIA) Data Management & Personal Data Protection Standards** — 15 domains incl. data governance, data classification, personal data protection, data sharing, open data, freedom of information, data quality, metadata.
- **NDMO Data Classification Policy** — 4 levels: **Top Secret, Secret, Restricted, Public**. Classification by impact assessment; default is Public unless impact justifies higher; register of classified assets with level, dates, review period.
- **NDMO Data Sharing Policy** — sharing agreements between entities, purpose, minimum data.
- **NCA ECC-2:2024 (mandatory)**, **CCC-2:2024**, **DCC-1:2022** — government entities must comply.
- **Digital Government Authority (DGA)** standards for government digital services (e.g. accessibility, Arabic-first, unified identity via Nafath/National SSO) **[verify current DGA standards]**.
- Government cloud: Cloud First Policy; use CSPs registered/accredited by NCA/CST; classified data stays in-Kingdom.

## Extra checks
| ID | Check | Ref | Severity if failing |
|---|---|---|---|
| GOV-01 | Data classification documented for each dataset (Top Secret/Secret/Restricted/Public) | NDMO classification | High (document) |
| GOV-02 | All hosting in-Kingdom on NCA-accredited/CST-registered cloud | NDMO, CCC, Cloud First | Critical |
| GOV-03 | No third-party SaaS outside KSA receiving government or citizen data | NDMO, PDPL Art 29 | Critical |
| GOV-04 | Authentication via national identity (Nafath / National SSO) where citizen-facing **[verify requirement]** | DGA | Medium |
| GOV-05 | Full ECC-2 mandatory scope — run every nca-controls.md check at mandatory level | NCA ECC | per finding |
| GOV-06 | Arabic-first user interface and privacy notice | DGA, PDPL Art 12 | Medium |
| GOV-07 | Data sharing with other entities governed by sharing agreements | NDMO data sharing | Medium (document) |
| GOV-08 | Open data publications are anonymised | NDMO open data, PDPL Art 18 | High |
| GOV-09 | Audit logging and log retention at NCA mandatory levels | ECC 2-12 | High |
| GOV-10 | DPO appointed (public entity, large scale) and controller registered with SDAIA | PDPL Art 30, Regs | High (document) |
