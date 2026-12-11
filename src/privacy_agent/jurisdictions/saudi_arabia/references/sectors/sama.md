# Financial sector module (SAMA)

Load when the project is a bank, payment service, fintech, lender, BNPL, insurer, wallet, or sandbox participant regulated by the Saudi Central Bank (SAMA). Verified as of: 2026-12-08. PDPL Art 30.1 keeps SAMA's supervisory powers intact — both regimes apply.

## Frameworks
- **SAMA Cyber Security Framework (CSF) v1.0 (2017)** — mandatory for SAMA member organisations. Domains: Leadership & Governance; Risk Management & Compliance; Operations & Technology; Third-Party (incl. outsourcing and cloud). Maturity levels 1–5, level 3 expected minimum.
- **SAMA Cloud Computing Regulatory Framework** & **Outsourcing Rules** — prior SAMA notification/approval for material outsourcing and cloud; data residency clauses; SAMA audit rights; in-Kingdom hosting expected for customer data unless approved **[verify current text on rulebook.sama.gov.sa]**.
- **SAMA Fundamental Requirements / Regulatory Sandbox** for fintechs seeking licence.
- **Credit Information Law** + PDPL Art 24 for credit data.
- **AML/CTF rules & KYC** (justify collecting ID documents — counters PDPL Art 28 concern when documented).
- **PCI DSS** for card data (industry standard, expected by SAMA and payment schemes).
- SAMA Business Continuity, Cyber Resilience guidance on rulebook.sama.gov.sa.

## Extra checks
| ID | Check | Ref | Severity if failing |
|---|---|---|---|
| SAMA-01 | Customer/financial data hosted in-Kingdom, or SAMA approval documented | Cloud framework | High |
| SAMA-02 | Card PAN never stored unless PCI scope; tokenised via PSP; CVV never stored | PCI DSS, CSF | Critical |
| SAMA-03 | Credit data: explicit consent stored; disclosure requests notify customer | PDPL Art 24 | High |
| SAMA-04 | Strong customer authentication (MFA/OTP) for login and transactions | CSF Operations & Technology | High |
| SAMA-05 | Transaction & admin audit trail, tamper-evident, retained per SAMA | CSF | Medium |
| SAMA-06 | KYC documents (ID/Iqama images) encrypted, access-restricted, retention defined | PDPL Art 18/28, AML | High |
| SAMA-07 | Third-party/cloud contracts include residency, audit rights, breach notice | CSF Third-Party | Medium (document) |
| SAMA-08 | Fraud/transaction monitoring decisions: if fully automated, explicit consent / human review path | PDPL Regs (automated decisions) | Medium |
| SAMA-09 | Secure SDLC: SAST, dependency scan, pentest before release | CSF | Medium |

Mark organisational items (maturity assessments, board governance) as "Not verified — organisational".
