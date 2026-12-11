# Health sector module

Load when the project handles health data: clinics, hospitals, telemedicine, pharmacy, health insurance, fitness/wellness apps recording medical conditions, lab results, mental health, pregnancy, medications. Verified as of: 2026-12-08.

Health data is **sensitive data** under PDPL (Art 1.11, 1.13) — explicit consent, DPIA, no legitimate-interest basis, Art 23 access minimisation, Art 35 criminal penalties for wilful disclosure.

## Sources
- PDPL Art 23 + Implementing Regulations (health data controls).
- Ministry of Health (MOH) eHealth standards & **Saudi Health Information Exchange (SHIE) Policies** (IS0303) — purpose of use, information security, subject-of-care rights, identity management, authentication, consent & access control, audit, breach notification, secondary use.
- National Health Information Center (NHIC) / Saudi Health Council standards; Council of Health Insurance (CHI) for insurers; NPHIES platform rules for claims **[verify current]**.
- NCA ECC + DCC for hosting/classification.

## Extra checks
| ID | Check | Ref | Severity if failing |
|---|---|---|---|
| HLT-01 | Explicit, separate consent for health data processing, stored with timestamp/version | PDPL Art 5, Regs | High |
| HLT-02 | Role-based access: only staff needed for care see records; break-glass access logged | PDPL Art 23 | High |
| HLT-03 | Full audit log of record views/edits (user ID, timestamp, record, action); access to logs restricted | SHIE Audit policy | High |
| HLT-04 | Health data encrypted at rest (field or DB level) and in transit | PDPL Art 19, NCA 2-8 | Critical if exposed, else High |
| HLT-05 | Health data hosted in-Kingdom or documented transfer safeguard + risk assessment | PDPL Art 29, Transfer Regs | Critical |
| HLT-06 | No health data in analytics events, logs, push notification text, error trackers, LLM prompts abroad | PDPL Art 15, 29 | High |
| HLT-07 | DPIA document exists | PDPL Art 22 | High (document) |
| HLT-08 | Research/secondary use only on de-identified data or with Data Use Agreement | PDPL Art 27, SHIE secondary use | High |
| HLT-09 | Patient opt-out / consent flags respected if integrating with SHIE/NPHIES | SHIE consent policy | Medium |
| HLT-10 | Retention: medical records retained per MOH rules (may override user deletion — document legal basis) | PDPL Art 18.2 | Medium |
| HLT-11 | DPO appointed (core activity = sensitive data) | PDPL Art 30, Regs | Medium (document) |
