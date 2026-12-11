# Saudi Personal Data Protection Law (PDPL) — article-by-article audit map

Source: PDPL, Royal Decree M/19 (1443H), amended by Royal Decree M/148 (1444H). Official English translation published by SDAIA (April 2023 reviewed edition). In force 14 Sep 2023; enforcement after grace period from 14 Sep 2024. Regulator ("Competent Authority"): Saudi Data & AI Authority (SDAIA). The Arabic text is binding; this is a condensed working summary, not the law itself.

Each entry: **what the law says** → **what to look for in a software project**.

## Contents
- Definitions & scope (Art 1–3)
- Data subject rights (Art 4, 9, 21)
- Lawful basis & consent (Art 5–7, 10)
- Processors (Art 8)
- Collection, minimization, notice (Art 11–14)
- Disclosure (Art 15–17)
- Retention & destruction (Art 18)
- Security & breach (Art 19–20)
- Impact assessment (Art 22)
- Health & credit data (Art 23–24)
- Marketing (Art 25–26)
- Research, official documents (Art 27–28)
- Cross-border transfer (Art 29)
- Governance, DPO, records (Art 30–31, 33–34)
- Penalties (Art 35–41)

## Definitions & scope (Art 1–3)
- **Personal data** (1.4): any data that identifies a person directly or indirectly — name, ID number, address, phone, licence numbers, records, assets, bank & card numbers, photos, videos, anything personal.
- **Sensitive data** (1.11): racial/ethnic origin; religious, intellectual or political belief; security/criminal convictions; biometric or genetic data used to identify; health data; data showing that one or both parents are unknown.
- **Credit data** (1.15), **Health data** (1.13), **Genetic data** (1.12) — specific categories with extra rules.
- **Processing** (1.5): any operation — collecting, storing, indexing, linking, sharing, deleting...
- **Controller** decides purpose/means; **Processor** processes on its behalf (1.18–1.19).
- **Scope** (Art 2): any processing in the Kingdom AND processing of data of people residing in the Kingdom by parties outside it (extraterritorial). Includes data of deceased persons if it identifies them or family. Excludes purely personal/family use.
- Audit relevance: if the product has users in Saudi Arabia, PDPL applies even when hosting and company are abroad.

## Data subject rights (Art 4, 9, 21)
Rights: (1) be informed of legal basis + purpose; (2) access; (3) obtain a copy in readable, clear format (portability); (4) correction/completion/update; (5) destruction when no longer needed. Art 5.2 adds: withdraw consent anytime.
Art 21: controller must answer within the period set by the Regulations (30 days, extendable 30 more — see implementing-regs.md).
Art 9: access may be limited only for harm-prevention or public-entity security reasons.
**Look for:** account settings or endpoints for export/download data, edit profile, delete account; admin tooling to fulfil requests; a documented intake channel (email/form) and tracking of response deadlines; consent withdrawal toggle.

## Lawful basis & consent (Art 5–7, 10)
- Art 5: no processing or change of purpose without consent, except Art 6 cases. Regulations decide when consent must be explicit (sensitive data, credit data, marketing, transfers in some cases) and guardian consent for those lacking legal capacity (minors).
- Art 6 (no consent needed): vital interest when contact impossible; required by law or a contract the person is party to; public entity security/judicial; **legitimate interest** of controller — but never for sensitive data.
- Art 7: consent cannot be a condition for a service unless the service directly needs that processing (no bundled consent).
- Art 10: collect directly from the person and use only for the collection purpose, unless exceptions (consent, public source, public entity, vital interest, public health, anonymized storage, legitimate interest w/o sensitive data).
**Look for:** pre-ticked checkboxes, "by using this app you agree to everything" patterns, consent stored with timestamp/version/purpose, separate consent per purpose, withdrawal path, age gate + guardian consent flow, data scraped or bought from third parties.

## Processors (Art 8)
Controller must choose processors with sufficient guarantees and monitor them; sub-processor contracts governed by Regs.
**Look for:** list of third-party processors (cloud, email, SMS, analytics, AI APIs, payment, support desk); data processing agreements (DPAs) referenced in docs; vendor inventory.

## Collection, minimization, notice (Art 11–14)
- Art 11: purpose must be lawful and directly related; collection means must be clear, direct, secure, non-deceptive; content limited to the minimum necessary; stop collecting and destroy data once no longer needed.
- Art 12: **privacy policy** available BEFORE collection, stating purpose, data collected, means of collection, processing, storage, destruction, rights and how to exercise them.
- Art 13: at point of direct collection inform of: legal basis; purpose; which fields are mandatory vs optional; identity of collector (+ representative address if needed); recipients and their capacity; whether data goes outside the Kingdom; consequences of not providing data; rights under Art 4.
- Art 14: verify accuracy, completeness, timeliness, relevance before processing.
**Look for:** privacy policy page/link on signup and in app; just-in-time notices on forms; required vs optional field markers; fields collected but never used; excessive mobile permissions (contacts, location always, microphone) without need; input validation.

## Disclosure (Art 15–17)
- Art 15: disclose to others only with consent, public source, public entity request, public health/safety, anonymized onward processing, legitimate interest (non-sensitive).
- Art 16: never disclose if it threatens security, harms others' privacy, conflicts with minors' interests, etc.
- Art 17: after correction, notify every entity the data was shared with.
**Look for:** data sent to third parties (analytics events with emails/phones, CRM sync, ad pixels, AI prompts containing user data), public endpoints leaking other users' data, propagation of corrections/deletions to processors (webhooks, vendor APIs).

## Retention & destruction (Art 18)
Destroy without undue delay when no longer needed; may keep only anonymized data. Must keep if a law requires a retention period (destroy after it ends) or while needed for court proceedings.
**Look for:** retention policy document; TTLs, scheduled purge jobs, deletion cascades; backups/log retention periods; soft-delete flags that never hard-delete; orphaned files in object storage after account deletion.

## Security & breach (Art 19–20)
- Art 19: all necessary organizational, administrative and technical measures, including during transfer.
- Art 20: notify SDAIA on any breach, damage or illegal access (72h per Regs); notify data subjects when it may harm them.
**Look for:** everything in nca-controls.md; incident response runbook naming SDAIA notification within 72 hours via the National Data Governance Platform; audit logging enabling breach detection.

## Impact assessment (Art 22)
DPIA for any product/service depending on the nature of processing (triggers in implementing-regs.md).
**Look for:** DPIA documents in repo/docs, especially for sensitive data, profiling, AI features, large-scale tracking, dataset linking.

## Health & credit data (Art 23–24)
- Art 23: health data access restricted to the minimum staff needed to provide care/insurance.
- Art 24: credit data needs explicit consent verification; notify the person when someone requests disclosure of their credit data; also Credit Information Law.
**Look for:** role-based access on medical/credit tables, access logging, explicit consent records, disclosure notifications.

## Marketing (Art 25–26)
- Art 25: no ads/awareness messages to personal email, SMS, post without prior consent + clear opt-out mechanism.
- Art 26: marketing use only for data collected directly from the person with consent; never sensitive data.
**Look for:** marketing opt-in checkbox (not pre-ticked, separate from terms), unsubscribe links in emails, SMS STOP handling, marketing lists sourced from purchased data, segmentation using sensitive data.

## Research & official documents (Art 27–28)
- Research/statistics without consent only if de-identified, or identity destroyed before disclosure (non-sensitive), or required by law/agreement.
- Art 28: do not copy official documents (ID cards, passports, Iqama) where person is identifiable, unless required by law or requested by a competent authority.
**Look for:** uploads/storage of national ID / Iqama / passport images — flag unless a legal requirement (e.g. KYC under SAMA/AML) is documented.

## Cross-border transfer (Art 29)
Transfer outside KSA allowed for: Kingdom agreements, Kingdom interests, obligations to the data subject, other purposes per Regs. Conditions: no harm to national security; adequate protection abroad (at least equivalent); minimum data necessary. Exceptions for vital interests/disease. See transfer-rules.md.
**Look for:** hosting region of DB/storage/compute; every SaaS/API endpoint receiving personal data and where it is hosted (US/EU analytics, AI APIs, email/SMS providers, error trackers, CDNs logging IPs).

## Governance (Art 30–31, 33–34)
- Art 30: SDAIA supervises (SAMA keeps powers over financial sector); DPO appointment where Regs require; cooperate with SDAIA; national register of controllers.
- Art 31: **Records of processing activities (RoPA)** with at least: controller contact; purpose; categories of data subjects; recipients; transfers outside KSA; expected retention period. Keep available for SDAIA.
- Art 33: SDAIA licenses certification and audit bodies.
- Art 34: data subjects can complain to SDAIA.
**Look for:** RoPA document, DPO named with contact in privacy policy, registration on SDAIA national register (where required), complaints channel.

## Penalties (Art 35–41)
- Art 35: disclosing/publishing **sensitive data** unlawfully with intent to harm or for personal benefit: up to 2 years prison and/or up to SAR 3,000,000; doubled for repeat.
- Art 36: any other violation: warning or fine up to SAR 5,000,000; up to double for repeat.
- Art 38: confiscation of gains; publication of the decision at violator's cost.
- Art 40: individuals may sue for material or moral damages.
- Art 41: confidentiality duty continues after employment/contract ends.
Use these to state risk exposure in the report. Never present them as a predicted fine.
