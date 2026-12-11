# Cross-border transfer rules (PDPL Art 29 + Transfer Regulations)

Verified as of: 2026-12-08. Sources: SDAIA Regulation on Personal Data Transfer outside the Kingdom (amended Sep 2024), SDAIA SCCs & Binding Common Rules guidance (2024), SDAIA Risk Assessment Guideline for transfers (Feb 2025); summaries by King & Spalding, Baker McKenzie, HFW, Clyde & Co, Mayer Brown.

## What counts as a transfer
Any sending of, or remote access to, personal data from outside the Kingdom. For software this includes:
- DB, object storage, backups or compute hosted outside KSA (e.g. AWS us-east-1, eu-west-1, Vercel default regions, Supabase non-KSA regions, Firebase US).
- SaaS that receives personal data: analytics (PostHog, Mixpanel, GA4, Amplitude), error tracking (Sentry, Bugsnag), email (SendGrid, Resend, Mailgun, SES), SMS/WhatsApp (Twilio, Unifonic is KSA-based), support/CRM (Intercom, Zendesk, HubSpot), AI/LLM APIs (OpenAI, Anthropic, Google), auth (Auth0, Clerk, Firebase Auth), payments, push notifications (FCM/APNs carry device tokens), logging (Datadog, Logtail), CDNs logging IPs.
- Offshore dev/support teams with production access.

## Legal paths
1. **Adequacy**: country on SDAIA's adequacy list (SDAIA had not published a final list as of the verified date **[verify each run]**).
2. **Appropriate safeguards** (when no adequacy):
   - **Standard Contractual Clauses (SCCs)** — 4 variants: controller→processor, controller→controller, processor→controller, processor→processor. Must be used **unmodified**; surrounding contract cannot contradict them; invalid if destination law prevents the importer from complying.
   - **Binding Common Rules (BCRs)** for intra-group transfers, approved by SDAIA.
   - **Certificate of accreditation** from an SDAIA-licensed body.
   - Other safeguards SDAIA approves.
3. **Derogations** (limited, non-repetitive): performance of a contract with the data subject, vital interests, legal claims, etc. **[verify exact list]**.

## Conditions on every transfer (Art 29.2)
- No harm to national security or vital interests of the Kingdom.
- Minimum data necessary.
- Adequate protection equivalent to PDPL.

## Risk assessment
Required when relying on an appropriate safeguard or derogation, and for continuous or large-scale transfers of sensitive data. SDAIA's Feb 2025 guideline (non-binding) uses four phases: (1) describe transfer — data, parties, purpose, destination; (2) assess destination legal framework & government access; (3) evaluate risks to data subjects; (4) define mitigations (encryption, pseudonymization, contract terms) and decide.

## Sector overrides
- **Government entities / government data**: NDMO data classification and cloud policies; classified data generally must stay in-Kingdom; use NCA-accredited cloud providers.
- **Financial sector**: SAMA cloud framework — in-Kingdom hosting for customer data in most cases, prior SAMA approval for outsourcing/cloud abroad.
- **Health**: MOH/NHIC policies; patient data in-Kingdom strongly expected.
- NCA CCC & ECC-2:2024 removed explicit hosting rules from ECC itself; localization now governed by NDMO/SDAIA and sector regulators.

## What to flag in the audit
- Table of every destination: service, data sent, hosting region, KSA? (Y/N), safeguard documented? (Y/N/unknown).
- Non-KSA destination with personal data and no documented SCCs/BCRs/assessment → **High** (Medium if only pseudonymous IDs).
- Sensitive / health / credit data leaving KSA → **Critical** unless documented safeguard + risk assessment.
- Personal data sent to LLM APIs abroad (prompts with names, phones, IDs) → **High**; recommend redaction, KSA-hosted model, or SCCs + assessment.
- KSA region options exist for many clouds (e.g. Google Cloud Dammam, Oracle Jeddah/Riyadh, Azure/AWS KSA regions as announced, local providers STC Cloud, Mobily, sahara.net) — mention as remediation, verify current availability each run.
