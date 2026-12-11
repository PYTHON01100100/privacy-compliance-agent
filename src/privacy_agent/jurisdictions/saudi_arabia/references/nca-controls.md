# NCA cybersecurity controls — software-relevant subset

National Cybersecurity Authority (NCA, nca.gov.sa). Verified as of: 2026-12-08.
- **ECC-2:2024** Essential Cybersecurity Controls — mandatory for government entities, their companies, and Critical National Infrastructure operators; widely used as the baseline by private companies and demanded by government/enterprise customers. ECC-2 removed explicit in-country hosting control (moved to NDMO/SDAIA).
- **CCC-2:2024** Cloud Cybersecurity Controls — for cloud service providers (CSPs) and tenants (CSTs) serving in-scope entities; ECC compliance is a prerequisite.
- **DCC-1:2022** Data Cybersecurity Controls — extension of ECC for protecting data by classification level (Top Secret/Secret/Restricted).
- Others (mention only if relevant): TCC (telework), OTCC (operational technology), CSCC (critical systems), SMACC (social media accounts), OSMACC.

ECC subdomain numbers and names below were checked against the official ECC-2:2024 English text (verified 2026-12-08). Cite them as `ECC 2-12` etc.; open the NCA document before quoting an individual control number. CCC-2:2024 and DCC-1:2022 summaries were **not** checked against their official texts — cite those by framework name only. The PDPL (Art 19) itself requires "all necessary technical measures" — map every security finding to Art 19 plus the closest NCA subdomain.

ECC-2 scope: government agencies, their affiliated companies and entities (inside and outside the Kingdom), and private entities owning, operating or hosting Critical National Infrastructure. NCA encourages all others to use it as best practice. Subdomain 4-2 binds in-scope entities that use or plan to use cloud/hosting.
Applicability: say in the report whether the organisation is likely in mandatory NCA scope (government, government-owned, CNI) or using NCA as best-practice baseline.

## 1 — Governance
| Subdomain | What to check in a project |
|---|---|
| 1-6 Cybersecurity in IT project management (secure SDLC) | CI has security steps (SAST, dependency audit, secret scanning); code review required (branch protection); security requirements documented. |
| 1-7 Compliance with cybersecurity standards, laws, regulations | Evidence of PDPL/NCA compliance tracking. |
| 1-8 Periodical cybersecurity review and audit | Evidence of periodic reviews (organisational). |
| 1-10 Awareness and training | Organisational — not verified. |
| 1-9 Cybersecurity in human resources | N/A for code; list as "organisational — not verified". |

## 2 — Defense
| Subdomain | What to check |
|---|---|
| 2-1 Asset management | Inventory of services, data stores, third parties (can come from detect_stack output). |
| 2-2 Identity & access management | MFA available/enforced for admins; strong password policy; password hashing (bcrypt/argon2/scrypt — not MD5/SHA1/plain); session expiry & rotation; least privilege roles; no shared admin accounts; service account keys not in repo; access reviews. |
| 2-3 System & processing facilities protection | Hardened configs, debug mode off in prod, no default credentials, container images pinned, minimal privileges. |
| 2-4 Email protection | Anti-phishing/anti-spoofing for the sending domain (SPF, DKIM, DMARC) when the product sends email; MFA on webmail/admin mail. |
| 2-5 Network security | CORS not `*` with credentials; DB not publicly exposed; firewall/security groups in IaC not 0.0.0.0/0 on DB/SSH ports; rate limiting. |
| 2-6 Mobile device security | Mobile apps: no sensitive data in plain UserDefaults/SharedPreferences; Keychain/Keystore for tokens; ATS/cleartext traffic disabled; certificate pinning for high-risk apps; no PII in logs. |
| 2-7 Data & information protection | Data classification; PII masked in non-prod; no real data in seeds/fixtures; DLP for exports. |
| 2-8 Cryptography | TLS 1.2+ everywhere; HSTS; encryption at rest for DB/storage/backups; field-level encryption for national ID, health, card data; keys in KMS/secret manager; no hardcoded keys; no weak algorithms (MD5, SHA1, DES, RC4, ECB mode). |
| 2-9 Backup & recovery | Backups configured, encrypted, tested restore; retention aligns with PDPL Art 18. |
| 2-10 Vulnerability management | Dependency scanning (Dependabot/Renovate/npm audit/pip-audit); known-critical CVEs in lockfiles. |
| 2-11 Penetration testing | Evidence of pentest reports (organisational). |
| 2-12 Event logs & monitoring | Security events logged (login, failed login, admin actions, data export, permission changes); logs centralized; retention at least 12 months (ECC 2-12-3-5); logs exclude passwords, tokens, full national IDs, card numbers. |
| 2-13 Incident & threat management | Incident response plan; contacts; ties into PDPL 72h SDAIA notification. |
| 2-15 Web application security | OWASP Top 10: injection (raw SQL string concat), XSS (dangerouslySetInnerHTML, innerHTML, `v-html`), CSRF protection, SSRF, IDOR (object access without ownership check), file upload validation, security headers (CSP, X-Frame-Options/frame-ancestors, X-Content-Type-Options, Referrer-Policy, Permissions-Policy), secure cookies (Secure, HttpOnly, SameSite), WAF. |

## 3 — Resilience
| 3-1 Business continuity | DR plan, multi-AZ, RTO/RPO documented (organisational). |

## 4 — Third-party & cloud
| Subdomain | What to check |
|---|---|
| 4-1 Third-party cybersecurity | Vendor list with security review; DPAs; least-privilege API keys for vendors. |
| 4-2 Cloud computing & hosting | Cloud region, tenant isolation, provider NCA/CST registration for in-scope entities; data classification decides allowed hosting. |

## CCC-2:2024 extras (tenants)
- Data residency per classification; encryption with tenant-controlled keys for sensitive data; cloud audit logs enabled (CloudTrail etc.); MFA on cloud console root/admin; no public buckets; IaC scanning.

## DCC-1:2022 extras
- Controls scale with classification: Restricted and above need encryption at rest + in transit, access logging, data masking in non-prod, secure deletion, DLP, and in-Kingdom storage for classified government data.

## Severity guidance
- Critical: secrets/private keys in repo or client bundle; public DB/bucket with personal data; auth bypass/IDOR exposing other users' data; plaintext passwords; sensitive data unencrypted and exposed.
- High: weak hashing; no TLS/HSTS; missing authorization checks; PII in logs sent to third parties; no rate limiting on auth; critical CVEs.
- Medium: missing security headers; long-lived sessions; no MFA for admins; insufficient audit logging.
- Low: hardening and hygiene items.
