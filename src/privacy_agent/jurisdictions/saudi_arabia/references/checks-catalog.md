# Checks catalog

Every check has: ID · what · rule reference · how to detect · default severity · typical fix. Severity is a default — raise it when sensitive/health/credit data or large scale is involved, lower it when the data is clearly non-identifying.

Statuses: **Pass** (evidence it is done) · **Fail** (evidence it is missing/wrong) · **Partial** · **Needs document** (organisational, cannot be seen in code, and the user has not said whether it exists) · **Cascade** (fails only because its root check failed — list it, but don't score it twice) · **N/A** (with reason) · **Not verified** (could not check) · **Info** (inventory-only checks like SD-01).

Status rules:
- A document the user **confirms does not exist** is **Fail**, not Needs document.
- **Cascade roots**: if NT-01 (no privacy policy) fails, NT-02, NT-03, NT-06 and XB-04 are Cascade. If GV-01 (no RoPA) fails, nothing cascades. If DR-03 (no deletion) fails, DR-04 and RT-03 are Cascade. Report them inside the root's finding.
- **Duplicates**: TP-06=GV-05, XB-02=GV-06, RT-01=GV-07, HLT-07=GV-02, HLT-11=GV-03, GOV-10=GV-03, SAMA-03=SD-06. Use the GV/SD ID; `scripts/score.py` folds them automatically.
- **Severity raises**: raise one level when the check involves sensitive, health or credit data, minors, or national IDs at scale. Raise only the check where the harm happens (e.g. XB-03 for health data abroad); don't also raise the check that merely detected the flow.
- **Unverifiable dependency versions** (no lockfile, no audit tool): SC-18 is Not verified, but mention clearly outdated pinned versions in the finding text as "unverified risk".
- "Open" = Fail or Partial.

Detection tips use `rg` (ripgrep) — fall back to `grep -rIn` if not installed. Always exclude `node_modules`, `.git`, `vendor`, `dist`, `build`, `.next`, `Pods`, `DerivedData`, lockfiles (except for dependency checks).

## Contents
- A. Notice & transparency (NT)
- B. Consent (CN)
- C. Minimisation & purpose (MN)
- D. Data subject rights (DR)
- E. Retention & destruction (RT)
- F. Disclosure, third parties & processors (TP)
- G. Cross-border transfer (XB)
- H. Sensitive, health, credit, children (SD)
- I. Marketing (MK)
- J. Breach readiness & logging (BR)
- K. Governance documents (GV)
- L. Security — NCA / Art 19 (SC)
- M. Data files & repo hygiene (DF)
- N. Live deployment (LV)
- Scoring

---

## A. Notice & transparency (NT)
| ID | Check | Ref | Detect | Sev | Fix |
|---|---|---|---|---|---|
| NT-01 | Privacy policy exists and is reachable from app/site | Art 12 | `rg -il "privacy" --glob '*.{tsx,jsx,html,vue,svelte,md,mdx,swift,kt,dart}'`; routes like `/privacy`, `privacy-policy`; mobile settings screen links; live fetch of site footer | High | Publish policy; link in footer, signup, app settings |
| NT-02 | Policy covers Art 12/13 items: controller identity & contact, purposes, legal basis, data categories, mandatory vs optional, recipients, transfers outside KSA, retention, rights + how, SDAIA complaint right, DPO contact, last-updated date | Art 12–13 | Read policy text; tick each item | Medium per missing group (High if no transfer disclosure while transferring) | Add missing sections |
| NT-03 | Arabic version of privacy policy and consent text | Art 12 (clear language), user decision | Look for `ar` locale files, RTL pages, `/ar/privacy`, Arabic characters `[؀-ۿ]` in policy files | Medium | Provide Arabic translation |
| NT-04 | Just-in-time notice at collection points (signup, forms, permission prompts) | Art 13 | Inspect form components; iOS `Info.plist` `NS*UsageDescription` strings meaningful; Android permission rationale | Low–Medium | Add short notice + link near forms |
| NT-05 | Mandatory vs optional fields marked | Art 13.2 | Form schemas (zod/yup/Joi `required`), UI asterisks | Low | Mark optional fields; don't force optional ones |
| NT-06 | Policy matches reality (every third party & data type found in discovery is disclosed) | Art 12–13 | Diff discovery inventory vs policy | High if undisclosed sharing | Update policy or stop sharing |

## B. Consent (CN)
| ID | Check | Ref | Detect | Sev | Fix |
|---|---|---|---|---|---|
| CN-01 | No pre-ticked consent boxes | Art 5, Regs | `rg -n "defaultChecked|checked=\{?true|checked: true|isOn: true|initialValue.*true" ` near consent/marketing/terms | High | Default unchecked |
| CN-02 | Consent not bundled with terms; separate per purpose | Art 7 | Single "I agree to Terms and Privacy and marketing" checkbox | Medium | Separate checkboxes per purpose |
| CN-03 | Consent records stored (user, timestamp, text/version, purpose, channel) | Regs (proof of consent) | Schema/migrations: tables/columns `consent`, `consents`, `agreed_at`, `terms_version`, `marketing_opt_in` | Medium | Add consent log table |
| CN-04 | Withdrawal possible and as easy as giving | Art 5.2 | Settings toggles, API to revoke, unsubscribe | Medium | Add toggles/endpoint |
| CN-05 | Analytics/tracking/ad cookies only after consent (web) | Art 5, 10 | Analytics init at app start without consent gate: `posthog.init`, `gtag(`, `mixpanel.init`, `fbq(`, `amplitude.init`, `Sentry.init` with `sendDefaultPii: true`; cookie banner library presence (cookieconsent, onetrust, klaro) | High | Gate trackers behind consent, default opt-out |
| CN-06 | Mobile tracking (ATT on iOS, ad IDs) only with consent | Art 5 | `AppTrackingTransparency`, `ASIdentifierManager`, `AdvertisingIdClient` usage before consent | Medium | Request permission and honour it |
| CN-07 | Legitimate interest not used for sensitive data; assessment documented if used | Art 6.4 | Policy text mentions legitimate interest; docs | Medium | Write LIA or switch to consent |

## C. Minimisation & purpose (MN)
| ID | Check | Ref | Detect | Sev | Fix |
|---|---|---|---|---|---|
| MN-01 | No fields collected but unused | Art 11.3 | Compare form/schema fields to reads in code (e.g. column never selected outside insert) | Low–Medium | Drop field |
| MN-02 | No over-broad permissions/scopes | Art 11.3 | iOS Info.plist keys (`NSContactsUsageDescription`, `NSLocationAlwaysAndWhenInUseUsageDescription`), AndroidManifest `READ_CONTACTS`, `ACCESS_BACKGROUND_LOCATION`, `READ_SMS`; OAuth scopes requesting contacts/drive/full profile | Medium | Remove/narrow |
| MN-03 | Copies of official ID documents not stored unless legally required | Art 28 | Upload fields `id_card`, `iqama_image`, `passport_scan`; storage buckets with such prefixes | High (Medium if KYC law documented) | Verify via Nafath/Yakeen-type API instead of storing images, or document legal basis + encrypt |
| MN-04 | Full national ID not used where partial/hashed would do (e.g. display, logs) | Art 11.3 | Rendering `nationalId` in UI lists, logs | Medium | Mask or hash |
| MN-05 | Data quality: validation on inputs | Art 14 | Validation libs on personal fields | Low | Add validation |

## D. Data subject rights (DR)
| ID | Check | Ref | Detect | Sev | Fix |
|---|---|---|---|---|---|
| DR-01 | Access / export own data (readable format, e.g. JSON/CSV/PDF) | Art 4.2–4.3 | Routes/handlers `export`, `download-data`, `/me/data`, `takeout`; admin script | Medium | Add self-service export or documented manual process |
| DR-02 | Correct / update personal data | Art 4.4 | Profile edit screens & PATCH endpoints | Low | Add edit |
| DR-03 | Delete account & data (in-app; Apple also requires in-app deletion) | Art 4.5, 18 | `deleteAccount`, `DELETE /users/:id`, `auth.admin.deleteUser`; check it deletes related rows (FK `ON DELETE CASCADE`), storage files, and calls processors | High if absent; Medium if partial | Implement full deletion cascade |
| DR-04 | Changes/deletions propagated to processors & recipients | Art 17 | Deletion handler calls vendor APIs (Stripe customer delete, PostHog person delete, Mailchimp unsubscribe/delete, Intercom delete) | Medium | Add propagation |
| DR-05 | Request intake + 30-day tracking (support email/form documented) | Art 21, Regs | Policy states channel; ticket process doc | Medium (document) | Publish channel; track deadlines |
| DR-06 | Identity verification before fulfilling requests | Regs | Export/delete require authenticated session or re-auth | Medium | Require re-auth |

## E. Retention & destruction (RT)
| ID | Check | Ref | Detect | Sev | Fix |
|---|---|---|---|---|---|
| RT-01 | Retention periods defined per data category | Art 18, 31 | Docs `retention`, policy section | Medium (document) | Define schedule |
| RT-02 | Automated purge/anonymisation jobs | Art 18 | Cron/scheduled functions (`pg_cron`, Vercel cron, Cloudflare cron triggers, Celery beat, `node-cron`) deleting old rows; TTL indexes (Mongo `expireAfterSeconds`, DynamoDB TTL, Redis EXPIRE) | Medium | Add jobs |
| RT-03 | Soft-delete eventually hard-deletes | Art 18 | `deleted_at`/`is_deleted` columns with no purge | Medium | Purge after grace period |
| RT-04 | Logs/backups retention bounded | Art 18 | Logging provider retention config, backup retention in IaC | Low | Set retention |
| RT-05 | Inactive accounts handled | Art 11.4, 18 | Any inactivity cleanup | Low | Add policy |

## F. Disclosure, third parties & processors (TP)
| ID | Check | Ref | Detect | Sev | Fix |
|---|---|---|---|---|---|
| TP-01 | Inventory of all third parties receiving personal data | Art 8, 13.4, 31 | From detect_stack.py + `rg` for SDK imports and outbound `fetch`/`axios` hosts | Medium | Maintain list |
| TP-02 | No PII in analytics events / identify calls beyond need | Art 11, 15 | `posthog.identify(`, `analytics.identify(`, `mixpanel.people.set`, `gtag('set','user_data'` with email/phone/name/nationalId; `capture(` properties | High | Use opaque user IDs; drop PII props |
| TP-03 | No PII in error tracking (Sentry `sendDefaultPii`, `setUser({email})`, breadcrumbs of request bodies) | Art 15, 19 | `rg -n "sendDefaultPii|setUser\(|beforeSend"` | Medium | Scrub PII |
| TP-04 | No PII in prompts to LLM/AI APIs without basis/redaction | Art 15, 29 | `openai`, `anthropic`, `@ai-sdk`, `generativeai`, `chat.completions`, `messages.create` with user records interpolated | High | Redact, minimise, disclose, safeguard transfer |
| TP-05 | Ad pixels / session replay not capturing form inputs | Art 15 | `fbq`, `ttq`, `snaptr`, session replay (`posthog` recording, Hotjar, Clarity, FullStory) without input masking (`maskAllInputs`) | High | Mask inputs, consent gate |
| TP-06 | DPAs with processors | Art 8 | Docs / legal folder | Medium (document) | Sign DPAs |
| TP-07 | Public endpoints/APIs don't expose other users' personal data | Art 15, 19 | Public routes returning user objects with email/phone; GraphQL introspection exposing PII fields | Critical if exploitable | Restrict fields, auth |

## G. Cross-border transfer (XB)
| ID | Check | Ref | Detect | Sev | Fix |
|---|---|---|---|---|---|
| XB-01 | Hosting region of DB/storage/compute identified | Art 29 | IaC (`region =`, `location`), `vercel.json` `regions`, `wrangler.toml` placement, Supabase project region (MCP `get_project`), Firebase `firebase.json`, env `AWS_REGION` names (not values of secrets), `fly.toml primary_region` | Info→High | Record; move to KSA region or document safeguard |
| XB-02 | Every non-KSA destination has a documented safeguard (SCCs/BCRs/cert) + transfer risk assessment | Art 29, Transfer Regs | Docs; none found ⇒ Needs document | High | Sign SDAIA SCCs; do assessment |
| XB-03 | Sensitive/health/credit data not sent abroad without safeguards | Art 29, Regs | Cross-reference SD findings with destinations | Critical | Localise or safeguard |
| XB-04 | Privacy policy discloses transfers | Art 13.4 | Policy text | High | Disclose |

## H. Sensitive, health, credit, children (SD)
| ID | Check | Ref | Detect | Sev | Fix |
|---|---|---|---|---|---|
| SD-01 | Sensitive fields identified (field-name dictionary) | Art 1.11 | Run keyword list from sensitive-data-map.md over migrations, ORM models (Prisma `schema.prisma`, Drizzle, TypeORM entities, Django models, SQLAlchemy, Core Data `.xcdatamodeld`, Room entities, Firestore rules) | Info | — |
| SD-02 | Explicit consent for sensitive data | Art 5, Regs | Consent flow specific to that data | High | Add explicit consent |
| SD-03 | Sensitive data encrypted at rest (field-level or DB) & access restricted | Art 19, 23 | pgcrypto, KMS envelope encryption, `@Encrypted`, RLS policies on those tables | High | Encrypt + RLS/RBAC |
| SD-04 | Biometric use (Face ID/Touch ID local auth is fine — LocalAuthentication doesn't give the app biometric data); storing face images/embeddings is sensitive | Art 1.11 | `face_embedding`, face recognition SDKs | High | Explicit consent, DPIA, minimise |
| SD-05 | Age gate / guardian consent where minors may use service | Art 5.1, Regs | Age/DOB collection, `isMinor`, parental consent flow; edtech/kids apps | High if minors targeted | Add guardian consent |
| SD-06 | Credit data explicit consent + disclosure notification | Art 24 | See sectors/sama.md | High | — |

## I. Marketing (MK)
| ID | Check | Ref | Detect | Sev | Fix |
|---|---|---|---|---|---|
| MK-01 | Separate, unticked marketing opt-in | Art 25–26 | Signup forms; `marketing_opt_in` default | High | Add opt-in |
| MK-02 | Unsubscribe in every marketing email/SMS; honoured | Art 25 | Email templates (`unsubscribe`, `List-Unsubscribe` header), SMS STOP handling | Medium | Add link/header |
| MK-03 | Transactional vs marketing separated | Art 25 | Separate lists/streams | Low | Separate |
| MK-04 | No marketing using sensitive data or purchased lists | Art 26 | Segment definitions, imported contact CSVs | High | Stop |

## J. Breach readiness & logging (BR)
| ID | Check | Ref | Detect | Sev | Fix |
|---|---|---|---|---|---|
| BR-01 | Incident response plan with SDAIA 72h notification & data subject notice | Art 20, Regs | `SECURITY.md`, `incident*.md`, runbooks | High (document) | Write runbook (template in report) |
| BR-02 | Security event logging (auth events, admin actions, data exports, permission changes) | Art 19–20, NCA 2-12 | Audit log tables/middleware | Medium | Add audit log |
| BR-03 | Logs don't contain passwords, tokens, full IDs, card numbers, health data | Art 19, NCA 2-12 | `rg -n "console\.log\(.*(password|token|nationalId|iqama|card|email|phone)" -i`, `logger.(info|debug)` with `req.body`, `print(` of user objects | High | Redact |
| BR-04 | Alerting on anomalies (failed logins spikes, mass export) | NCA 2-12/2-13 | Monitoring config | Low | Add alerts |
| BR-05 | Vulnerability disclosure channel (`security.txt`, SECURITY.md) | NCA 2-13 | `/.well-known/security.txt` | Low | Add |

## K. Governance documents (GV)
Ask the user if these exist outside the repo; otherwise "Needs document".
| ID | Item | Ref | Sev |
|---|---|---|---|
| GV-01 | Records of processing (RoPA) | Art 31 | High |
| GV-02 | DPIA for high-risk processing | Art 22 | High if triggers present |
| GV-03 | DPO appointed (if required) & published | Art 30 | Medium |
| GV-04 | SDAIA national register (if required) | Art 30.4c, Regs | Medium |
| GV-05 | Processor contracts / DPAs | Art 8 | Medium |
| GV-06 | Transfer safeguards & risk assessments | Art 29 | High if transfers exist |
| GV-07 | Retention schedule | Art 18 | Medium |
| GV-08 | Staff confidentiality undertakings & training | Art 41 | Low |
| GV-09 | Legitimate interest assessments (if relied on) | Art 6.4 | Medium |

## L. Security — NCA / Art 19 (SC)
| ID | Check | Ref | Detect | Sev | Fix |
|---|---|---|---|---|---|
| SC-01 | No secrets in repo/working tree | NCA 2-8, 2-2 | `scripts/scan_secrets.sh` | Critical | Rotate keys, move to secret manager, purge history |
| SC-02 | No secrets in client bundle / public env vars | NCA 2-8 | `NEXT_PUBLIC_*`, `VITE_*`, `EXPO_PUBLIC_*`, `REACT_APP_*` holding service-role/secret keys (e.g. `SUPABASE_SERVICE_ROLE`, `sk_live`, `OPENAI_API_KEY`); keys in iOS/Android source | Critical | Move server-side |
| SC-03 | `.env` files gitignored; `.env.example` has no real values | NCA 2-8 | `git ls-files | rg '\.env'` | High | Untrack, rotate |
| SC-04 | Password hashing strong | NCA 2-2 | bcrypt/argon2/scrypt present; flag `md5(`, `sha1(`, `createHash('sha256')` on passwords, plaintext compare | Critical if plaintext/MD5 | Use argon2id/bcrypt (or managed auth) |
| SC-05 | MFA available, enforced for admins | NCA 2-2 | Auth provider config, TOTP libs | Medium | Enable MFA |
| SC-06 | Authorization on every data access (no IDOR); row-level security on multi-tenant DB | NCA 2-15 | Handlers fetching by ID from params without owner check; Supabase tables without RLS (`alter table ... enable row level security`, MCP `get_advisors`); Firestore rules `allow read, write: if true` | Critical | Add checks/RLS |
| SC-07 | Injection-safe queries | NCA 2-15 | Raw SQL with template strings/concat: `` query(`SELECT ... ${`` , `execute("..." + `, `$queryRawUnsafe`, `.raw(` | High | Parametrize |
| SC-08 | XSS-safe rendering | NCA 2-15 | `dangerouslySetInnerHTML`, `innerHTML =`, `v-html`, `{@html`, `bypassSecurityTrust` with user content | High | Sanitize (DOMPurify) |
| SC-09 | Security headers (CSP, HSTS, frame-ancestors/X-Frame-Options, nosniff, Referrer-Policy, Permissions-Policy) | NCA 2-15, 2-8 | `next.config` headers, middleware, `_headers`, nginx conf, helmet; live response headers | Medium (HSTS High) | Add headers |
| SC-10 | Cookies Secure, HttpOnly, SameSite for session | NCA 2-15 | cookie options | Medium | Set flags |
| SC-11 | CORS restricted | NCA 2-5 | `Access-Control-Allow-Origin: *` with credentials, `cors()` with no options | Medium | Whitelist origins |
| SC-12 | TLS only; no cleartext endpoints | NCA 2-8 | `http://` API base URLs, iOS `NSAllowsArbitraryLoads`, Android `usesCleartextTraffic="true"` | High | Enforce HTTPS |
| SC-13 | Encryption at rest for DB/storage/backups | NCA 2-8 | IaC `storage_encrypted`, `encrypted = true`, KMS; managed providers usually default-on (note) | Medium | Enable |
| SC-14 | Weak crypto absent | NCA 2-8 | `md5`, `sha1` for security, `DES`, `RC4`, `AES/ECB`, `Math.random()` for tokens | Medium–High | Replace |
| SC-15 | Rate limiting on auth/OTP/sensitive endpoints | NCA 2-15 | rate-limit middleware, WAF rules | Medium | Add |
| SC-16 | Session/token lifetime sensible; JWT verified with strong secret/alg | NCA 2-2 | `jwt.sign` long `expiresIn`, `algorithms: ['none']`, `verify` missing | Medium–High | Tighten |
| SC-17 | File uploads validated & private by default | NCA 2-15 | Public buckets (`public-read`, Supabase `public: true` bucket for user docs), no type/size checks | High if personal docs | Private + signed URLs |
| SC-18 | Dependencies without known critical vulns | NCA 2-10 | `npm audit --omit=dev --json` / `pnpm audit` / `pip-audit` / `bundle audit` / `osv-scanner` if available (read-only) | High for critical | Upgrade |
| SC-19 | Mobile secure storage (Keychain/Keystore, not UserDefaults/SharedPreferences/AsyncStorage for tokens/PII) | NCA 2-6 | `UserDefaults.standard.set(` token, `SharedPreferences` putString token, `AsyncStorage.setItem('token'` | High | Use Keychain/Keystore/SecureStore |
| SC-20 | Debug/dev features off in prod (debug flags, verbose errors, source maps public, GraphQL playground) | NCA 2-3 | `DEBUG=True`, `productionBrowserSourceMaps: true`, stack traces returned in API errors | Medium | Disable |
| SC-21 | IaC: no 0.0.0.0/0 on DB/SSH ports; no public DB | NCA 2-5 | Terraform/CloudFormation/Pulumi security groups | Critical | Restrict |
| SC-22 | CI security: secret scanning, dependency scanning, branch protection | NCA 1-6 | `.github/workflows`, dependabot.yml | Low–Medium | Add |
| SC-23 | Backups configured & restore tested | NCA 2-9 | IaC / provider settings / docs | Medium (document) | Configure |
| SC-24 | Admin panels protected (auth + MFA + IP allowlist where possible) | NCA 2-2 | `/admin` routes, internal tools | High if unauthenticated | Protect |

## M. Data files & repo hygiene (DF)
| ID | Check | Ref | Detect | Sev | Fix |
|---|---|---|---|---|---|
| DF-01 | No real personal data in CSV/XLSX/JSON/SQL dumps, seeds, fixtures | Art 19, 11 | `scripts/scan_pii.py <repo>` | Critical if real national IDs/IBANs/health; High for emails/phones in bulk | Delete, purge from history (git filter-repo), rotate exposed, assess breach under Art 20 |
| DF-02 | No personal data in git history (last ~500 commits) | Art 19 | `scan_pii.py --git-history 500` | Critical/High as above | Purge history, assess breach |
| DF-03 | No PII in public/static assets served to everyone | Art 15 | `public/`, `static/`, `assets/` scanned | Critical | Remove |
| DF-04 | Test data is synthetic | Art 11 | Seeds with realistic Saudi IDs that pass Luhn | Medium | Use generators with invalid checksums |
| DF-05 | Database dumps/backups not committed (`*.sql`, `*.dump`, `*.bak`, `*.sqlite`) | Art 19 | `git ls-files` with those extensions | High | Remove & gitignore |

## N. Live deployment (LV) — only with permission, read-only
| ID | Check | Ref | Detect | Sev |
|---|---|---|---|---|
| LV-01 | HTTPS + HSTS + security headers on live URL | NCA 2-8, 2-15 | `curl -sI <url>` | Medium–High |
| LV-02 | Privacy policy reachable, Arabic version reachable | Art 12 | fetch `/privacy`, `/ar/privacy`, footer links | High/Medium |
| LV-03 | No third-party trackers loaded before consent | Art 5 | Built-in browser: load page fresh, read network requests before clicking consent | High |
| LV-04 | Cookies set before consent | Art 5 | Inspect `document.cookie` / Set-Cookie on first load | Medium |
| LV-05 | Supabase advisors (RLS disabled, exposed functions) | NCA 2-15 | Supabase MCP `get_advisors` (security) | Critical for RLS off on PII tables |
| LV-06 | Hosting/deployment region | Art 29 | Vercel/Cloudflare/Supabase MCP project info | Info→High |
| LV-07 | Analytics project PII settings (IP capture, autocapture of inputs, replay masking) | Art 11, 15 | PostHog MCP project settings | Medium |
| LV-08 | `/.well-known/security.txt` | NCA 2-13 | fetch | Low |
| LV-09 | Exposed files (`/.env`, `/.git/config`, source maps) | NCA 2-3 | HEAD requests only, do not download bodies beyond status | Critical if exposed |

## Scoring
Don't tally by hand: write one line per check (`ID<TAB>Status<TAB>Severity`) to a scratch file and run `python3 -I scripts/score.py <file>`. It applies the rules below.

Areas: **PDPL** = sections A–K and LV-02/03/04/06/07 · **Security** = section L plus BR-02..BR-05 and LV-01/05/08/09 · **Data files** = section M · **Sector** = SAMA-/HLT-/GOV- checks.

Weights: Critical 10 · High 6 · Medium 3 · Low 1 · Info 0.
For each area:
- `max = Σ weight of applicable checks` (exclude N/A and Not verified; Needs-document counts as applicable).
- `lost = Σ weight(Fail) + 0.5 × Σ weight(Partial) + 0.5 × Σ weight(Needs document)`; Cascade is excluded like N/A (its root already carries the weight).
- `score = round(100 × (1 − lost/max))`.
- Overall = weighted mean of area scores by their `max`.
- Traffic light: Green ≥ 85 and no Critical open; Amber 60–84 or any High open; Red < 60 or any Critical open (any Critical forces Red regardless of number).
State clearly that the score measures technical readiness, not legal compliance.
