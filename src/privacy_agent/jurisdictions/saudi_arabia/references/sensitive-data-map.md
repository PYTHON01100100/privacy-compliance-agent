# Saudi personal-data patterns & field-name dictionary

Used by `scripts/scan_pii.py` and for manual schema review. Patterns are heuristics: validate with checksums where possible and treat test values (e.g. 1000000000, 0500000000) as test data.

## Identifier patterns
| Type | Pattern | Validation | Category |
|---|---|---|---|
| National ID (citizen) | 10 digits starting `1` | Luhn checksum | Personal (high-risk identifier) |
| Iqama / resident ID | 10 digits starting `2` | Luhn checksum | Personal (high-risk identifier) |
| Border/visitor number | 10 digits starting `3`–`5` **[heuristic]** | — | Personal |
| Saudi mobile | `+9665XXXXXXXX`, `009665XXXXXXXX`, `9665XXXXXXXX`, `05XXXXXXXX` | second digit after 5 in 0,3,4,5,6,7,8,9 | Personal |
| Saudi IBAN | `SA` + 2 check digits + 20 alnum (24 total) | ISO 13616 mod-97 | Personal (financial) |
| Payment card | 13–19 digits (mada, Visa, Mastercard, Amex) | Luhn | Personal (financial, PCI) |
| Commercial Registration | 10 digits, often starts `1010`, `2050`, `4030` | — | Business (personal if sole trader) |
| VAT number | 15 digits, starts and ends with `3` | — | Business |
| Email | RFC-ish regex | — | Personal |
| Passport | 1–2 letters + 6–8 digits **[weak]** | context keyword needed | Personal |
| Date of birth | dates near keywords dob/birth/ميلاد, Hijri dates `14xx/xx/xx` | context | Personal |
| IP address | IPv4/IPv6 | — | Personal (online identifier) |
| GPS coordinates | lat 16–33, lon 34–56 (KSA bounding box) with 4+ decimals | — | Personal (location) |

## Sensitive field-name keywords (schemas, models, forms, CSV headers)
Flag a column/field whose name contains (case-insensitive, also snake/camel variants):

- **Health**: health, medical, diagnosis, disease, condition, allergy, medication, prescription, blood_type, bmi, pregnancy, disability, mental, therapy, symptom, lab_result, icd, صحة, تشخيص, مرض, دواء, حساسية, فصيلة_الدم, حمل, إعاقة
- **Religion / belief / politics**: religion, sect, madhhab, belief, political, party, دين, مذهب, طائفة, انتماء
- **Ethnicity / origin**: race, ethnicity, tribe, qabila, origin, nationality_origin, عرق, قبيلة, أصل
- **Biometric / genetic**: fingerprint, face_id, faceprint, face_embedding, iris, voiceprint, biometric, dna, genome, genetic, بصمة, وجه, جيني
- **Criminal / security**: criminal, conviction, offense, arrest, prison, سوابق, جنائي, حكم
- **Parentage unknown**: unknown_parent, foundling, مجهول_الأب, مجهول_الأبوين, لقيط
- **Credit**: credit_score, simah, loan, debt, installment, default, bnpl, سمة, قرض, مديونية
- **Identity docs**: national_id, nid, iqama, id_number, hawiya, passport, هوية, إقامة, جواز, سجل_مدني
- **Children**: child, minor, kid, student_age, guardian, parent_consent, طفل, قاصر, ولي_الأمر

## Masking rule for reports
Never print a full value. Show type + location + masked form: keep first 2 and last 2 characters, replace the rest with `•` (e.g. `10••••••34`, `SA••••••••••••••••••••12`, `us•••@•••.com`). Report counts per file rather than lists of values.
