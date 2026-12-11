"""Personal-data pattern detection in repository files.

Adapted from AliCreating/PDPL ``pdpl-audit/scripts/scan_pii.py`` (MIT,
Copyright (c) 2026 pdpl-audit contributors). See ATTRIBUTION.md for the list of
changes. Values are masked at detection time; raw matches never leave this module.
"""
from __future__ import annotations

import re
from typing import Dict, Iterator, List, Tuple

from ..models import Evidence
from ..safety import mask_value

DATA_EXT = {".xlsx", ".csv", ".tsv", ".json", ".jsonl", ".ndjson", ".sql", ".log", ".txt", ".xml",
            ".yaml", ".yml", ".psv", ".dat", ".py", ".md"}

RE = {
    "email": re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"),
    "saudi_national_id": re.compile(r"(?<!\d)1\d{9}(?!\d)"),
    "saudi_iqama": re.compile(r"(?<!\d)2\d{9}(?!\d)"),
    "saudi_mobile": re.compile(r"(?<![\d+])(?:\+?966|00966)5\d{8}(?!\d)|(?<!\d)05\d{8}(?!\d)"),
    "iban": re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b"),
    "cn_resident_id": re.compile(r"(?<!\d)\d{17}[\dXx](?![\dA-Za-z])"),
    "payment_card": re.compile(r"(?<!\d)(?:\d[ \-]?){13,19}(?!\d)"),
    "ipv4": re.compile(r"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])"),
    "us_ssn": re.compile(r"(?<!\d)(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}(?!\d)"),
}
# Upstream ignore list plus reserved documentation domains (RFC 2606).
EMAIL_IGNORE = re.compile(
    r"@(example\.(com|org|net)|[\w.-]*\.example|[\w.-]*\.test|test\.|localhost|users\.noreply\.github\.com)", re.I)
# Upstream IP_IGNORE (private, loopback, well-known DNS, 1.2.3.4) plus RFC 5737 documentation ranges.
IP_IGNORE = re.compile(r"^(0\.|127\.|10\.|192\.168\.|255\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.|1\.2\.3\.4$|8\.8\.|"
                       r"192\.0\.2\.|198\.51\.100\.|203\.0\.113\.)")
# Jurisdiction relevance (informational): which packs typically care about the identifier.
TYPE_REGIONS = {
    "saudi_national_id": "saudi_arabia", "saudi_iqama": "saudi_arabia", "saudi_mobile": "saudi_arabia",
    "cn_resident_id": "china", "us_ssn": "us_california",
}

# Sensitive field-name dictionary: the full upstream ``SENSITIVE_KEYWORDS`` table from
# pdpl-audit/scripts/scan_pii.py (see also the copied reference
# jurisdictions/saudi_arabia/references/sensitive-data-map.md), plus three categories added here
# (financial account, US identity, precise location). Matching is token-based (see header_hits).
SENSITIVE_KEYWORDS: Dict[str, List[str]] = {
    "health": ["health", "medical", "diagnos", "disease", "allerg", "medication", "prescription", "blood_type",
               "bloodtype", "pregnan", "disabilit", "mental", "symptom", "lab_result", "icd10",
               "صحة", "تشخيص", "مرض", "دواء", "حساسية", "فصيلة", "حمل", "إعاقة"],
    "religion_belief_politics": ["religion", "sect", "madhhab", "belief", "political", "دين", "مذهب", "طائفة"],
    "ethnicity_origin": ["race", "ethnic", "tribe", "qabila", "عرق", "قبيلة"],
    "biometric_genetic": ["fingerprint", "faceprint", "face_embedding", "iris", "voiceprint", "biometric", "dna",
                          "genom", "genetic", "بصمة", "جيني"],
    "criminal": ["criminal", "conviction", "offense", "offence", "arrest", "سوابق", "جنائي"],
    "parentage_unknown": ["unknown_parent", "foundling", "مجهول"],
    "credit": ["credit_score", "simah", "loan", "debt", "installment", "قرض", "مديونية", "سمة"],
    "identity_document": ["national_id", "nationalid", "iqama", "id_number", "hawiya", "passport", "هوية",
                          "إقامة", "جواز", "سجل_مدني"],
    "children": ["minor", "guardian", "parent_consent", "طفل", "قاصر", "ولي_الأمر"],
    # added in this project
    "financial_account": ["iban", "card_number", "account_number"],
    "us_identity": ["ssn"],
    "precise_location": ["latitude", "longitude", "geolocation", "gps"],
}
_ARABIC = re.compile(r"[\u0600-\u06FF]")
# Latin stems that upstream wrote truncated on purpose; only these match as prefixes.
_MIN_PREFIX = 5


def _column_tokens(header_line: str) -> List[List[str]]:
    """Split a header into columns, and each column into lower-case tokens (snake, kebab, camel, spaces)."""
    cols = re.split(r"[,;\t|]", header_line)
    out = []
    for c in cols:
        c = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", c.strip().strip("\"'"))
        toks = [t for t in re.split(r"[\s_\-.]+", c.lower()) if t]
        if toks:
            out.append(toks)
    return out


def _token_match(tok: str, kw: str) -> bool:
    if _ARABIC.search(kw):
        # allow the Arabic definite article: "الحمل" matches "حمل"; "تحميل" does not
        return tok == kw or tok == "\u0627\u0644" + kw
    return tok == kw or (len(kw) >= _MIN_PREFIX and tok.startswith(kw))


def _keyword_in(tokens: List[str], kw: str) -> bool:
    parts = [p for p in re.split(r"_", kw) if p]
    n = len(parts)
    return any(all(_token_match(tokens[i + j], parts[j]) for j in range(n)) for i in range(len(tokens) - n + 1))


def luhn_ok(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def iban_ok(iban: str) -> bool:
    s = iban.upper()
    if not 15 <= len(s) <= 34:
        return False
    rearranged = s[4:] + s[:4]
    try:
        num = "".join(str(int(c, 36)) for c in rearranged)
    except ValueError:
        return False
    return int(num) % 97 == 1


_CN_WEIGHTS = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2]
_CN_CHECK = "10X98765432"


def cn_id_ok(value: str) -> bool:
    v = value.upper()
    if len(v) != 18 or not v[:17].isdigit():
        return False
    s = sum(int(v[i]) * _CN_WEIGHTS[i] for i in range(17))
    return _CN_CHECK[s % 11] == v[17]


def looks_test(value: str) -> bool:
    """Upstream heuristic: repeated or sequential digits look synthetic."""
    digits = re.sub(r"\D", "", value)
    if not digits:
        return False
    if len(set(digits)) <= 2:
        return True
    return digits in "01234567890123456789" or digits[1:] in "1234567890123456789"


def classify(text: str) -> Iterator[Tuple[str, str, bool]]:
    """Yield (type, raw_value, likely_test) for validated matches. Callers must mask."""
    seen_spans = []
    for typ, rx in RE.items():
        for m in rx.finditer(text):
            val = m.group(0)
            span = m.span()
            if any(s[0] <= span[0] and span[1] <= s[1] for s in seen_spans):
                continue
            if typ in ("saudi_national_id", "saudi_iqama"):
                if not luhn_ok(val):
                    continue
            elif typ == "payment_card":
                digits = re.sub(r"\D", "", val)
                if not (13 <= len(digits) <= 19) or not luhn_ok(digits):
                    continue
            elif typ == "iban":
                if not iban_ok(val):
                    continue
            elif typ == "cn_resident_id":
                if not cn_id_ok(val):
                    continue
            elif typ == "email":
                if EMAIL_IGNORE.search(val):
                    continue
            elif typ == "ipv4":
                if IP_IGNORE.match(val):
                    continue
            seen_spans.append(span)
            numeric = typ not in ("email", "ipv4")
            yield typ, val, (looks_test(val) if numeric else False)


def header_hits(header_line: str) -> Dict[str, List[str]]:
    """Sensitive categories whose keywords match whole tokens of a header's column names.

    Token matching avoids upstream's substring false positives (e.g. "sect" in "section",
    "حمل" in "تحميل"); deliberately truncated Latin stems such as "diagnos" still match prefixes.
    """
    hits: Dict[str, List[str]] = {}
    columns = _column_tokens(header_line)
    for cat, words in SENSITIVE_KEYWORDS.items():
        found = sorted({w for w in words for toks in columns if _keyword_in(toks, w)})
        if found:
            hits[cat] = found
    return hits


def scan_file(rel: str, text: str) -> List[Evidence]:
    """Return one aggregated, masked Evidence item per file with matches."""
    ext = "." + rel.rsplit(".", 1)[-1].lower() if "." in rel else ""
    if ext not in DATA_EXT:
        return []
    counts: Dict[str, int] = {}
    test_counts: Dict[str, int] = {}
    samples: Dict[str, List[str]] = {}
    first_lines: Dict[str, int] = {}
    for lineno, line in enumerate(text.splitlines(), 1):
        for typ, val, test in classify(line):
            bucket = test_counts if test else counts
            bucket[typ] = bucket.get(typ, 0) + 1
            first_lines.setdefault(typ, lineno)
            if not test:
                s = samples.setdefault(typ, [])
                m = mask_value(val)
                if len(s) < 2 and m not in s:
                    s.append(m)
    headers = header_hits(text.split("\n", 1)[0]) if ext in (".csv", ".tsv", ".psv", ".xlsx") else {}
    if not counts and not test_counts and not headers:
        return []
    is_data = ext not in (".py", ".md")
    total = sum(counts.values())
    summary = (f"{total} personal-data-like value(s) matched by pattern in {rel}"
               + (f"; {sum(test_counts.values())} look synthetic" if test_counts else "")
               + (f"; sensitive column names: {', '.join(sorted(headers))}" if headers else ""))
    return [Evidence(
        kind="pii_match",
        origin="static_scan",
        basis="observed",
        confidence="medium" if total else "low",
        summary=summary,
        location={"path": rel, "line": min(first_lines.values()) if first_lines else 1},
        attributes={
            "counts": counts, "likely_test_counts": test_counts, "masked_samples": samples,
            "sensitive_headers": headers, "data_file": is_data,
            "jurisdiction_hint": sorted({TYPE_REGIONS[t] for t in list(counts) + list(test_counts) if t in TYPE_REGIONS}),
            "note": "Pattern matches are leads, not proof that real personal data is present.",
        },
    )]
