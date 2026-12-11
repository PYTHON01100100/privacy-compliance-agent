"""Secret detection. Reports type and file:line only; values are never stored.

Pattern list adapted from AliCreating/PDPL ``pdpl-audit/scripts/scan_secrets.sh``
regex fallback (MIT, Copyright (c) 2026 pdpl-audit contributors), re-implemented
in Python without shell or git-history access.
"""
from __future__ import annotations

import re
from typing import List

from ..models import Evidence

PATTERNS = [
    ("private_key", re.compile(r"-----BEGIN ([A-Z ]+ )?PRIVATE KEY-----")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("stripe_live_secret", re.compile(r"\bsk_live_[0-9a-zA-Z]{20,}")),
    ("anthropic_key", re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{20,}")),
    ("openai_key", re.compile(r"\bsk-(?!ant-)(?:proj-)?[A-Za-z0-9_\-]{32,}")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}")),
    ("jwt_like", re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}")),
    ("generic_secret_assignment", re.compile(
        r"(?i)\b(password|passwd|secret|api_key|apikey|access_token)\s*[=:]\s*[\"'][^\"'$\{\s]{8,}[\"']")),
]
_PLACEHOLDER = re.compile(r"(?i)(changeme|placeholder|your[_-]|xxx+|<.*>|example|dummy|redacted)")


def scan_file(rel: str, text: str) -> List[Evidence]:
    out: List[Evidence] = []
    for lineno, line in enumerate(text.splitlines(), 1):
        for typ, rx in PATTERNS:
            m = rx.search(line)
            if not m or _PLACEHOLDER.search(m.group(0)):
                continue
            out.append(Evidence(
                kind="secret_match", origin="static_scan", basis="observed", confidence="medium",
                summary=f"Possible {typ} at {rel}:{lineno} (value withheld)",
                location={"path": rel, "line": lineno},
                attributes={"secret_type": typ, "value": "withheld"},
            ))
            break
    return out
